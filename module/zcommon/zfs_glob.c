// SPDX-License-Identifier: CDDL-1.0
/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * https://opensource.org/license/CDDL-1.0.
 */

/*
 * Glob matching of a single name, as find -name does with fnmatch(3) and
 * no flags, for code that runs in the kernel as well as in userland
 * (not every kernel has fnmatch).
 *
 *	*	any run of characters, including none
 *	?	any one character
 *	[...]	one character from the set: ranges a-z, negated by a
 *		leading ! or ^, and a ] right after [ (or [!) is literal
 *	\c	the character c itself
 *
 * "Character" means a UTF-8 code point: ? and sets take a whole
 * multibyte sequence, so "caf?" matches "café".  A byte that does not
 * start a valid sequence counts as one character by itself.  Ranges
 * compare code points, as fnmatch does in the C locale; in other locales
 * fnmatch may use collation order, where [A-C] can take lowercase too.
 *
 * Where fnmatch implementations disagree this follows glibc and FreeBSD
 * (macOS libc differs): a [ with no closing ] is an ordinary character,
 * a \ at the very end of the pattern matches itself, and \ escapes the
 * next character inside a set as well as outside.  Names are compared
 * byte for byte apart from ZFS_GLOB_CASEFOLD's ASCII folding; callers
 * that want Unicode normalization or case folding apply the same
 * u8_textprep_str() treatment to pattern and name first.
 *
 * Patterns may come from unprivileged (delegated) users, so the match
 * must not backtrack exponentially: on a mismatch only the most recent
 * * is retried one character further on, which bounds the work at
 * strlen(pattern) * strlen(name) steps.
 */

#if defined(_KERNEL)
#include <sys/zfs_context.h>	/* EXPORT_SYMBOL */
#else
#include <sys/types.h>
#endif
#include "zfs_glob.h"

/*
 * Decode the code point at s into *cp and return its length in bytes.
 * Overlong forms and surrogates are not rejected; they only need to
 * decode the same way in pattern and name.
 */
static int
glob_utf8(const char *s, uint32_t *cp)
{
	const uint8_t *u = (const uint8_t *)s;
	int len, i;
	uint32_t c = u[0];

	if (c < 0x80) {
		*cp = c;
		return (1);
	} else if ((c & 0xe0) == 0xc0) {
		len = 2;
		c &= 0x1f;
	} else if ((c & 0xf0) == 0xe0) {
		len = 3;
		c &= 0x0f;
	} else if ((c & 0xf8) == 0xf0) {
		len = 4;
		c &= 0x07;
	} else {
		*cp = c;	/* stray continuation or invalid byte */
		return (1);
	}

	for (i = 1; i < len; i++) {
		if ((u[i] & 0xc0) != 0x80) {
			*cp = u[0];	/* truncated sequence */
			return (1);
		}
		c = (c << 6) | (u[i] & 0x3f);
	}
	*cp = c;
	return (len);
}

static uint32_t
glob_fold(uint32_t c, int flags)
{
	if ((flags & ZFS_GLOB_CASEFOLD) && c >= 'A' && c <= 'Z')
		return (c - 'A' + 'a');
	return (c);
}

/*
 * Match the set starting just after the [ at *pp against c.  Returns 1
 * if c is in the set (or out of a negated one), 0 if not, and -1 if the
 * set has no closing ], in which case the [ is an ordinary character.
 * On 0 or 1, *pp is moved past the closing ].
 */
static int
glob_set(const char **pp, uint32_t c, int flags)
{
	const char *p = *pp;
	boolean_t negate = B_FALSE, found = B_FALSE;
	uint32_t lo, hi;

	if (*p == '!' || *p == '^') {
		negate = B_TRUE;
		p++;
	}
	c = glob_fold(c, flags);

	/* a ] first in the set is part of it */
	for (boolean_t first = B_TRUE; first || *p != ']'; first = B_FALSE) {
		if (*p == '\0')
			return (-1);
		if (*p == '\\' && p[1] != '\0')
			p++;
		p += glob_utf8(p, &lo);
		hi = lo;
		if (*p == '-' && p[1] != ']' && p[1] != '\0') {
			p++;
			if (*p == '\\' && p[1] != '\0')
				p++;
			p += glob_utf8(p, &hi);
		}
		if (glob_fold(lo, flags) <= c && c <= glob_fold(hi, flags))
			found = B_TRUE;
		/* "A-Z" must also cover c folded the other way */
		if ((flags & ZFS_GLOB_CASEFOLD) && c >= 'a' && c <= 'z' &&
		    lo <= c - 'a' + 'A' && c - 'a' + 'A' <= hi)
			found = B_TRUE;
	}
	*pp = p + 1;
	return (found != negate);
}

boolean_t
zfs_glob_match(const char *pattern, const char *name, int flags)
{
	const char *p = pattern, *n = name;
	const char *star_p = NULL, *star_n = NULL;
	uint32_t pc, nc;
	int nlen, plen, r;

	while (*n != '\0') {
		if (*p == '*') {
			while (*p == '*')
				p++;
			if (*p == '\0')
				return (B_TRUE);
			star_p = p;
			star_n = n;
			continue;
		}

		nlen = glob_utf8(n, &nc);
		if (*p == '?') {
			p++;
			n += nlen;
			continue;
		}
		if (*p == '[') {
			const char *q = p + 1;

			r = glob_set(&q, nc, flags);
			if (r == 1) {
				p = q;
				n += nlen;
				continue;
			}
			if (r == 0)
				goto mismatch;
			/* r == -1: no closing ], so [ is literal */
		}
		if (*p == '\\' && p[1] != '\0')
			p++;
		if (*p != '\0') {
			plen = glob_utf8(p, &pc);
			if (glob_fold(pc, flags) == glob_fold(nc, flags)) {
				p += plen;
				n += nlen;
				continue;
			}
		}
mismatch:
		if (star_p == NULL)
			return (B_FALSE);
		/* let the last * swallow one more character, and retry */
		star_n += glob_utf8(star_n, &nc);
		n = star_n;
		p = star_p;
	}

	while (*p == '*')
		p++;
	return (*p == '\0');
}

#if defined(_KERNEL)
EXPORT_SYMBOL(zfs_glob_match);
#endif
