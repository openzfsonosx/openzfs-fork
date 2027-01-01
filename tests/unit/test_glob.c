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

#include <string.h>
#include <fnmatch.h>
#include <time.h>

#include "zfs_glob.h"

#include "unit.h"

#define	M(p, n)		unit_true(zfs_glob_match((p), (n), 0))
#define	NM(p, n)	unit_false(zfs_glob_match((p), (n), 0))
#define	MI(p, n)	unit_true(zfs_glob_match((p), (n), ZFS_GLOB_CASEFOLD))
#define	NMI(p, n)	unit_false(zfs_glob_match((p), (n), ZFS_GLOB_CASEFOLD))

static MunitResult
test_basic(const MunitParameter params[], void *data)
{
	(void) params, (void) data;

	M("", "");
	NM("", "a");
	M("*", "");
	M("*", "anything");
	M("abc", "abc");
	NM("abc", "abd");
	NM("abc", "abcd");
	NM("abcd", "abc");
	M("*Siri*", "com.apple.SiriUI.axbundle");
	NM("*Siri*", "com.apple.siriui.axbundle");
	M("*.plist", "com.apple.foo.plist");
	NM("*.plist", "com.apple.foo.plist.bak");
	M("a*b*c", "aXXbYYc");
	M("a*b*c", "abc");
	NM("a*b*c", "acb");
	M("a**b", "ab");
	M("?", "x");
	NM("?", "");
	NM("?", "xy");
	M("??*", "xy");
	M(".*", ".hidden");	/* no FNM_PERIOD: * matches a leading dot */
	M("*", ".hidden");
	return (MUNIT_OK);
}

static MunitResult
test_sets(const MunitParameter params[], void *data)
{
	(void) params, (void) data;

	M("[abc]", "b");
	NM("[abc]", "d");
	M("[a-c]x", "bx");
	NM("[a-c]x", "dx");
	M("[!a-c]", "d");
	NM("[!a-c]", "b");
	M("[^a-c]", "d");
	M("[]]", "]");
	M("[!]]", "a");
	NM("[!]]", "]");
	M("[a-]", "-");		/* trailing - is literal */
	M("[-a]", "-");
	M("[", "[");		/* no closing ]: literal */
	M("[ab", "[ab");
	NM("[ab", "a");
	M("\\*", "*");
	NM("\\*", "x");
	M("\\[a]", "[a]");
	M("[\\]]", "]");
	return (MUNIT_OK);
}

static MunitResult
test_utf8(const MunitParameter params[], void *data)
{
	(void) params, (void) data;

	/* precomposed e-acute is two bytes, one character */
	M("caf?", "caf\xc3\xa9");
	NM("caf??", "caf\xc3\xa9");
	M("caf\xc3\xa9", "caf\xc3\xa9");
	M("*\xc3\xa9", "caf\xc3\xa9");
	M("[\xc3\xa0-\xc3\xbf]", "\xc3\xa9");	/* a-grave .. y-diaeresis */
	NM("[\xc3\xa0-\xc3\xbf]", "e");
	M("[!e]", "\xc3\xa9");
	/* 4-byte sequence (U+1F600) is one character too */
	M("?", "\xf0\x9f\x98\x80");
	M("a?b", "a\xf0\x9f\x98\x80" "b");
	/* invalid bytes count one each, and still match themselves */
	M("??", "\xff\xfe");
	M("\xff", "\xff");
	M("?", "\x80");
	return (MUNIT_OK);
}

static MunitResult
test_casefold(const MunitParameter params[], void *data)
{
	(void) params, (void) data;

	MI("*siri*", "com.apple.SiriUI");
	MI("*SIRI*", "com.apple.siriui");
	MI("[a-z]", "Q");
	MI("[A-Z]", "q");
	MI("[!a-z]", "1");
	NMI("[!a-z]", "Q");
	NM("[a-z]", "Q");
	/* only ASCII folds; others are the caller's business */
	NMI("\xc3\xa9", "\xc3\x89");
	return (MUNIT_OK);
}

/*
 * Does pattern use one of the corners where fnmatch(3) implementations
 * disagree?  zfs_glob_match() does as glibc and FreeBSD do, macOS libc
 * does not: a [ with no closing ] is an ordinary character, a \ at the
 * very end matches itself (macOS: both match nothing), and \ escapes
 * inside a set too (macOS: an ordinary character there).
 */
static boolean_t
glob_libc_corner(const char *p)
{
	for (; *p != '\0'; p++) {
		if (*p == '\\') {
			if (p[1] == '\0')
				return (B_TRUE);
			p++;
		} else if (*p == '[') {
			const char *q = p + 1;

			if (*q == '!' || *q == '^')
				q++;
			if (*q == ']')
				q++;
			for (; *q != '\0' && *q != ']'; q++) {
				if (*q == '\\')
					return (B_TRUE);
			}
			if (*q == '\0')
				return (B_TRUE);
			p = q;
		}
	}
	return (B_FALSE);
}

/*
 * Against fnmatch(3) with no flags, over a small alphabet dense in
 * metacharacters so that the corners come up.  The names have no '/'
 * and no multibyte characters, where fnmatch's locale would decide.
 * Patterns in glob_libc_corner() territory are counted, not compared.
 */
static MunitResult
test_vs_fnmatch(const MunitParameter params[], void *data)
{
	(void) params, (void) data;
	static const char palpha[] = "ab*?[]!^-\\";
	static const char nalpha[] = "ab-]![*\\";
	char pat[10], name[10];
	int i, j, plen, nlen, mismatches = 0, corners = 0;

	for (i = 0; i < 200000; i++) {
		plen = unit_rand_uint64() % (sizeof (pat) - 1);
		nlen = unit_rand_uint64() % (sizeof (name) - 1);
		for (j = 0; j < plen; j++)
			pat[j] = palpha[unit_rand_uint64() %
			    (sizeof (palpha) - 1)];
		pat[plen] = '\0';
		for (j = 0; j < nlen; j++)
			name[j] = nalpha[unit_rand_uint64() %
			    (sizeof (nalpha) - 1)];
		name[nlen] = '\0';

		boolean_t ours = zfs_glob_match(pat, name, 0);
		boolean_t libc = (fnmatch(pat, name, 0) == 0);
		if (ours != libc && glob_libc_corner(pat)) {
			corners++;
		} else if (ours != libc) {
			if (mismatches++ < 20)
				munit_logf(MUNIT_LOG_WARNING,
				    "pattern \"%s\" name \"%s\": "
				    "zfs_glob %d fnmatch %d",
				    pat, name, ours, libc);
		}
	}
	munit_logf(MUNIT_LOG_INFO, "%d differences in libc corners", corners);
	unit_eq(mismatches, 0);
	return (MUNIT_OK);
}

/* the textbook exponential case for a backtracking matcher */
static MunitResult
test_no_blowup(const MunitParameter params[], void *data)
{
	(void) params, (void) data;
	char name[4097];
	struct timespec t0, t1;

	memset(name, 'a', sizeof (name) - 1);
	name[sizeof (name) - 1] = '\0';

	clock_gettime(CLOCK_MONOTONIC, &t0);
	NM("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", name);
	M("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*", name);
	clock_gettime(CLOCK_MONOTONIC, &t1);

	unit_lt((t1.tv_sec - t0.tv_sec) * 1000 +
	    (t1.tv_nsec - t0.tv_nsec) / 1000000, 1000);
	return (MUNIT_OK);
}

static const MunitTest glob_tests[] = {
	UNIT_TEST("basic",	test_basic),
	UNIT_TEST("sets",	test_sets),
	UNIT_TEST("utf8",	test_utf8),
	UNIT_TEST("casefold",	test_casefold),
	UNIT_TEST("fnmatch",	test_vs_fnmatch),
	UNIT_TEST("blowup",	test_no_blowup),
	{ 0 },
};

static const MunitSuite glob_test_suite = {
	"glob.",
	glob_tests,
	NULL,
	1,
	MUNIT_SUITE_OPTION_NONE,
};

int
main(int argc, char **argv)
{
	return (munit_suite_main(&glob_test_suite, NULL, argc, argv));
}
