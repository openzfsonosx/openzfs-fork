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

#ifndef	_ZFS_GLOB_H
#define	_ZFS_GLOB_H

#include <sys/types.h>

#ifdef	__cplusplus
extern "C" {
#endif

/* ASCII letters match either case; fold other characters beforehand */
#define	ZFS_GLOB_CASEFOLD	0x1

boolean_t zfs_glob_match(const char *pattern, const char *name, int flags);

#ifdef	__cplusplus
}
#endif

#endif	/* _ZFS_GLOB_H */
