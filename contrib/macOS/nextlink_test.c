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
 * Copyright (c) 2026 by Sean Doran
 */

/*
 * nextlink_test: walk the hard links of files with the APFS-private
 * "next link" fsctl ('J' 10) that Spotlight (mds) uses, to compare a ZFS
 * dataset with an APFS volume holding the same tree.
 *
 * Standalone, no ZFS headers. Build with the system compiler:
 *	cc -Wall -o nextlink_test nextlink_test.c
 *
 * Usage (as root; APFS refuses other users with EACCES):
 *	nextlink_test mountpoint path ...
 *
 * For each path (relative to mountpoint) it prints the file id, the
 * parent id and the link id getattrlist(2) reports for that name, then
 * the chain the fsctl returns starting from the file id, until 0 or an
 * error. "id:N" starts a chain from the number N instead of a path.
 * Exits non-zero if a call failed.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/attr.h>
#include <sys/ioccom.h>

/* <sys/fsctl.h> is not in every SDK */
extern int fsctl(const char *, unsigned long, void *, unsigned int);

/* 0xc0084a0a: one uint64_t in (file or link id) and out (next link id) */
#define	APFSIOC_NEXT_LINK	_IOWR('J', 10, uint64_t)
#define	MAX_CHAIN		64

struct idbuf {
	uint32_t	len;
	uint64_t	fileid;
	uint64_t	parentid;
	uint64_t	linkid;
} __attribute__((packed));

static int
chain(const char *mnt, uint64_t id)
{
	int n;

	printf("  chain from %llu:", (unsigned long long)id);
	for (n = 0; n < MAX_CHAIN; n++) {
		if (fsctl(mnt, APFSIOC_NEXT_LINK, &id, 0) != 0) {
			printf(" errno %d (%s)\n", errno, strerror(errno));
			return (1);
		}
		printf(" %llu", (unsigned long long)id);
		if (id == 0)
			break;
	}
	printf("%s\n", n == MAX_CHAIN ? " ... (stopped)" : "");
	return (n == MAX_CHAIN);
}

int
main(int argc, char **argv)
{
	int i, bad = 0;

	if (argc < 3) {
		fprintf(stderr, "usage: %s mountpoint path|id:N ...\n",
		    argv[0]);
		return (2);
	}
	if (chdir(argv[1]) != 0) {
		perror(argv[1]);
		return (2);
	}
	for (i = 2; i < argc; i++) {
		struct attrlist al;
		struct idbuf b;

		if (strncmp(argv[i], "id:", 3) == 0) {
			printf("%s\n", argv[i]);
			bad |= chain(argv[1], strtoull(argv[i] + 3, NULL, 0));
			continue;
		}
		memset(&al, 0, sizeof (al));
		memset(&b, 0, sizeof (b));
		al.bitmapcount = ATTR_BIT_MAP_COUNT;
		al.commonattr = ATTR_CMN_FILEID | ATTR_CMN_PARENTID;
		al.forkattr = ATTR_CMNEXT_LINKID;
		if (getattrlist(argv[i], &al, &b, sizeof (b),
		    FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW) != 0) {
			printf("%s: getattrlist errno %d (%s)\n", argv[i],
			    errno, strerror(errno));
			bad = 1;
			continue;
		}
		printf("%s: fileid %llu parent %llu linkid %llu\n", argv[i],
		    (unsigned long long)b.fileid,
		    (unsigned long long)b.parentid,
		    (unsigned long long)b.linkid);
		bad |= chain(argv[1], b.fileid);
	}
	return (bad);
}
