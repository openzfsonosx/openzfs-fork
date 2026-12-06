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
 * bulkaccess_test: ask a volume which of a list of files the caller may
 * read, with the two bulk access fsctls Spotlight (mds) uses, and print
 * the answers side by side, so the same directory tree can be compared
 * on HFS+ (HFS form), APFS (APFS form) and ZFS (both).
 *
 * Standalone, no ZFS headers. Build with the system compiler:
 *	cc -Wall -o bulkaccess_test bulkaccess_test.c
 *
 * Usage:
 *	bulkaccess_test [-u uid -g gid] [-f hfs|apfs|both] [-m map_size]
 *	    mountpoint path ...
 *
 * Each path is relative to mountpoint and is lstat()ed (before any
 * identity switch) for its inode number; "id:N" passes the number N
 * as is (for an id that does not exist). With -u and -g, which need
 * root, the calling thread takes that identity with pthread_setugid_np()
 * for the two fsctls, as mds does, and gives it back afterwards.
 *
 * Output: one row per path with the errno each form returned for it
 * ("-" if the form was not asked, "unset" if the kernel wrote nothing),
 * then per form the number of bitmap bits set and the first few bit
 * indices, each bit index being (id mod 8*map_size); an index that
 * matches a directory above one of the paths is annotated with it.
 *
 * Exit status: 0 if every fsctl asked for succeeded, 1 if one failed
 * (its errno is printed), 2 for usage or setup errors.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * The HFS form, hfs_fsctl.h (struct ext_access_t, HFSIOC_EXT_BULKACCESS):
 * 32-bit ids in, one short (0 or errno) per id out, and a bitmap in which
 * each directory the kernel walked sets bit (id & 7) of byte
 * (id / 8) % map_size. 56 bytes for a 64-bit caller: 0x8038680f.
 */
struct test_ext_access {
	uint32_t	flags;		/* R_OK etc.; 0x100: ids are dirs */
	uint32_t	num_files;	/* at most 1024 */
	uint32_t	map_size;	/* bytes in bitmap */
	uint32_t	*file_ids;
	char		*bitmap;
	short		*access;	/* out: 0 or errno per id */
	uint32_t	num_parents;	/* optional scope list, unused here */
	uint32_t	*parents;
};
#define	TEST_HFSIOC_EXT_BULKACCESS	_IOW('h', 15, struct test_ext_access)

/*
 * The APFS form, 'J' 13, APFS-private: layout reverse-engineered from
 * two calls by mds on macOS 27.3 (64-bit ids, one errno byte per id,
 * bitmap, a trailing word that was always 4 and is taken to be R_OK).
 * 40 bytes: 0x80284a0d.
 */
struct test_apfs_access {
	uint32_t	num_files;
	uint32_t	map_size;
	uint64_t	*file_ids;
	uint8_t		*results;
	uint8_t		*bitmap;
	uint32_t	mode;		/* 4 */
	uint32_t	pad;
};
#define	TEST_APFSIOC_BULKACCESS		_IOW('J', 13, struct test_apfs_access)

#ifdef __LP64__
_Static_assert(sizeof (struct test_ext_access) == 56, "HFS form size");
_Static_assert(TEST_HFSIOC_EXT_BULKACCESS == 0x8038680fUL, "HFS cmd");
#endif
_Static_assert(sizeof (struct test_apfs_access) == 40, "APFS form size");
_Static_assert(TEST_APFSIOC_BULKACCESS == 0x80284a0dUL, "APFS cmd");

/* pthread_setugid_np(): give the thread back the process identity */
#define	TEST_KAUTH_UID_NONE	(~(uid_t)0 - 100)
#define	TEST_KAUTH_GID_NONE	(~(gid_t)0 - 100)

#define	MAX_FILES	1024
#define	MAX_DIRS	4096
#define	SHOW_BITS	12
#define	UNSET_HFS	((short)0x7fff)
#define	UNSET_APFS	((uint8_t)0xff)

struct dirname_ent {
	uint64_t	ino;
	char		*path;
};

static struct dirname_ent dirs[MAX_DIRS];
static int ndirs;

static void
usage(void)
{
	fprintf(stderr, "usage: bulkaccess_test [-u uid -g gid] "
	    "[-f hfs|apfs|both] [-m map_size] mountpoint path ...\n");
	exit(2);
}

static const char *
errname(int e)
{
	static char buf[32];

	switch (e) {
	case 0: return ("0");
	case ENOENT: return ("ENOENT");
	case EACCES: return ("EACCES");
	case EPERM: return ("EPERM");
	case ESRCH: return ("ESRCH");
	case EINVAL: return ("EINVAL");
	case EIO: return ("EIO");
	case ENOTDIR: return ("ENOTDIR");
	default:
		snprintf(buf, sizeof (buf), "errno%d", e);
		return (buf);
	}
}

/* Remember each directory above path, up to and including the root. */
static void
note_dirs(const char *mnt, const char *rel)
{
	char *p = strdup(rel), *slash;
	char full[PATH_MAX];
	struct stat st;
	int i;

	if (p == NULL)
		return;
	for (;;) {
		slash = strrchr(p, '/');
		if (slash != NULL)
			*slash = '\0';
		else
			p[0] = '\0';
		snprintf(full, sizeof (full), "%s/%s", mnt, p);
		if (lstat(full, &st) == 0) {
			for (i = 0; i < ndirs; i++)
				if (dirs[i].ino == (uint64_t)st.st_ino)
					break;
			if (i == ndirs && ndirs < MAX_DIRS) {
				dirs[ndirs].ino = st.st_ino;
				dirs[ndirs].path = strdup(p[0] ? p : ".");
				ndirs++;
			}
		}
		if (p[0] == '\0')
			break;
	}
	free(p);
}

static void
show_bitmap(const char *form, const uint8_t *map, uint32_t size)
{
	uint64_t nbits = (uint64_t)size * 8, b;
	unsigned count = 0, shown = 0;
	int i;

	for (b = 0; b < nbits; b++)
		if (map[b / 8] & (1 << (b % 8)))
			count++;
	printf("%s bitmap: %u bit(s) set of %llu", form, count,
	    (unsigned long long)nbits);
	for (b = 0; b < nbits && shown < SHOW_BITS; b++) {
		if (!(map[b / 8] & (1 << (b % 8))))
			continue;
		printf("%s 0x%llx", shown ? "," : ";", (unsigned long long)b);
		for (i = 0; i < ndirs; i++)
			if (dirs[i].ino % nbits == b)
				printf("(%s)", dirs[i].path);
		shown++;
	}
	printf("%s\n", count > shown ? ", ..." : "");
}

int
main(int argc, char **argv)
{
	int do_hfs = 1, do_apfs = 1, setid = 0, failed = 0;
	int hfs_err = 0, apfs_err = 0, hfs_rv = -2, apfs_rv = -2;
	long uid = 0, gid = 0;
	int have_u = 0, have_g = 0;
	uint32_t map_size = 65536, n, i;
	const char *mnt;
	char **paths;
	uint64_t *ids;
	uint32_t *ids32;
	short *hres;
	uint8_t *ares, *hmap, *amap;
	struct test_ext_access ha;
	struct test_apfs_access aa;
	int c;

	while ((c = getopt(argc, argv, "u:g:f:m:")) != -1) {
		switch (c) {
		case 'u':
			uid = strtol(optarg, NULL, 10);
			have_u = 1;
			break;
		case 'g':
			gid = strtol(optarg, NULL, 10);
			have_g = 1;
			break;
		case 'f':
			do_hfs = strcmp(optarg, "apfs") != 0;
			do_apfs = strcmp(optarg, "hfs") != 0;
			if (strcmp(optarg, "hfs") != 0 &&
			    strcmp(optarg, "apfs") != 0 &&
			    strcmp(optarg, "both") != 0)
				usage();
			break;
		case 'm':
			map_size = (uint32_t)strtoul(optarg, NULL, 0);
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc < 2 || have_u != have_g || map_size == 0)
		usage();
	setid = have_u;
	if (setid && geteuid() != 0) {
		fprintf(stderr, "-u/-g need root\n");
		return (2);
	}
	mnt = argv[0];
	paths = argv + 1;
	n = (uint32_t)(argc - 1);
	if (n > MAX_FILES) {
		fprintf(stderr, "at most %d paths\n", MAX_FILES);
		return (2);
	}

	ids = calloc(n, sizeof (*ids));
	ids32 = calloc(n, sizeof (*ids32));
	hres = calloc(n, sizeof (*hres));
	ares = calloc(n, sizeof (*ares));
	hmap = calloc(map_size, 1);
	amap = calloc(map_size, 1);
	if (!ids || !ids32 || !hres || !ares || !hmap || !amap) {
		perror("calloc");
		return (2);
	}

	/* ids, as the invoking identity (root, normally) */
	for (i = 0; i < n; i++) {
		char full[PATH_MAX];
		struct stat st;

		if (strncmp(paths[i], "id:", 3) == 0) {
			ids[i] = strtoull(paths[i] + 3, NULL, 0);
			continue;
		}
		snprintf(full, sizeof (full), "%s/%s", mnt, paths[i]);
		if (lstat(full, &st) != 0) {
			fprintf(stderr, "lstat %s: %s\n", full,
			    strerror(errno));
			return (2);
		}
		ids[i] = st.st_ino;
		note_dirs(mnt, paths[i]);
	}
	for (i = 0; i < n; i++) {
		ids32[i] = (uint32_t)ids[i];
		hres[i] = UNSET_HFS;
		ares[i] = UNSET_APFS;
		if (do_hfs && ids[i] > UINT32_MAX)
			fprintf(stderr, "note: %s id %llu does not fit the "
			    "HFS form's 32 bits; truncated\n", paths[i],
			    (unsigned long long)ids[i]);
	}

	memset(&ha, 0, sizeof (ha));
	ha.flags = R_OK;
	ha.num_files = n;
	ha.map_size = map_size;
	ha.file_ids = ids32;
	ha.bitmap = (char *)hmap;
	ha.access = hres;

	memset(&aa, 0, sizeof (aa));
	aa.num_files = n;
	aa.map_size = map_size;
	aa.file_ids = ids;
	aa.results = ares;
	aa.bitmap = amap;
	aa.mode = 4;

	if (setid && pthread_setugid_np((uid_t)uid, (gid_t)gid) != 0) {
		fprintf(stderr, "pthread_setugid_np(%ld, %ld): %s\n", uid,
		    gid, strerror(errno));
		return (2);
	}
	if (do_hfs) {
		hfs_rv = fsctl(mnt, TEST_HFSIOC_EXT_BULKACCESS, &ha, 0);
		hfs_err = (hfs_rv != 0) ? errno : 0;
	}
	if (do_apfs) {
		apfs_rv = fsctl(mnt, TEST_APFSIOC_BULKACCESS, &aa, 0);
		apfs_err = (apfs_rv != 0) ? errno : 0;
	}
	if (setid && pthread_setugid_np(TEST_KAUTH_UID_NONE,
	    TEST_KAUTH_GID_NONE) != 0) {
		fprintf(stderr, "pthread_setugid_np(restore): %s\n",
		    strerror(errno));
		failed = 1;
	}

	printf("# %s as %s%ld:%ld, map_size %u\n", mnt,
	    setid ? "" : "self ", setid ? uid : (long)geteuid(),
	    setid ? gid : (long)getegid(), map_size);
	if (do_hfs && hfs_rv != 0) {
		printf("HFS form fsctl failed: errno %d (%s)\n", hfs_err,
		    strerror(hfs_err));
		failed = 1;
	}
	if (do_apfs && apfs_rv != 0) {
		printf("APFS form fsctl failed: errno %d (%s)\n", apfs_err,
		    strerror(apfs_err));
		failed = 1;
	}

	printf("%-40s %12s %-8s %-8s\n", "path", "id", "hfs", "apfs");
	for (i = 0; i < n; i++) {
		const char *h = "-", *a = "-";
		char hb[32], ab[32];

		if (do_hfs && hfs_rv == 0) {
			if (hres[i] == UNSET_HFS)
				h = "unset";
			else
				h = strcpy(hb, errname(hres[i]));
		}
		if (do_apfs && apfs_rv == 0) {
			if (ares[i] == UNSET_APFS)
				a = "unset";
			else
				a = strcpy(ab, errname(ares[i]));
		}
		printf("%-40s %12llu %-8s %-8s\n", paths[i],
		    (unsigned long long)ids[i], h, a);
	}
	if (do_hfs && hfs_rv == 0)
		show_bitmap("hfs", hmap, map_size);
	if (do_apfs && apfs_rv == 0)
		show_bitmap("apfs", amap, map_size);

	return (failed);
}
