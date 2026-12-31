// SPDX-License-Identifier: CDDL-1.0
/*
 * CDDL HEADER START
 *
 * The contents of this file are subject to the terms of the
 * Common Development and Distribution License (the "License").
 * You may not use this file except in compliance with the License.
 *
 * You can obtain a copy of the license at usr/src/OPENSOLARIS.LICENSE
 * or https://opensource.org/licenses/CDDL-1.0.
 * See the License for the specific language governing permissions
 * and limitations under the License.
 *
 * When distributing Covered Code, include this CDDL HEADER in each
 * file and include the License file at usr/src/OPENSOLARIS.LICENSE.
 * If applicable, add the following below this CDDL HEADER, with the
 * fields enclosed by brackets "[]" replaced with your own identifying
 * information: Portions Copyright [yyyy] [name of copyright owner]
 *
 * CDDL HEADER END
 */

/*
 * zfind: proof of concept for "zfs find".
 *
 * Finds names in a dataset (or snapshot) without the VFS: walk the
 * objset in object-number order, read every directory ZAP with a
 * cursor, match each entry's name, and remember each directory's
 * (parent, name) so matches can be turned into paths at the end.  No
 * znode, vnode or stat is touched.  Opens the pool read-only through
 * libzpool, like zdb, so it reads what is on disk, not open txgs.
 *
 *	zfind [-j threads] [-i] [-c] [-q] dataset[@snap] pattern
 *
 * pattern is a glob, matched against the entry name as find -name does.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fnmatch.h>
#include <dirent.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <libzpool.h>
#include <sys/zfs_context.h>
#include <sys/dmu.h>
#include <sys/dmu_objset.h>
#include <sys/dsl_dataset.h>
#include <sys/dsl_pool.h>
#include <sys/zap.h>
#include <sys/zfs_znode.h>

typedef struct zf_ent {
	uint64_t	ze_obj;		/* child dir (dirs) or unused */
	uint64_t	ze_parent;	/* directory the name is in */
	char		*ze_name;
} zf_ent_t;

typedef struct zf_vec {
	zf_ent_t	*zv_e;
	size_t		zv_n;
	size_t		zv_cap;
} zf_vec_t;

typedef struct zf_thread {
	pthread_t	zt_tid;
	int		zt_idx;
	zf_vec_t	zt_dirs;	/* every subdirectory entry */
	zf_vec_t	zt_hits;	/* every matching entry */
	uint64_t	zt_objects;
	uint64_t	zt_zaps;
	uint64_t	zt_entries;
	uint64_t	zt_maxobj;
} zf_thread_t;

static objset_t *zf_os;
static const char *zf_pattern;
static int zf_fnflags;
static int zf_nthreads = 1;
static const uint64_t zf_chunk = 4096;	/* objects per thread stripe */

static void
zf_push(zf_vec_t *v, uint64_t obj, uint64_t parent, const char *name)
{
	if (v->zv_n == v->zv_cap) {
		v->zv_cap = v->zv_cap ? v->zv_cap * 2 : 1024;
		v->zv_e = realloc(v->zv_e, v->zv_cap * sizeof (zf_ent_t));
		if (v->zv_e == NULL) {
			perror("realloc");
			exit(1);
		}
	}
	v->zv_e[v->zv_n].ze_obj = obj;
	v->zv_e[v->zv_n].ze_parent = parent;
	v->zv_e[v->zv_n].ze_name = strdup(name);
	v->zv_n++;
}

static double
zf_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (ts.tv_sec + ts.tv_nsec / 1e9);
}

/*
 * Thread t takes stripes t, t + n, t + 2n, ... of zf_chunk objects, so
 * each walks the meta-dnode in order and the threads stay close together
 * on disk.
 */
static void *
zf_walk(void *arg)
{
	zf_thread_t *zt = arg;
	zap_attribute_t *za = zap_attribute_long_alloc();
	uint64_t start = zt->zt_idx * zf_chunk;

	for (;;) {
		uint64_t end = start + zf_chunk;
		uint64_t obj = (start == 0) ? 0 : start - 1;

		for (;;) {
			dmu_object_info_t doi;
			zap_cursor_t zc;
			int err;

			err = dmu_object_next(zf_os, &obj, B_FALSE, 0);
			if (err != 0)
				goto done;	/* ESRCH: past the last one */
			if (obj >= end)
				break;
			zt->zt_objects++;
			if (obj > zt->zt_maxobj)
				zt->zt_maxobj = obj;

			if (dmu_object_info(zf_os, obj, &doi) != 0 ||
			    doi.doi_type != DMU_OT_DIRECTORY_CONTENTS)
				continue;
			zt->zt_zaps++;

			for (zap_cursor_init(&zc, zf_os, obj);
			    zap_cursor_retrieve(&zc, za) == 0;
			    zap_cursor_advance(&zc)) {
				uint64_t de = za->za_first_integer;
				uint64_t child = ZFS_DIRENT_OBJ(de);

				zt->zt_entries++;
				if (ZFS_DIRENT_TYPE(de) == DT_DIR)
					zf_push(&zt->zt_dirs, child, obj,
					    za->za_name);
				if (fnmatch(zf_pattern, za->za_name,
				    zf_fnflags) == 0)
					zf_push(&zt->zt_hits, child, obj,
					    za->za_name);
			}
			zap_cursor_fini(&zc);
		}
		start += zf_nthreads * zf_chunk;
	}
done:
	zap_attribute_free(za);
	return (NULL);
}

/* directory object -> (parent, name), filled from every thread's dirs */
static uint64_t *zf_parent;
static const char **zf_dname;
static uint64_t zf_nobj;

/*
 * Write the path of name in directory dir into buf (size len), from the
 * end backwards; returns the start, or NULL if dir does not lead to the
 * root (xattr directories, or a directory renamed under us).
 */
static char *
zf_path(uint64_t root, uint64_t dir, const char *name, char *buf, size_t len)
{
	char *p = buf + len - 1;
	int depth = 0;

	*p = '\0';
	for (;;) {
		size_t n = strlen(name);

		if ((size_t)(p - buf) < n + 1)
			return (NULL);
		p -= n;
		memcpy(p, name, n);
		*--p = '/';
		if (dir == root)
			return (p);
		if (dir >= zf_nobj || zf_dname[dir] == NULL ||
		    ++depth > 4096)
			return (NULL);
		name = zf_dname[dir];
		dir = zf_parent[dir];
	}
}

static void
usage(void)
{
	(void) fprintf(stderr, "usage: zfind [-j threads] [-i] [-c] [-q] "
	    "dataset[@snap] pattern\n"
	    "  -j  walk with this many threads (default 1)\n"
	    "  -i  match case-insensitively\n"
	    "  -c  print only the number of matches\n"
	    "  -q  no statistics on stderr\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	zf_thread_t *zt;
	dsl_dataset_t *ds;
	uint64_t root, objects = 0, zaps = 0, entries = 0, nhits = 0;
	uint64_t unresolved = 0;
	boolean_t count_only = B_FALSE, quiet = B_FALSE;
	char *buf;
	double t0, t1, t2, t3;
	int c, err, i;

	while ((c = getopt(argc, argv, "j:icq")) != -1) {
		switch (c) {
		case 'j':
			zf_nthreads = atoi(optarg);
			if (zf_nthreads < 1 || zf_nthreads > 256)
				usage();
			break;
		case 'i':
			zf_fnflags |= FNM_CASEFOLD;
			break;
		case 'c':
			count_only = B_TRUE;
			break;
		case 'q':
			quiet = B_TRUE;
			break;
		default:
			usage();
		}
	}
	if (argc - optind != 2)
		usage();
	zf_pattern = argv[optind + 1];

	t0 = zf_now();
	kernel_init(SPA_MODE_READ);

	/* as zdb's open_objset(): long hold on the dataset, pool released */
	err = dmu_objset_hold(argv[optind], FTAG, &zf_os);
	if (err != 0) {
		(void) fprintf(stderr, "zfind: can't open '%s': %s\n",
		    argv[optind], strerror(err));
		kernel_fini();
		return (1);
	}
	ds = dmu_objset_ds(zf_os);
	dsl_dataset_long_hold(ds, FTAG);
	dsl_pool_rele(dmu_objset_pool(zf_os), FTAG);

	if (dmu_objset_type(zf_os) != DMU_OST_ZFS ||
	    zap_lookup(zf_os, MASTER_NODE_OBJ, ZFS_ROOT_OBJ, 8, 1,
	    &root) != 0) {
		(void) fprintf(stderr, "zfind: '%s' is not a filesystem\n",
		    argv[optind]);
		err = 1;
		goto out;
	}

	t1 = zf_now();
	zt = calloc(zf_nthreads, sizeof (zf_thread_t));
	for (i = 0; i < zf_nthreads; i++) {
		zt[i].zt_idx = i;
		VERIFY0(pthread_create(&zt[i].zt_tid, NULL, zf_walk, &zt[i]));
	}
	for (i = 0; i < zf_nthreads; i++) {
		VERIFY0(pthread_join(zt[i].zt_tid, NULL));
		objects += zt[i].zt_objects;
		zaps += zt[i].zt_zaps;
		entries += zt[i].zt_entries;
		nhits += zt[i].zt_hits.zv_n;
		zf_nobj = MAX(zf_nobj, zt[i].zt_maxobj + 1);
	}
	t2 = zf_now();

	if (!count_only) {
		zf_parent = calloc(zf_nobj, sizeof (uint64_t));
		zf_dname = calloc(zf_nobj, sizeof (char *));
		for (i = 0; i < zf_nthreads; i++) {
			zf_vec_t *v = &zt[i].zt_dirs;

			for (size_t j = 0; j < v->zv_n; j++) {
				uint64_t o = v->zv_e[j].ze_obj;

				if (o < zf_nobj) {
					zf_parent[o] = v->zv_e[j].ze_parent;
					zf_dname[o] = v->zv_e[j].ze_name;
				}
			}
		}
		buf = malloc(MAXPATHLEN * 4);
		for (i = 0; i < zf_nthreads; i++) {
			zf_vec_t *v = &zt[i].zt_hits;

			for (size_t j = 0; j < v->zv_n; j++) {
				char *p = zf_path(root, v->zv_e[j].ze_parent,
				    v->zv_e[j].ze_name, buf, MAXPATHLEN * 4);

				if (p == NULL)
					unresolved++;
				else
					(void) puts(p);
			}
		}
		free(buf);
	} else {
		(void) printf("%llu\n", (u_longlong_t)nhits);
	}
	t3 = zf_now();

	if (!quiet)
		(void) fprintf(stderr, "zfind: %llu objects, %llu directories, "
		    "%llu entries, %llu matches (%llu unresolved); "
		    "open %.2fs walk %.2fs paths %.2fs, %d thread(s)\n",
		    (u_longlong_t)objects, (u_longlong_t)zaps,
		    (u_longlong_t)entries, (u_longlong_t)nhits,
		    (u_longlong_t)unresolved, t1 - t0, t2 - t1, t3 - t2,
		    zf_nthreads);
	err = 0;
out:
	dsl_dataset_long_rele(ds, FTAG);
	dsl_dataset_rele(ds, FTAG);
	kernel_fini();
	return (err);
}
