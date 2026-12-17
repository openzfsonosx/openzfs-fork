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
 * Bulk access checks for Spotlight.
 *
 * To filter search results by permission, mds asks the filesystem, with
 * one fsctl on the volume root, which of a list of file ids the calling
 * thread may read (mds takes on the searching user's identity per thread,
 * so the credential of the ioctl's vfs_context is the one to check). It
 * picks the call by filesystem type:
 *
 *   HFSIOC_EXT_BULKACCESS ('h' 15) on HFS+: 32-bit ids, one short of
 *   errno per id out, struct user{32,64}_ext_access_t (hfs_internal.h).
 *
 *   ZFS_APFSIOC_BULKACCESS ('J' 13) on APFS and on volumes calling
 *   themselves "zfs": 64-bit ids, one byte of errno per id out, layout
 *   reverse-engineered (zfs_apfs_bulkaccess_t in zfs_vnops_os.h).
 *
 * Both are answered by ba_run(), which follows HFS's do_bulk_access_check
 * and do_access_check (hfs_readwrite.c): an id is accessible when it
 * exists, the item itself grants the requested mode, and every directory
 * from its parent up to the volume root grants search and list. Unlike
 * HFS, which uses mode bits unless an ACL is present, every decision here
 * goes through vnode_authorize() so ACLs, ignore-ownership and the rest
 * of XNU's policy apply. Directory results are cached for the one call.
 * The two forms differ only in how ids are read and results written
 * (ba_form_t).
 *
 * Locking: zfs_vnop_ioctl has dropped zfs_enter before calling us, and
 * we hold only the ioctl vnode's iocount. Each object is fetched with its
 * own short zfs_enter (zfs_vfs_vget takes its own; zfs_zget is wrapped
 * here), and the teardown lock is not held across vnode_authorize(),
 * which calls back into zfs_vnop_getattr and takes zfs_enter again: a
 * nested read enter of the teardown rrmlock can deadlock against a
 * waiting writer (unmount, rollback) because the first enter is not
 * tracked unless a writer was already waiting. No znode mutex is held
 * across any call that can sleep.
 */

#include <sys/cred.h>
#include <sys/vnode.h>
#include <sys/ioccom.h>
#include <sys/unistd.h>
#include <sys/zfs_dir.h>
#include <sys/zfs_ioctl.h>
#include <sys/fs/zfs.h>
#include <sys/dmu.h>
#include <sys/sa.h>
#include <sys/zfs_vnops.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_znode.h>
#include <sys/zfs_ctldir.h>
#include <sys/hfs_internal.h>

/* Limits. HFS: num_files and num_parents at most 1024, else EINVAL. */
#define	BA_MAX_FILES	1024	/* hfs_readwrite.c:1327 */
#define	BA_MAX_PARENTS	1024	/* hfs_readwrite.c:1332 */
/* HFS sets no limit on map_size; mds asks for 65536. Ours: 1 MiB. */
#define	BA_MAX_MAP	(1024 * 1024)

/* Per-call cache of directory results (HFS: NUM_CACHE_ENTRIES 1024) */
#define	BA_CACHE_SLOTS	1024	/* power of two */
#define	BA_CACHE_FILL	768	/* stop adding at 3/4 so probes terminate */
/* Levels of one walk that are cached, nearest first (HFS CACHE_LEVELS) */
#define	BA_WALK_RECORD	16
/* A walk longer than this is taken as a loop in the parent pointers */
#define	BA_WALK_MAX	4096

#define	BA_DIR_RIGHTS	(KAUTH_VNODE_ACCESS | KAUTH_VNODE_SEARCH | \
    KAUTH_VNODE_LIST_DIRECTORY)

CTASSERT_GLOBAL(sizeof (struct user32_ext_access_t) == 32);
CTASSERT_GLOBAL(sizeof (struct user64_ext_access_t) == 56);
CTASSERT_GLOBAL(sizeof (zfs_apfs_bulkaccess_t) == 40);
CTASSERT_GLOBAL((BA_CACHE_SLOTS & (BA_CACHE_SLOTS - 1)) == 0);

/* How one form reads ids and writes results: the only differences */
typedef struct ba_form {
	size_t		bf_id_size;
	size_t		bf_result_size;
	uint64_t	(*bf_get_id)(const void *ids, uint32_t i);
	void		(*bf_put_result)(void *out, uint32_t i, int err);
	/*
	 * HFS grants the superuser every id without looking it up
	 * (hfs_readwrite.c:1378). For the APFS form we do not know; we
	 * look the id up first so a missing one is still ENOENT.
	 */
	boolean_t	bf_lookup_as_root;
} ba_form_t;

/* One request, after the form's struct has been checked and unpacked */
typedef struct ba_req {
	uint32_t	br_flags;
	uint32_t	br_num_files;
	uint32_t	br_map_size;
	uint32_t	br_num_parents;
	user_addr_t	br_file_ids;
	user_addr_t	br_bitmap;
	user_addr_t	br_results;
	user_addr_t	br_parents;
} ba_req_t;

typedef struct ba_slot {
	uint64_t	bs_obj;		/* ZFS object number, 0 = empty */
	int		bs_err;		/* 0 or errno for this dir and above */
	boolean_t	bs_inscope;	/* this dir or one above is a parent */
} ba_slot_t;

typedef struct ba_state {
	zfsvfs_t	*bc_zfsvfs;
	vfs_context_t	bc_ctx;
	boolean_t	bc_superuser;
	int		bc_mode;	/* some of R_OK, W_OK, X_OK */
	uint8_t		*bc_bitmap;
	uint32_t	bc_map_size;
	uint32_t	*bc_parents;	/* sorted XNU ids, or NULL */
	uint32_t	bc_num_parents;
	ba_slot_t	*bc_cache;
	uint32_t	bc_cached;
} ba_state_t;

static uint64_t
ba_get_id32(const void *ids, uint32_t i)
{
	return (((const uint32_t *)ids)[i]);
}

static uint64_t
ba_get_id64(const void *ids, uint32_t i)
{
	return (((const uint64_t *)ids)[i]);
}

static void
ba_put_short(void *out, uint32_t i, int err)
{
	((int16_t *)out)[i] = (int16_t)err;
}

static void
ba_put_byte(void *out, uint32_t i, int err)
{
	((uint8_t *)out)[i] = (err > UINT8_MAX) ? EIO : (uint8_t)err;
}

/* HFS ids are 32 bits: objects above 2^32 cannot be asked about. */
static const ba_form_t ba_form_hfs = {
	sizeof (uint32_t), sizeof (int16_t), ba_get_id32, ba_put_short, B_FALSE
};

static const ba_form_t ba_form_apfs = {
	sizeof (uint64_t), sizeof (uint8_t), ba_get_id64, ba_put_byte, B_TRUE
};

static ba_slot_t *
ba_cache_slot(ba_state_t *bs, uint64_t obj)
{
	uint32_t i = (uint32_t)((obj ^ (obj >> 10)) & (BA_CACHE_SLOTS - 1));

	while (bs->bc_cache[i].bs_obj != 0 && bs->bc_cache[i].bs_obj != obj)
		i = (i + 1) & (BA_CACHE_SLOTS - 1);
	return (&bs->bc_cache[i]);
}

static void
ba_cache_add(ba_state_t *bs, uint64_t obj, int err, boolean_t inscope)
{
	ba_slot_t *s;

	if (bs->bc_cached >= BA_CACHE_FILL)
		return;
	s = ba_cache_slot(bs, obj);
	if (s->bs_obj == obj)
		return;
	s->bs_obj = obj;
	s->bs_err = err;
	s->bs_inscope = inscope;
	bs->bc_cached++;
}

/* bitmap of directories looked at: hfs_readwrite.c:1131 */
static void
ba_mark(ba_state_t *bs, uint64_t xid)
{
	if (bs->bc_bitmap != NULL && bs->bc_map_size != 0)
		bs->bc_bitmap[(xid / 8) % bs->bc_map_size] |=
		    (uint8_t)(1 << (xid & 7));
}

static boolean_t
ba_in_parents(const ba_state_t *bs, uint64_t xid)
{
	uint32_t lo = 0, hi = bs->bc_num_parents;

	if (bs->bc_parents == NULL || xid > UINT32_MAX)
		return (B_FALSE);
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;

		if (bs->bc_parents[mid] == xid)
			return (B_TRUE);
		if (bs->bc_parents[mid] < xid)
			lo = mid + 1;
		else
			hi = mid;
	}
	return (B_FALSE);
}

/* HFS expects the caller to sort parents; we sort them ourselves. */
static void
ba_sort32(uint32_t *a, uint32_t n)
{
	uint32_t gap, i, j, t;

	for (gap = n / 2; gap > 0; gap /= 2) {
		for (i = gap; i < n; i++) {
			t = a[i];
			for (j = i; j >= gap && a[j - gap] > t; j -= gap)
				a[j] = a[j - gap];
			a[j] = t;
		}
	}
}

/*
 * The parent of zp as an object number, the way getattr reports
 * va_parentid (zfs_vnops_osx_lib.c): SA_ZPL_PARENT, except that for a
 * regular file the directory of the name last looked up
 * (z_finder_parentid) is used when there is one. A file with several
 * links is checked through that one directory only, as HFS checks the
 * one catalog parent of its cnode.
 *
 * The stored parent of a regular file can name a directory that no
 * longer holds the file (see zfs_znode_find_name()). zfs_vfs_vget()
 * has cached a name and its directory if one could be found. When
 * none is cached the search is made again here, and a file that is
 * still not found has no directory to be checked through: ENOENT.
 */
static int
ba_parent(zfsvfs_t *zfsvfs, znode_t *zp, uint64_t *parentp)
{
	uint64_t parent, dir = 0;
	boolean_t isreg, search;
	char *name;
	int error;

	if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		return (error);
	mutex_enter(&zp->z_lock);
	error = sa_lookup(zp->z_sa_hdl, SA_ZPL_PARENT(zfsvfs), &parent,
	    sizeof (parent));
	isreg = (IFTOVT((mode_t)zp->z_mode) == VREG);
	if (error == 0 && isreg && zp->z_finder_parentid != 0)
		parent = zp->z_finder_parentid;
	search = (error == 0 && isreg && zp->z_finder_parentid == 0 &&
	    !zp->z_unlinked && !(zp->z_pflags & ZFS_XATTR));
	mutex_exit(&zp->z_lock);
	if (search) {
		/* The search reads the file's xattrs: not under z_lock */
		name = kmem_alloc(MAXPATHLEN, KM_SLEEP);
		error = zfs_znode_find_name(zfsvfs, zp, parent, &dir, name);
		kmem_free(name, MAXPATHLEN);
		if (error == 0)
			parent = dir;
	}
	zfs_exit(zfsvfs, FTAG);
	if (error == 0)
		*parentp = parent;
	return (error);
}

/* A directory on the way up, with an iocount, and its parent. */
static int
ba_get_dir(ba_state_t *bs, uint64_t obj, znode_t **zpp, uint64_t *parentp)
{
	zfsvfs_t *zfsvfs = bs->bc_zfsvfs;
	znode_t *zp;
	int error;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);
	error = zfs_zget(zfsvfs, obj, &zp);
	zfs_exit(zfsvfs, FTAG);
	if (error != 0)
		return (error == EINVAL ? ENOENT : error);

	if (zp->z_is_ctldir || (zp->z_pflags & ZFS_XATTR) ||
	    zp->z_unlinked || !vnode_isdir(ZTOV(zp)))
		error = ENOENT;
	else
		error = ba_parent(zfsvfs, zp, parentp);
	if (error != 0) {
		vnode_put(ZTOV(zp));
		return (error);
	}
	*zpp = zp;
	return (0);
}

/*
 * Is directory obj, and every directory above it up to the dataset root,
 * searchable and listable? do_access_check, hfs_readwrite.c:1070. Returns
 * 0 or an errno, and in *inscopep whether one of them is in the caller's
 * parents list. The directories walked are marked in the bitmap (before
 * they are looked up, as HFS does) unless a cached result stops the walk.
 */
static int
ba_walk(ba_state_t *bs, uint64_t obj, boolean_t *inscopep)
{
	zfsvfs_t *zfsvfs = bs->bc_zfsvfs;
	uint64_t rec[BA_WALK_RECORD];
	boolean_t rec_member[BA_WALK_RECORD];
	boolean_t above = B_FALSE;
	uint32_t nrec = 0, depth, i;
	int error = 0;

	for (depth = 0; ; depth++) {
		ba_slot_t *s;
		znode_t *zp;
		uint64_t xid, parent = 0;
		boolean_t member;

		if (depth >= BA_WALK_MAX) {
			error = SET_ERROR(EIO);
			break;
		}
		/* object 0 is no file, and marks an empty cache slot */
		if (obj == 0) {
			error = SET_ERROR(ENOENT);
			break;
		}
		/* a cached directory's result is final, as in HFS */
		s = ba_cache_slot(bs, obj);
		if (s->bs_obj == obj) {
			error = s->bs_err;
			above = above || s->bs_inscope;
			break;
		}

		xid = INO_ZFSTOXNU(obj, zfsvfs->z_root);
		ba_mark(bs, xid);
		member = ba_in_parents(bs, xid);
		if (nrec < BA_WALK_RECORD) {
			rec[nrec] = obj;
			rec_member[nrec] = member;
			nrec++;
		} else if (member) {
			above = B_TRUE;
		}

		if ((error = ba_get_dir(bs, obj, &zp, &parent)) != 0)
			break;
		/* root passes every directory: hfs_readwrite.c:1143 */
		if (!bs->bc_superuser)
			error = vnode_authorize(ZTOV(zp), NULLVP,
			    BA_DIR_RIGHTS, bs->bc_ctx);
		vnode_put(ZTOV(zp));
		if (error != 0 || obj == zfsvfs->z_root)
			break;
		obj = parent;
	}

	/* nearest last, so each level's scope includes those above it */
	for (i = nrec; i-- > 0; ) {
		above = above || rec_member[i];
		ba_cache_add(bs, rec[i], error, above);
	}
	*inscopep = above;
	return (error);
}

/*
 * HFS's item check (hfs_readwrite.c:1400-1434) passes if the item grants
 * any of the requested modes; mode bits are mapped to kauth rights.
 */
static int
ba_check_mode(ba_state_t *bs, vnode_t *vp)
{
	boolean_t dir = vnode_isdir(vp);
	int error = EACCES;

	if ((bs->bc_mode & R_OK) && (error = vnode_authorize(vp, NULLVP,
	    KAUTH_VNODE_ACCESS | (dir ? KAUTH_VNODE_LIST_DIRECTORY :
	    KAUTH_VNODE_READ_DATA), bs->bc_ctx)) == 0)
		return (0);
	if ((bs->bc_mode & W_OK) && (error = vnode_authorize(vp, NULLVP,
	    KAUTH_VNODE_ACCESS | (dir ? KAUTH_VNODE_ADD_FILE :
	    KAUTH_VNODE_WRITE_DATA), bs->bc_ctx)) == 0)
		return (0);
	if ((bs->bc_mode & X_OK) && (error = vnode_authorize(vp, NULLVP,
	    KAUTH_VNODE_ACCESS | (dir ? KAUTH_VNODE_SEARCH :
	    KAUTH_VNODE_EXECUTE), bs->bc_ctx)) == 0)
		return (0);
	return (error);
}

/*
 * Look up the item named by XNU id xid the way XNU's vget does (which
 * also maps hard link ids), check it, and return in *walkp the object
 * number of the directory to walk from (0 for the dataset root, which
 * has nothing above it) and in *memberp whether the item is itself in
 * the parents list (HFS leaf_index, hfs_readwrite.c:1391).
 */
static int
ba_check_item(ba_state_t *bs, uint64_t xid, uint64_t *walkp,
    boolean_t *memberp)
{
	zfsvfs_t *zfsvfs = bs->bc_zfsvfs;
	vnode_t *vp = NULL;
	znode_t *zp;
	uint64_t parent = 0;
	int error;

	if (xid < INO_ROOT)
		return (SET_ERROR(ENOENT));
	error = zfs_vfs_vget(zfsvfs->z_vfs, (ino64_t)xid, &vp, bs->bc_ctx);
	if (error != 0)
		return (error == EINVAL ? SET_ERROR(ENOENT) : error);

	zp = VTOZ(vp);
	if (zfsctl_is_node(vp)) {
		error = SET_ERROR(ENOENT);
		goto out;
	}
	if (zp->z_id != zfsvfs->z_root &&
	    (error = ba_parent(zfsvfs, zp, &parent)) != 0)
		goto out;
	*memberp = ba_in_parents(bs, INO_ZFSTOXNU(zp->z_id, zfsvfs->z_root));
	if (!bs->bc_superuser)
		error = ba_check_mode(bs, vp);
	if (error == 0)
		*walkp = parent;
out:
	vnode_put(vp);
	return (error);
}

/* The result for one id: 0 or an errno. do_bulk_access_check's loop. */
static int
ba_check_one(ba_state_t *bs, const ba_form_t *bf, uint32_t flags,
    uint64_t xid, uint64_t *prevp)
{
	zfsvfs_t *zfsvfs = bs->bc_zfsvfs;
	uint64_t walk_from = 0;
	boolean_t member = B_FALSE, inscope = B_FALSE;
	int error;

	/* root always has access, unless scoped: hfs_readwrite.c:1378 */
	if (bs->bc_superuser && bs->bc_parents == NULL &&
	    !bf->bf_lookup_as_root)
		return (0);

	if (flags & HFS_BULKACCESS_PARENT_IDS_FLAG) {
		/* the ids are directories: walk from each, no item check */
		if (xid < INO_ROOT)
			return (SET_ERROR(ENOENT));
		walk_from = (INO_XNUTOZFS(xid, zfsvfs->z_root));
		if (walk_from == 0)
			return (SET_ERROR(ENOENT));
	} else {
		error = ba_check_item(bs, xid, &walk_from, &member);
		if (error != 0)
			return (error);
		if (bs->bc_superuser && bs->bc_parents == NULL)
			return (0);
		if (walk_from == 0)	/* the root: nothing above it */
			return ((bs->bc_parents != NULL && !member) ?
			    ESRCH : 0);
	}

	/* same parent as the last id that passed: hfs_readwrite.c:1441 */
	if (*prevp != 0 && walk_from == *prevp)
		return (0);

	error = ba_walk(bs, walk_from, &inscope);
	/* scoped and outside every parent: ESRCH, hfs_readwrite.c:1200 */
	if (error == 0 && bs->bc_parents != NULL && !inscope)
		error = ESRCH;
	*prevp = (error == 0) ? walk_from : 0;
	if (error == ESRCH && member)
		error = 0;
	return (error);
}

static int
ba_run(vnode_t *vp, const ba_form_t *bf, const ba_req_t *rq,
    vfs_context_t ctx)
{
	ba_state_t bs = { 0 };
	uint32_t n = rq->br_num_files, i;
	void *ids = NULL, *out = NULL;
	size_t ids_len, out_len, par_len, cache_len;
	uint64_t prev = 0;
	int error = 0;

	/* no ids: success with nothing written, hfs_readwrite.c:1324 */
	if (n == 0)
		return (0);
	if (n > BA_MAX_FILES || rq->br_num_parents > BA_MAX_PARENTS ||
	    rq->br_map_size > BA_MAX_MAP)
		return (SET_ERROR(EINVAL));

	bs.bc_zfsvfs = VTOZ(vp)->z_zfsvfs;
	bs.bc_ctx = ctx;
	bs.bc_superuser = kauth_cred_issuser(vfs_context_ucred(ctx));
	/* F_OK alone means R_OK: hfs_readwrite.c:1363 */
	bs.bc_mode = rq->br_flags & (R_OK | W_OK | X_OK);
	if (bs.bc_mode == 0)
		bs.bc_mode = R_OK;
	bs.bc_map_size = rq->br_map_size;
	bs.bc_num_parents = rq->br_num_parents;

	ids_len = (size_t)n * bf->bf_id_size;
	out_len = (size_t)n * bf->bf_result_size;
	par_len = (size_t)rq->br_num_parents * sizeof (uint32_t);
	cache_len = BA_CACHE_SLOTS * sizeof (ba_slot_t);

	ids = kmem_alloc(ids_len, KM_SLEEP);
	out = kmem_zalloc(out_len, KM_SLEEP);
	bs.bc_cache = kmem_zalloc(cache_len, KM_SLEEP);
	if (bs.bc_map_size != 0)
		bs.bc_bitmap = kmem_zalloc(bs.bc_map_size, KM_SLEEP);
	if (par_len != 0)
		bs.bc_parents = kmem_alloc(par_len, KM_SLEEP);

	if ((error = copyin(rq->br_file_ids, ids, ids_len)) != 0)
		goto out;
	if (par_len != 0) {
		if ((error = copyin(rq->br_parents, bs.bc_parents,
		    par_len)) != 0)
			goto out;
		ba_sort32(bs.bc_parents, bs.bc_num_parents);
	}

	for (i = 0; i < n; i++)
		bf->bf_put_result(out, i, ba_check_one(&bs, bf, rq->br_flags,
		    bf->bf_get_id(ids, i), &prev));

	if ((error = copyout(out, rq->br_results, out_len)) != 0)
		goto out;
	if (bs.bc_bitmap != NULL)
		error = copyout(bs.bc_bitmap, rq->br_bitmap, bs.bc_map_size);
out:
	if (bs.bc_parents != NULL)
		kmem_free(bs.bc_parents, par_len);
	if (bs.bc_bitmap != NULL)
		kmem_free(bs.bc_bitmap, bs.bc_map_size);
	kmem_free(bs.bc_cache, cache_len);
	kmem_free(out, out_len);
	kmem_free(ids, ids_len);
	return (error);
}

/*
 * HFSIOC_EXT_BULKACCESS. HFS picks the layout by the calling process's
 * bitness (hfs_readwrite.c:1277, 2324); we also require the command's
 * size to agree, which HFS does not check. EINVAL as HFS for bad input.
 */
int
zfs_bulkaccess_hfs(struct vnode *vp, ulong_t cmd, caddr_t data,
    vfs_context_t ctx)
{
	ba_req_t rq = { 0 };

	if (data == NULL)
		return (SET_ERROR(EINVAL));

	if (vfs_context_is64bit(ctx)) {
		struct user64_ext_access_t *a =
		    (struct user64_ext_access_t *)data;

		if (IOCPARM_LEN(cmd) != sizeof (*a))
			return (SET_ERROR(EINVAL));
		rq.br_flags = a->flags;
		rq.br_num_files = a->num_files;
		rq.br_map_size = a->map_size;
		rq.br_num_parents = a->num_parents;
		rq.br_file_ids = (user_addr_t)a->file_ids;
		rq.br_bitmap = (user_addr_t)a->bitmap;
		rq.br_results = (user_addr_t)a->access;
		rq.br_parents = (user_addr_t)a->parents;
	} else {
		struct user32_ext_access_t *a =
		    (struct user32_ext_access_t *)data;

		if (IOCPARM_LEN(cmd) != sizeof (*a))
			return (SET_ERROR(EINVAL));
		rq.br_flags = a->flags;
		rq.br_num_files = a->num_files;
		rq.br_map_size = a->map_size;
		rq.br_num_parents = a->num_parents;
		rq.br_file_ids = (user_addr_t)a->file_ids;
		rq.br_bitmap = (user_addr_t)a->bitmap;
		rq.br_results = (user_addr_t)a->access;
		rq.br_parents = (user_addr_t)a->parents;
	}
	return (ba_run(vp, &ba_form_hfs, &rq, ctx));
}

/*
 * The APFS-private 'J' 13. Everything we know about it is in
 * zfs_vnops_os.h; anything that does not fit gets ENOTTY, the answer
 * mds had before, rather than a guess. Assumed from the trace: ids are
 * XNU file ids (va_fileid), results are errno bytes (0, ENOENT, EACCES
 * seen), the bitmap follows HFS's rule with 64-bit ids, the word at
 * offset 32 is the access mode (always 4, R_OK), no parents list, at
 * most 1024 ids (mds's results buffer is 1024 bytes), 64-bit callers.
 */
int
zfs_bulkaccess_apfs(struct vnode *vp, caddr_t data, vfs_context_t ctx)
{
	zfs_apfs_bulkaccess_t *a = (zfs_apfs_bulkaccess_t *)data;
	ba_req_t rq = { 0 };

	if (a == NULL || !vfs_context_is64bit(ctx) || a->mode != R_OK ||
	    a->num_files > BA_MAX_FILES || a->map_size > BA_MAX_MAP)
		return (SET_ERROR(ENOTTY));

	rq.br_flags = R_OK;
	rq.br_num_files = a->num_files;
	rq.br_map_size = a->map_size;
	rq.br_file_ids = (user_addr_t)a->file_ids;
	rq.br_bitmap = (user_addr_t)a->bitmap;
	rq.br_results = (user_addr_t)a->results;
	return (ba_run(vp, &ba_form_apfs, &rq, ctx));
}

/*
 * The APFS-private 'J' 10, next hard link: the 64-bit counterpart of
 * HFSIOC_NEXT_LINK. Once ZFS_APFSIOC_BULKACCESS answers, mds also uses
 * this (SpotlightIndex si_apfs_next_link) to walk the names of a file.
 * Behaviour measured on APFS (macOS 27.3) with a file of three links:
 * the argument is one uint64_t, in and out, on the volume root (EINVAL
 * on any other vnode); a file id returns the file's first link id, a
 * link id the next one, the last link id 0; a file with one link or a
 * directory returns 0; an id that does not exist fails with ENOENT;
 * EACCES unless root (we also let the mount's owner in, as HFS does).
 *
 * ZFS keeps no link ids on disk: they are made up when a hard link is
 * looked up and live in z_hardlinks until unmount. So only the links
 * seen since the dataset was mounted are returned, in ascending link
 * id, and a link id may coincide with another file's id; a link id
 * match is tried first, as zfs_vfs_vget does.
 */
int
zfs_apfs_next_link(struct vnode *vp, caddr_t data, vfs_context_t ctx)
{
	zfsvfs_t *zfsvfs = VTOZ(vp)->z_zfsvfs;
	kauth_cred_t cr = vfs_context_ucred(ctx);
	uint64_t *idp = (uint64_t *)data;
	uint64_t id, fileid, next = 0;
	hardlinks_t *search = NULL, *hl = NULL;
	boolean_t found = B_FALSE;
	znode_t *zp;
	int error;

	if (idp == NULL)
		return (SET_ERROR(EINVAL));
	if (!kauth_cred_issuser(cr) &&
	    kauth_cred_getuid(cr) != vfs_statfs(zfsvfs->z_vfs)->f_owner)
		return (SET_ERROR(EACCES));
	if (!vnode_isvroot(vp))
		return (SET_ERROR(EINVAL));
	id = *idp;
	if (id == 0)
		return (SET_ERROR(ENOENT));

	/* Allocate and free the search node outside the lock */
	if (id <= UINT32_MAX) {
		search = kmem_zalloc(sizeof (hardlinks_t), KM_SLEEP);
		search->hl_linkid = (uint32_t)id;
	}

	rw_enter(&zfsvfs->z_hardlinks_lock, RW_READER);
	if (search != NULL)
		hl = avl_find(&zfsvfs->z_hardlinks_linkid, search, NULL);
	if (hl != NULL) {
		/* a link id: the file's next one in link id order */
		found = B_TRUE;
		fileid = hl->hl_fileid;
		while ((hl = AVL_NEXT(&zfsvfs->z_hardlinks_linkid,
		    hl)) != NULL) {
			if (hl->hl_fileid == fileid) {
				next = hl->hl_linkid;
				break;
			}
		}
	} else {
		/* a file id: the file's first link id, if it has any */
		fileid = INO_XNUTOZFS(id, zfsvfs->z_root);
		for (hl = avl_first(&zfsvfs->z_hardlinks_linkid); hl != NULL;
		    hl = AVL_NEXT(&zfsvfs->z_hardlinks_linkid, hl)) {
			if (hl->hl_fileid == fileid) {
				found = B_TRUE;
				next = hl->hl_linkid;
				break;
			}
		}
	}
	rw_exit(&zfsvfs->z_hardlinks_lock);
	if (search != NULL)
		kmem_free(search, sizeof (hardlinks_t));

	if (!found) {
		/* no links known: 0 if the object exists, else ENOENT */
		if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
			return (error);
		error = zfs_zget(zfsvfs, fileid, &zp);
		zfs_exit(zfsvfs, FTAG);
		if (error != 0)
			return (SET_ERROR(ENOENT));
		vnode_put(ZTOV(zp));
	}
	*idp = next;
	return (0);
}
