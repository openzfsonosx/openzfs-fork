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
 * Copyright (c) 2005, 2010, Oracle and/or its affiliates. All rights reserved.
 * Portions Copyright 2007-2009 Apple Inc. All rights reserved.
 * Use is subject to license terms.
 * Copyright (c) 2012, 2018 by Delphix. All rights reserved.
 */

/* Portions Copyright 2007 Jeremy Teo */
/* Portions Copyright 2011 Martin Matuska <mm@FreeBSD.org> */
/* Portions Copyright 2013 Jorgen Lundman <lundman@lundman.net> */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/time.h>
#include <sys/systm.h>
#include <sys/sysmacros.h>
#include <sys/resource.h>
#include <sys/mntent.h>
#include <sys/u8_textprep.h>
#include <sys/dsl_dataset.h>
#include <sys/vfs.h>
#include <sys/vnode.h>
#include <sys/file.h>
#include <sys/kmem.h>
#include <sys/errno.h>
#include <sys/unistd.h>
#include <sys/atomic.h>
#include <sys/dbuf.h>
#include <sys/zfs_dir.h>
#include <sys/zfs_acl_impl.h>
#include <sys/zfs_ioctl.h>
#include <sys/zfs_rlock.h>
#include <sys/zfs_fuid.h>
#include <sys/dnode.h>
#include <sys/fs/zfs.h>
#include <sys/zfs_vnops.h>

#include <sys/dmu.h>
#include <sys/dmu_objset.h>
#include <sys/dmu_tx.h>
#include <sys/stat.h>
#include <sys/zap.h>
#include <sys/zfs_znode.h>
#include <sys/sa.h>
#include <sys/zfs_sa.h>
#include <sys/zfs_stat.h>

#include "zfs_comutil.h"

/* Used by fstat(1). */
#ifndef __APPLE__
SYSCTL_INT(_debug_sizeof, OID_AUTO, znode, CTLFLAG_RD, 0, sizeof (znode_t),
			"sizeof (znode_t)");
#endif
void
zfs_release_sa_handle(sa_handle_t *hdl, dmu_buf_t *db, void *tag);

/*
 * This is used by the test suite so that it can delay znodes from being
 * freed in order to inspect the unlinked set.
 */
static int zfs_unlink_suspend_progress = 0;

/*
 * This callback is invoked when acquiring a RL_WRITER or RL_APPEND lock on
 * z_rangelock. It will modify the offset and length of the lock to reflect
 * znode-specific information, and convert RL_APPEND to RL_WRITER.  This is
 * called with the rangelock_t's rl_lock held, which avoids races.
 */

kmem_cache_t *znode_cache = NULL;
static kmem_cache_t *znode_hold_cache = NULL;
unsigned int zfs_object_mutex_size = ZFS_OBJ_MTX_SZ;

/*
 * This callback is invoked when acquiring a RL_WRITER or RL_APPEND lock on
 * z_rangelock. It will modify the offset and length of the lock to reflect
 * znode-specific information, and convert RL_APPEND to RL_WRITER.  This is
 * called with the rangelock_t's rl_lock held, which avoids races.
 */
static void
zfs_rangelock_cb(zfs_locked_range_t *new, void *arg)
{
	znode_t *zp = arg;

	/*
	 * If in append mode, convert to writer and lock starting at the
	 * current end of file.
	 */
	if (new->lr_type == RL_APPEND) {
		new->lr_offset = zp->z_size;
		new->lr_type = RL_WRITER;
	}

	/*
	 * A write starting past the end of the file also extends the file
	 * over the rest of its last page, which zfs_zero_eof_page() has to
	 * zero first, so lock from the current end of file.
	 */
	if (new->lr_offset > zp->z_size &&
	    P2PHASE(zp->z_size, PAGE_SIZE) != 0) {
		uint64_t gap = new->lr_offset - zp->z_size;

		new->lr_offset = zp->z_size;
		if (new->lr_length > UINT64_MAX - gap)
			new->lr_length = UINT64_MAX;
		else
			new->lr_length += gap;
	}

	/*
	 * If we need to grow the block size then lock the whole file range.
	 */
	uint64_t end_size = MAX(zp->z_size, new->lr_offset + new->lr_length);
	if (end_size > zp->z_blksz && (!ISP2(zp->z_blksz) ||
	    zp->z_blksz < zp->z_zfsvfs->z_max_blksz)) {
		new->lr_offset = 0;
		new->lr_length = UINT64_MAX;
	}
}

#if 0 // unused function
static void
znode_evict_error(dmu_buf_t *dbuf, void *user_ptr)
{
	/*
	 * We should never drop all dbuf refs without first clearing
	 * the eviction callback.
	 */
	panic("evicting znode %p\n", user_ptr);
}
#endif

extern struct vop_vector zfs_vnodeops;
extern struct vop_vector zfs_fifoops;
extern struct vop_vector zfs_shareops;

/*
 * XXX: We cannot use this function as a cache constructor, because
 *      there is one global cache for all file systems and we need
 *      to pass vfsp here, which is not possible, because argument
 *      'cdrarg' is defined at kmem_cache_create() time.
 */
static int
zfs_znode_cache_constructor(void *buf, void *arg, int kmflags)
{
	znode_t *zp = buf;

	POINTER_INVALIDATE(&zp->z_zfsvfs);

	list_link_init(&zp->z_link_node);

	mutex_init(&zp->z_lock, NULL, MUTEX_DEFAULT, NULL);
	mutex_init(&zp->z_stale_lock, NULL, MUTEX_DEFAULT, NULL);
	rw_init(&zp->z_map_lock, NULL, RW_DEFAULT, NULL);
	rw_init(&zp->z_parent_lock, NULL, RW_DEFAULT, NULL);
	rw_init(&zp->z_name_lock, NULL, RW_DEFAULT, NULL);
	mutex_init(&zp->z_acl_lock, NULL, MUTEX_DEFAULT, NULL);
	rw_init(&zp->z_xattr_lock, NULL, RW_DEFAULT, NULL);
	zfs_rangelock_init(&zp->z_rangelock, zfs_rangelock_cb, zp);

	mutex_init(&zp->z_attach_lock, NULL, MUTEX_DEFAULT, NULL);
	cv_init(&zp->z_attach_cv, NULL, CV_DEFAULT, NULL);
	mutex_init(&zp->z_negcache_lock, NULL, MUTEX_DEFAULT, NULL);
	zp->z_negcache_gen = 0;

	zp->z_dirlocks = NULL;
	zp->z_acl_cached = NULL;
	zp->z_xattr_cached = NULL;
	zp->z_has_seq = B_FALSE;
	zp->z_xattr_parent = 0;
	zp->z_skip_truncate_undo_decmpfs = B_FALSE;
	return (0);
}

static void
zfs_znode_cache_destructor(void *buf, void *arg)
{
	znode_t *zp = buf;

	ASSERT(!POINTER_IS_VALID(zp->z_zfsvfs));
	ASSERT(ZTOV(zp) == NULL);
	ASSERT(!list_link_active(&zp->z_link_node));
	mutex_destroy(&zp->z_lock);
	mutex_destroy(&zp->z_stale_lock);
	rw_destroy(&zp->z_map_lock);
	rw_destroy(&zp->z_parent_lock);
	rw_destroy(&zp->z_name_lock);
	mutex_destroy(&zp->z_acl_lock);
	rw_destroy(&zp->z_xattr_lock);
	zfs_rangelock_fini(&zp->z_rangelock);
	mutex_destroy(&zp->z_attach_lock);
	cv_destroy(&zp->z_attach_cv);
	mutex_destroy(&zp->z_negcache_lock);

	ASSERT(zp->z_dirlocks == NULL);
	ASSERT(zp->z_acl_cached == NULL);
	ASSERT(zp->z_xattr_cached == NULL);
}

static int
zfs_znode_hold_cache_constructor(void *buf, void *arg, int kmflags)
{
	znode_hold_t *zh = buf;

	mutex_init(&zh->zh_lock, NULL, MUTEX_DEFAULT, NULL);
	zh->zh_refcount = 0;
	zh->zh_obj = ZFS_NO_OBJECT;

	return (0);
}

static void
zfs_znode_hold_cache_destructor(void *buf, void *arg)
{
	znode_hold_t *zh = buf;

	mutex_destroy(&zh->zh_lock);
}

void
zfs_znode_init(void)
{
	/*
	 * Initialize zcache.  The KMC_SLAB hint is used in order that it be
	 * backed by kmalloc() when on the Linux slab in order that any
	 * wait_on_bit() operations on the related inode operate properly.
	 */
	ASSERT(znode_cache == NULL);
	znode_cache = kmem_cache_create("zfs_znode_cache",
	    sizeof (znode_t), 0,
	    zfs_znode_cache_constructor,
	    zfs_znode_cache_destructor, NULL, NULL,
	    NULL, 0);

	ASSERT(znode_hold_cache == NULL);
	znode_hold_cache = kmem_cache_create("zfs_znode_hold_cache",
	    sizeof (znode_hold_t), 0, zfs_znode_hold_cache_constructor,
	    zfs_znode_hold_cache_destructor, NULL, NULL, NULL, 0);
}

void
zfs_znode_fini(void)
{
	/*
	 * Cleanup zcache
	 */
	if (znode_cache)
		kmem_cache_destroy(znode_cache);
	znode_cache = NULL;

	if (znode_hold_cache)
		kmem_cache_destroy(znode_hold_cache);
	znode_hold_cache = NULL;
}

/*
 * The zfs_znode_hold_enter() / zfs_znode_hold_exit() functions are used to
 * serialize access to a znode and its SA buffer while the object is being
 * created or destroyed.  This kind of locking would normally reside in the
 * znode itself but in this case that's impossible because the znode and SA
 * buffer may not yet exist.  Therefore the locking is handled externally
 * with an array of mutexs and AVLs trees which contain per-object locks.
 *
 * In zfs_znode_hold_enter() a per-object lock is created as needed, inserted
 * in to the correct AVL tree and finally the per-object lock is held.  In
 * zfs_znode_hold_exit() the process is reversed.  The per-object lock is
 * released, removed from the AVL tree and destroyed if there are no waiters.
 *
 * This scheme has two important properties:
 *
 * 1) No memory allocations are performed while holding one of the z_hold_locks.
 *    This ensures evict(), which can be called from direct memory reclaim, will
 *    never block waiting on a z_hold_locks which just happens to have hashed
 *    to the same index.
 *
 * 2) All locks used to serialize access to an object are per-object and never
 *    shared.  This minimizes lock contention without creating a large number
 *    of dedicated locks.
 *
 * On the downside it does require znode_lock_t structures to be frequently
 * allocated and freed.  However, because these are backed by a kmem cache
 * and very short lived this cost is minimal.
 */
int
zfs_znode_hold_compare(const void *a, const void *b)
{
	const znode_hold_t *zh_a = (const znode_hold_t *)a;
	const znode_hold_t *zh_b = (const znode_hold_t *)b;

	return (TREE_CMP(zh_a->zh_obj, zh_b->zh_obj));
}

boolean_t
zfs_znode_held(zfsvfs_t *zfsvfs, uint64_t obj)
{
	znode_hold_t *zh, search;
	int i = ZFS_OBJ_HASH(zfsvfs, obj);
	boolean_t held;

	search.zh_obj = obj;

	mutex_enter(&zfsvfs->z_hold_locks[i]);
	zh = avl_find(&zfsvfs->z_hold_trees[i], &search, NULL);
	held = (zh && MUTEX_HELD(&zh->zh_lock)) ? B_TRUE : B_FALSE;
	mutex_exit(&zfsvfs->z_hold_locks[i]);

	return (held);
}

znode_hold_t *
zfs_znode_hold_enter(zfsvfs_t *zfsvfs, uint64_t obj)
{
	znode_hold_t *zh, *zh_new, search;
	int i = ZFS_OBJ_HASH(zfsvfs, obj);
	boolean_t found = B_FALSE;

	zh_new = kmem_cache_alloc(znode_hold_cache, KM_SLEEP);
	zh_new->zh_obj = obj;
	search.zh_obj = obj;

	mutex_enter(&zfsvfs->z_hold_locks[i]);
	zh = avl_find(&zfsvfs->z_hold_trees[i], &search, NULL);
	if (likely(zh == NULL)) {
		zh = zh_new;
		avl_add(&zfsvfs->z_hold_trees[i], zh);
	} else {
		ASSERT3U(zh->zh_obj, ==, obj);
		found = B_TRUE;
	}
	zh->zh_refcount++;
	ASSERT3S(zh->zh_refcount, >, 0);
	mutex_exit(&zfsvfs->z_hold_locks[i]);

	if (found == B_TRUE)
		kmem_cache_free(znode_hold_cache, zh_new);

	ASSERT(MUTEX_NOT_HELD(&zh->zh_lock));
	mutex_enter(&zh->zh_lock);

	return (zh);
}

void
zfs_znode_hold_exit(zfsvfs_t *zfsvfs, znode_hold_t *zh)
{
	int i = ZFS_OBJ_HASH(zfsvfs, zh->zh_obj);
	boolean_t remove = B_FALSE;

	ASSERT(zfs_znode_held(zfsvfs, zh->zh_obj));
	mutex_exit(&zh->zh_lock);

	mutex_enter(&zfsvfs->z_hold_locks[i]);
	ASSERT3S(zh->zh_refcount, >, 0);
	if (--zh->zh_refcount == 0) {
		avl_remove(&zfsvfs->z_hold_trees[i], zh);
		remove = B_TRUE;
	}
	mutex_exit(&zfsvfs->z_hold_locks[i]);

	if (remove == B_TRUE)
		kmem_cache_free(znode_hold_cache, zh);
}

int
zfs_create_share_dir(zfsvfs_t *zfsvfs, dmu_tx_t *tx)
{
	int error = 0;
#if 0 // FIXME, uses vnode struct, not ptr
	zfs_acl_ids_t acl_ids;
	vattr_t vattr;
	znode_t *sharezp;
	struct vnode *vp, *vnode;
	znode_t *zp;

	vattr.va_mask = ATTR_MODE|ATTR_UID|ATTR_GID|ATTR_TYPE;
	vattr.va_type = VDIR;
	vattr.va_mode = S_IFDIR|0555;
	vattr.va_uid = crgetuid(kcred);
	vattr.va_gid = crgetgid(kcred);

	sharezp = kmem_cache_alloc(znode_cache, KM_SLEEP);
	sharezp->z_unlinked = 0;
	sharezp->z_atime_dirty = 0;
	sharezp->z_zfsvfs = zfsvfs;
	sharezp->z_is_sa = zfsvfs->z_use_sa;

	sharezp->z_vnode = vnode;
	vnode.v_data = sharezp;

	vp = ZTOV(sharezp);
	vp->v_type = VDIR;

	VERIFY(0 == zfs_acl_ids_create(sharezp, IS_ROOT_NODE, &vattr,
	    kcred, NULL, &acl_ids));
	zfs_mknode(sharezp, &vattr, tx, kcred, IS_ROOT_NODE, &zp, &acl_ids);
	ASSERT3P(zp, ==, sharezp);
	POINTER_INVALIDATE(&sharezp->z_zfsvfs);
	error = zap_add(zfsvfs->z_os, MASTER_NODE_OBJ,
	    ZFS_SHARES_DIR, 8, 1, &sharezp->z_id, tx);
	zfsvfs->z_shares_dir = sharezp->z_id;

	zfs_acl_ids_free(&acl_ids);
	ZTOV(sharezp)->v_data = NULL;
	ZTOV(sharezp)->v_count = 0;
	ZTOV(sharezp)->v_holdcnt = 0;
	zp->z_vnode = NULL;
	sa_handle_destroy(sharezp->z_sa_hdl);
	sharezp->z_vnode = NULL;
	kmem_cache_free(znode_cache, sharezp);
#endif
	return (error);
}

/*
 * define a couple of values we need available
 * for both 64 and 32 bit environments.
 */
#ifndef NBITSMINOR64
#define	NBITSMINOR64	32
#endif
#ifndef MAXMAJ64
#define	MAXMAJ64	0xffffffffUL
#endif
#ifndef	MAXMIN64
#define	MAXMIN64	0xffffffffUL
#endif

/*
 * Create special expldev for ZFS private use.
 * Can't use standard expldev since it doesn't do
 * what we want.  The standard expldev() takes a
 * dev32_t in LP64 and expands it to a long dev_t.
 * We need an interface that takes a dev32_t in ILP32
 * and expands it to a long dev_t.
 */
static uint64_t
zfs_expldev(dev_t dev)
{
	return (((uint64_t)major(dev) << NBITSMINOR64) | minor(dev));
}
/*
 * Special cmpldev for ZFS private use.
 * Can't use standard cmpldev since it takes
 * a long dev_t and compresses it to dev32_t in
 * LP64.  We need to do a compaction of a long dev_t
 * to a dev32_t in ILP32.
 */
dev_t
zfs_cmpldev(uint64_t dev)
{
	return (makedev((dev >> NBITSMINOR64), (dev & MAXMIN64)));
}

static void
zfs_znode_sa_init(zfsvfs_t *zfsvfs, znode_t *zp,
    dmu_buf_t *db, dmu_object_type_t obj_type,
    sa_handle_t *sa_hdl)
{
	ASSERT(zfs_znode_held(zfsvfs, zp->z_id));

	mutex_enter(&zp->z_lock);

	ASSERT(zp->z_sa_hdl == NULL);
	ASSERT(zp->z_acl_cached == NULL);
	if (sa_hdl == NULL) {
		VERIFY(0 == sa_handle_get_from_db(zfsvfs->z_os, db, zp,
		    SA_HDL_SHARED, &zp->z_sa_hdl));
	} else {
		zp->z_sa_hdl = sa_hdl;
		sa_set_userp(sa_hdl, zp);
	}

	zp->z_is_sa = (obj_type == DMU_OT_SA) ? B_TRUE : B_FALSE;

	mutex_exit(&zp->z_lock);
}

void
zfs_znode_dmu_fini(znode_t *zp)
{
	ASSERT(zfs_znode_held(ZTOZSB(zp), zp->z_id) || zp->z_unlinked ||
	    RW_WRITE_HELD(&ZTOZSB(zp)->z_teardown_inactive_lock));

	sa_handle_destroy(zp->z_sa_hdl);
	zp->z_sa_hdl = NULL;
}

#if 0 // Until we need it ?
static void
zfs_vnode_destroy(struct vnode *vp)
{
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);

	if (vp != NULL) {
		znode_t *zp = VTOZ(vp);

		if (zp != NULL) {
			mutex_enter(&zfsvfs->z_znodes_lock);
			if (list_link_active(&zp->z_link_node)) {
				list_remove(&zfsvfs->z_all_znodes, zp);
			}
			mutex_exit(&zfsvfs->z_znodes_lock);

			if (zp->z_acl_cached) {
				zfs_acl_free(zp->z_acl_cached);
				zp->z_acl_cached = NULL;
			}

			if (zp->z_xattr_cached) {
				nvlist_free(zp->z_xattr_cached);
				zp->z_xattr_cached = NULL;
			}

			kmem_cache_free(znode_cache, zp);
		}

		vnode_clearfsnode(vp);
		vnode_put(vp);
		vnode_recycle(vp);
	}
}
#endif

/*
 * Construct a new znode/vnode and intialize.
 *
 * This does not do a call to dmu_set_user() that is
 * up to the caller to do, in case you don't want to
 * return the znode
 */
static znode_t *
zfs_znode_alloc(zfsvfs_t *zfsvfs, dmu_buf_t *db, int blksz,
    dmu_object_type_t obj_type, sa_handle_t *hdl)
{
	znode_t	*zp;
	struct vnode __maybe_unused *vp;
	uint64_t mode;
	uint64_t parent;
	sa_bulk_attr_t bulk[11];
	int count = 0;
	uint64_t projid = ZFS_DEFAULT_PROJID;

	zp = kmem_cache_alloc(znode_cache, KM_SLEEP);

	ASSERT(zp->z_dirlocks == NULL);
	ASSERT(!POINTER_IS_VALID(zp->z_zfsvfs));

	/*
	 * Defer setting z_zfsvfs until the znode is ready to be a candidate for
	 * the zfs_znode_move() callback.
	 */
	zp->z_vnode = NULL;
	zp->z_sa_hdl = NULL;
	zp->z_unlinked = 0;
	zp->z_atime_dirty = 0;
	zp->z_mapcnt = 0;
	zp->z_xattr_dir_absent = B_FALSE;
	zp->z_id = db->db_object;
	zp->z_blksz = blksz;
	zp->z_seq = 0x7A4653;
	zp->z_sync_cnt = 0;

	zp->z_is_mapped = 0;
	zp->z_stale = 0;
	zp->z_is_ctldir = 0;
	zp->z_vid = 0;
	zp->z_uid = 0;
	zp->z_gid = 0;
	zp->z_size = 0;
	zp->z_name_cache[0] = 0;
	zp->z_finder_parentid = 0;
	zp->z_finder_hardlink = FALSE;
	zp->z_linkdirs_wanted = B_FALSE;
	zp->z_linkdirs_kept = B_FALSE;
	zp->z_skip_truncate_undo_decmpfs = B_FALSE;
	zp->z_suspended = B_FALSE;
	zp->z_document_id = 0;
	zp->z_write_gencount = 0;

	taskq_init_ent(&zp->z_attach_taskq);

	vp = ZTOV(zp); /* Does nothing in OSX */

	zfs_znode_sa_init(zfsvfs, zp, db, obj_type, hdl);

	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MODE(zfsvfs), NULL, &mode, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_GEN(zfsvfs), NULL, &zp->z_gen, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_SIZE(zfsvfs), NULL,
	    &zp->z_size, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_LINKS(zfsvfs), NULL,
	    &zp->z_links, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs), NULL,
	    &zp->z_pflags, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_PARENT(zfsvfs), NULL, &parent, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_ATIME(zfsvfs), NULL,
	    &zp->z_atime, 16);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_UID(zfsvfs), NULL,
	    &zp->z_uid, 8);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_GID(zfsvfs), NULL,
	    &zp->z_gid, 8);

	if (sa_bulk_lookup(zp->z_sa_hdl, bulk, count) != 0 || zp->z_gen == 0 ||
	    (dmu_objset_projectquota_enabled(zfsvfs->z_os) &&
	    (zp->z_pflags & ZFS_PROJID) &&
	    sa_lookup(zp->z_sa_hdl, SA_ZPL_PROJID(zfsvfs), &projid, 8) != 0)) {
		if (hdl == NULL)
			sa_handle_destroy(zp->z_sa_hdl);
		zp->z_sa_hdl = NULL;
		printf("znode_alloc: sa_bulk_lookup failed - aborting\n");
		kmem_cache_free(znode_cache, zp);
		return (NULL);
	}

	/*
	 * Restore z_seq from SA_ZPL_SEQ when present, marking the file
	 * migrated via the in-core z_has_seq (never persisted). Absence
	 * keeps the default z_seq set above; macOS never presented a
	 * ctime-derived cookie, so no seed is needed across the upgrade.
	 */
	if (zp->z_is_sa && sa_lookup(zp->z_sa_hdl, SA_ZPL_SEQ(zfsvfs),
	    &zp->z_seq, sizeof (zp->z_seq)) == 0)
		zp->z_has_seq = B_TRUE;
	else
		zp->z_has_seq = B_FALSE;

	/*
	 * Cache the xattr parent id. Cleared unconditionally first: the
	 * kmem_cache constructor runs only when a buffer is constructed,
	 * not on every kmem_cache_alloc(), so a recycled znode would
	 * otherwise inherit the previous occupant's value.
	 */
	zp->z_xattr_parent = 0;
	if (zp->z_pflags & ZFS_XATTR)
		zp->z_xattr_parent = parent;

	zp->z_projid = projid;
	zp->z_mode = mode;

	mutex_enter(&zfsvfs->z_znodes_lock);
	list_insert_tail(&zfsvfs->z_all_znodes, zp);
	membar_producer();
	/*
	 * Everything else must be valid before assigning z_zfsvfs makes the
	 * znode eligible for zfs_znode_move().
	 */
	zp->z_zfsvfs = zfsvfs;
	mutex_exit(&zfsvfs->z_znodes_lock);

	return (zp);
}


static uint64_t empty_xattr;
static uint64_t pad[4];
static zfs_acl_phys_t acl_phys;
/*
 * Create a new DMU object to hold a zfs znode.
 *
 *	IN:	dzp	- parent directory for new znode
 *		vap	- file attributes for new znode
 *		tx	- dmu transaction id for zap operations
 *		cr	- credentials of caller
 *		flag	- flags:
 *			  IS_ROOT_NODE	- new object will be root
 *			  IS_XATTR	- new object is an attribute
 *		bonuslen - length of bonus buffer
 *		setaclp  - File/Dir initial ACL
 *		fuidp	 - Tracks fuid allocation.
 *
 *	OUT:	zpp	- allocated znode
 *
 * OS X implementation notes:
 *
 * The caller of zfs_mknode() is expected to call zfs_znode_getvnode()
 * AFTER the dmu_tx_commit() is performed.  This prevents deadlocks
 * since vnode_create can indirectly attempt to clean a dirty vnode.
 *
 * The current list of callers includes:
 *      zfs_vnop_create
 *      zfs_vnop_mkdir
 *      zfs_vnop_symlink
 *      zfs_obtain_xattr
 *      zfs_make_xattrdir
 */
void
zfs_mknode(znode_t *dzp, vattr_t *vap, dmu_tx_t *tx, cred_t *cr,
    uint_t flag, znode_t **zpp, zfs_acl_ids_t *acl_ids)
{
	uint64_t	crtime[2], atime[2], mtime[2], ctime[2];
	uint64_t	mode, size, links, parent, pflags;
	uint64_t	projid = ZFS_DEFAULT_PROJID;
	uint64_t	dzp_pflags = 0;
	uint64_t	rdev = 0;
	zfsvfs_t	*zfsvfs = dzp->z_zfsvfs;
	dmu_buf_t	*db;
	timestruc_t	now;
	uint64_t	gen, obj;
	int		bonuslen;
	int		dnodesize;
	sa_handle_t	*sa_hdl;
	dmu_object_type_t obj_type;
	sa_bulk_attr_t  *sa_attrs;
	int		cnt = 0;
	zfs_acl_locator_cb_t locate = { 0 };
	int err = 0;
	znode_hold_t	*zh;

	/*
	 * va_type is used below whether or not ATTR_TYPE is in the mask:
	 * zfs_replay_create() and the other replay functions set va_type
	 * from the logged mode (zfs_init_vattr()) and pass a mask of
	 * ATTR_MODE | ATTR_UID | ATTR_GID, as they do on every platform.
	 */
	ASSERT(vap && (vap->va_mask & ATTR_MODE) == ATTR_MODE);
	ASSERT3U(vap->va_type, !=, VNON);

	if (zfsvfs->z_replay) {
		obj = vap->va_nodeid;
		now = vap->va_ctime;		/* see zfs_replay_create() */
		gen = vap->va_nblocks;		/* ditto */
		dnodesize = vap->va_fsid;	/* ditto */
	} else {
		obj = 0;
		gethrestime(&now);
		gen = dmu_tx_get_txg(tx);
		dnodesize = dmu_objset_dnodesize(zfsvfs->z_os);
	}

	if (dnodesize == 0)
		dnodesize = DNODE_MIN_SIZE;

	obj_type = zfsvfs->z_use_sa ? DMU_OT_SA : DMU_OT_ZNODE;
	bonuslen = (obj_type == DMU_OT_SA) ?
	    DN_BONUS_SIZE(dnodesize) : ZFS_OLD_ZNODE_PHYS_SIZE;

	/*
	 * Create a new DMU object.
	 */
	/*
	 * There's currently no mechanism for pre-reading the blocks that will
	 * be needed to allocate a new object, so we accept the small chance
	 * that there will be an i/o error and we will fail one of the
	 * assertions below.
	 */
	if (vap->va_type == VDIR) {
		if (zfsvfs->z_replay) {
			VERIFY0(zap_create_claim_norm_dnsize(zfsvfs->z_os, obj,
			    zfsvfs->z_norm, DMU_OT_DIRECTORY_CONTENTS,
			    obj_type, bonuslen, dnodesize, tx));
		} else {
			obj = zap_create_norm_dnsize(zfsvfs->z_os,
			    zfsvfs->z_norm, DMU_OT_DIRECTORY_CONTENTS,
			    obj_type, bonuslen, dnodesize, tx);
		}
	} else {
		if (zfsvfs->z_replay) {
			VERIFY0(dmu_object_claim_dnsize(zfsvfs->z_os, obj,
			    DMU_OT_PLAIN_FILE_CONTENTS, 0,
			    obj_type, bonuslen, dnodesize, tx));
		} else {
			obj = dmu_object_alloc_dnsize(zfsvfs->z_os,
			    DMU_OT_PLAIN_FILE_CONTENTS, 0,
			    obj_type, bonuslen, dnodesize, tx);
		}
	}

	zh = zfs_znode_hold_enter(zfsvfs, obj);
	VERIFY0(sa_buf_hold(zfsvfs->z_os, obj, NULL, &db));

	/*
	 * If this is the root, fix up the half-initialized parent pointer
	 * to reference the just-allocated physical data area.
	 */
	if (flag & IS_ROOT_NODE) {
		dzp->z_id = obj;
	} else {
		dzp_pflags = dzp->z_pflags;
	}

	/*
	 * If parent is an xattr, so am I.
	 */
	if (dzp_pflags & ZFS_XATTR) {
		flag |= IS_XATTR;
	}

	if (zfsvfs->z_use_fuids)
		pflags = ZFS_ARCHIVE | ZFS_AV_MODIFIED;
	else
		pflags = 0;

	if (vap->va_type == VDIR) {
		size = 2;		/* contents ("." and "..") */
		links = (flag & (IS_ROOT_NODE | IS_XATTR)) ? 2 : 1;
	} else {
		size = links = 0;
	}

	if (vap->va_type == VBLK || vap->va_type == VCHR) {
		rdev = zfs_expldev(vap->va_rdev);
	}

	parent = dzp->z_id;
	mode = acl_ids->z_mode;
	if (flag & IS_XATTR)
		pflags |= ZFS_XATTR;

	if (S_ISREG(vap->va_mode) || S_ISDIR(vap->va_mode)) {
		/*
		 * With ZFS_PROJID flag, we can easily know whether there is
		 * project ID stored on disk or not. See zfs_space_delta_cb().
		 */
		if (obj_type != DMU_OT_ZNODE &&
		    dmu_objset_projectquota_enabled(zfsvfs->z_os))
			pflags |= ZFS_PROJID;

		/*
		 * Inherit project ID from parent if required.
		 */
		projid = zfs_inherit_projid(dzp);
		if (dzp->z_pflags & ZFS_PROJINHERIT)
			pflags |= ZFS_PROJINHERIT;
	}

	/*
	 * No execs denied will be deterimed when zfs_mode_compute() is called.
	 */
	pflags |= acl_ids->z_aclp->z_hints &
	    (ZFS_ACL_TRIVIAL|ZFS_INHERIT_ACE|ZFS_ACL_AUTO_INHERIT|
	    ZFS_ACL_DEFAULTED|ZFS_ACL_PROTECTED);

	ZFS_TIME_ENCODE(&now, crtime);
	ZFS_TIME_ENCODE(&now, ctime);

	if (vap->va_mask & ATTR_ATIME) {
		ZFS_TIME_ENCODE(&vap->va_atime, atime);
	} else {
		ZFS_TIME_ENCODE(&now, atime);
	}

	if (vap->va_mask & ATTR_MTIME) {
		ZFS_TIME_ENCODE(&vap->va_mtime, mtime);
	} else {
		ZFS_TIME_ENCODE(&now, mtime);
	}

	/* Now add in all of the "SA" attributes */
	VERIFY(0 == sa_handle_get_from_db(zfsvfs->z_os, db, NULL, SA_HDL_SHARED,
	    &sa_hdl));

	/*
	 * Setup the array of attributes to be replaced/set on the new file
	 *
	 * order for  DMU_OT_ZNODE is critical since it needs to be constructed
	 * in the old znode_phys_t format.  Don't change this ordering
	 */
	sa_attrs = kmem_alloc(sizeof (sa_bulk_attr_t) * ZPL_END, KM_SLEEP);

	if (obj_type == DMU_OT_ZNODE) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_ATIME(zfsvfs),
		    NULL, &atime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_MTIME(zfsvfs),
		    NULL, &mtime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_CTIME(zfsvfs),
		    NULL, &ctime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_CRTIME(zfsvfs),
		    NULL, &crtime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_GEN(zfsvfs),
		    NULL, &gen, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_MODE(zfsvfs),
		    NULL, &mode, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_SIZE(zfsvfs),
		    NULL, &size, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_PARENT(zfsvfs),
		    NULL, &parent, 8);
	} else {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_MODE(zfsvfs),
		    NULL, &mode, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_SIZE(zfsvfs),
		    NULL, &size, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_GEN(zfsvfs),
		    NULL, &gen, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_UID(zfsvfs),
		    NULL, &acl_ids->z_fuid, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_GID(zfsvfs),
		    NULL, &acl_ids->z_fgid, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_PARENT(zfsvfs),
		    NULL, &parent, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_FLAGS(zfsvfs),
		    NULL, &pflags, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_ATIME(zfsvfs),
		    NULL, &atime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_MTIME(zfsvfs),
		    NULL, &mtime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_CTIME(zfsvfs),
		    NULL, &ctime, 16);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_CRTIME(zfsvfs),
		    NULL, &crtime, 16);
	}

	SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_LINKS(zfsvfs), NULL, &links, 8);

	if (obj_type == DMU_OT_ZNODE) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_XATTR(zfsvfs), NULL,
		    &empty_xattr, 8);
	} else if (dmu_objset_projectquota_enabled(zfsvfs->z_os) &&
	    pflags & ZFS_PROJID) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_PROJID(zfsvfs),
		    NULL, &projid, 8);
	}
	if (obj_type == DMU_OT_ZNODE ||
	    (vap->va_type == VBLK || vap->va_type == VCHR)) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_RDEV(zfsvfs),
		    NULL, &rdev, 8);

	}
	if (obj_type == DMU_OT_ZNODE) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_FLAGS(zfsvfs),
		    NULL, &pflags, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_UID(zfsvfs), NULL,
		    &acl_ids->z_fuid, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_GID(zfsvfs), NULL,
		    &acl_ids->z_fgid, 8);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_PAD(zfsvfs), NULL, pad,
		    sizeof (uint64_t) * 4);
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_ZNODE_ACL(zfsvfs), NULL,
		    &acl_phys, sizeof (zfs_acl_phys_t));
	} else if (acl_ids->z_aclp->z_version >= ZFS_ACL_VERSION_FUID) {
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_DACL_COUNT(zfsvfs), NULL,
		    &acl_ids->z_aclp->z_acl_count, 8);
		locate.cb_aclp = acl_ids->z_aclp;
		SA_ADD_BULK_ATTR(sa_attrs, cnt, SA_ZPL_DACL_ACES(zfsvfs),
		    zfs_acl_data_locator, &locate,
		    acl_ids->z_aclp->z_acl_bytes);
		mode = zfs_mode_compute(mode, acl_ids->z_aclp, &pflags,
		    acl_ids->z_fuid, acl_ids->z_fgid);
	}

	VERIFY(sa_replace_all_by_template(sa_hdl, sa_attrs, cnt, tx) == 0);

	if (!(flag & IS_ROOT_NODE)) {
		/*
		 * We must not hold any locks while calling vnode_create inside
		 * zfs_znode_alloc(), as it may call either of vnop_reclaim, or
		 * vnop_fsync. If it is not enough to just release ZFS_OBJ_HOLD
		 * we will have to attach the vnode after the dmu_commit like
		 * maczfs does, in each vnop caller.
		 */
		do {
			*zpp = zfs_znode_alloc(zfsvfs, db, 0, obj_type, sa_hdl);
		} while (*zpp == NULL);

		VERIFY(*zpp != NULL);
		VERIFY(dzp != NULL);
	} else {
		/*
		 * If we are creating the root node, the "parent" we
		 * passed in is the znode for the root.
		 */
		*zpp = dzp;

		(*zpp)->z_sa_hdl = sa_hdl;
	}

	(*zpp)->z_pflags = pflags;
	(*zpp)->z_mode = mode;
	(*zpp)->z_dnodesize = dnodesize;
	(*zpp)->z_projid = projid;

	if (vap->va_mask & ATTR_XVATTR)
		zfs_xvattr_set(*zpp, (xvattr_t *)vap, tx);

	if (obj_type == DMU_OT_ZNODE ||
	    acl_ids->z_aclp->z_version < ZFS_ACL_VERSION_FUID) {
		err = zfs_aclset_common(*zpp, acl_ids->z_aclp, cr, tx);
		ASSERT(err == 0);
	}

	kmem_free(sa_attrs, sizeof (sa_bulk_attr_t) * ZPL_END);
	zfs_znode_hold_exit(zfsvfs, zh);
}

/*
 * Update in-core attributes.  It is assumed the caller will be doing an
 * sa_bulk_update to push the changes out.
 */
void
zfs_xvattr_set(znode_t *zp, xvattr_t *xvap, dmu_tx_t *tx)
{
	xoptattr_t *xoap;

	xoap = xva_getxoptattr(xvap);
	ASSERT(xoap);

	if (XVA_ISSET_REQ(xvap, XAT_CREATETIME)) {
		uint64_t times[2];
		ZFS_TIME_ENCODE(&xoap->xoa_createtime, times);
		(void) sa_update(zp->z_sa_hdl, SA_ZPL_CRTIME(zp->z_zfsvfs),
		    &times, sizeof (times), tx);
		XVA_SET_RTN(xvap, XAT_CREATETIME);
	}
	if (XVA_ISSET_REQ(xvap, XAT_READONLY)) {
		ZFS_ATTR_SET(zp, ZFS_READONLY, xoap->xoa_readonly,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_READONLY);
	}
	if (XVA_ISSET_REQ(xvap, XAT_HIDDEN)) {
		ZFS_ATTR_SET(zp, ZFS_HIDDEN, xoap->xoa_hidden,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_HIDDEN);
	}
	if (XVA_ISSET_REQ(xvap, XAT_SYSTEM)) {
		ZFS_ATTR_SET(zp, ZFS_SYSTEM, xoap->xoa_system,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_SYSTEM);
	}
	if (XVA_ISSET_REQ(xvap, XAT_ARCHIVE)) {
		ZFS_ATTR_SET(zp, ZFS_ARCHIVE, xoap->xoa_archive,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_ARCHIVE);
	}
	if (XVA_ISSET_REQ(xvap, XAT_IMMUTABLE)) {
		ZFS_ATTR_SET(zp, ZFS_IMMUTABLE, xoap->xoa_immutable,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_IMMUTABLE);
	}
	if (XVA_ISSET_REQ(xvap, XAT_NOUNLINK)) {
		ZFS_ATTR_SET(zp, ZFS_NOUNLINK, xoap->xoa_nounlink,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_NOUNLINK);
	}
	if (XVA_ISSET_REQ(xvap, XAT_APPENDONLY)) {
		ZFS_ATTR_SET(zp, ZFS_APPENDONLY, xoap->xoa_appendonly,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_APPENDONLY);
	}
	if (XVA_ISSET_REQ(xvap, XAT_NODUMP)) {
		ZFS_ATTR_SET(zp, ZFS_NODUMP, xoap->xoa_nodump,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_NODUMP);
	}
	if (XVA_ISSET_REQ(xvap, XAT_OPAQUE)) {
		ZFS_ATTR_SET(zp, ZFS_OPAQUE, xoap->xoa_opaque,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_OPAQUE);
	}
	if (XVA_ISSET_REQ(xvap, XAT_AV_QUARANTINED)) {
		ZFS_ATTR_SET(zp, ZFS_AV_QUARANTINED,
		    xoap->xoa_av_quarantined, zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_AV_QUARANTINED);
	}
	if (XVA_ISSET_REQ(xvap, XAT_AV_MODIFIED)) {
		ZFS_ATTR_SET(zp, ZFS_AV_MODIFIED, xoap->xoa_av_modified,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_AV_MODIFIED);
	}
	if (XVA_ISSET_REQ(xvap, XAT_AV_SCANSTAMP)) {
		zfs_sa_set_scanstamp(zp, xvap, tx);
		XVA_SET_RTN(xvap, XAT_AV_SCANSTAMP);
	}
	if (XVA_ISSET_REQ(xvap, XAT_REPARSE)) {
		ZFS_ATTR_SET(zp, ZFS_REPARSE, xoap->xoa_reparse,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_REPARSE);
	}
	if (XVA_ISSET_REQ(xvap, XAT_OFFLINE)) {
		ZFS_ATTR_SET(zp, ZFS_OFFLINE, xoap->xoa_offline,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_OFFLINE);
	}
	if (XVA_ISSET_REQ(xvap, XAT_SPARSE)) {
		ZFS_ATTR_SET(zp, ZFS_SPARSE, xoap->xoa_sparse,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_SPARSE);
	}

	/* macOS */
	if (XVA_ISSET_REQ(xvap, XAT_TRACKED)) {
		ZFS_ATTR_SET(zp, ZFS_TRACKED, xoap->xoa_tracked,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_TRACKED);
	}
	if (XVA_ISSET_REQ(xvap, XAT_SAPPENDONLY)) {
		ZFS_ATTR_SET(zp, ZFS_SAPPENDONLY, xoap->xoa_sappendonly,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_SAPPENDONLY);
	}
	if (XVA_ISSET_REQ(xvap, XAT_SIMMUTABLE)) {
		ZFS_ATTR_SET(zp, ZFS_SIMMUTABLE, xoap->xoa_simmutable,
		    zp->z_pflags, tx);
		XVA_SET_RTN(xvap, XAT_SIMMUTABLE);
	}
}

int
zfs_zget(zfsvfs_t *zfsvfs, uint64_t obj_num, znode_t **zpp)
{
	return (zfs_zget_ext(zfsvfs, obj_num, zpp, 0));
}

int
zfs_zget_ext(zfsvfs_t *zfsvfs, uint64_t obj_num, znode_t **zpp,
    int flags)
{
	dmu_object_info_t doi;
	dmu_buf_t		*db;
	znode_t			*zp;
	znode_hold_t	*zh;
	struct vnode	*vp = NULL;
	sa_handle_t		*hdl;
	uint32_t		vid;
	int err;

	dprintf("+zget %llu\n", obj_num);

	*zpp = NULL;

again:
	zh = zfs_znode_hold_enter(zfsvfs, obj_num);

	err = sa_buf_hold(zfsvfs->z_os, obj_num, NULL, &db);
	if (err) {
		zfs_znode_hold_exit(zfsvfs, zh);
		return (err);
	}

	dmu_object_info_from_db(db, &doi);
	if (doi.doi_bonus_type != DMU_OT_SA &&
	    (doi.doi_bonus_type != DMU_OT_ZNODE ||
	    (doi.doi_bonus_type == DMU_OT_ZNODE &&
	    doi.doi_bonus_size < sizeof (znode_phys_t)))) {
		sa_buf_rele(db, NULL);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (SET_ERROR(EINVAL));
	}

	hdl = dmu_buf_get_user(db);
	if (hdl != NULL) {
		zp = sa_get_userdata(hdl);


		/*
		 * Since "SA" does immediate eviction we
		 * should never find a sa handle that doesn't
		 * know about the znode.
		 */
		ASSERT3P(zp, !=, NULL);

		mutex_enter(&zp->z_lock);

		/*
		 * Since zp may disappear after we unlock below,
		 * we save a copy of vp and it's vid
		 */
		vid = zp->z_vid;
		vp = ZTOV(zp);

		/*
		 * Since we do immediate eviction of the z_dbuf, we
		 * should never find a dbuf with a znode that doesn't
		 * know about the dbuf.
		 */
		ASSERT3U(zp->z_id, ==, obj_num);

		/*
		 * OS X can return the znode when the file is unlinked
		 * in order to support the sync of open-unlinked files
		 */
		if (!(flags & ZGET_FLAG_UNLINKED) && zp->z_unlinked) {
			mutex_exit(&zp->z_lock);
			sa_buf_rele(db, NULL);
			zfs_znode_hold_exit(zfsvfs, zh);
			return (ENOENT);
		}

		mutex_exit(&zp->z_lock);
		sa_buf_rele(db, NULL);
		zfs_znode_hold_exit(zfsvfs, zh);

		/*
		 * We are racing zfs_znode_getvnode() and we got here first, we
		 * need to let it get ahead
		 */
		if (!vp) {

			// Wait until attached, if we can.
			if ((flags & ZGET_FLAG_ASYNC) &&
			    zfs_znode_asyncwait(zfsvfs, zp) == 0) {
				dprintf("%s: waited on z_vnode OK\n", __func__);
			} else {
				dprintf("%s: async racing attach\n", __func__);
				// Could be zp is being torn down, idle a bit,
				// and retry. This branch is rarely executed.
				kpreempt(KPREEMPT_SYNC);
			}
			goto again;
		}

		/*
		 * vnode_get() succeeds on a vnode that is being reclaimed
		 * whenever anybody holds an iocount on it, as the reclaiming
		 * thread usually does. An iocount taken once the reclaim is
		 * past its wait for iocounts keeps nothing:
		 * zfs_vnop_reclaim() clears ZTOV(zp) and frees zp under the
		 * caller (a lookup that then returns success without a
		 * vnode panics in XNU).
		 *
		 * An iocount taken while the vnode is not yet marked for
		 * reclaim is one the reclaim has to wait for, so: take it
		 * with vnode_get() and look at the mark afterwards. Only if
		 * the vnode is in reclaim, wait for that to end with
		 * vnode_getwithvid(), which then fails because the vid has
		 * changed, and look the object up again. Not
		 * vnode_getwithvid() straight away: it also sleeps for a
		 * vnode that XNU has suspended (rmdir of a non-empty
		 * directory does that, and then calls VNOP_READDIR), and we
		 * may hold the teardown lock.
		 *
		 * The zil (ZGET_FLAG_ASYNC) cannot wait: the reclaim of a
		 * file with dirty pages waits for a zil_commit(), whose
		 * zfs_get_data() comes here for the same object. It asks
		 * with ZGET_FLAG_NOWAIT to be told EBUSY instead of being
		 * given a znode that the reclaim is about to free; it then
		 * waits for the txg. The other ZGET_FLAG_ASYNC callers
		 * (zfs_rmnode(), zfs_purgedir()) cannot do without the
		 * znode and are left as they were.
		 */
		if ((flags & ZGET_FLAG_NOWAIT)) {
			err = vnode_get(vp);
			if (err == 0 &&
			    (vnode_isrecycled(vp) || vnode_vid(vp) != vid)) {
				vnode_put(vp);
				err = EBUSY;
			}
			if (err != 0)
				return (SET_ERROR(EBUSY));
		} else if ((flags & ZGET_FLAG_ASYNC)) {
			err = vnode_get(vp);
		} else {
			err = ENOENT;
			if (!vnode_isrecycled(vp) &&
			    (err = vnode_get(vp)) == 0 &&
			    (vnode_isrecycled(vp) || vnode_vid(vp) != vid)) {
				vnode_put(vp);
				err = ENOENT;
			}
			if (err != 0)
				err = vnode_getwithvid(vp, vid);
		}

		if (err != 0) {
			dprintf("ZFS: vnode_get() returned %d\n", err);
			kpreempt(KPREEMPT_SYNC);
			goto again;
		}

		/*
		 * Since we had to drop all of our locks above, make sure
		 * that we have the vnode and znode we had before.
		 */
		mutex_enter(&zp->z_lock);
		if ((vid != zp->z_vid) || (vp != ZTOV(zp))) {
			mutex_exit(&zp->z_lock);
			/*
			 * Release the wrong vp from vnode_getwithvid().
			 */
			VN_RELE(vp);
			dprintf("ZFS: the vids do not match part 1\n");
			goto again;
		}
		if (vnode_vid(vp) != zp->z_vid)
			dprintf("ZFS: the vids do not match\n");
		mutex_exit(&zp->z_lock);

		*zpp = zp;

		return (0);
	} // if vnode != NULL

	/*
	 * Not found create new znode/vnode
	 * but only if file exists.
	 *
	 * There is a small window where zfs_vget() could
	 * find this object while a file create is still in
	 * progress.  This is checked for in zfs_znode_alloc()
	 *
	 * if zfs_znode_alloc() fails it will drop the hold on the
	 * bonus buffer.
	 */

	if (flags & ZGET_FLAG_NOCREATE) {
		sa_buf_rele(db, NULL);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (SET_ERROR(EBUSY));
	}

	zp = NULL;
	zp = zfs_znode_alloc(zfsvfs, db, doi.doi_data_block_size,
	    doi.doi_bonus_type, NULL);
	if (zp == NULL) {
		err = SET_ERROR(ENOENT);
		zfs_znode_hold_exit(zfsvfs, zh);
		dprintf("zget returning %d\n", err);
		return (err);
	}

	dprintf("zget create: %llu setting to %p\n", obj_num, zp);
	*zpp = zp;

	// Spawn taskq to attach while we are locked
	if (flags & ZGET_FLAG_ASYNC) {
		zfs_znode_asyncgetvnode(zp, zfsvfs);
	}

	zfs_znode_hold_exit(zfsvfs, zh);

	/* Attach a vnode to our new znode */
	if (!(flags & ZGET_FLAG_ASYNC)) {
		zfs_znode_getvnode(zp, zfsvfs);
	}

	dprintf("zget returning %d\n", err);
	return (err);
}


int
zfs_rezget(znode_t *zp)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	dmu_object_info_t doi;
	dmu_buf_t *db;
	struct vnode *vp;
	uint64_t obj_num = zp->z_id;
	uint64_t mode, size;
	sa_bulk_attr_t bulk[8];
	int err;
	int count = 0;
	uint64_t gen;
	uint64_t projid = ZFS_DEFAULT_PROJID;
	znode_hold_t *zh;

	if (zp->z_is_ctldir)
		return (0);

	zh = zfs_znode_hold_enter(zfsvfs, obj_num);

	mutex_enter(&zp->z_acl_lock);
	if (zp->z_acl_cached) {
		zfs_acl_free(zp->z_acl_cached);
		zp->z_acl_cached = NULL;
	}
	mutex_exit(&zp->z_acl_lock);

	rw_enter(&zp->z_xattr_lock, RW_WRITER);
	if (zp->z_xattr_cached) {
		nvlist_free(zp->z_xattr_cached);
		zp->z_xattr_cached = NULL;
	}

	rw_exit(&zp->z_xattr_lock);

	zp->z_xattr_dir_absent = B_FALSE;
	zp->z_document_id = 0;

	ASSERT(zp->z_sa_hdl == NULL);
	err = sa_buf_hold(zfsvfs->z_os, obj_num, NULL, &db);
	if (err) {
		zfs_znode_hold_exit(zfsvfs, zh);
		return (err);
	}

	dmu_object_info_from_db(db, &doi);
	if (doi.doi_bonus_type != DMU_OT_SA &&
	    (doi.doi_bonus_type != DMU_OT_ZNODE ||
	    (doi.doi_bonus_type == DMU_OT_ZNODE &&
	    doi.doi_bonus_size < sizeof (znode_phys_t)))) {
		sa_buf_rele(db, NULL);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (SET_ERROR(EINVAL));
	}

	zfs_znode_sa_init(zfsvfs, zp, db, doi.doi_bonus_type, NULL);
	size = zp->z_size;

	/* reload cached values */
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_GEN(zfsvfs), NULL,
	    &gen, sizeof (gen));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_SIZE(zfsvfs), NULL,
	    &zp->z_size, sizeof (zp->z_size));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_LINKS(zfsvfs), NULL,
	    &zp->z_links, sizeof (zp->z_links));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs), NULL,
	    &zp->z_pflags,
	    sizeof (zp->z_pflags));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_ATIME(zfsvfs), NULL,
	    &zp->z_atime, sizeof (zp->z_atime));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_UID(zfsvfs), NULL,
	    &zp->z_uid, sizeof (zp->z_uid));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_GID(zfsvfs), NULL,
	    &zp->z_gid, sizeof (zp->z_gid));
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MODE(zfsvfs), NULL,
	    &mode, sizeof (mode));

	if (sa_bulk_lookup(zp->z_sa_hdl, bulk, count)) {
		zfs_znode_dmu_fini(zp);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (SET_ERROR(EIO));
	}

	if (dmu_objset_projectquota_enabled(zfsvfs->z_os)) {
		err = sa_lookup(zp->z_sa_hdl, SA_ZPL_PROJID(zfsvfs),
		    &projid, 8);
		if (err != 0 && err != ENOENT) {
			zfs_znode_dmu_fini(zp);
			zfs_znode_hold_exit(zfsvfs, zh);
			return (SET_ERROR(err));
		}
	}

	zp->z_projid = projid;

	/*
	 * Reload z_has_seq and z_seq from disk so stale in-core state from
	 * before rollback/recv does not survive. A stale TRUE marker would
	 * make ZFS_SEQ_MAY_GROW() skip the grow reservation while SA_ZPL_SEQ
	 * is gone on disk.
	 */
	zp->z_has_seq = (zp->z_is_sa &&
	    sa_lookup(zp->z_sa_hdl, SA_ZPL_SEQ(zfsvfs),
	    &zp->z_seq, sizeof (zp->z_seq)) == 0);

	zp->z_mode = mode;

	if (gen != zp->z_gen) {
		zfs_znode_dmu_fini(zp);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (SET_ERROR(EIO));
	}

	/*
	 * XXXPJD: Not sure how is that possible, but under heavy
	 * zfs recv -F load it happens that z_gen is the same, but
	 * vnode type is different than znode type. This would mean
	 * that for example regular file was replaced with directory
	 * which has the same object number.
	 */
	vp = ZTOV(zp);
	if (vp != NULL &&
	    vnode_vtype(vp) != IFTOVT((mode_t)zp->z_mode)) {
		zfs_znode_dmu_fini(zp);
		zfs_znode_hold_exit(zfsvfs, zh);
		return (EIO);
	}

	zp->z_blksz = doi.doi_data_block_size;
	/* The file's cached pages go in zfs_resume_fs(), for every znode. */
	if (vp != NULL) {
		if (zp->z_size != size)
			vnode_pager_setsize(vp, zp->z_size);
	}

	/*
	 * If the file has zero links, then it has been unlinked on the send
	 * side and it must be in the received unlinked set.
	 * We call zfs_znode_dmu_fini() now to prevent any accesses to the
	 * stale data and to prevent automatical removal of the file in
	 * zfs_zinactive().  The file will be removed either when it is removed
	 * on the send side and the next incremental stream is received or
	 * when the unlinked set gets processed.
	 */
	zp->z_unlinked = (zp->z_links == 0);
	if (zp->z_unlinked)
		zfs_znode_dmu_fini(zp);

	zfs_znode_hold_exit(zfsvfs, zh);

	return (0);
}

void
zfs_znode_delete(znode_t *zp, dmu_tx_t *tx)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	objset_t *os = zfsvfs->z_os;
	uint64_t obj = zp->z_id;
	uint64_t acl_obj = zfs_external_acl(zp);
	znode_hold_t *zh;

	zh = zfs_znode_hold_enter(zfsvfs, obj);
	if (acl_obj) {
		VERIFY(!zp->z_is_sa);
		VERIFY(0 == dmu_object_free(os, acl_obj, tx));
	}
	VERIFY(0 == dmu_object_free(os, obj, tx));
	zfs_znode_dmu_fini(zp);
	zfs_znode_hold_exit(zfsvfs, zh);
}

void
zfs_zinactive(znode_t *zp)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	uint64_t z_id = zp->z_id;
	znode_hold_t *zh;

	ASSERT(zp->z_sa_hdl);

	/*
	 * Don't allow a zfs_zget() while were trying to release this znode
	 */
	zh = zfs_znode_hold_enter(zfsvfs, z_id);

	mutex_enter(&zp->z_lock);

	/*
	 * If this was the last reference to a file with no links, remove
	 * the file from the file system unless the file system is mounted
	 * read-only.  That can happen, for example, if the file system was
	 * originally read-write, the file was opened, then unlinked and
	 * the file system was made read-only before the file was finally
	 * closed.  The file will remain in the unlinked set.
	 */
	if (zp->z_unlinked) {
		ASSERT(!zfsvfs->z_issnap);

		if (!(vfs_isrdonly(zfsvfs->z_vfs)) &&
		    !zfs_unlink_suspend_progress) {
			mutex_exit(&zp->z_lock);
			zfs_znode_hold_exit(zfsvfs, zh);
			zfs_rmnode(zp);
			return;
		}
	}

	mutex_exit(&zp->z_lock);
	zfs_znode_dmu_fini(zp);

	zfs_znode_hold_exit(zfsvfs, zh);
}

void
zfs_znode_free(znode_t *zp)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;

	mutex_enter(&zfsvfs->z_znodes_lock);
	zp->z_vnode = NULL;
	zp->z_zfsvfs = NULL;
	POINTER_INVALIDATE(&zp->z_zfsvfs);
	list_remove(&zfsvfs->z_all_znodes, zp); /* XXX */
	mutex_exit(&zfsvfs->z_znodes_lock);

	if (zp->z_acl_cached) {
		zfs_acl_free(zp->z_acl_cached);
		zp->z_acl_cached = NULL;
	}

	if (zp->z_xattr_cached) {
		nvlist_free(zp->z_xattr_cached);
		zp->z_xattr_cached = NULL;
	}

	ASSERT(zp->z_sa_hdl == NULL);

	kmem_cache_free(znode_cache, zp);
}


/*
 * Prepare to update znode time stamps.
 *
 *	IN:	zp	- znode requiring timestamp update
 *		flag	- ATTR_MTIME, ATTR_CTIME, ATTR_ATIME flags
 *		have_tx	- true of caller is creating a new txg
 *
 *	OUT:	zp	- new atime (via underlying inode's i_atime)
 *		mtime	- new mtime
 *		ctime	- new ctime
 *
 * NOTE: The arguments are somewhat redundant.  The following condition
 * is always true:
 *
 *		have_tx == !(flag & ATTR_ATIME)
 */
/*
 * Determine whether the znode's atime must be updated: as on Linux and
 * FreeBSD, with relatime only if the previous atime is not later than the
 * mtime or the ctime, or is at least a day old. Only called when the file
 * system has atime updates enabled.
 */
boolean_t
zfs_relatime_need_update(const znode_t *zp)
{
	uint64_t mtime[2], ctime[2];
	sa_bulk_attr_t bulk[2];
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	timestruc_t now;
	int count = 0;

	if (zp->z_sa_hdl == NULL)
		return (B_TRUE);

	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MTIME(zfsvfs), NULL, mtime, 16);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_CTIME(zfsvfs), NULL, ctime, 16);
	if (sa_bulk_lookup(zp->z_sa_hdl, bulk, count) != 0)
		return (B_TRUE);

	if (mtime[0] > zp->z_atime[0] || (mtime[0] == zp->z_atime[0] &&
	    mtime[1] >= zp->z_atime[1]))
		return (B_TRUE);
	if (ctime[0] > zp->z_atime[0] || (ctime[0] == zp->z_atime[0] &&
	    ctime[1] >= zp->z_atime[1]))
		return (B_TRUE);

	gethrestime(&now);
	if ((int64_t)now.tv_sec - (int64_t)zp->z_atime[0] >= 24 * 60 * 60)
		return (B_TRUE);

	return (B_FALSE);
}

void
zfs_tstamp_update_setup_ext(znode_t *zp, uint_t flag, uint64_t mtime[2],
    uint64_t ctime[2], boolean_t have_tx)
{
	timestruc_t	now;

	gethrestime(&now);

	if (have_tx) {  /* will sa_bulk_update happen really soon? */
		zp->z_atime_dirty = 0;
		atomic_inc_64(&zp->z_seq);
	} else {
		zp->z_atime_dirty = 1;
	}

	if (flag & ATTR_ATIME) {
		ZFS_TIME_ENCODE(&now, zp->z_atime);
	}

	if (flag & ATTR_MTIME) {
		ZFS_TIME_ENCODE(&now, mtime);
		/*
		 * Callers do not hold a lock that a setattr of the BSD
		 * flags holds too, so do not store a whole z_pflags
		 * that was read earlier: that can undo a flag change.
		 */
		if (zp->z_zfsvfs->z_use_fuids) {
			atomic_or_64(&zp->z_pflags, ZFS_ARCHIVE |
			    ZFS_AV_MODIFIED);
		}
	}

	if (flag & ATTR_CTIME) {
		ZFS_TIME_ENCODE(&now, ctime);
		if (zp->z_zfsvfs->z_use_fuids)
			atomic_or_64(&zp->z_pflags, ZFS_ARCHIVE);
	}
}

void
zfs_tstamp_update_setup(znode_t *zp, uint_t flag, uint64_t mtime[2],
    uint64_t ctime[2])
{
	zfs_tstamp_update_setup_ext(zp, flag, mtime, ctime, B_TRUE);
}

/*
 * Grow the block size for a file.
 *
 *	IN:	zp	- znode of file to free data in.
 *		size	- requested block size
 *		tx	- open transaction.
 *
 * NOTE: this function assumes that the znode is write locked.
 */
void
zfs_grow_blocksize(znode_t *zp, uint64_t size, dmu_tx_t *tx)
{
	int		error;
	u_longlong_t	dummy;

	if (size <= zp->z_blksz)
		return;
	/*
	 * If the file size is already greater than the current blocksize,
	 * we will not grow.  If there is more than one block in a file,
	 * the blocksize cannot change.
	 */
	if (zp->z_blksz && zp->z_size > zp->z_blksz)
		return;

	error = dmu_object_set_blocksize(zp->z_zfsvfs->z_os,
	    zp->z_id,
	    size, 0, tx);

	if (error == ENOTSUP)
		return;
	ASSERT(error == 0);

	/* What blocksize did we actually get? */
	dmu_object_size_from_db(sa_get_db(zp->z_sa_hdl), &zp->z_blksz, &dummy);
}

#ifdef sun
/*
 * This is a dummy interface used when pvn_vplist_dirty() should *not*
 * be calling back into the fs for a putpage().  E.g.: when truncating
 * a file, the pages being "thrown away* don't need to be written out.
 */
static int
zfs_no_putpage(struct vnode *vp, page_t *pp, u_offset_t *offp, size_t *lenp,
    int flags, cred_t *cr)
{
	ASSERT(0);
	return (0);
}
#endif	/* sun */

/*
 * Zero the cached part of the file's last page past the end of the file,
 * up to end, before the file is extended to end or beyond.
 *
 * Stores through a shared mapping can leave data in that part of the
 * page. Once the file is extended over it, mappedread() returns it
 * from the page, and if the page is dirty, page-out writes it to disk.
 *
 * lr is the caller's RL_WRITER range lock, which zfs_rangelock_cb()
 * extends down to the end of the file. Nothing is zeroed outside of
 * it. The page is taken and zeroed as ubc_setsize() does for the last
 * page of a file that shrinks. A page that is not resident needs
 * nothing: it will be read from the DMU, which has no data there.
 * No transaction is held here, so waiting for a busy page is safe.
 */
void
zfs_zero_eof_page(znode_t *zp, zfs_locked_range_t *lr, uint64_t end)
{
	vnode_t *vp = ZTOV(zp);
	uint64_t size = zp->z_size;
	upl_t upl = NULL;
	upl_page_info_t *pl = NULL;

	ASSERT3U(lr->lr_type, ==, RL_WRITER);

	if (end <= size || P2PHASE(size, PAGE_SIZE) == 0 ||
	    lr->lr_offset > size)
		return;

	end = MIN(end, P2ROUNDUP(size, PAGE_SIZE));
	if (lr->lr_length != UINT64_MAX)
		end = MIN(end, lr->lr_offset + lr->lr_length);
	if (end <= size)
		return;

	if (vp == NULL || !zn_has_cached_data(zp, size, end - 1) ||
	    !ubc_pages_resident(vp))
		return;

	if (ubc_create_upl(vp, (off_t)P2ALIGN(size, PAGE_SIZE), PAGE_SIZE,
	    &upl, &pl, UPL_SET_LITE | UPL_WILL_MODIFY) != KERN_SUCCESS ||
	    upl == NULL)
		return;

	if (pl != NULL && upl_valid_page(pl, 0)) {
		cluster_zero(upl, (upl_offset_t)P2PHASE(size, PAGE_SIZE),
		    (int)(end - size), NULL);
	}
	(void) ubc_upl_abort_range(upl, 0, PAGE_SIZE,
	    UPL_ABORT_FREE_ON_EMPTY);
}

/*
 * Increase the file length
 *
 *	IN:	zp	- znode of file to free data in.
 *		end	- new end-of-file
 *
 *	RETURN:	0 on success, error code on failure
 */
static int
zfs_extend(znode_t *zp, uint64_t end)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	dmu_tx_t *tx;
	zfs_locked_range_t *lr;
	uint64_t newblksz;
	int error;

	/*
	 * We will change zp_size, lock the whole file.
	 */
	lr = zfs_rangelock_enter(&zp->z_rangelock, 0, UINT64_MAX, RL_WRITER);

	/*
	 * Nothing to do if file already at desired length.
	 */
	if (end <= zp->z_size) {
		zfs_rangelock_exit(lr);
		return (0);
	}

	zfs_zero_eof_page(zp, lr, end);

	tx = dmu_tx_create(zfsvfs->z_os);
	dmu_tx_hold_sa(tx, zp->z_sa_hdl, B_FALSE);
	zfs_sa_upgrade_txholds(tx, zp);
	if (end > zp->z_blksz &&
	    (!ISP2(zp->z_blksz) || zp->z_blksz < zfsvfs->z_max_blksz)) {
		/*
		 * We are growing the file past the current block size.
		 */
		if (zp->z_blksz > zp->z_zfsvfs->z_max_blksz) {
			/*
			 * File's blocksize is already larger than the
			 * "recordsize" property.  Only let it grow to
			 * the next power of 2.
			 */
			ASSERT(!ISP2(zp->z_blksz));
			newblksz = MIN(end, 1 << highbit64(zp->z_blksz));
		} else {
			newblksz = MIN(end, zp->z_zfsvfs->z_max_blksz);
		}
		dmu_tx_hold_write(tx, zp->z_id, 0, newblksz);
	} else {
		newblksz = 0;
	}

	error = dmu_tx_assign(tx, DMU_TX_WAIT);
	if (error) {
		dmu_tx_abort(tx);
		zfs_rangelock_exit(lr);
		return (error);
	}

	if (newblksz)
		zfs_grow_blocksize(zp, newblksz, tx);

	zp->z_size = end;

	VERIFY(0 == sa_update(zp->z_sa_hdl, SA_ZPL_SIZE(zp->z_zfsvfs),
	    &zp->z_size,
	    sizeof (zp->z_size), tx));

	vnode_pager_setsize(ZTOV(zp), end);

	zfs_rangelock_exit(lr);

	dmu_tx_commit(tx);

	/* The file has grown: see zfs_stale_pages_drop(). */
	zfs_stale_pages_drop(zp);

	return (0);
}


/*
 * Free space in a file.
 *
 *	IN:	zp	- znode of file to free data in.
 *		off	- start of section to free.
 *		len	- length of section to free.
 *
 *	RETURN:	0 on success, error code on failure
 */
static int
zfs_free_range(znode_t *zp, uint64_t off, uint64_t len)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	zfs_locked_range_t *lr;
	int error;

	/*
	 * Lock the range being freed.
	 */
	lr = zfs_rangelock_enter(&zp->z_rangelock, off, len, RL_WRITER);

	/*
	 * Nothing to do if file already at desired length.
	 */
	if (off >= zp->z_size) {
		zfs_rangelock_exit(lr);
		return (0);
	}

	if (off + len > zp->z_size)
		len = zp->z_size - off;

	/*
	 * This frees a range inside the file and never changes its size, so
	 * the UBC size stays as it is (truncation is zfs_trunc()). Callers
	 * that can have the range cached, such as zfs_vnop_ioctl()'s
	 * F_PUNCHHOLE, sync and invalidate the UBC around this; it cannot
	 * be done here since pageout takes the range lock.
	 */
	error = dmu_free_long_range(zfsvfs->z_os, zp->z_id, off, len);

#ifdef _LINUX
	/*
	 * Zero partial page cache entries.  This must be done under a
	 * range lock in order to keep the ARC and page cache in sync.
	 */
	if (zp->z_is_mapped) {
		loff_t first_page, last_page, page_len;
		loff_t first_page_offset, last_page_offset;

		/* first possible full page in hole */
		first_page = (off + PAGE_CACHE_SIZE - 1) >> PAGE_CACHE_SHIFT;
		/* last page of hole */
		last_page = (off + len) >> PAGE_CACHE_SHIFT;

		/* offset of first_page */
		first_page_offset = first_page << PAGE_CACHE_SHIFT;
		/* offset of last_page */
		last_page_offset = last_page << PAGE_CACHE_SHIFT;

		/* truncate whole pages */
		if (last_page_offset > first_page_offset) {
			truncate_inode_pages_range(ZTOI(zp)->i_mapping,
			    first_page_offset, last_page_offset - 1);
		}

		/* truncate sub-page ranges */
		if (first_page > last_page) {
			/* entire punched area within a single page */
			zfs_zero_partial_page(zp, off, len);
		} else {
			/* beginning of punched area at the end of a page */
			page_len  = first_page_offset - off;
			if (page_len > 0)
				zfs_zero_partial_page(zp, off, page_len);

			/* end of punched area at the beginning of a page */
			page_len = off + len - last_page_offset;
			if (page_len > 0)
				zfs_zero_partial_page(zp, last_page_offset,
				    page_len);
		}
	}
#endif
	zfs_rangelock_exit(lr);

	return (error);
}

/*
 * Truncate a file
 *
 *	IN:	zp	- znode of file to free data in.
 *		end	- new end-of-file.
 *
 *	RETURN:	0 on success, error code on failure
 */
static int
zfs_trunc(znode_t *zp, uint64_t end)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	struct vnode *vp = ZTOV(zp);
	dmu_tx_t *tx;
	zfs_locked_range_t *lr;
	int error;
	sa_bulk_attr_t bulk[2];
	int count = 0;
	/*
	 * We will change zp_size, lock the whole file.
	 */
	lr = zfs_rangelock_enter(&zp->z_rangelock, 0, UINT64_MAX, RL_WRITER);

	/*
	 * Nothing to do if file already at desired length.
	 */
	if (end >= zp->z_size) {
		zfs_rangelock_exit(lr);
		return (0);
	}

	error = dmu_free_long_range(zfsvfs->z_os, zp->z_id, end,
	    DMU_OBJECT_END);
	if (error) {
		zfs_rangelock_exit(lr);
		return (error);
	}

	tx = dmu_tx_create(zfsvfs->z_os);
	dmu_tx_hold_sa(tx, zp->z_sa_hdl, B_FALSE);
	zfs_sa_upgrade_txholds(tx, zp);
	dmu_tx_mark_netfree(tx);
	error = dmu_tx_assign(tx, DMU_TX_WAIT);
	if (error) {
		dmu_tx_abort(tx);
		zfs_rangelock_exit(lr);
		return (error);
	}

	zp->z_size = end;
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_SIZE(zfsvfs),
	    NULL, &zp->z_size, sizeof (zp->z_size));

	if (end == 0) {
		atomic_and_64(&zp->z_pflags, ~ZFS_SPARSE);
		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs),
		    NULL, &zp->z_pflags, 8);
	}
	VERIFY(sa_bulk_update(zp->z_sa_hdl, bulk, count, tx) == 0);

	dmu_tx_commit(tx);

	/*
	 * Clear any mapped pages in the truncated region.  This has to
	 * happen outside of the transaction to avoid the possibility of
	 * a deadlock with someone trying to push a page that we are
	 * about to invalidate.
	 */
	vnode_pager_setsize(vp, end);

	zfs_rangelock_exit(lr);

	return (0);
}

/*
 * Update mtime/ctime and log a TX_TRUNCATE record for a range that
 * zfs_freesp() or zfs_freesp_keepsize() has just freed or extended.
 */
static int
zfs_freesp_log(znode_t *zp, uint64_t off, uint64_t len)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	zilog_t *zilog = zfsvfs->z_log;
	uint64_t mtime[2], ctime[2];
	sa_bulk_attr_t bulk[4];
	int count = 0;
	dmu_tx_t *tx;
	int error;

	tx = dmu_tx_create(zfsvfs->z_os);
	dmu_tx_hold_sa(tx, zp->z_sa_hdl, ZFS_SEQ_MAY_GROW(zp));
	zfs_sa_upgrade_txholds(tx, zp);
	error = dmu_tx_assign(tx, DMU_TX_WAIT);
	if (error) {
		dmu_tx_abort(tx);
		return (error);
	}

	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MTIME(zfsvfs), NULL, mtime, 16);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_CTIME(zfsvfs), NULL, ctime, 16);
	SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs),
	    NULL, &zp->z_pflags, 8);
	zfs_tstamp_update_setup(zp, CONTENT_MODIFIED, mtime, ctime);
	ZFS_PERSIST_SEQ(zp, bulk, count);
	error = sa_bulk_update(zp->z_sa_hdl, bulk, count, tx);
	ASSERT(error == 0);

	zfs_log_truncate(zilog, tx, TX_TRUNCATE, zp, off, len);

	dmu_tx_commit(tx);

	return (0);
}

/*
 * Pages left behind by page faults past the end of a mapped file.
 *
 * When a page fault past the end of a file fails (zfs_vnop_pagein()), XNU
 * keeps the failed page in the file's VM object, marked as errored, until
 * the faulting thread comes back to free it. If the file is extended in
 * the meantime, another thread touching that page gets SIGBUS even though
 * the offset is now inside the file. A file system cannot avoid leaving
 * that page behind: a page-in can only fail the fault by giving the page
 * back marked as errored. If it only returned an error, vm_fault_page()
 * would not see that error and would retry forever. So such pages are
 * invalidated after the file has been extended over them.
 *
 * Remembering where: z_stale holds one range of pages that covers every
 * page-in that failed past the end of the file, packed into one word so
 * that it changes atomically: a scale in the top 6 bits, then the first
 * page and the page after the last in 29 bits each, both in units of
 * 2^scale pages; 0 for "none". The scale is the smallest at which the
 * end fits, so the range is exact below 2^29 pages and is rounded
 * outwards by less than one part in 2^28 of the end above that.
 * zfs_vnop_pagein() adds its request with zfs_stale_pages_note() before
 * it reads the file size on which the failure is then based. A range
 * larger than necessary is always safe, only slower to invalidate.
 *
 * Invalidating: zfs_stale_pages_drop() runs after an operation that may
 * have extended the file, once the range lock is dropped and the
 * transaction is committed (the same place where zfs_trunc() invalidates
 * pages), from zfs_extend() and after zfs_write(). It invalidates the
 * part of the range that is now inside the file and keeps the rest. A
 * page-in that failed on the old size made its note before it read that
 * size, so before the file was extended and before the range is read
 * here; and XNU marked its page busy before that, so the invalidation
 * waits for it. A page-in that makes its note later reads the new size.
 * z_stale_lock makes a second extending thread wait for the first; it is
 * taken only here, with no other lock held, and nothing that ubc_msync()
 * can call takes it. A file with no failed page-in costs one comparison.
 *
 * Keeping data: the range can hold valid pages too. UBC_PUSHDIRTY writes
 * the dirty ones before they are invalidated, and all of them are read
 * again from the DMU when next touched. Without UBC_SYNC ubc_msync()
 * does not report a page-out that failed, and none is asked for: XNU
 * keeps a page whose page-out was aborted, still dirty, so nothing is
 * lost, and such a page is a valid one, not one left by a failed fault.
 * UBC_SYNC would add a zil_commit() to every write that extends a file
 * with a recorded range, and would stop at the first failure and leave
 * the pages behind it in place.
 *
 * The drop takes the recorded range out of z_stale before it
 * invalidates, and afterwards puts back what it did not invalidate: the
 * part past the end of the file, or all of it if ubc_msync() failed. So
 * a note made while the drop runs always changes z_stale and is never
 * lost, even when the range it adds was covered by the range being
 * dropped. A second thread that extends the file meanwhile may find
 * z_stale empty and return; for that the drop looks at the file size
 * again after putting the rest back, and goes round again if the file
 * has grown over it.
 */
#define	ZFS_STALE_NONE		0ULL
#define	ZFS_STALE_BITS		29
#define	ZFS_STALE_MASK		((1ULL << ZFS_STALE_BITS) - 1)

/*
 * The range [first, end) in pages as one word: both numbers in units of
 * 2^scale pages, with the smallest scale at which the end fits.
 */
static uint64_t
zfs_stale_pack(uint64_t first, uint64_t end)
{
	uint64_t scale = 0;

	while (((end - 1) >> scale) + 1 > ZFS_STALE_MASK)
		scale++;
	return ((scale << (2 * ZFS_STALE_BITS)) |
	    ((first >> scale) << ZFS_STALE_BITS) | (((end - 1) >> scale) + 1));
}

static void
zfs_stale_unpack(uint64_t s, uint64_t *first, uint64_t *end)
{
	uint64_t scale = s >> (2 * ZFS_STALE_BITS);

	*first = ((s >> ZFS_STALE_BITS) & ZFS_STALE_MASK) << scale;
	*end = (s & ZFS_STALE_MASK) << scale;
}

/* Add the pages [first, last) to the recorded range. */
static void
zfs_stale_merge(znode_t *zp, uint64_t first, uint64_t last)
{
	uint64_t o, n, ofirst, oend;

	if (last <= first)
		return;
	do {
		o = zp->z_stale;
		if (o == ZFS_STALE_NONE) {
			n = zfs_stale_pack(first, last);
		} else {
			zfs_stale_unpack(o, &ofirst, &oend);
			n = zfs_stale_pack(MIN(first, ofirst),
			    MAX(last, oend));
		}
	} while (n != o && atomic_cas_64(&zp->z_stale, o, n) != o);
}

/*
 * The dataset has been replaced under the mount (rollback, receive):
 * whatever the UBC holds for this file is of the old contents. Throw it
 * all away, dirty pages too, which must not be written into the new
 * contents. Called from zfs_resume_fs() with the teardown lock held as
 * writer, so nothing reads or writes the file meanwhile; page-in does
 * not wait for that lock with busy pages (see zfs_vnop_pagein()), so
 * there is no busy page here that waits for us. Wired pages stay.
 */
void
zfs_znode_pages_remove(znode_t *zp)
{
	struct vnode *vp = ZTOV(zp);

	if (vp == NULL || !vnode_isreg(vp) || !ubc_pages_resident(vp))
		return;
	(void) ubc_msync(vp, 0, ubc_getsize(vp), NULL, UBC_INVALIDATE);
}

void
zfs_stale_pages_note(znode_t *zp, uint64_t start, uint64_t end)
{
	zfs_stale_merge(zp, start >> PAGE_SHIFT, howmany(end, PAGE_SIZE));
}

void
zfs_stale_pages_drop(znode_t *zp)
{
	uint64_t o, first, end, size;

	if (zp->z_stale == ZFS_STALE_NONE)
		return;

	mutex_enter(&zp->z_stale_lock);
	for (;;) {
		/* Take the range; notes from now on start a new one. */
		do {
			o = zp->z_stale;
		} while (o != ZFS_STALE_NONE &&
		    atomic_cas_64(&zp->z_stale, o, ZFS_STALE_NONE) != o);
		if (o == ZFS_STALE_NONE)
			break;

		zfs_stale_unpack(o, &first, &end);
		size = howmany(zp->z_size, PAGE_SIZE);
		if (first < size) {
			if (ubc_msync(ZTOV(zp), (off_t)(first << PAGE_SHIFT),
			    (off_t)(MIN(end, size) << PAGE_SHIFT), NULL,
			    UBC_PUSHDIRTY | UBC_INVALIDATE) != 0) {
				/* Keep all of it for the next extension. */
				zfs_stale_merge(zp, first, end);
				break;
			}
			/*
			 * Done up to the size used above, unless the file
			 * was shortened meanwhile: a page-in that failed on
			 * the shorter size may have its page below it.
			 */
			first = MIN(MIN(end, size),
			    howmany(zp->z_size, PAGE_SIZE));
		}
		if (first >= end)
			continue;

		/* Put back what is still past the end of the file. */
		zfs_stale_merge(zp, first, end);
		if (howmany(zp->z_size, PAGE_SIZE) <= first)
			break;
	}
	mutex_exit(&zp->z_stale_lock);
}

/*
 * Free space in a file
 *
 *	IN:	zp	- znode of file to free data in.
 *		off	- start of range
 *		len	- end of range (0 => EOF)
 *		flag	- current file open mode flags.
 *		log	- TRUE if this action should be logged
 *
 *	RETURN:	0 on success, error code on failure
 */
int
zfs_freesp(znode_t *zp, uint64_t off, uint64_t len, int flag, boolean_t log)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	uint64_t mode;
	int error;

	if (vnode_isfifo(ZTOV(zp)))
		return (0);

	if ((error = sa_lookup(zp->z_sa_hdl, SA_ZPL_MODE(zfsvfs), &mode,
	    sizeof (mode))) != 0)
		return (error);

	if (off > zp->z_size) {
		error =  zfs_extend(zp, off+len);
		if (error == 0 && log)
			goto log;
		goto out;
	}

	if (len == 0) {
		error = zfs_trunc(zp, off);
	} else {
		if ((error = zfs_free_range(zp, off, len)) == 0 &&
		    off + len > zp->z_size)
			error = zfs_extend(zp, off+len);
	}
	if (error || !log)
		goto out;
log:
	error = zfs_freesp_log(zp, off, len);
out:

	return (error);
}

/*
 * Free a range inside a file without ever changing its size, for
 * F_PUNCHHOLE. Unlike zfs_freesp(), a range at or past EOF is not an
 * extend and len 0 is not a truncate: the range is clipped to the
 * current size, under the range lock in zfs_free_range(), so a
 * concurrent truncate cannot make this grow the file.
 *
 *	IN:	zp	- znode of file to free data in.
 *		off	- start of range
 *		len	- length of range, > 0
 *
 *	RETURN:	0 on success, error code on failure
 */
int
zfs_freesp_keepsize(znode_t *zp, uint64_t off, uint64_t len)
{
	uint64_t size;
	int error;

	ASSERT3U(len, >, 0);

	error = zfs_free_range(zp, off, len);
	if (error != 0)
		return (error);

	/*
	 * Log the range that was actually freed, so that replay (which
	 * goes through zfs_freesp()) does not extend the file either.
	 */
	size = zp->z_size;
	if (off >= size)
		return (0);
	if (len > size - off)
		len = size - off;

	return (zfs_freesp_log(zp, off, len));
}

void
zfs_create_fs(objset_t *os, cred_t *cr, nvlist_t *zplprops, dmu_tx_t *tx)
{
	zfsvfs_t	*zfsvfs;
	uint64_t	moid, obj, sa_obj, version;
	uint64_t	sense = ZFS_CASE_SENSITIVE;
	uint64_t	norm = 0;
	nvpair_t	*elem;
	int			size;
	int			error;
	int			i;
	znode_t		*rootzp = NULL;
	vattr_t		vattr;
	znode_t		*zp;
	zfs_acl_ids_t	acl_ids;

	/*
	 * First attempt to create master node.
	 */
	/*
	 * In an empty objset, there are no blocks to read and thus
	 * there can be no i/o errors (which we assert below).
	 */
	moid = MASTER_NODE_OBJ;
	error = zap_create_claim(os, moid, DMU_OT_MASTER_NODE,
	    DMU_OT_NONE, 0, tx);
	ASSERT(error == 0);

	/*
	 * Set starting attributes.
	 */
	version = zfs_zpl_version_map(spa_version(dmu_objset_spa(os)));
	elem = NULL;
	while ((elem = nvlist_next_nvpair(zplprops, elem)) != NULL) {
		/* For the moment we expect all zpl props to be uint64_ts */
		uint64_t val;
		const char *name;

		ASSERT(nvpair_type(elem) == DATA_TYPE_UINT64);
		VERIFY(nvpair_value_uint64(elem, &val) == 0);
		name = nvpair_name(elem);
		if (strcmp(name, zfs_prop_to_name(ZFS_PROP_VERSION)) == 0) {
			if (val < version)
				version = val;
		} else {
			error = zap_update(os, moid, name, 8, 1, &val, tx);
		}
		ASSERT(error == 0);
		if (strcmp(name, zfs_prop_to_name(ZFS_PROP_NORMALIZE)) == 0)
			norm = val;
		else if (strcmp(name, zfs_prop_to_name(ZFS_PROP_CASE)) == 0)
			sense = val;
	}
	ASSERT(version != 0);
	error = zap_update(os, moid, ZPL_VERSION_STR, 8, 1, &version, tx);

	/*
	 * Create zap object used for SA attribute registration
	 */

	if (version >= ZPL_VERSION_SA) {
		sa_obj = zap_create(os, DMU_OT_SA_MASTER_NODE,
		    DMU_OT_NONE, 0, tx);
		error = zap_add(os, moid, ZFS_SA_ATTRS, 8, 1, &sa_obj, tx);
		ASSERT(error == 0);
	} else {
		sa_obj = 0;
	}
	/*
	 * Create a delete queue.
	 */
	obj = zap_create(os, DMU_OT_UNLINKED_SET, DMU_OT_NONE, 0, tx);

	error = zap_add(os, moid, ZFS_UNLINKED_SET, 8, 1, &obj, tx);
	ASSERT(error == 0);

	/*
	 * Create root znode.  Create minimal znode/vnode/zfsvfs
	 * to allow zfs_mknode to work.
	 */
	VATTR_NULL(&vattr);
	vattr.va_mask = ATTR_MODE|ATTR_UID|ATTR_GID|ATTR_TYPE;
	vattr.va_type = VDIR;
	vattr.va_mode = S_IFDIR|0755;
	vattr.va_uid = crgetuid(cr);
	vattr.va_gid = crgetgid(cr);

	rootzp = kmem_cache_alloc(znode_cache, KM_SLEEP);
	ASSERT(!POINTER_IS_VALID(rootzp->z_zfsvfs));
	rootzp->z_unlinked = 0;
	rootzp->z_atime_dirty = 0;
	rootzp->z_is_sa = USE_SA(version, os);
	rootzp->z_projid = ZFS_DEFAULT_PROJID;
	rootzp->z_has_seq = B_FALSE;

	rootzp->z_vnode = NULL;
#ifndef __APPLE__
	vnode.v_type = VDIR;
	vnode.v_data = rootzp;
	rootzp->z_vnode = &vnode;
#endif

	zfsvfs = kmem_alloc(sizeof (zfsvfs_t), KM_SLEEP);
#ifdef __APPLE__
	memset(zfsvfs, 0, sizeof (zfsvfs_t));
#endif
	zfsvfs->z_os = os;
	zfsvfs->z_parent = zfsvfs;
	zfsvfs->z_version = version;
	zfsvfs->z_use_fuids = USE_FUIDS(version, os);
	zfsvfs->z_use_sa = USE_SA(version, os);
	zfsvfs->z_norm = norm;

	error = sa_setup(os, sa_obj, zfs_attr_table, ZPL_END,
	    &zfsvfs->z_attr_table);

	ASSERT(error == 0);

	/*
	 * Fold case on file systems that are always or sometimes case
	 * insensitive.
	 */
	if (sense == ZFS_CASE_INSENSITIVE || sense == ZFS_CASE_MIXED)
		zfsvfs->z_norm |= U8_TEXTPREP_TOUPPER;

	mutex_init(&zfsvfs->z_znodes_lock, NULL, MUTEX_DEFAULT, NULL);
	list_create(&zfsvfs->z_all_znodes, sizeof (znode_t),
	    offsetof(znode_t, z_link_node));

	size = MIN(1 << (highbit64(zfs_object_mutex_size)-1), ZFS_OBJ_MTX_MAX);
	zfsvfs->z_hold_size = size;
	zfsvfs->z_hold_trees = kmem_zalloc(sizeof (avl_tree_t) * size,
	    KM_SLEEP);
	zfsvfs->z_hold_locks = kmem_zalloc(sizeof (kmutex_t) * size, KM_SLEEP);
	for (i = 0; i != size; i++) {
		avl_create(&zfsvfs->z_hold_trees[i], zfs_znode_hold_compare,
		    sizeof (znode_hold_t), offsetof(znode_hold_t, zh_node));
		mutex_init(&zfsvfs->z_hold_locks[i], NULL, MUTEX_DEFAULT, NULL);
	}

	rootzp->z_zfsvfs = zfsvfs;
	VERIFY(0 == zfs_acl_ids_create(rootzp, IS_ROOT_NODE, &vattr,
	    cr, NULL, &acl_ids));
	zfs_mknode(rootzp, &vattr, tx, cr, IS_ROOT_NODE, &zp, &acl_ids);
	ASSERT3P(zp, ==, rootzp);
	error = zap_add(os, moid, ZFS_ROOT_OBJ, 8, 1, &rootzp->z_id, tx);
	ASSERT(error == 0);
	zfs_acl_ids_free(&acl_ids);
	POINTER_INVALIDATE(&rootzp->z_zfsvfs);

	sa_handle_destroy(rootzp->z_sa_hdl);
	rootzp->z_sa_hdl = NULL;
	rootzp->z_vnode = NULL;
	kmem_cache_free(znode_cache, rootzp);

	for (i = 0; i != size; i++) {
		avl_destroy(&zfsvfs->z_hold_trees[i]);
		mutex_destroy(&zfsvfs->z_hold_locks[i]);
	}

	/*
	 * Create shares directory
	 */

	error = zfs_create_share_dir(zfsvfs, tx);

	ASSERT(error == 0);

	list_destroy(&zfsvfs->z_all_znodes);
	mutex_destroy(&zfsvfs->z_znodes_lock);

	kmem_free(zfsvfs->z_hold_trees, sizeof (avl_tree_t) * size);
	kmem_free(zfsvfs->z_hold_locks, sizeof (kmutex_t) * size);

	kmem_free(zfsvfs, sizeof (zfsvfs_t));
}

void
zfs_znode_update_vfs(znode_t *zp)
{
	vnode_pager_setsize(ZTOV(zp), zp->z_size);
}


ZFS_MODULE_PARAM(zfs, zfs_, unlink_suspend_progress, UINT, ZMOD_RW,
	    "Set to prevent async unlinks ");
