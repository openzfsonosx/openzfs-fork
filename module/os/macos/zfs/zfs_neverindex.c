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
 * Copyright (c) 2026 by Sean Doran. All rights reserved.
 */

/*
 * The synthetic .metadata_never_index of com.apple.disable.spotlight=on
 * and =neverindex.
 *
 * While a mount's effective mode (zfs_spotlight_bits()) has
 * ZFS_SPOTLIGHT_NEVERINDEX, the root directory of the dataset shows an
 * empty regular file of that name: mode 0444, owned by root, flagged
 * SF_IMMUTABLE, times the mount time. It is not stored on disk, so it is
 * there on read-only datasets and mounted snapshots too, and it shadows a
 * real file of that name in the root, which is left as it is.
 *
 * It is a fake znode as the .zfs nodes are (zfs_ctldir.c): z_is_ctldir
 * set, no SA handle, a fixed id (ZFS_NEVERINDEX_ID), on z_all_znodes, so
 * code that skips fake nodes skips it too. Its vnode has its own vnode
 * operations (zfs_neverindexops), so no regular vnop sees it as its own
 * vnode; the vnops that take it as a second vnode (remove, rename, link,
 * clonefile, exchange) refuse it with zfs_neverindex_is().
 *
 * The vnode is made with the root as parent and the name, so that it has
 * a path (build_path(), fsgetpath), and with VNFS_CANTCACHE, so that it
 * is never in the name cache and every lookup of the name comes to
 * zfs_vnop_lookup(). No reference is held on it: it is reclaimed when
 * unused, by vflush() at unmount at the latest, and made again on demand.
 * The mount remembers the last one made (z_neverindex_vp and its vid).
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/time.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/stat.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/ubc.h>
#include <sys/xattr.h>
#include <sys/zfs_znode.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_vnops.h>
#include <sys/zfs_neverindex.h>

extern kmem_cache_t *znode_cache;
extern uint64_t vnop_num_vnodes;

/*
 * Whether vp, a vnode of a ZFS mount or NULL, is a synthetic
 * .metadata_never_index vnode.
 */
boolean_t
zfs_neverindex_is(struct vnode *vp)
{
	znode_t *zp;

	if (vp == NULLVP)
		return (B_FALSE);
	zp = VTOZ(vp);
	return (zp != NULL && zp->z_is_ctldir &&
	    zp->z_id == ZFS_NEVERINDEX_ID);
}

/*
 * Make a new node with an iocount. dvp is the root vnode, with an
 * iocount; the new vnode takes a usecount on it as its parent.
 */
static struct vnode *
zfs_neverindex_alloc(zfsvfs_t *zfsvfs, struct vnode *dvp)
{
	char name[] = ZFS_NEVERINDEX_NAME;
	struct vnode_fsparam vfsp;
	struct componentname cn;
	struct vnode *vp = NULL;
	znode_t *zp;

	zp = kmem_cache_alloc(znode_cache, KM_SLEEP);
	ASSERT3P(zp->z_dirlocks, ==, NULL);
	ASSERT3P(zp->z_acl_cached, ==, NULL);
	ASSERT3P(zp->z_xattr_cached, ==, NULL);
	zp->z_zfsvfs = zfsvfs;
	zp->z_id = ZFS_NEVERINDEX_ID;
	zp->z_unlinked = B_FALSE;
	zp->z_atime_dirty = B_FALSE;
	zp->z_zn_prefetch = B_FALSE;
	zp->z_is_sa = B_FALSE;
	zp->z_is_mapped = B_FALSE;
	zp->z_is_ctldir = B_TRUE;
	zp->z_suspended = B_FALSE;
	zp->z_xattr_dir_absent = B_TRUE;
	zp->z_has_seq = B_FALSE;
	zp->z_sa_hdl = NULL;
	zp->z_blksz = 0;
	zp->z_seq = 0;
	zp->z_mapcnt = 0;
	zp->z_size = 0;
	zp->z_links = 1;
	zp->z_pflags = ZFS_IMMUTABLE;
	zp->z_sync_cnt = 0;
	zp->z_gen = 1;
	zp->z_mode = S_IFREG | S_IRUSR | S_IRGRP | S_IROTH;
	zp->z_uid = 0;
	zp->z_gid = 0;
	zp->z_finder_parentid = 0;
	zp->z_link_parent = 0;
	zp->z_link_name = NULL;
	memset(zp->z_link_dirs, 0, sizeof (zp->z_link_dirs));
	zp->z_finder_hardlink = B_FALSE;
	zp->z_document_id = 0;
	zp->z_snap_mount_time = 0;
	zp->z_atime[0] = zfsvfs->z_mount_time;
	zp->z_atime[1] = 0;
	(void) strlcpy(zp->z_name_cache, name, sizeof (zp->z_name_cache));

	memset(&cn, 0, sizeof (cn));
	cn.cn_nameiop = LOOKUP;
	cn.cn_flags = ISLASTCN;
	cn.cn_nameptr = name;
	cn.cn_namelen = sizeof (name) - 1;
	cn.cn_pnbuf = name;
	cn.cn_pnlen = sizeof (name);

	memset(&vfsp, 0, sizeof (vfsp));
	vfsp.vnfs_str = "zfs";
	vfsp.vnfs_mp = zfsvfs->z_vfs;
	vfsp.vnfs_vtype = VREG;
	vfsp.vnfs_dvp = dvp;
	vfsp.vnfs_fsnode = zp;
	vfsp.vnfs_cnp = &cn;
	vfsp.vnfs_vops = zfs_neverindexops;
	vfsp.vnfs_filesize = 0;
	/* A parent and a name, but never an entry in the name cache */
	vfsp.vnfs_flags = VNFS_ADDFSREF | VNFS_CANTCACHE;

	while (vnode_create(VNCREATE_FLAVOR, VCREATESIZE, &vfsp, &vp) != 0) {
		kpreempt(KPREEMPT_SYNC);
	}
	atomic_inc_64(&vnop_num_vnodes);

	vnode_settag(vp, VT_ZFS);

	zp->z_vid = vnode_vid(vp);
	zp->z_vnode = vp;

	/* Not a .zfs node: z_ctldir_startid is left alone */
	mutex_enter(&zfsvfs->z_znodes_lock);
	list_insert_tail(&zfsvfs->z_all_znodes, zp);
	membar_producer();
	mutex_exit(&zfsvfs->z_znodes_lock);

	return (vp);
}

/*
 * The synthetic vnode with an iocount, made if needed. dvp is the root
 * vnode, with an iocount. The caller has checked that the mode shows it.
 *
 * vnode_create() can reclaim the previous synthetic vnode in this thread,
 * and its reclaim takes z_neverindex_lock, so the vnode is made without
 * holding the lock and published afterwards. If another thread published
 * one meanwhile, ours is recycled and theirs used.
 */
int
zfs_neverindex_get(zfsvfs_t *zfsvfs, struct vnode *dvp, struct vnode **vpp)
{
	struct vnode *seen, *vp;
	uint32_t vid;
	int error;

	*vpp = NULL;
	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	for (;;) {
		mutex_enter(&zfsvfs->z_neverindex_lock);
		seen = zfsvfs->z_neverindex_vp;
		vid = zfsvfs->z_neverindex_vid;
		mutex_exit(&zfsvfs->z_neverindex_lock);

		/*
		 * The pointer is not held between the unlock and here; if
		 * the vnode was reclaimed meanwhile, the vid no longer
		 * matches and it is made again. zfs_zget() relies on
		 * vnode_getwithvid() in the same way (z_vid).
		 */
		if (seen != NULL && vnode_getwithvid(seen, vid) == 0) {
			*vpp = seen;
			break;
		}

		vp = zfs_neverindex_alloc(zfsvfs, dvp);

		mutex_enter(&zfsvfs->z_neverindex_lock);
		if (zfsvfs->z_neverindex_vp == seen &&
		    zfsvfs->z_neverindex_vid == vid) {
			zfsvfs->z_neverindex_vp = vp;
			zfsvfs->z_neverindex_vid = vnode_vid(vp);
			mutex_exit(&zfsvfs->z_neverindex_lock);
			*vpp = vp;
			break;
		}
		mutex_exit(&zfsvfs->z_neverindex_lock);

		/* Lost the race: reclaimed when our iocount is dropped */
		(void) vnode_recycle(vp);
		vnode_put(vp);
	}

	zfs_exit(zfsvfs, FTAG);
	return (0);
}

/*
 * zfs_vfs_vget() of ZFS_NEVERINDEX_ID, inside its zfs_enter(): the node
 * while the mode shows it, else ENOENT.
 */
int
zfs_neverindex_vget(zfsvfs_t *zfsvfs, struct vnode **vpp)
{
	znode_t *rootzp;
	int error;

	*vpp = NULL;
	if ((zfs_spotlight_bits(zfsvfs) & ZFS_SPOTLIGHT_NEVERINDEX) == 0)
		return (SET_ERROR(ENOENT));
	if ((error = zfs_zget(zfsvfs, zfsvfs->z_root, &rootzp)) != 0)
		return (error);
	error = zfs_neverindex_get(zfsvfs, ZTOV(rootzp), vpp);
	zrele(rootzp);
	return (error);
}

/*
 * The mode no longer shows the node: recycle the remembered vnode, so it
 * goes as soon as it is unused. Lookups stop returning it at once, as
 * they check the mode first; one that is open keeps working until closed.
 * Must not run in syncing context (vnode_getwithvid() can wait).
 */
void
zfs_neverindex_recycle(zfsvfs_t *zfsvfs)
{
	struct vnode *vp;
	uint32_t vid;

	mutex_enter(&zfsvfs->z_neverindex_lock);
	vp = zfsvfs->z_neverindex_vp;
	vid = zfsvfs->z_neverindex_vid;
	mutex_exit(&zfsvfs->z_neverindex_lock);

	if (vp != NULL && vnode_getwithvid(vp, vid) == 0) {
		(void) vnode_recycle(vp);
		vnode_put(vp);
	}
}

/* Vnode operations */

static boolean_t
zfs_neverindex_rdonly(struct vnode *vp)
{
	return (vfs_isrdonly(vnode_mount(vp)) != 0);
}

/* Refused writes: EROFS on a read-only mount, as xnu says first, else EPERM */
static int
zfs_neverindex_wrerr(struct vnode *vp)
{
	return (zfs_neverindex_rdonly(vp) ? SET_ERROR(EROFS) :
	    SET_ERROR(EPERM));
}

int
zfs_neverindex_vnop_open(struct vnop_open_args *ap)
{
	if (ap->a_mode & (FWRITE | O_TRUNC | O_APPEND))
		return (zfs_neverindex_wrerr(ap->a_vp));
	return (0);
}

int
zfs_neverindex_vnop_close(struct vnop_close_args *ap)
{
	(void) ap;
	return (0);
}

/* Only called on mounts with MNT_AUTHOPAQUE; kept for completeness */
int
zfs_neverindex_vnop_access(struct vnop_access_args *ap)
{
	if (ap->a_action & (KAUTH_VNODE_WRITE_DATA | KAUTH_VNODE_APPEND_DATA |
	    KAUTH_VNODE_DELETE | KAUTH_VNODE_WRITE_ATTRIBUTES |
	    KAUTH_VNODE_WRITE_EXTATTRIBUTES | KAUTH_VNODE_WRITE_SECURITY))
		return (zfs_neverindex_wrerr(ap->a_vp));
	return (0);
}

int
zfs_neverindex_vnop_getattr(struct vnop_getattr_args *ap)
{
	vattr_t *vap = ap->a_vap;
	struct vnode *vp = ap->a_vp;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	uint64_t timez[2];
	int error;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	VATTR_RETURN(vap, va_type, VREG);
	VATTR_RETURN(vap, va_mode, S_IFREG | S_IRUSR | S_IRGRP | S_IROTH);
	VATTR_RETURN(vap, va_nlink, 1);
	VATTR_RETURN(vap, va_uid, 0);
	VATTR_RETURN(vap, va_gid, 0);
	VATTR_RETURN(vap, va_flags, SF_IMMUTABLE);
	VATTR_RETURN(vap, va_data_size, 0);
	VATTR_RETURN(vap, va_data_alloc, 0);
	VATTR_RETURN(vap, va_total_size, 0);
	VATTR_RETURN(vap, va_total_alloc, 0);
	VATTR_RETURN(vap, va_iosize, zfsvfs->z_max_blksz);
	VATTR_RETURN(vap, va_rdev, 0);
	VATTR_RETURN(vap, va_fileid, ZFS_NEVERINDEX_ID);
	VATTR_RETURN(vap, va_linkid, ZFS_NEVERINDEX_ID);
	/* A child of the root, which macOS knows as 2 */
	VATTR_RETURN(vap, va_parentid, INO_ROOT);
	VATTR_RETURN(vap, va_fsid, zfsvfs->z_rdev);
	VATTR_RETURN(vap, va_filerev, 0);
	VATTR_RETURN(vap, va_gen, 1);

	if (VATTR_IS_ACTIVE(vap, va_acl)) {
		VATTR_RETURN(vap, va_uuuid, kauth_null_guid);
		VATTR_RETURN(vap, va_guuid, kauth_null_guid);
		VATTR_RETURN(vap, va_acl, NULL);
	}

	timez[0] = zfsvfs->z_mount_time;
	timez[1] = 0;
	if (VATTR_IS_ACTIVE(vap, va_create_time)) {
		ZFS_TIME_DECODE(&vap->va_create_time, timez);
		VATTR_SET_SUPPORTED(vap, va_create_time);
	}
	if (VATTR_IS_ACTIVE(vap, va_access_time)) {
		ZFS_TIME_DECODE(&vap->va_access_time, timez);
		VATTR_SET_SUPPORTED(vap, va_access_time);
	}
	if (VATTR_IS_ACTIVE(vap, va_modify_time)) {
		ZFS_TIME_DECODE(&vap->va_modify_time, timez);
		VATTR_SET_SUPPORTED(vap, va_modify_time);
	}
	if (VATTR_IS_ACTIVE(vap, va_change_time)) {
		ZFS_TIME_DECODE(&vap->va_change_time, timez);
		VATTR_SET_SUPPORTED(vap, va_change_time);
	}
	if (VATTR_IS_ACTIVE(vap, va_backup_time)) {
		ZFS_TIME_DECODE(&vap->va_backup_time, timez);
		VATTR_SET_SUPPORTED(vap, va_backup_time);
	}
	if (VATTR_IS_ACTIVE(vap, va_addedtime)) {
		ZFS_TIME_DECODE(&vap->va_addedtime, timez);
		VATTR_SET_SUPPORTED(vap, va_addedtime);
	}

	if (VATTR_IS_ACTIVE(vap, va_name)) {
		(void) strlcpy(vap->va_name, ZFS_NEVERINDEX_NAME, MAXPATHLEN);
		VATTR_SET_SUPPORTED(vap, va_name);
	}

#ifdef VNODE_ATTR_va_fsid64
	if (VATTR_IS_ACTIVE(vap, va_fsid64)) {
		vap->va_fsid64.val[0] =
		    vfs_statfs(zfsvfs->z_vfs)->f_fsid.val[0];
		vap->va_fsid64.val[1] = vfs_typenum(zfsvfs->z_vfs);
		VATTR_SET_SUPPORTED(vap, va_fsid64);
	}
#endif

	zfs_exit(zfsvfs, FTAG);
	return (0);
}

/*
 * xnu refuses most changes itself from SF_IMMUTABLE, but root's chflags
 * reaches here at securelevel 0.
 */
int
zfs_neverindex_vnop_setattr(struct vnop_setattr_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}

/* Always at end of file */
int
zfs_neverindex_vnop_read(struct vnop_read_args *ap)
{
	(void) ap;
	return (0);
}

int
zfs_neverindex_vnop_write(struct vnop_write_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}

int
zfs_neverindex_vnop_ioctl(struct vnop_ioctl_args *ap)
{
	(void) ap;
	return (SET_ERROR(ENOTTY));
}

/* A regular file is always ready, as zfs_vnop_select() says */
int
zfs_neverindex_vnop_select(struct vnop_select_args *ap)
{
	(void) ap;
	return (1);
}

int
zfs_neverindex_vnop_fsync(struct vnop_fsync_args *ap)
{
	(void) ap;
	return (0);
}

int
zfs_neverindex_vnop_inactive(struct vnop_inactive_args *ap)
{
	(void) ap;
	return (0);
}

/*
 * As zfsctl_vnop_reclaim(), and forget the vnode if the mount still
 * remembers it. Unlike zfsctl_vnop_reclaim(), vnop_num_vnodes is
 * decremented here, to match the increment in zfs_neverindex_alloc():
 * this node can be made and reclaimed many times in a mount's life.
 */
int
zfs_neverindex_vnop_reclaim(struct vnop_reclaim_args *ap)
{
	struct vnode *vp = ap->a_vp;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;

	mutex_enter(&zfsvfs->z_neverindex_lock);
	if (zfsvfs->z_neverindex_vp == vp) {
		zfsvfs->z_neverindex_vp = NULL;
		zfsvfs->z_neverindex_vid = 0;
	}
	mutex_exit(&zfsvfs->z_neverindex_lock);

	vnode_removefsref(vp); /* ADDREF from vnode_create */
	vnode_clearfsnode(vp); /* vp->v_data = NULL */

	mutex_enter(&zfsvfs->z_znodes_lock);
	if (list_link_active(&zp->z_link_node))
		list_remove(&zfsvfs->z_all_znodes, zp);
	mutex_exit(&zfsvfs->z_znodes_lock);

	zp->z_vnode = NULL;
	/* See zfsctl_vnop_reclaim() */
	zp->z_zfsvfs = NULL;
	POINTER_INVALIDATE(&zp->z_zfsvfs);
	kmem_cache_free(znode_cache, zp);
	atomic_dec_64(&vnop_num_vnodes);

	return (0);
}

/*
 * The file is empty, so a page-in is past its end; as zfs_vnop_pagein()
 * does there, give the pages back and fail.
 */
int
zfs_neverindex_vnop_pagein(struct vnop_pagein_args *ap)
{
	if (ap->a_pl != NULL && !(ap->a_flags & UPL_NOCOMMIT))
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset, ap->a_size,
		    UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY);
	return (SET_ERROR(EFAULT));
}

/*
 * Nothing can dirty a page of an empty file that cannot be written. With
 * the V2 pageout interface a_pl is normally NULL; a UPL, if given, is
 * given back.
 */
int
zfs_neverindex_vnop_pageout(struct vnop_pageout_args *ap)
{
	if (ap->a_pl != NULL && !(ap->a_flags & UPL_NOCOMMIT))
		ubc_upl_abort_range(ap->a_pl, ap->a_pl_offset, ap->a_size,
		    UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY);
	return (zfs_neverindex_wrerr(ap->a_vp));
}

int
zfs_neverindex_vnop_mmap(struct vnop_mmap_args *ap)
{
	(void) ap;
	return (0);
}

int
zfs_neverindex_vnop_mnomap(struct vnop_mnomap_args *ap)
{
	(void) ap;
	return (0);
}

int
zfs_neverindex_vnop_allocate(struct vnop_allocate_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}

/* Dispatched on the first file, which this is */
int
zfs_neverindex_vnop_exchange(struct vnop_exchange_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_fvp));
}

/*
 * Extended attributes must be answered here: ENOTSUP would make xnu fall
 * back to AppleDouble ._ files beside it.
 */
int
zfs_neverindex_vnop_getxattr(struct vnop_getxattr_args *ap)
{
	(void) ap;
	return (SET_ERROR(ENOATTR));
}

int
zfs_neverindex_vnop_setxattr(struct vnop_setxattr_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}

int
zfs_neverindex_vnop_removexattr(struct vnop_removexattr_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}

int
zfs_neverindex_vnop_listxattr(struct vnop_listxattr_args *ap)
{
	if (ap->a_size != NULL)
		*ap->a_size = 0;
	return (0);
}

#ifdef HAVE_NAMED_STREAMS
int
zfs_neverindex_vnop_getnamedstream(struct vnop_getnamedstream_args *ap)
{
	*ap->a_svpp = NULLVP;
	return (SET_ERROR(ENOATTR));
}

int
zfs_neverindex_vnop_makenamedstream(struct vnop_makenamedstream_args *ap)
{
	*ap->a_svpp = NULLVP;
	return (zfs_neverindex_wrerr(ap->a_vp));
}

int
zfs_neverindex_vnop_removenamedstream(
    struct vnop_removenamedstream_args *ap)
{
	return (zfs_neverindex_wrerr(ap->a_vp));
}
#endif
