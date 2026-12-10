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

#ifndef	_SYS_ZFS_NEVERINDEX_H
#define	_SYS_ZFS_NEVERINDEX_H

#include <sys/vnode.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_znode.h>

#ifdef	__cplusplus
extern "C" {
#endif

/*
 * The synthetic, empty, immutable .metadata_never_index that the root
 * directory of a dataset shows under com.apple.disable.spotlight=on or
 * =neverindex (ZFS_SPOTLIGHT_NEVERINDEX). It is not stored on disk.
 */
#define	ZFS_NEVERINDEX_NAME	".metadata_never_index"

/*
 * Its object id: at or above DN_MAX_OBJECT (2^48), so it is no DMU
 * object (dnode_hold() refuses it, and with it zfs_zget()), and above the
 * .zfs ids (ZFSCTL_INO_*, below 2^48). INO_ZFSTOXNU() and INO_XNUTOZFS()
 * pass it through unchanged.
 */
#define	ZFS_NEVERINDEX_ID	0x0001000000000001ULL

/* Its vnode operations; the template is in zfs_vnops_osx.c */
extern struct vnodeopv_desc zfs_neverindex_opv_desc;
extern int (**zfs_neverindexops)(void *);

extern boolean_t zfs_neverindex_is(struct vnode *vp);
extern int zfs_neverindex_get(zfsvfs_t *zfsvfs, struct vnode *dvp,
    struct vnode **vpp);
extern int zfs_neverindex_vget(zfsvfs_t *zfsvfs, struct vnode **vpp);
extern void zfs_neverindex_recycle(zfsvfs_t *zfsvfs);

extern int zfs_neverindex_vnop_open(struct vnop_open_args *);
extern int zfs_neverindex_vnop_close(struct vnop_close_args *);
extern int zfs_neverindex_vnop_access(struct vnop_access_args *);
extern int zfs_neverindex_vnop_getattr(struct vnop_getattr_args *);
extern int zfs_neverindex_vnop_setattr(struct vnop_setattr_args *);
extern int zfs_neverindex_vnop_read(struct vnop_read_args *);
extern int zfs_neverindex_vnop_write(struct vnop_write_args *);
extern int zfs_neverindex_vnop_ioctl(struct vnop_ioctl_args *);
extern int zfs_neverindex_vnop_select(struct vnop_select_args *);
extern int zfs_neverindex_vnop_fsync(struct vnop_fsync_args *);
extern int zfs_neverindex_vnop_inactive(struct vnop_inactive_args *);
extern int zfs_neverindex_vnop_reclaim(struct vnop_reclaim_args *);
extern int zfs_neverindex_vnop_pagein(struct vnop_pagein_args *);
extern int zfs_neverindex_vnop_pageout(struct vnop_pageout_args *);
extern int zfs_neverindex_vnop_mmap(struct vnop_mmap_args *);
extern int zfs_neverindex_vnop_mnomap(struct vnop_mnomap_args *);
extern int zfs_neverindex_vnop_allocate(struct vnop_allocate_args *);
extern int zfs_neverindex_vnop_exchange(struct vnop_exchange_args *);
extern int zfs_neverindex_vnop_getxattr(struct vnop_getxattr_args *);
extern int zfs_neverindex_vnop_setxattr(struct vnop_setxattr_args *);
extern int zfs_neverindex_vnop_removexattr(struct vnop_removexattr_args *);
extern int zfs_neverindex_vnop_listxattr(struct vnop_listxattr_args *);
#ifdef HAVE_NAMED_STREAMS
extern int zfs_neverindex_vnop_getnamedstream(
    struct vnop_getnamedstream_args *);
extern int zfs_neverindex_vnop_makenamedstream(
    struct vnop_makenamedstream_args *);
extern int zfs_neverindex_vnop_removenamedstream(
    struct vnop_removenamedstream_args *);
#endif

#ifdef	__cplusplus
}
#endif

#endif	/* _SYS_ZFS_NEVERINDEX_H */
