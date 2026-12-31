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
 * Copyright (c) 2013 Will Andrews <will@firepipe.net>
 * Copyright (c) 2013, 2020 Jorgen Lundman <lundman@lundman.net>
 */

/*
 * XXX GENERAL COMPATIBILITY ISSUES
 *
 * 'name' is a common argument, but in OS X (and FreeBSD), we need to pass
 * the componentname pointer, so other things can use them.  We should
 * change the 'name' argument to be an opaque name pointer, and define
 * OS-dependent macros that yield the desired results when needed.
 *
 * On OS X, VFS performs access checks before calling anything, so
 * zfs_zaccess_* calls are not used.  Not true on FreeBSD, though.  Perhaps
 * those calls should be conditionally #if 0'd?
 *
 * On OS X, VFS & I/O objects are often opaque, e.g. uio_t and struct vnode
 * require using functions to access elements of an object.  Should convert
 * the Solaris code to use macros on other platforms.
 *
 * OS X and FreeBSD appear to use similar zfs-vfs interfaces; see Apple's
 * comment in zfs_remove() about the fact that VFS holds the last ref while
 * in Solaris it's the ZFS code that does.  On FreeBSD, the code Apple
 * refers to here results in a panic if the branch is actually taken.
 *
 */

#include <sys/cred.h>
#include <sys/vnode.h>
#include <miscfs/fifofs/fifo.h>
#include <miscfs/specfs/specdev.h>
#include <vfs/vfs_support.h>
#include <sys/ioccom.h>
#include <sys/zfs_dir.h>
#include <sys/zfs_ioctl.h>
#include <sys/fs/zfs.h>
#include <sys/dmu.h>
#include <sys/dmu_objset.h>
#include <sys/spa.h>
#include <sys/txg.h>
#include <sys/dbuf.h>
#include <sys/zap.h>
#include <sys/sa.h>
#include <sys/zfs_vnops.h>
#include <sys/vfs.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_rlock.h>
#include <sys/zfs_ctldir.h>
#include <sys/zfs_neverindex.h>

#include <sys/xattr.h>
#include <sys/utfconv.h>
#include <sys/ubc.h>
#include <sys/callb.h>
#include <sys/unistd.h>

#include <TargetConditionals.h>
#include <AvailabilityMacros.h>
#include <libkern/version.h>

#ifdef _KERNEL
#include <sys/sysctl.h>
#include <sys/hfs_internal.h>
unsigned int zfs_disable_spotlight = 0;
unsigned int zfs_disable_trashes = 0;
#endif

#define	DECLARE_CRED(ap) \
	cred_t *cr = (cred_t *)vfs_context_ucred((ap)->a_context)
#define	DECLARE_CONTEXT(ap) \
	caller_context_t *ct = (caller_context_t *)(ap)->a_context
#define	DECLARE_CRED_AND_CONTEXT(ap)	\
	DECLARE_CRED(ap);		\
	DECLARE_CONTEXT(ap)

/* Empty FinderInfo struct */
static u_int32_t emptyfinfo[8] = {0};

/* vnop_lookup needs path buffer each time */
static kmem_cache_t *vnop_lookup_cache = NULL;

/*
 * zfs vfs operations.
 */
static struct vfsops zfs_vfsops_template = {
	zfs_vfs_mount,
	zfs_vfs_start,
	zfs_vfs_unmount,
	zfs_vfs_root,
	zfs_vfs_quotactl,
	zfs_vfs_getattr,
	zfs_vfs_sync,
	zfs_vfs_vget,
	zfs_vfs_fhtovp,
	zfs_vfs_vptofh,
	zfs_vfs_init,
	zfs_vfs_sysctl,
	zfs_vfs_setattr,
#if defined(MAC_OS_X_VERSION_10_12) &&	\
	(MAC_OS_X_VERSION_MIN_REQUIRED >= MAC_OS_X_VERSION_10_12)
	NULL, /* vfs_ioctl */
	NULL, /* vfs_vget_snapdir */
	NULL
#else
	{NULL}
#endif
};

#define	ZFS_VNOP_TBL_CNT	7

static struct vnodeopv_desc *zfs_vnodeop_opv_desc_list[ZFS_VNOP_TBL_CNT] =
{
	&zfs_dvnodeop_opv_desc,
	&zfs_fvnodeop_opv_desc,
	&zfs_symvnodeop_opv_desc,
	&zfs_xdvnodeop_opv_desc,
	&zfs_fifonodeop_opv_desc,
	&zfs_ctldir_opv_desc,
	&zfs_neverindex_opv_desc,
};

static vfstable_t zfs_vfsconf;

int
zfs_vnop_removexattr_int(zfsvfs_t *zfsvfs, znode_t *zp, const char *name,
    cred_t *cr);

int
zfs_vfs_init(__unused struct vfsconf *vfsp)
{
	return (0);
}

int
zfs_vfs_start(__unused struct mount *mp, __unused int flags,
    __unused vfs_context_t context)
{
	return (0);
}

int
zfs_vfs_quotactl(__unused struct mount *mp, __unused int cmds,
    __unused uid_t uid, __unused caddr_t datap, __unused vfs_context_t context)
{
	dprintf("%s ENOTSUP\n", __func__);
	return (ENOTSUP);
}

static kmutex_t		zfs_findernotify_lock;
static kcondvar_t	zfs_findernotify_thread_cv;
static boolean_t	zfs_findernotify_thread_exit;

#define	VNODE_EVENT_ATTRIB	0x00000008

static int
zfs_findernotify_callback(mount_t mp, __unused void *arg)
{
	vfs_context_t kernelctx = NULL;
	struct vnode *rootvp, *vp;
	znode_t *zp = NULL;

	/*
	 * Since potentially other filesystems could be using "our"
	 * fssubtype, and we don't always announce as "zfs" due to
	 * hfs-mimic requirements, we have to make extra care here to
	 * make sure this "mp" really is ZFS.
	 */
	zfsvfs_t *zfsvfs;

	/* As set in vfs_fsadd() below */
	char tname[MFSNAMELEN] = { 0 };
	vfs_name(mp, tname);
	if (strncmp(tname, "zfs", MFSNAMELEN) != 0)
		return (SET_ERROR(VFS_RETURNED));

	/*
	 * Obtain zfsvfs after the name check. Only check for NULL here; the
	 * redundant mp != zfsvfs->z_vfs comparison dereferenced zfsvfs before
	 * the teardown lock was held, creating a UAF window if unmount raced.
	 * zfs_enter() is the correct guard against concurrent unmount.
	 */
	zfsvfs = vfs_fsprivate(mp);
	if (!zfsvfs)
		return (SET_ERROR(VFS_RETURNED));

	/* Guard against unmount */
	if (zfs_enter(zfsvfs, FTAG) != 0)
		return (SET_ERROR(VFS_RETURNED));

	/* Check if space usage has changed enough to bother updating */
	uint64_t refdbytes, availbytes, usedobjs, availobjs;
	uint64_t delta;
	dmu_objset_space(zfsvfs->z_os,
	    &refdbytes, &availbytes, &usedobjs, &availobjs);
	if (availbytes >= zfsvfs->z_findernotify_space) {
		delta = availbytes - zfsvfs->z_findernotify_space;
	} else {
		delta = zfsvfs->z_findernotify_space - availbytes;
	}

#define	ZFS_FINDERNOTIFY_THRESHOLD (1ULL<<20)
#define	ZFS_FINDERNOTIFY_REFRESH 1ULL

	boolean_t refresh = B_FALSE;

	if (zfsvfs->z_findernotify_space == ZFS_FINDERNOTIFY_REFRESH)
		refresh = B_TRUE;

	/* Under the limit ? (and not a refresh) */
	if (!refresh && delta <= ZFS_FINDERNOTIFY_THRESHOLD) goto out;

	/* Over threashold, so we will notify finder, remember value */
	zfsvfs->z_findernotify_space = availbytes;

	/* If old value is zero (first run), don't bother */
	if (availbytes == delta)
		goto out;

	dprintf("ZFS: findernotify %p space delta %llu %s\n", mp, delta,
	    refresh ? "(forced refresh)" : "");

	// Grab the root zp
	if (zfs_zget(zfsvfs, zfsvfs->z_root, &zp) == 0) {

		rootvp = ZTOV(zp);

		struct componentname cn;
		char *tmpname;

		/* To refresh finder space values, use fsevents, otherwise . */
		if (refresh)
			tmpname = ".";
		else
			tmpname = ".fseventsd";

		kernelctx = vfs_context_create((vfs_context_t)0);

		memset(&cn, 0, sizeof (cn));
		cn.cn_nameiop = LOOKUP;
		cn.cn_flags = ISLASTCN;
		// cn.cn_context = kernelctx;
		cn.cn_pnbuf = tmpname;
		cn.cn_pnlen = sizeof (tmpname);
		cn.cn_nameptr = cn.cn_pnbuf;
		cn.cn_namelen = strlen(tmpname);

		// Attempt to lookup .Trashes
		if (!VOP_LOOKUP(rootvp, &vp, &cn, kernelctx)) {

			// Send the event to wake up Finder
			struct vnode_attr vattr;
			/* VATTR_INIT leaves pointers such as va_name unset */
			memset(&vattr, 0, sizeof (vattr));
			// Also calls VATTR_INIT
			spl_vfs_get_notify_attributes(&vattr);
			// Fill in vap
			vnode_getattr(vp, &vattr, kernelctx);
			// Send event
			spl_vnode_notify(vp, VNODE_EVENT_ATTRIB,
			    &vattr);
			// Cleanup vp
			vnode_put(vp);

		} // VNOP_LOOKUP

		// Cleanup rootvp
		vnode_put(rootvp);

		(void) vfs_context_rele(kernelctx);

	} // VFS_ROOT

out:
	zfs_exit(zfsvfs, FTAG);

	return (SET_ERROR(VFS_RETURNED));
}

static void
zfs_findernotify_thread(void *notused)
{
	callb_cpr_t		cpr;

	dprintf("ZFS: findernotify thread start\n");
	CALLB_CPR_INIT(&cpr, &zfs_findernotify_lock, callb_generic_cpr, FTAG);

	mutex_enter(&zfs_findernotify_lock);
	while (!zfs_findernotify_thread_exit) {

		/* Sleep 32 seconds */
		CALLB_CPR_SAFE_BEGIN(&cpr);
		(void) cv_timedwait(&zfs_findernotify_thread_cv,
		    &zfs_findernotify_lock, ddi_get_lbolt() + (hz<<5));
		CALLB_CPR_SAFE_END(&cpr, &zfs_findernotify_lock);

		if (!zfs_findernotify_thread_exit)
			vfs_iterate(LK_NOWAIT, zfs_findernotify_callback, NULL);

	}

	zfs_findernotify_thread_exit = FALSE;
	cv_broadcast(&zfs_findernotify_thread_cv);
	CALLB_CPR_EXIT(&cpr);		/* drops arc_reclaim_lock */
	dprintf("ZFS: findernotify thread exit\n");
	thread_exit();
}


/* Uses the thread as not to block in vfs_iterate() */
void
zfs_findernotify_refresh(struct mount *mp)
{
	zfsvfs_t *zfsvfs = vfs_fsprivate(mp);

	dprintf("%s\n", __func__);

	if (zfsvfs == NULL)
		return;

	/* Make sure it thinks delta needs updating */
	zfsvfs->z_findernotify_space = ZFS_FINDERNOTIFY_REFRESH;

	/* Wake up thread */
	cv_broadcast(&zfs_findernotify_thread_cv);

}

void
zfs_start_notify_thread(void)
{
	mutex_init(&zfs_findernotify_lock, NULL, MUTEX_DEFAULT, NULL);
	cv_init(&zfs_findernotify_thread_cv, NULL, CV_DEFAULT, NULL);
	zfs_findernotify_thread_exit = FALSE;
	(void) thread_create(NULL, 0, zfs_findernotify_thread, NULL, 0, &p0,
	    TS_RUN, minclsyspri);
}


void
zfs_stop_notify_thread(void)
{
	mutex_enter(&zfs_findernotify_lock);
	zfs_findernotify_thread_exit = TRUE;
	/*
	 * The reclaim thread will set arc_reclaim_thread_exit back to
	 * FALSE when it is finished exiting; we're waiting for that.
	 */
	while (zfs_findernotify_thread_exit) {
		cv_signal(&zfs_findernotify_thread_cv);
		cv_wait(&zfs_findernotify_thread_cv, &zfs_findernotify_lock);
	}
	mutex_exit(&zfs_findernotify_lock);
	mutex_destroy(&zfs_findernotify_lock);
	cv_destroy(&zfs_findernotify_thread_cv);
}

/*
 * ZFS vnode cap.
 *
 * kern.maxvnodes is one limit for every filesystem, and xnu only recycles
 * vnodes once the whole cache is full.  So ZFS's share grows to whatever
 * the other filesystems leave, and when something walks a large non-ZFS
 * tree (a backup of an APFS volume, say) xnu recycles the idle ZFS vnodes
 * en masse.  The znodes, dnodes, dbufs and SA handles freed then leave
 * their survivors scattered over slabs and 128K VA chunks; with ~2.4M ZFS
 * vnodes that left 6-8 GB of VA stuck after each nightly backup on a Mac
 * Studio, roughly in proportion to the vnode count before the collapse.
 *
 * zfs_vnode_target bounds ZFS's own share without shrinking the cache for
 * other filesystems: while vnop_num_vnodes is above it, a thread recycles
 * up to zfs_vnode_reclaim_batch idle ZFS vnodes per second, so the ZFS
 * population (and with it the size of any later collapse) stays near the
 * target.  0 disables it.
 *
 * Candidates come from the old end of each mount's z_all_znodes list
 * (znodes are added at the tail); every znode looked at is moved to the
 * tail, so successive passes work through the list like a clock (FIFO
 * replacement: the znode list carries no record of recent use, and name
 * cache hits never reach ZFS).  Vnodes that are open (usecount),
 * directories, the root, .zfs nodes, unlinked or suspended znodes and
 * vnodes with dirty pages are skipped.
 *
 * No vnode calls are made under z_znodes_lock, because reclaim takes it:
 * (vnode, vid) pairs are collected under the lock and each vnode is
 * re-acquired with vnode_getwithvid() after it is dropped, which fails if
 * the vnode was reclaimed or reused in between.  Like zfs_zget(), this
 * relies on xnu vnode memory staying a vnode while vnode_getwithvid()
 * checks the vid.
 */
extern uint64_t vnop_num_vnodes;	/* maintained in getvnode/reclaim */

uint64_t zfs_vnode_target = 0;
uint64_t zfs_vnode_reclaim_batch = 2048;
uint64_t zfs_vnode_cap_recycled = 0;
uint64_t zfs_vnode_cap_passes = 0;

/* where candidates drop out, cumulative; for tuning and debugging */
uint64_t zfs_vnode_cap_mounts = 0;	/* ZFS mounts seen, last pass */
uint64_t zfs_vnode_cap_examined = 0;	/* znodes looked at */
uint64_t zfs_vnode_cap_skip_znode = 0;	/* ctldir/unlinked/root/... */
uint64_t zfs_vnode_cap_candidates = 0;	/* (vnode, vid) collected */
uint64_t zfs_vnode_cap_skip_vid = 0;	/* vnode_getwithvid() failed */
uint64_t zfs_vnode_cap_skip_inuse = 0;	/* vnode_isinuse() */
uint64_t zfs_vnode_cap_skip_dir = 0;	/* directory or root */
uint64_t zfs_vnode_cap_skip_dirty = 0;	/* vnode_hasdirtyblks() */

static kmutex_t		zfs_vnode_cap_lock;
static kcondvar_t	zfs_vnode_cap_cv;
static boolean_t	zfs_vnode_cap_thread_exit;

typedef struct zfs_vnode_cap_cand {
	struct vnode	*zvc_vp;
	uint32_t	zvc_vid;
} zfs_vnode_cap_cand_t;

typedef struct zfs_vnode_cap_pass {
	boolean_t		zvp_count_only;	/* first pass: count mounts */
	int			zvp_nmounts;
	int			zvp_visited;	/* mounts seen this round */
	int			zvp_round;
	/* budget: vnodes to recycle, all mounts */
	uint64_t		zvp_budget;
	uint64_t		zvp_recycled;
	zfs_vnode_cap_cand_t	*zvp_cand;	/* zvp_budget entries */
} zfs_vnode_cap_pass_t;

static zfsvfs_t *
zfs_vnode_cap_zfsvfs(mount_t mp)
{
	char tname[MFSNAMELEN] = { 0 };

	/* As in zfs_findernotify_callback(): make sure this is ZFS */
	vfs_name(mp, tname);
	if (strncmp(tname, "zfs", MFSNAMELEN) != 0)
		return (NULL);
	return (vfs_fsprivate(mp));
}

static int
zfs_vnode_cap_callback(mount_t mp, void *arg)
{
	zfs_vnode_cap_pass_t *p = arg;
	zfsvfs_t *zfsvfs = zfs_vnode_cap_zfsvfs(mp);
	znode_t *zp, *next, *stop = NULL;
	uint64_t n = 0, examined = 0, skipped = 0, i, quota;
	uint64_t s_vid = 0, s_inuse = 0, s_dir = 0, s_dirty = 0;

	if (zfsvfs == NULL)
		return (VFS_RETURNED);

	if (p->zvp_count_only) {
		p->zvp_nmounts++;
		return (VFS_RETURNED);
	}

	/*
	 * First round: this mount's share of what is left, so budget an
	 * earlier mount could not use (few znodes, or all busy) passes on
	 * to later ones.  Later rounds: all of what is left, which goes to
	 * whichever mounts still have recyclable vnodes.
	 */
	if (p->zvp_recycled >= p->zvp_budget)
		return (VFS_RETURNED);
	quota = p->zvp_budget - p->zvp_recycled;
	if (p->zvp_round == 0)
		quota /= MAX(p->zvp_nmounts - p->zvp_visited, 1);
	quota = MAX(quota, 1);
	p->zvp_visited++;

	if (zfs_enter(zfsvfs, FTAG) != 0)
		return (VFS_RETURNED);

	mutex_enter(&zfsvfs->z_znodes_lock);
	for (zp = list_head(&zfsvfs->z_all_znodes);
	    zp != NULL && zp != stop && n < quota &&
	    examined < 4 * quota;
	    zp = next) {
		next = list_next(&zfsvfs->z_all_znodes, zp);
		examined++;

		/* to the back of the line, whatever happens to it */
		list_remove(&zfsvfs->z_all_znodes, zp);
		list_insert_tail(&zfsvfs->z_all_znodes, zp);
		if (stop == NULL)
			stop = zp;

		if (zp->z_is_ctldir || zp->z_unlinked || zp->z_suspended ||
		    zp->z_id == zfsvfs->z_root || zp->z_sa_hdl == NULL ||
		    ZTOV(zp) == NULL) {
			skipped++;
			continue;
		}

		p->zvp_cand[n].zvc_vp = ZTOV(zp);
		p->zvp_cand[n].zvc_vid = zp->z_vid;
		n++;
	}
	mutex_exit(&zfsvfs->z_znodes_lock);
	zfs_exit(zfsvfs, FTAG);

	for (i = 0; i < n; i++) {
		struct vnode *vp = p->zvp_cand[i].zvc_vp;

		if (vnode_getwithvid(vp, p->zvp_cand[i].zvc_vid) != 0) {
			s_vid++;	/* reclaimed or reused meanwhile */
			continue;
		}

		if (vnode_isinuse(vp, 0)) {
			s_inuse++;
			vnode_put(vp);
			continue;
		}
		if (vnode_isvroot(vp) || vnode_isdir(vp)) {
			s_dir++;
			vnode_put(vp);
			continue;
		}
		if (vnode_hasdirtyblks(vp)) {
			s_dirty++;
			vnode_put(vp);
			continue;
		}

		/* reclaimed when our iocount is dropped */
		(void) vnode_recycle(vp);
		vnode_put(vp);
		p->zvp_recycled++;
	}

	atomic_add_64(&zfs_vnode_cap_examined, examined);
	atomic_add_64(&zfs_vnode_cap_skip_znode, skipped);
	atomic_add_64(&zfs_vnode_cap_candidates, n);
	atomic_add_64(&zfs_vnode_cap_skip_vid, s_vid);
	atomic_add_64(&zfs_vnode_cap_skip_inuse, s_inuse);
	atomic_add_64(&zfs_vnode_cap_skip_dir, s_dir);
	atomic_add_64(&zfs_vnode_cap_skip_dirty, s_dirty);

	return (VFS_RETURNED);
}

static void
zfs_vnode_cap_pass(void)
{
	zfs_vnode_cap_pass_t p = { 0 };
	uint64_t target = zfs_vnode_target;
	uint64_t have = vnop_num_vnodes;
	uint64_t budget;
	int round;

	if (target == 0 || have <= target)
		return;

	budget = MIN(have - target, MAX(zfs_vnode_reclaim_batch, 1));

	p.zvp_count_only = B_TRUE;
	vfs_iterate(LK_NOWAIT, zfs_vnode_cap_callback, &p);
	zfs_vnode_cap_mounts = p.zvp_nmounts;
	if (p.zvp_nmounts == 0)
		return;

	p.zvp_count_only = B_FALSE;
	p.zvp_budget = budget;
	p.zvp_cand = kmem_alloc(budget * sizeof (zfs_vnode_cap_cand_t),
	    KM_SLEEP);
	/*
	 * Vnodes are usually concentrated on one or two mounts, so an even
	 * split leaves most of the budget unused (with 6 mounts and one
	 * busy one, 341 of 2048 a second).  Further rounds hand out the
	 * rest; stop once a round recycles nothing.
	 */
	for (round = 0; round < 4 && p.zvp_recycled < budget; round++) {
		uint64_t before = p.zvp_recycled;

		p.zvp_round = round;
		p.zvp_visited = 0;
		vfs_iterate(LK_NOWAIT, zfs_vnode_cap_callback, &p);
		if (p.zvp_recycled == before)
			break;
	}
	kmem_free(p.zvp_cand, budget * sizeof (zfs_vnode_cap_cand_t));

	atomic_add_64(&zfs_vnode_cap_recycled, p.zvp_recycled);
	atomic_inc_64(&zfs_vnode_cap_passes);
}

static void
zfs_vnode_cap_thread(void *notused)
{
	callb_cpr_t cpr;

	CALLB_CPR_INIT(&cpr, &zfs_vnode_cap_lock, callb_generic_cpr, FTAG);

	mutex_enter(&zfs_vnode_cap_lock);
	while (!zfs_vnode_cap_thread_exit) {
		/* every second while capping, every 32s while off */
		clock_t wait = (zfs_vnode_target != 0) ? hz : (hz << 5);

		CALLB_CPR_SAFE_BEGIN(&cpr);
		(void) cv_timedwait(&zfs_vnode_cap_cv, &zfs_vnode_cap_lock,
		    ddi_get_lbolt() + wait);
		CALLB_CPR_SAFE_END(&cpr, &zfs_vnode_cap_lock);

		if (zfs_vnode_cap_thread_exit)
			break;

		mutex_exit(&zfs_vnode_cap_lock);
		zfs_vnode_cap_pass();
		mutex_enter(&zfs_vnode_cap_lock);
	}

	zfs_vnode_cap_thread_exit = B_FALSE;
	cv_broadcast(&zfs_vnode_cap_cv);
	CALLB_CPR_EXIT(&cpr);		/* drops zfs_vnode_cap_lock */
	thread_exit();
}

static void
zfs_start_vnode_cap_thread(void)
{
	mutex_init(&zfs_vnode_cap_lock, NULL, MUTEX_DEFAULT, NULL);
	cv_init(&zfs_vnode_cap_cv, NULL, CV_DEFAULT, NULL);
	zfs_vnode_cap_thread_exit = B_FALSE;
	(void) thread_create(NULL, 0, zfs_vnode_cap_thread, NULL, 0, &p0,
	    TS_RUN, minclsyspri);
}

static void
zfs_stop_vnode_cap_thread(void)
{
	mutex_enter(&zfs_vnode_cap_lock);
	zfs_vnode_cap_thread_exit = B_TRUE;
	/* the thread sets it back to B_FALSE once it is on its way out */
	while (zfs_vnode_cap_thread_exit) {
		cv_signal(&zfs_vnode_cap_cv);
		cv_wait(&zfs_vnode_cap_cv, &zfs_vnode_cap_lock);
	}
	mutex_exit(&zfs_vnode_cap_lock);
	mutex_destroy(&zfs_vnode_cap_lock);
	cv_destroy(&zfs_vnode_cap_cv);
}

int
zfs_vfs_sysctl(int *name, __unused uint_t namelen, user_addr_t oldp,
    size_t *oldlenp, user_addr_t newp, size_t newlen,
    __unused vfs_context_t context)
{
#if 0
	int error;
	switch (name[0]) {
	case ZFS_SYSCTL_FOOTPRINT: {
		zfs_footprint_stats_t *footprint;
		size_t copyinsize;
		size_t copyoutsize;
		int max_caches;
		int act_caches;

		if (newp) {
			return (EINVAL);
		}
		if (!oldp) {
			*oldlenp = sizeof (zfs_footprint_stats_t);
			return (0);
		}
		copyinsize = *oldlenp;
		if (copyinsize < sizeof (zfs_footprint_stats_t)) {
			*oldlenp = sizeof (zfs_footprint_stats_t);
			return (ENOMEM);
		}
		footprint = kmem_zalloc(copyinsize, KM_SLEEP);

		max_caches = copyinsize - sizeof (zfs_footprint_stats_t);
		max_caches += sizeof (kmem_cache_stats_t);
		max_caches /= sizeof (kmem_cache_stats_t);

		footprint->version = ZFS_FOOTPRINT_VERSION;

		footprint->memory_stats.current = zfs_footprint.current;
		footprint->memory_stats.target = zfs_footprint.target;
		footprint->memory_stats.highest = zfs_footprint.highest;
		footprint->memory_stats.maximum = zfs_footprint.maximum;

		arc_get_stats(&footprint->arc_stats);

		kmem_cache_stats(&footprint->cache_stats[0], max_caches,
		    &act_caches);
		footprint->caches_count = act_caches;
		footprint->thread_count = zfs_threads;

		copyoutsize = sizeof (zfs_footprint_stats_t) +
		    ((act_caches - 1) * sizeof (kmem_cache_stats_t));

		error = ddi_copyout(footprint, oldp, copyoutsize, 0);

		kmem_free(footprint, copyinsize);

		return (error);
	}

	case ZFS_SYSCTL_CONFIG_DEBUGMSG:
		error = sysctl_int(oldp, oldlenp, newp, newlen,
		    &zfs_msg_buf_enabled);
		return (error);

	case ZFS_SYSCTL_CONFIG_zdprintf:
#ifdef ZFS_DEBUG
		error = sysctl_int(oldp, oldlenp, newp, newlen,
		    &zfs_zdprintf_enabled);
#else
		error = ENOTSUP;
#endif
		return (error);
	}
#endif
	return (ENOTSUP);
}

/*
 * All these functions could be declared as 'static' but to assist with
 * dtrace debugging, we do not.
 */

int
zfs_vnop_open(struct vnop_open_args *ap)
#if 0
	struct vnop_open_args {
		struct vnode	*a_vp;
		int		a_mode;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	int err = 0;

	err = zfs_open(ap->a_vp, ap->a_mode, 0, cr);

	if (err) dprintf("zfs_open() failed %d\n", err);
	return (err);
}

int
zfs_vnop_close(struct vnop_close_args *ap)
#if 0
	struct vnop_close_args {
		struct vnode	*a_vp;
		int		a_fflag;
		vfs_context_t	a_context;
	};
#endif
{
//	int count = 1;
//	int offset = 0;
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);

	return (zfs_close(ap->a_vp, ap->a_fflag, cr));
}

#ifdef F_PUNCHHOLE
/*
 * fcntl(F_PUNCHHOLE): deallocate [fp_offset, fp_offset + fp_length) and
 * leave a hole that reads back as zeros, without changing the file size.
 * As on APFS, the offset and length must be multiples of the volume block
 * size (statfs f_bsize), a range running past EOF is clipped, and a zero
 * length or a range past EOF does nothing. XNU has already checked that
 * the fd is open for writing.
 */
static int
zfs_punchhole(struct vnode *vp, const fpunchhole_t *args, cred_t *cr)
{
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	off_t off = args->fp_offset;
	off_t len = args->fp_length;
	uint32_t bsize = vfs_statfs(vnode_mount(vp))->f_bsize;
	off_t start, end;
	int error;

	if (!vnode_isreg(vp))
		return (SET_ERROR(EINVAL));

	if (off < 0 || len < 0)
		return (SET_ERROR(EINVAL));

	if (bsize != 0 && ((off % bsize) != 0 || (len % bsize) != 0))
		return (SET_ERROR(EINVAL));

	if (len == 0)
		return (0);

	if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		return (error);

	if (zfs_is_readonly(zfsvfs)) {
		error = SET_ERROR(EROFS);
		goto out;
	}

	/*
	 * Append-only is otherwise only enforced at open time, and an
	 * O_APPEND fd must not be able to punch holes either.
	 */
	if (zp->z_pflags & (ZFS_IMMUTABLE | ZFS_READONLY | ZFS_APPENDONLY)) {
		error = SET_ERROR(EPERM);
		goto out;
	}

	if ((error = zfs_zaccess(zp, ACE_WRITE_DATA, 0, B_FALSE, cr)) != 0)
		goto out;

	if (off >= zp->z_size)
		goto out;
	if (len > zp->z_size - off)
		len = zp->z_size - off;

	/*
	 * Write back dirty pages over the range first: pages that straddle
	 * the hole's edges carry data outside it, and a dirty page inside
	 * it must not be paged out into the hole later. Pageout takes the
	 * range lock, so this cannot be done inside zfs_free_range().
	 */
	start = trunc_page_64(off);
	end = round_page_64(off + len);
	(void) ubc_msync(vp, start, end, NULL, UBC_PUSHDIRTY | UBC_SYNC);

	error = zfs_freesp_keepsize(zp, off, len);

	/* Drop the cached pages so the hole reads back as zeros. */
	if (error == 0)
		(void) ubc_msync(vp, start, end, NULL, UBC_INVALIDATE);

out:
	zfs_exit(zfsvfs, FTAG);
	return (error);
}
#endif

int zfs_vnop_setattr(struct vnop_setattr_args *ap);
static int zfs_vnop_setattr_cas(struct vnop_setattr_args *ap,
    uint32_t *cas_bsdflags);

int
zfs_vnop_ioctl(struct vnop_ioctl_args *ap)
#if 0
	struct vnop_ioctl_args {
		struct vnode	*a_vp;
		ulong_t		a_command;
		caddr_t		a_data;
		int		a_fflag;
		kauth_cred_t	a_cred;
		struct proc	*a_p;
	};
#endif
{
	/* OS X has no use for zfs_ioctl(). */
	znode_t *zp = VTOZ(ap->a_vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	int error = 0;
	DECLARE_CRED_AND_CONTEXT(ap);

	dprintf("vnop_ioctl %08lx: VTYPE %d\n", ap->a_command,
			vnode_vtype(ZTOV(zp)));

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	if (IFTOVT((mode_t)zp->z_mode) == VFIFO) {
		dprintf("ZFS: FIFO ioctl  %02lx ('%lu' + %lu)\n",
			ap->a_command, (ap->a_command&0xff00)>>8,
		    ap->a_command&0xff);
		error = fifo_ioctl(ap);
		error = 0;
		zfs_exit(zfsvfs, FTAG);
		goto out;
	}

	if ((IFTOVT((mode_t)zp->z_mode) == VBLK) ||
		(IFTOVT((mode_t)zp->z_mode) == VCHR)) {
		dprintf("ZFS: spec ioctl  %02lx ('%lu' + %lu)\n",
		    ap->a_command, (ap->a_command&0xff00)>>8,
		    ap->a_command&0xff);
		error = spec_ioctl(ap);
		zfs_exit(zfsvfs, FTAG);
		goto out;
	}
	zfs_exit(zfsvfs, FTAG);

	switch (ap->a_command) {

		/* ioctl supported by ZFS and POSIX */

		case F_FULLFSYNC:
			dprintf("%s F_FULLFSYNC\n", __func__);
#ifdef F_BARRIERFSYNC
		case F_BARRIERFSYNC:
			dprintf("%s F_BARRIERFSYNC\n", __func__);
#endif
			error = zfs_fsync(VTOZ(ap->a_vp), /* flag */0, cr);
			break;

#ifdef F_PUNCHHOLE
		case F_PUNCHHOLE:
			dprintf("%s F_PUNCHHOLE\n", __func__);
			error = zfs_punchhole(ap->a_vp,
			    (const fpunchhole_t *)ap->a_data, cr);
			break;
#endif

		case F_CHKCLEAN:
			dprintf("%s F_CHKCLEAN\n", __func__);
			/*
			 * normally calls http://fxr.watson.org/fxr/source/bsd/
			 * vfs/vfs_cluster.c?v=xnu-2050.18.24#L5839
			 */
			/* XXX Why don't we? */
			off_t fsize = zp->z_size;
			error = is_file_clean(ap->a_vp, fsize);
			break;

		case F_RDADVISE:
			dprintf("%s F_RDADVISE\n", __func__);
			uint64_t file_size;
			struct radvisory *ra;
			int len;

			ra = (struct radvisory *)(ap->a_data);

			file_size = zp->z_size;
			len = ra->ra_count;

			/* XXX Check request size */
			if (ra->ra_offset > file_size) {
				dprintf("invalid request offset\n");
				error = EFBIG;
				break;
			}

			if ((ra->ra_offset + len) > file_size) {
				len = file_size - ra->ra_offset;
				dprintf("%s truncating F_RDADVISE from"
				    " %08x -> %08x\n", __func__,
				    ra->ra_count, len);
			}

			/*
			 * Rather than advisory_read (which calls
			 * cluster_io->VNOP_BLOCKMAP), prefetch
			 * the level 0 metadata and level 1 data
			 * at the requested offset + length.
			 */
			// error = advisory_read(ap->a_vp, file_size,
			//    ra->ra_offset, len);
			dmu_prefetch(zfsvfs->z_os, zp->z_id,
			    0, 0, 0, ZIO_PRIORITY_SYNC_READ);
			dmu_prefetch(zfsvfs->z_os, zp->z_id,
			    1, ra->ra_offset, len,
			    ZIO_PRIORITY_SYNC_READ);
#if 0
	{
		const char *name = vnode_getname(ap->a_vp);
		printf("%s F_RDADVISE: prefetch issued for "
		    "[%s](0x%016llx) (0x%016llx 0x%08x)\n", __func__,
		    (name ? name : ""), zp->z_id,
		    ra->ra_offset, len);
		if (name) vnode_putname(name);
	}
#endif

			break;

		case SPOTLIGHT_GET_MOUNT_TIME:
		case SPOTLIGHT_IOC_GET_MOUNT_TIME:
		case SPOTLIGHT_FSCTL_GET_MOUNT_TIME:
			dprintf("%s SPOTLIGHT_GET_MOUNT_TIME\n", __func__);
			*(uint32_t *)ap->a_data = zfsvfs->z_mount_time;
			break;
		case SPOTLIGHT_GET_UNMOUNT_TIME:
			dprintf("%s SPOTLIGHT_GET_UNMOUNT_TIME\n", __func__);
			*(uint32_t *)ap->a_data = zfsvfs->z_last_unmount_time;
			break;
		case SPOTLIGHT_FSCTL_GET_LAST_MTIME:
		case SPOTLIGHT_IOC_GET_LAST_MTIME:
			dprintf("%s SPOTLIGHT_FSCTL_GET_LAST_MTIME\n",
			    __func__);
			*(uint32_t *)ap->a_data = zfsvfs->z_last_unmount_time;
			break;

		case HFS_SET_ALWAYS_ZEROFILL:
			dprintf("%s HFS_SET_ALWAYS_ZEROFILL\n", __func__);
			/* Required by Spotlight search */
			break;
		case HFS_EXT_BULKACCESS_FSCTL:
		case HFSIOC_EXT_BULKACCESS32:
		case HFSIOC_EXT_BULKACCESS64:
			/* Spotlight filters search results with this on HFS+ */
			error = zfs_bulkaccess_hfs(ap->a_vp, ap->a_command,
			    ap->a_data, ap->a_context);
			break;
		case ZFS_APFSIOC_BULKACCESS:
			/* ... and with this on APFS and on "zfs" volumes */
			error = zfs_bulkaccess_apfs(ap->a_vp, ap->a_data,
			    ap->a_context);
			break;
		case ZFS_APFSIOC_NEXT_LINK:
			/* ... and then walks a file's hard links with this */
			error = zfs_apfs_next_link(ap->a_vp, ap->a_data,
			    ap->a_context);
			break;

#ifdef FSIOC_FIOSEEKHOLE
		case FSIOC_FIOSEEKHOLE:
		case FSCTL_FIOSEEKHOLE:
		{
			loff_t off;
			off = *(loff_t *)ap->a_data;
			/* offset parameter is in/out */
			error = zfs_holey(zp, SEEK_HOLE, &off);
			if (error)
				break;
			*(loff_t *)ap->a_data = off;
			break;
		}
#endif

#ifdef FSIOC_FIOSEEKDATA
		case FSIOC_FIOSEEKDATA:
		case FSCTL_FIOSEEKDATA:
		{
			loff_t off;
			off = *(loff_t *)ap->a_data;
			/* offset parameter is in/out */
			error = zfs_holey(zp, SEEK_DATA, &off);
			if (error)
				break;
			*(loff_t *)ap->a_data = off;
			break;
		}
#endif

		case FSIOC_CAS_BSDFLAGS:
		{
			/*
			 * Compare and swap of the BSD flags.  XNU has done the
			 * chflags(2) permission checks (chflags0()) before it
			 * calls here, from Darwin 19 (macOS 10.15) on; see
			 * below for older kernels.  The flags are changed only
			 * if they still have the value the caller read; the
			 * value found is returned either way, and a mismatch is
			 * not an error: the caller compares actual_flags with
			 * expected_flags.  zfs_setattr_cas() compares again
			 * inside its transaction, under the lock that it
			 * holds while it sets the flags.
			 *
			 * As with chflags(2), flags that ZFS does not keep
			 * (UF_COMPRESSED, SF_RESTRICTED, UF_DATAVAULT,
			 * SF_DATALESS, ...) are dropped without an error:
			 * the swap reports success, and the flags read
			 * afterwards are new_flags without those.
			 */
			struct fsioc_cas_bsdflags *cas =
			    (struct fsioc_cas_bsdflags *)ap->a_data;
			struct vnop_setattr_args sa;
			struct vnode_attr va;

			/*
			 * A kernel older than Darwin 19 does not know this
			 * command.  Darwin 17 and 18 (macOS 10.13, 10.14)
			 * pass it down from fsctl(2) as it came, with no
			 * permission check at all, so it is refused there;
			 * nothing on those systems uses it.  (Older kernels
			 * clear the size bits of the command, which then
			 * does not match this case.)
			 */
			if (version_major < 19) {
				error = SET_ERROR(ENOTTY);
				break;
			}
			if (vfs_isrdonly(zfsvfs->z_vfs)) {
				error = SET_ERROR(EROFS);
				break;
			}
			cas->actual_flags = zfs_getbsdflags(zp);
			if (cas->actual_flags == cas->expected_flags &&
			    cas->new_flags != cas->actual_flags) {
				uint32_t found = cas->expected_flags;

				VATTR_INIT(&va);
				VATTR_SET(&va, va_flags, cas->new_flags);
				sa.a_desc = &vnop_setattr_desc;
				sa.a_vp = ap->a_vp;
				sa.a_vap = &va;
				sa.a_context = ap->a_context;
				error = zfs_vnop_setattr_cas(&sa, &found);
				if (error == 0)
					cas->actual_flags = found;
			}
			break;
		}

		case ZFS_IOC_REWRITE:
		{
			zfs_rewrite_args_t *args =
			    (zfs_rewrite_args_t *)ap->a_data;

			/*
			 * Unlike ioctl(2), a_fflag is not reliably the
			 * open(2) mode of the fd here since this arrives
			 * via fsctl(2)/ffsctl(2) (see zfs_do_rewrite() in
			 * zfs_main.c). zfs_rewrite() enforces read-only
			 * pools itself (EROFS), so no separate FWRITE gate.
			 */
			error = zfs_rewrite(zp, args->off, args->len,
			    args->flags, args->arg);
			break;
		}


		/* ioctl required to simulate HFS mimic behavior */
		case 0x80005802:
			dprintf("%s 0x80005802 unknown\n", __func__);
			/* unknown - from subsystem read, 'X', 2 */
			break;

		case HFS_GETPATH:
		case HFSIOC_GETPATH:
			dprintf("%s HFS_GETPATH\n", __func__);
				{
				struct vfsstatfs *vfsp;
				struct vnode *file_vp;
				ino64_t cnid;
				int  outlen;
				char *bufptr;
				int flags = 0;

				/* Caller must be owner of file system. */
				vfsp = vfs_statfs(zfsvfs->z_vfs);
				if (proc_suser(current_proc()) &&
				    kauth_cred_getuid((kauth_cred_t)cr) !=
				    vfsp->f_owner) {
					error = EACCES;
					goto out;
				}
				/* Target vnode must be file system's root. */
				if (!vnode_isvroot(ap->a_vp)) {
					error = EINVAL;
					goto out;
				}

				/* We are passed a string containing inode # */
				bufptr = (char *)ap->a_data;
				cnid = strtoul(bufptr, NULL, 10);
				if (ap->a_fflag & HFS_GETPATH_VOLUME_RELATIVE) {
					flags |= BUILDPATH_VOLUME_RELATIVE;
				}

				if ((error = zfs_vfs_vget(zfsvfs->z_vfs, cnid,
				    &file_vp, (vfs_context_t)ct))) {
					goto out;
				}

				error = spl_build_path(file_vp, bufptr,
				    MAXPATHLEN, &outlen, flags,
				    (vfs_context_t)ct);

				vnode_put(file_vp);

				dprintf("ZFS: HFS_GETPATH done %d : '%s'\n",
				    error, error ? "" : bufptr);
			}
			break;

		case HFS_TRANSFER_DOCUMENT_ID:
		case HFSIOC_TRANSFER_DOCUMENT_ID:
			dprintf("%s HFS_TRANSFER_DOCUMENT_ID\n", __func__);
		    {
				u_int32_t to_fd = *(u_int32_t *)ap->a_data;
				file_t *to_fp;
				struct vnode *to_vp;
				znode_t *to_zp;

				to_fp = getf(to_fd);
				if (to_fp == NULL) {
					error = EBADF;
					goto out;
				}

				to_vp = getf_vnode(to_fp);

				if ((error = vnode_getwithref(to_vp))) {
					releasef(to_fd);
					goto out;
				}

				/* Confirm it is inside our mount */
				if (((zfsvfs_t *)vfs_fsprivate(
				    vnode_mount(to_vp))) != zfsvfs) {
					error = EXDEV;
					goto transfer_out;
				}

				to_zp = VTOZ(to_vp);

				/* Source should have UF_TRACKED */
				if (!(zp->z_pflags & ZFS_TRACKED)) {
					dprintf("ZFS: source is not TRACKED\n");
					error = EINVAL;
					/* dest should NOT have UF_TRACKED */
				} else if (to_zp->z_pflags & ZFS_TRACKED) {
					dprintf("ZFS: dest already TRACKED\n");
					error = EEXIST;
					/* should be valid types */
				} else if (
				    (IFTOVT((mode_t)zp->z_mode) == VDIR) ||
				    (IFTOVT((mode_t)zp->z_mode) == VREG) ||
				    (IFTOVT((mode_t)zp->z_mode) == VLNK)) {
					/*
					 * Make sure source has a document id
					 *  - although it can't
					 */
					if (!zp->z_document_id)
						zfs_setattr_generate_id(zp, 0,
							NULL);

					/* transfer over */
					to_zp->z_document_id =
					    zp->z_document_id;
					zp->z_document_id = 0;
					atomic_or_64(&to_zp->z_pflags,
					    ZFS_TRACKED);
					atomic_and_64(&zp->z_pflags,
					    ~ZFS_TRACKED);

					/* Commit to disk */
					zfs_setattr_set_documentid(to_zp,
					    B_TRUE);
					zfs_setattr_set_documentid(zp,
					    B_TRUE); /* also update flags */
					dprintf("ZFS: Moved docid %u from "
					    "id %llu to id %llu\n",
					    to_zp->z_document_id, zp->z_id,
					    to_zp->z_id);
				}
transfer_out:
				vnode_put(to_vp);
				releasef(to_fd);
			}
			break;


		case F_MAKECOMPRESSED:
			dprintf("%s F_MAKECOMPRESSED\n", __func__);
			/*
			 * Not entirely sure what this does, but HFS comments
			 * include: "Make the file compressed; truncate &
			 * toggle BSD bits"
			 * makes compressed copy of allocated blocks
			 * shortens file to new length
			 * sets BSD bits to indicate per-file compression
			 *
			 * On HFS, locks cnode and compresses its data. ZFS
			 * inband compression makes this obsolete.
			 */
			if (vfs_isrdonly(zfsvfs->z_vfs) ||
			    !spa_writeable(dmu_objset_spa(zfsvfs->z_os))) {
				error = EROFS;
				goto out;
			}

			/* Are there any other usecounts/FDs? */
			if (vnode_isinuse(ap->a_vp, 1)) {
				error = EBUSY;
				goto out;
			}

			if (zp->z_pflags & ZFS_IMMUTABLE) {
				error = EINVAL;
				goto out;
			}

			/* Return failure */
			error = EINVAL;
			break;

		case HFS_PREV_LINK:
		case HFS_NEXT_LINK:
		case HFSIOC_PREV_LINK:
		case HFSIOC_NEXT_LINK:
			dprintf("%s HFS_PREV/NEXT_LINK\n", __func__);
		{
			/*
			 * Find sibling linkids with hardlinks. a_data points
			 * to the "current" linkid, and look up either prev
			 * or next (a_command) linkid. Return in a_data.
			 */
			uint32_t linkfileid;
			struct vfsstatfs *vfsp;
			/* Caller must be owner of file system. */
			vfsp = vfs_statfs(zfsvfs->z_vfs);
			if (!kauth_cred_issuser(cr) &&
			    kauth_cred_getuid(cr) != vfsp->f_owner) {
				error = EACCES;
				goto out;
			}
			/* Target vnode must be file system's root. */
			if (!vnode_isvroot(ap->a_vp)) {
				error = EINVAL;
				goto out;
			}
			linkfileid = *(uint32_t *)ap->a_data;
			if (linkfileid < 16) { /* kHFSFirstUserCatalogNodeID */
				error = EINVAL;
				goto out;
			}

			/*
			 * Attempt to find the linkid in the hardlink_link
			 * AVL tree. If found, call to get prev or next.
			 */
			hardlinks_t *searchnode, *findnode, *sibling;
			avl_index_t loc;

			searchnode = kmem_zalloc(sizeof (hardlinks_t),
			    KM_SLEEP);
			searchnode->hl_linkid = linkfileid;

			rw_enter(&zfsvfs->z_hardlinks_lock, RW_READER);
			findnode = avl_find(&zfsvfs->z_hardlinks_linkid,
			    searchnode, &loc);

			if (!findnode) {
				rw_exit(&zfsvfs->z_hardlinks_lock);
				kmem_free(searchnode, sizeof (hardlinks_t));
				*(uint32_t *)ap->a_data = 0;
				dprintf("ZFS: HFS_NEXT_LINK/HFS_PREV_LINK %u "
				    "not found\n", linkfileid);
				goto out;
			}

			/*
			 * The tree is sorted on linkid: the next (previous)
			 * link of the file is the nearest entry above (below)
			 * with the same fileid. Both forms of the command
			 * reach here, with and without the size bits.
			 */
			boolean_t next = (ap->a_command == HFS_NEXT_LINK ||
			    ap->a_command == HFSIOC_NEXT_LINK);

			for (sibling = next ?
			    AVL_NEXT(&zfsvfs->z_hardlinks_linkid, findnode) :
			    AVL_PREV(&zfsvfs->z_hardlinks_linkid, findnode);
			    sibling != NULL; sibling = next ?
			    AVL_NEXT(&zfsvfs->z_hardlinks_linkid, sibling) :
			    AVL_PREV(&zfsvfs->z_hardlinks_linkid, sibling)) {
				if (findnode->hl_fileid == sibling->hl_fileid)
					break;
			}
			/* The entry is only ours while the lock is held */
			linkfileid = sibling != NULL ? sibling->hl_linkid : 0;
			rw_exit(&zfsvfs->z_hardlinks_lock);
			kmem_free(searchnode, sizeof (hardlinks_t));

			dprintf("ZFS: HFS_%s_LINK sibling %u\n",
			    next ? "NEXT" : "PREV", linkfileid);

			*(uint32_t *)ap->a_data = linkfileid;
			error = 0;
		}
			break;

		case HFS_RESIZE_PROGRESS:
		case HFSIOC_RESIZE_PROGRESS:
			dprintf("%s HFS_RESIZE_PROGRESS\n", __func__);
			/* fail as if requested of non-root fs */
			error = EINVAL;
			break;

		case HFS_RESIZE_VOLUME:
		case HFSIOC_RESIZE_VOLUME:
			dprintf("%s HFS_RESIZE_VOLUME\n", __func__);
			/* fail as if requested of non-root fs */
			error = EINVAL;
			break;

		case HFS_CHANGE_NEXT_ALLOCATION:
		case HFSIOC_CHANGE_NEXT_ALLOCATION:
			dprintf("%s HFS_CHANGE_NEXT_ALLOCATION\n", __func__);
			/* fail as if requested of non-root fs */
			error = EINVAL;
			break;

		case HFS_CHANGE_NEXTCNID:
		case HFSIOC_CHANGE_NEXTCNID:
			dprintf("%s HFS_CHANGE_NEXTCNID\n", __func__);
			/* FIXME : fail as though read only */
			error = EROFS;
			break;

		case F_FREEZE_FS:
			dprintf("%s F_FREEZE_FS\n", __func__);
			/* Dont support freeze */
			error = ENOTSUP;
			break;

		case F_THAW_FS:
			dprintf("%s F_THAW_FS\n", __func__);
			/* dont support fail as though insufficient privilege */
			error = EACCES;
			break;

		case HFS_BULKACCESS_FSCTL:
		case HFSIOC_BULKACCESS:
			dprintf("%s HFS_BULKACCESS_FSCTL\n", __func__);
			/* Respond as if HFS_STANDARD flag is set */
			error = EINVAL;
			break;

		case HFS_FSCTL_GET_VERY_LOW_DISK:
		case HFSIOC_GET_VERY_LOW_DISK:
			dprintf("%s HFS_FSCTL_GET_VERY_LOW_DISK\n", __func__);
			*(uint32_t *)ap->a_data =
			    zfsvfs->z_freespace_notify_dangerlimit;
			break;

		case HFS_FSCTL_SET_VERY_LOW_DISK:
		case HFSIOC_SET_VERY_LOW_DISK:
			dprintf("%s HFS_FSCTL_SET_VERY_LOW_DISK\n", __func__);
			if (*(uint32_t *)ap->a_data >=
			    zfsvfs->z_freespace_notify_warninglimit) {
				error = EINVAL;
			} else {
				zfsvfs->z_freespace_notify_dangerlimit =
				    *(uint32_t *)ap->a_data;
			}
			break;

		case HFS_FSCTL_GET_LOW_DISK:
		case HFSIOC_GET_LOW_DISK:
			dprintf("%s HFS_FSCTL_GET_LOW_DISK\n", __func__);
			*(uint32_t *)ap->a_data =
			    zfsvfs->z_freespace_notify_warninglimit;
			break;

		case HFS_FSCTL_SET_LOW_DISK:
		case HFSIOC_SET_LOW_DISK:
			dprintf("%s HFS_FSCTL_SET_LOW_DISK\n", __func__);
			if (*(uint32_t *)ap->a_data >=
			    zfsvfs->z_freespace_notify_desiredlevel ||
			    *(uint32_t *)ap->a_data <=
			    zfsvfs->z_freespace_notify_dangerlimit) {
				error = EINVAL;
			} else {
				zfsvfs->z_freespace_notify_warninglimit =
				    *(uint32_t *)ap->a_data;
			}
			break;

		case HFS_FSCTL_GET_DESIRED_DISK:
		case HFSIOC_GET_DESIRED_DISK:
			dprintf("%s HFS_FSCTL_GET_DESIRED_DISK\n", __func__);
			*(uint32_t *)ap->a_data =
			    zfsvfs->z_freespace_notify_desiredlevel;
			break;

		case HFS_FSCTL_SET_DESIRED_DISK:
		case HFSIOC_SET_DESIRED_DISK:
			dprintf("%s HFS_FSCTL_SET_DESIRED_DISK\n", __func__);
			if (*(uint32_t *)ap->a_data <=
			    zfsvfs->z_freespace_notify_warninglimit) {
				error = EINVAL;
			} else {
				zfsvfs->z_freespace_notify_desiredlevel =
				    *(uint32_t *)ap->a_data;
			}
			break;

		case HFS_VOLUME_STATUS:
		case HFSIOC_VOLUME_STATUS:
			dprintf("%s HFS_VOLUME_STATUS\n", __func__);
			/* For now we always reply "all ok" */
			*(uint32_t *)ap->a_data =
			    zfsvfs->z_notification_conditions;
			break;

		case HFS_SET_BOOT_INFO:
			dprintf("%s HFS_SET_BOOT_INFO\n", __func__);
			/*
			 * ZFS booting is not supported, mimic selection
			 * of a non-root HFS volume
			 */
			*(uint32_t *)ap->a_data = 0;
			error = EINVAL;
			break;
		case HFS_GET_BOOT_INFO:
			{
				u_int32_t vcbFndrInfo[8];
				dprintf("%s HFS_GET_BOOT_INFO\n", __func__);
				/*
				 * ZFS booting is not supported, mimic selection
				 * of a non-root HFS volume
				 */
				memset(vcbFndrInfo, 0, sizeof (vcbFndrInfo));
				struct vfsstatfs *vfsstatfs;
				vfsstatfs = vfs_statfs(zfsvfs->z_vfs);
				vcbFndrInfo[6] = vfsstatfs->f_fsid.val[0];
				vcbFndrInfo[7] = vfsstatfs->f_fsid.val[1];
				memcpy(ap->a_data, vcbFndrInfo,
				    sizeof (vcbFndrInfo));
			}
			break;
		case HFS_MARK_BOOT_CORRUPT:
			dprintf("%s HFS_MARK_BOOT_CORRUPT\n", __func__);
			/*
			 * ZFS booting is not supported, mimic selection
			 * of a non-root HFS volume
			 */
			*(uint32_t *)ap->a_data = 0;
			error = EINVAL;
			break;

		case HFS_FSCTL_GET_JOURNAL_INFO:
		case HFSIOC_GET_JOURNAL_INFO:
			dprintf("%s HFS_FSCTL_GET_JOURNAL_INFO\n", __func__);
			/*
			 * XXX We're setting the mount as 'Journaled'
			 * so this might conflict
			 * Respond as though journal is empty/disabled
			 */
		{
		    struct hfs_journal_info *jip;
		    jip = (struct hfs_journal_info *)ap->a_data;
		    jip->jstart = 0;
		    jip->jsize = 0;
		}
		break;

		case HFS_DISABLE_METAZONE:
			dprintf("%s HFS_DISABLE_METAZONE\n", __func__);
			/* fail as though insufficient privs */
			error = EACCES;
			break;

#ifdef HFS_GET_FSINFO
		case HFS_GET_FSINFO:
		case HFSIOC_GET_FSINFO:
			dprintf("%s HFS_GET_FSINFO\n", __func__);
			break;
#endif

#ifdef HFS_REPIN_HOTFILE_STATE
		case HFS_REPIN_HOTFILE_STATE:
		case HFSIOC_REPIN_HOTFILE_STATE:
			dprintf("%s HFS_REPIN_HOTFILE_STATE\n", __func__);
			break;
#endif

#ifdef HFS_SET_HOTFILE_STATE
		case HFS_SET_HOTFILE_STATE:
		case HFSIOC_SET_HOTFILE_STATE:
			dprintf("%s HFS_SET_HOTFILE_STATE\n", __func__);
			break;
#endif

#ifdef APFSIOC_GET_NEAR_LOW_DISK
		case APFSIOC_GET_NEAR_LOW_DISK:
			dprintf("%s APFSIOC_GET_NEAR_LOW_DISK\n", __func__);
			*(uint32_t *)ap->a_data =
			    zfsvfs->z_freespace_notify_warninglimit;
			break;
#endif

#ifdef APFSIOC_SET_NEAR_LOW_DISK
		case APFSIOC_SET_NEAR_LOW_DISK:
			dprintf("%s APFSIOC_SET_NEAR_LOW_DISK\n", __func__);
			if (*(uint32_t *)ap->a_data >=
			    zfsvfs->z_freespace_notify_desiredlevel ||
			    *(uint32_t *)ap->a_data <=
			    zfsvfs->z_freespace_notify_dangerlimit) {
				error = EINVAL;
			} else {
				zfsvfs->z_freespace_notify_warninglimit =
				    *(uint32_t *)ap->a_data;
			}
			break;
#endif

			/* End HFS mimic ioctl */

		default:
			dprintf("%s: Unknown ioctl %02lx ('%lu' + %lu)\n",
			    __func__, ap->a_command, (ap->a_command&0xff00)>>8,
			    ap->a_command&0xff);
			error = ENOTTY;
	}

out:
	if (error) {
		dprintf("%s: failing ioctl: %02lx ('%lu' + %lu) returned %d\n",
		    __func__, ap->a_command, (ap->a_command&0xff00)>>8,
		    ap->a_command&0xff, error);
	}

	return (error);
}


int
zfs_vnop_read(struct vnop_read_args *ap)
#if 0
	struct vnop_read_args {
		struct vnode	*a_vp;
		struct uio	*a_uio;
		int		a_ioflag;
		vfs_context_t	a_context;
	};
#endif
{
	int ioflag = zfs_ioflags(ap->a_ioflag);
	int error;
	/* uint64_t resid; */
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);

	/* resid = uio_resid(ap->a_uio); */
	error = zfs_read(VTOZ(ap->a_vp), uio, ioflag, cr);

	if (error) dprintf("vnop_read %d\n", error);
	return (error);
}

int
zfs_vnop_write(struct vnop_write_args *ap)
#if 0
	struct vnop_write_args {
		struct vnode	*a_vp;
		struct uio	*a_uio;
		int		a_ioflag;
		vfs_context_t	a_context;
	};
#endif
{
	int ioflag = zfs_ioflags(ap->a_ioflag);
	int error;
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);

	// dprintf("zfs_vnop_write(vp %p, offset 0x%llx size 0x%llx\n",
	//    ap->a_vp, uio_offset(ap->a_uio), uio_resid(ap->a_uio));

	error = zfs_write(VTOZ(ap->a_vp), uio, ioflag, cr);

	/*
	 * Mac OS X: pageout requires that the UBC file size be current.
	 * Possibly, we could update it only if size has changed.
	 */

	/* if (tx_bytes != 0) { */
	if (!error) {
		ubc_setsize(ap->a_vp, VTOZ(ap->a_vp)->z_size);
	} else {
		dprintf("%s error %d\n", __func__, error);
	}

	/*
	 * A write that returns an error may have made the file longer all
	 * the same: one that wrote part of its data and then found the rest
	 * of the caller's buffer unreadable, or one whose zil_commit()
	 * failed. zfs_write() has told the UBC the new size in either case
	 * (zfs_znode_update_vfs()), so the pages of failed faults have to
	 * go in either case too.
	 */
	zfs_stale_pages_drop(VTOZ(ap->a_vp));

	return (error);
}

int
zfs_vnop_access(struct vnop_access_args *ap)
#if 0
	struct vnop_access_args {
		struct vnodeop_desc *a_desc;
		struct vnode	a_vp;
		int		a_action;
		vfs_context_t	a_context;
	};
#endif
{
	int error = ENOTSUP;
	int action = ap->a_action;
	int mode = 0;
	DECLARE_CRED(ap);

	/*
	 * KAUTH_VNODE_READ_EXTATTRIBUTES, as well?
	 * KAUTH_VNODE_WRITE_EXTATTRIBUTES
	 */
	if (action & KAUTH_VNODE_READ_DATA)
		mode |= VREAD;
	if (action & KAUTH_VNODE_WRITE_DATA)
		mode |= VWRITE;
	if (action & KAUTH_VNODE_EXECUTE)
		mode |= VEXEC;

	dprintf("vnop_access: action %04x -> mode %04x\n", action, mode);
	error = zfs_access(VTOZ(ap->a_vp), mode, 0, cr);

	if (error) dprintf("%s: error %d\n", __func__, error);
	return (error);
}


/*
 * hard link references?
 * Read the comment in zfs_getattr_znode_unlocked for the reason
 * for this hackery. Since getattr(VA_NAME) is extremely common
 * call in OSX, we opt to always save the name. We need to be careful
 * as zfs_dirlook can return ctldir node as well (".zfs").
 * Hardlinks also need to be able to return the correct parentid.
 */
static void zfs_cache_name(struct vnode *vp, struct vnode *dvp, char *filename)
{
	znode_t *zp;
	zfsvfs_t *zfsvfs;
	uint64_t dir;
	boolean_t multi;

	if (vp == NULL)
		return;

	// Only cache files, or we might end up caching "."
	if (!vnode_isreg(vp))
		return;

	zp = VTOZ(vp);

	if (!filename ||
	    !filename[0] ||
	    zfsctl_is_node(vp) ||
	    !VTOZ(vp))
		return;

	zfsvfs = zp->z_zfsvfs;
	dir = (dvp != NULL && VTOZ(dvp) != NULL && !zfsctl_is_node(dvp)) ?
	    VTOZ(dvp)->z_id : 0;

	/* The name and its directory are one fact: set them together */
	mutex_enter(&zp->z_lock);
	strlcpy(zp->z_name_cache, filename, MAXPATHLEN);
	zp->z_finder_parentid = dir;
	multi = (zp->z_links > 1 || zp->z_finder_hardlink);
	mutex_exit(&zp->z_lock);

	if (dir == 0 || (zp->z_pflags & ZFS_XATTR))
		return;

	/*
	 * A file with several names: remember this one, the parent
	 * attribute has room for one directory only.  A file with one
	 * name, found here: a parent attribute that says otherwise was
	 * left behind by an unlink (see zfs_znode_find_name()).
	 */
	if (multi) {
		(void) zfs_hardlink_add(zfsvfs, dir, zp->z_id, filename, 0);
		zfs_linkdirs_seen(zp, dir);
	} else
		zfs_repair_parent(zfsvfs, zp, dir, filename);
}

/*
 * A regular file was created as 'name' in dvp, by create or by
 * clonefile.  The name and the directory are known here: cache the
 * pair, as a lookup does, or the first getattr that is asked for the
 * parent searches the directory for the name (Sandbox asks for the
 * path of every new file).  An unlink removes the entry and then clears
 * the pair under z_lock, hence the check of the entry.
 */
static void
zfs_cache_created_name(znode_t *zp, struct vnode *dvp, const char *name)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	uint64_t dir;

	if (!vnode_isreg(ZTOV(zp)) || zfsctl_is_node(dvp) ||
	    VTOZ(dvp) == NULL)
		return;
	dir = VTOZ(dvp)->z_id;
	if (zfs_enter(zfsvfs, FTAG) != 0)
		return;
	mutex_enter(&zp->z_lock);
	if (zp->z_name_cache[0] == 0 &&
	    zfs_dir_has_name(zfsvfs, dir, name, zp->z_id)) {
		strlcpy(zp->z_name_cache, name, MAXPATHLEN);
		zp->z_finder_parentid = dir;
	}
	mutex_exit(&zp->z_lock);
	zfs_exit(zfsvfs, FTAG);
}


/*
 * Negative name-cache entries and concurrent creates.
 *
 * zfs_vnop_lookup() enters a negative name-cache entry after zfs_lookup()
 * returns ENOENT. If a create of the same name completes in between, its
 * cache_purge_negatives() runs before that cache_enter(), and the entry it
 * leaves behind is stale: later lookups (stat, rmdir, unlink, ...) are
 * answered ENOENT from the cache for a name that exists, while CREATE
 * lookups, which skip negative entries, report EEXIST.
 *
 * Each directory therefore carries a generation that is advanced, under
 * z_negcache_lock, every time its negative entries are purged. A lookup
 * samples it before calling zfs_lookup() and enters the negative entry,
 * under the same lock, only if it has not changed. A negative entry is
 * then either entered before the purge, which removes it, or not at all.
 * Filesystem-wide invalidations (zfs_purgevfs()) advance the generation of
 * every directory they purge for the same reason.
 */
static inline uint64_t
zfs_negcache_gen(struct vnode *dvp)
{
	return (atomic_load_64(&VTOZ(dvp)->z_negcache_gen));
}

static boolean_t
zfs_negcache_enter(struct vnode *dvp, struct componentname *cnp,
    uint64_t gen)
{
	znode_t *dzp = VTOZ(dvp);
	boolean_t entered = B_FALSE;

	mutex_enter(&dzp->z_negcache_lock);
	if (dzp->z_negcache_gen == gen) {
		cache_enter(dvp, NULL, cnp);
		entered = B_TRUE;
	}
	mutex_exit(&dzp->z_negcache_lock);

	return (entered);
}

static void
zfs_purge_negatives(struct vnode *dvp)
{
	znode_t *dzp = VTOZ(dvp);

	mutex_enter(&dzp->z_negcache_lock);
	atomic_store_64(&dzp->z_negcache_gen, dzp->z_negcache_gen + 1);
	cache_purge_negatives(dvp);
	mutex_exit(&dzp->z_negcache_lock);
}

static int
zfs_purgevfs_impl(struct vnode *vp, void *arg)
{
	(void) arg;

	cache_purge(vp);
	if (vnode_isdir(vp) && VTOZ(vp) != NULL)
		zfs_purge_negatives(vp);
	else
		cache_purge_negatives(vp);

	return (VNODE_RETURNED);
}

/*
 * Like spl_cache_purgevfs(), but advances each directory's negative-cache
 * generation so that a lookup which found nothing before the invalidation
 * (snapdir visibility change, rollback, receive) cannot enter its negative
 * entry after it.
 */
void
zfs_purgevfs(mount_t mp, boolean_t reload)
{
	(void) vnode_iterate(mp, reload ? VNODE_RELOAD : 0,
	    zfs_purgevfs_impl, NULL);
}

/*
 * com.apple.disable.spotlight
 *
 * Spotlight keeps its index in .Spotlight-V100 and fseventsd its log in
 * .fseventsd, both in the root directory of a volume, and both can hold up
 * an unmount or an export. The property hides either or both names in the
 * root directory of a dataset: they cannot be created there, and one that
 * exists on disk is neither listed nor found by a lookup. In any other
 * directory they are ordinary names. The values "on" and "neverindex"
 * also show a synthetic .metadata_never_index there (zfs_neverindex.c);
 * "neverindex" hides nothing. The zfs_disable_spotlight tunable adds to
 * the property on every mount: 2 as "dirs", any other non-zero value as
 * "on".
 */
static const struct {
	const char	*zsn_name;
	size_t		zsn_len;
	uint_t		zsn_bit;
} zfs_spotlight_names[] = {
	{ ".fseventsd", sizeof (".fseventsd") - 1,
	    ZFS_SPOTLIGHT_FSEVENTSD },
	{ ".Spotlight-V100", sizeof (".Spotlight-V100") - 1,
	    ZFS_SPOTLIGHT_V100 },
	{ ".metadata_never_index", sizeof (".metadata_never_index") - 1,
	    ZFS_SPOTLIGHT_NEVERINDEX },
};

#define	ZFS_SPOTLIGHT_NNAMES \
	(sizeof (zfs_spotlight_names) / sizeof (zfs_spotlight_names[0]))

/* The bits a value of the property stands for. */
uint_t
zfs_spotlight_prop_bits(uint64_t value)
{
	switch (value) {
	case ZFS_DISABLE_SPOTLIGHT_DIRS:
		return (ZFS_SPOTLIGHT_DIRS);
	case ZFS_DISABLE_SPOTLIGHT_FSEVENTSD:
		return (ZFS_SPOTLIGHT_FSEVENTSD);
	case ZFS_DISABLE_SPOTLIGHT_INDEX:
		return (ZFS_SPOTLIGHT_V100);
	case ZFS_DISABLE_SPOTLIGHT_ON:
		return (ZFS_SPOTLIGHT_ALL);
	case ZFS_DISABLE_SPOTLIGHT_NEVERINDEX:
		return (ZFS_SPOTLIGHT_NEVERINDEX);
	case ZFS_DISABLE_SPOTLIGHT_OFF:
	default:
		return (0);
	}
}

/*
 * The bits a value of the zfs_disable_spotlight tunable adds to every
 * mount: 2 hides the two directories (as the property value "dirs"), any
 * other non-zero value also shows .metadata_never_index (as "on").
 */
uint_t
zfs_spotlight_tunable_bits(unsigned int value)
{
	switch (value) {
	case 0:
		return (0);
	case 2:
		return (ZFS_SPOTLIGHT_DIRS);
	default:
		return (ZFS_SPOTLIGHT_ALL);
	}
}

/*
 * The effective mode of a mount. Call it once per operation and use the
 * result throughout, so that one operation sees one mode.
 */
uint_t
zfs_spotlight_bits(zfsvfs_t *zfsvfs)
{
	return (zfs_spotlight_tunable_bits(zfs_disable_spotlight) |
	    zfs_spotlight_prop_bits(zfsvfs->z_spotlight));
}

/*
 * The bit governing a component name in directory dzp, or 0: the names
 * are special only in the root directory of a dataset. The name need not
 * be NUL-terminated.
 *
 * The names are ASCII, which every Unicode normalization form leaves as
 * it is, so only case needs care. A dataset with casesensitivity=mixed
 * matches case in ZFS lookups but tells macOS that it is case-insensitive
 * (no VOL_CAP_FMT_CASE_SENSITIVE), so it is folded like an insensitive
 * one.
 */
uint_t
zfs_spotlight_name(znode_t *dzp, const char *name, size_t namelen)
{
	zfsvfs_t *zfsvfs = dzp->z_zfsvfs;
	boolean_t fold;

	if (zfsvfs == NULL || dzp->z_id != zfsvfs->z_root || name == NULL)
		return (0);

	fold = (zfsvfs->z_case != ZFS_CASE_SENSITIVE);
	for (size_t i = 0; i < ZFS_SPOTLIGHT_NNAMES; i++) {
		const char *s = zfs_spotlight_names[i].zsn_name;
		size_t j;

		if (namelen != zfs_spotlight_names[i].zsn_len)
			continue;
		for (j = 0; j < namelen; j++) {
			char a = name[j], b = s[j];

			if (fold && a >= 'A' && a <= 'Z')
				a += 'a' - 'A';
			if (fold && b >= 'A' && b <= 'Z')
				b += 'a' - 'A';
			if (a != b)
				break;
		}
		if (j == namelen)
			return (zfs_spotlight_names[i].zsn_bit);
	}
	return (0);
}

/*
 * What a lookup of a name in the root directory gets when the mode in
 * bits (zfs_spotlight_bits()) hides it; which is zfs_spotlight_name().
 * Returns 0 when the name is not hidden.
 *
 * Creating the name, or renaming onto it, fails with EINVAL, as mkdir has
 * always done under zfs_disable_spotlight. Anything else finds nothing
 * (ENOENT), also when the directory exists on disk; zfs_readdir() hides
 * the entry through zfs_spotlight_hidden(), which asks this function.
 *
 * The alternative policy, refusing creation only and letting an existing
 * directory through, is to return 0 instead of ENOENT at the end.
 */
int
zfs_spotlight_lookup_error(uint_t bits, uint_t which, uint32_t nameiop,
    uint32_t cnflags)
{
	if ((bits & which & ZFS_SPOTLIGHT_DIRS) == 0)
		return (0);
	if ((cnflags & ISLASTCN) && (nameiop == CREATE || nameiop == RENAME))
		return (SET_ERROR(EINVAL));
	return (SET_ERROR(ENOENT));
}

/*
 * Whether readdir leaves out an on-disk entry of the root directory: one
 * that a plain lookup does not find, and a real .metadata_never_index
 * while the synthetic one shadows it.
 */
boolean_t
zfs_spotlight_hidden(uint_t bits, uint_t which)
{
	if ((bits & which & ZFS_SPOTLIGHT_NEVERINDEX) != 0)
		return (B_TRUE);
	return (zfs_spotlight_lookup_error(bits, which, LOOKUP,
	    ISLASTCN) != 0);
}

/*
 * Refuse to create, link or rename to or from a blocked name in the root
 * directory: EINVAL for a hidden directory name, EPERM for
 * .metadata_never_index while the synthetic file is shown.
 * zfs_vnop_lookup() has normally answered already, but the mode can
 * change between the lookup and the operation, and zfs_rename() looks the
 * names up again itself, so a real file of that name must not be reached.
 */
int
zfs_spotlight_refuse(struct vnode *dvp, struct componentname *cnp)
{
	znode_t *dzp = VTOZ(dvp);
	uint_t which, bits;

	if (dzp == NULL || cnp == NULL)
		return (0);
	which = zfs_spotlight_name(dzp, cnp->cn_nameptr, cnp->cn_namelen);
	if (which == 0)
		return (0);
	bits = zfs_spotlight_bits(dzp->z_zfsvfs);
	if ((which & bits & ZFS_SPOTLIGHT_DIRS) != 0)
		return (SET_ERROR(EINVAL));
	if ((which & bits & ZFS_SPOTLIGHT_NEVERINDEX) != 0)
		return (SET_ERROR(EPERM));
	return (0);
}

/*
 * Refuse remove and rmdir of .metadata_never_index by name in the root
 * while the synthetic file shadows a real one: zfs_remove() and
 * zfs_rmdir() look the name up in the directory themselves. The hidden
 * directory names are left to zfs_vnop_lookup(), so that the policy for
 * an existing directory stays in zfs_spotlight_lookup_error().
 */
int
zfs_spotlight_refuse_remove(struct vnode *dvp, struct componentname *cnp)
{
	znode_t *dzp = VTOZ(dvp);
	uint_t which;

	if (dzp == NULL || cnp == NULL)
		return (0);
	which = zfs_spotlight_name(dzp, cnp->cn_nameptr, cnp->cn_namelen);
	if ((which & ZFS_SPOTLIGHT_NEVERINDEX) != 0 &&
	    (zfs_spotlight_bits(dzp->z_zfsvfs) & ZFS_SPOTLIGHT_NEVERINDEX) != 0)
		return (SET_ERROR(EPERM));
	return (0);
}

/*
 * Drop what a change of the effective mode of a mount makes stale from
 * xnu's name cache: namei() answers a plain lookup from the cache without
 * calling zfs_vnop_lookup(), so a cached .fseventsd would stay visible
 * after it became hidden.
 *
 * cache_purge() of the root drops every name cached in it. A lookup that
 * was already past zfs_vnop_lookup() when the mode changed could still
 * enter its result afterwards, unless the root's name-cache generation
 * has moved on: cache_purge() of a vnode advances the generation of its
 * parent, so the in-core vnodes of the names on disk are purged first.
 * Last, the root's negative entries go, with its negative-cache generation
 * advanced (zfs_purge_negatives()).
 *
 * zfs_purgevfs() would do too much: it purges every vnode of the mount.
 *
 * This takes vnodes, may create them and may wait for one being
 * reclaimed, which can wait for a txg: it must not run in syncing
 * context, where property callbacks run. They use
 * zfs_spotlight_purge_async().
 */
void
zfs_spotlight_purge(zfsvfs_t *zfsvfs)
{
	char name[MAXNAMELEN];
	znode_t *rootzp, *zp;

	if (zfs_enter(zfsvfs, FTAG) != 0)
		return;

	/*
	 * The synthetic .metadata_never_index goes when the mode no longer
	 * shows it; one that is open keeps working until closed, as does an
	 * open real file of that name while it is shadowed.
	 */
	if ((zfs_spotlight_bits(zfsvfs) & ZFS_SPOTLIGHT_NEVERINDEX) == 0)
		zfs_neverindex_recycle(zfsvfs);

	if (zfs_zget(zfsvfs, zfsvfs->z_root, &rootzp) != 0) {
		zfs_exit(zfsvfs, FTAG);
		return;
	}

	for (size_t i = 0; i < ZFS_SPOTLIGHT_NNAMES; i++) {
		(void) strlcpy(name, zfs_spotlight_names[i].zsn_name,
		    sizeof (name));
		if (zfs_dirlook(rootzp, name, &zp, 0, NULL, NULL) != 0)
			continue;
		if (ZTOV(zp) != NULL)
			cache_purge(ZTOV(zp));
		zrele(zp);
	}

	cache_purge(ZTOV(rootzp));
	zfs_purge_negatives(ZTOV(rootzp));

	zrele(rootzp);
	zfs_exit(zfsvfs, FTAG);
}

static int
zfs_spotlight_purge_callback(mount_t mp, void *arg)
{
	zfsvfs_t *zfsvfs = zfs_vnode_cap_zfsvfs(mp);

	(void) arg;
	if (zfsvfs != NULL)
		zfs_spotlight_purge(zfsvfs);
	return (VFS_RETURNED);
}

/* Purge every mounted ZFS file system, snapshots included. */
void
zfs_spotlight_purge_all(void)
{
	vfs_iterate(LK_NOWAIT, zfs_spotlight_purge_callback, NULL);
}

/*
 * zfs_spotlight_purge_all() from a task. A request made while one is
 * pending is folded into it; the flag is cleared before the task purges,
 * so a request made while it runs gets a task of its own.
 */
static volatile uint_t zfs_spotlight_purge_pending = 0;

static void
zfs_spotlight_purge_task(void *arg)
{
	(void) arg;
	(void) atomic_swap_uint(&zfs_spotlight_purge_pending, 0);
	zfs_spotlight_purge_all();
}

void
zfs_spotlight_purge_async(void)
{
	if (atomic_cas_uint(&zfs_spotlight_purge_pending, 0, 1) != 0)
		return;
	if (taskq_dispatch(system_taskq, zfs_spotlight_purge_task, NULL,
	    TQ_SLEEP) == TASKQID_INVALID)
		(void) atomic_swap_uint(&zfs_spotlight_purge_pending, 0);
}

int
zfs_vnop_lookup(struct vnop_lookup_args *ap)
#if 0
	struct vnop_lookup_args {
		struct vnode	*a_dvp;
		struct vnode	**a_vpp;
		struct componentname *a_cnp;
		vfs_context_t	a_context;
	};
#endif
{
	struct componentname *cnp = ap->a_cnp;
	DECLARE_CRED(ap);
	int error;
	znode_t *zp = NULL;
	int direntflags = 0;
	char *filename = NULL;
	int filename_num_bytes = 0;
	uint_t spotlight_which;

	*ap->a_vpp = NULL;	/* In case we return an error */

	/*
	 * Darwin uses namelen as an optimisation, for example it can be
	 * set to 5 for the string "alpha/beta" to look up "alpha". In this
	 * case we need to copy it out to null-terminate.
	 * Since cn2 below needs it to be separate to given cnp, we always
	 * allocate it.
	 */
	// filename_num_bytes = cnp->cn_namelen + 1;
	// filename = (char *)kmem_alloc(filename_num_bytes, KM_SLEEP);
	filename_num_bytes = MAXPATHLEN;
	filename = kmem_cache_alloc(vnop_lookup_cache, KM_SLEEP);
	memcpy(filename, cnp->cn_nameptr, cnp->cn_namelen);
	filename[cnp->cn_namelen] = '\0';

	/*
	 * A name hidden by com.apple.disable.spotlight is refused before the
	 * name cache is asked, and no negative entry is made for it, so that
	 * nothing cached about it outlives a change of mode.
	 */
	spotlight_which = zfs_spotlight_name(VTOZ(ap->a_dvp), filename,
	    cnp->cn_namelen);
	if (spotlight_which != 0) {
		/*
		 * Never name-cached, in any mode, positive or negative (as
		 * hfs_lookup() does for its reserved names): xnu enters a
		 * found vnode only with MAKEENTRY, and so does the negative
		 * entry below. A lookup in flight across a change of mode
		 * then cannot leave an entry that outlives the change.
		 */
		cnp->cn_flags &= ~MAKEENTRY;
		error = zfs_spotlight_lookup_error(
		    zfs_spotlight_bits(VTOZ(ap->a_dvp)->z_zfsvfs),
		    spotlight_which, cnp->cn_nameiop, cnp->cn_flags);
		if (error != 0)
			goto exit;
	}

	/*
	 * While shown, .metadata_never_index in the root is the synthetic
	 * file, for every kind of lookup, and a real file of that name is
	 * out of reach. Its vnode is never name-cached (VNFS_CANTCACHE), so
	 * every lookup of the name comes here. Removing, renaming or linking
	 * it is refused by identity (zfs_neverindex_is()).
	 */
	if ((spotlight_which & ZFS_SPOTLIGHT_NEVERINDEX) != 0 &&
	    (zfs_spotlight_bits(VTOZ(ap->a_dvp)->z_zfsvfs) &
	    ZFS_SPOTLIGHT_NEVERINDEX) != 0) {
		error = zfs_neverindex_get(VTOZ(ap->a_dvp)->z_zfsvfs,
		    ap->a_dvp, ap->a_vpp);
		goto exit;
	}

	/*
	 * cache_lookup() returns 0 for no-entry
	 * -1 for cache found (a_vpp set)
	 * ENOENT for negative cache
	 */
	error = cache_lookup(ap->a_dvp, ap->a_vpp, cnp);
	if (error) {
		/* We found a cache entry, positive or negative. */
		if (error == -1) {	/* Positive entry? */
			error = 0;
			goto exit;	/* Positive cache, return it */
		}
		/* Negatives are only followed if not CREATE, from HFS+. */
		if (cnp->cn_nameiop != CREATE)
			goto exit; /* Negative cache hit */
	}

	dprintf("+vnop_lookup '%s'\n", filename);

	/*
	 * 'cnp' passed to us is 'readonly' as XNU does not expect a return
	 * name, but most likely expects it correct in getattr.
	 */
	struct componentname cn2;
	cn2.cn_nameptr = filename;
	cn2.cn_namelen = cnp->cn_namelen;
	cn2.cn_pnlen = filename_num_bytes;
	cn2.cn_nameiop = cnp->cn_nameiop;
	cn2.cn_flags = cnp->cn_flags;

	/* Sampled before zfs_lookup(); see zfs_negcache_enter(). */
	uint64_t negcache_gen = zfs_negcache_gen(ap->a_dvp);

	error = zfs_lookup(VTOZ(ap->a_dvp), filename, &zp, /* flags */ 0, cr,
	    &direntflags, &cn2);

	/* flags can be LOOKUP_XATTR | FIGNORECASE */
	if (error == 0)
		*ap->a_vpp = ZTOV(zp);
	else if (error == ENOTSUP) // formD return for not enough space
		error = ENAMETOOLONG;

	/*
	 * XNU's VFS layer only enters positive name-cache entries; negative
	 * entries are added here, guarded against concurrent creates by
	 * zfs_negcache_enter().
	 */
	if (error == ENOENT) {
		/* The last component of a create or rename target */
		if ((ap->a_cnp->cn_nameiop == CREATE ||
		    ap->a_cnp->cn_nameiop == RENAME) &&
		    (cnp->cn_flags & ISLASTCN)) {
			error = EJUSTRETURN;
			goto exit;
		}
		/* Insert name into cache (non-existent) */
		if ((cnp->cn_flags & MAKEENTRY) &&
		    ap->a_cnp->cn_nameiop != CREATE) {
			if (zfs_negcache_enter(ap->a_dvp, ap->a_cnp,
			    negcache_gen)) {
				dprintf("Negative-cache made for '%s'\n",
				    filename);
			} else {
				dprintf("Negative-cache skipped for '%s': "
				    "directory changed\n", filename);
			}
		}
	}

exit:

	// If cache_lookup() found it, set zp to it.
	if (*ap->a_vpp != NULL && zp == NULL)
		zp = VTOZ(*ap->a_vpp);

	if (error == 0 && (zp != NULL) && !zfs_neverindex_is(*ap->a_vpp))
		zfs_cache_name(*ap->a_vpp, ap->a_dvp, filename);

	dprintf("-vnop_lookup %d : dvp %llu '%s'\n", error,
	    VTOZ(ap->a_dvp)->z_id, filename);

	// kmem_free(filename, filename_num_bytes);
	kmem_cache_free(vnop_lookup_cache, filename);

	return (error);
}

/*
 * XNU passes the ACL of a new object to create and mkdir in va_acl: the
 * entries given to openx_np(2) or mkdirx_np(2), followed by the ones XNU
 * inherits from the parent, which it marks KAUTH_ACE_INHERITED.
 * zfs_create() and zfs_mkdir() do not look at va_acl. If it is left
 * unsupported XNU writes it to the xattr com.apple.system.Security
 * instead, where nothing reads it, as getattr answers va_acl from the
 * znode.
 *
 * Inheritance stays with ZFS, which has already given the new object the
 * entries the aclinherit property allows. Only the explicit entries are
 * taken from va_acl and put in front of those, through the setattr path,
 * which knows how to translate them.
 */
int zfs_vnop_setattr(struct vnop_setattr_args *ap);

static void
zfs_vnop_newobj_acl(struct vnode *vp, vattr_t *vap, vfs_context_t ctx)
{
	kauth_acl_t in, cur = NULL, acl;
	int i, n = 0, nexplicit = 0, ncur = 0;
	vattr_t ava;
	struct vnop_setattr_args sa;

	/* Derived from uid and gid, see zfs_vnop_setattr(). */
	if (VATTR_IS_ACTIVE(vap, va_uuuid))
		VATTR_SET_SUPPORTED(vap, va_uuuid);
	if (VATTR_IS_ACTIVE(vap, va_guuid))
		VATTR_SET_SUPPORTED(vap, va_guuid);

	if (!VATTR_IS_ACTIVE(vap, va_acl))
		return;

	in = vap->va_acl;
	if (in != (kauth_acl_t)KAUTH_FILESEC_NONE &&
	    in->acl_entrycount != KAUTH_FILESEC_NOACL) {
		for (i = 0; i < in->acl_entrycount; i++) {
			if (!(in->acl_ace[i].ace_flags & KAUTH_ACE_INHERITED))
				nexplicit++;
		}
	}
	if (nexplicit == 0) {
		VATTR_SET_SUPPORTED(vap, va_acl);
		return;
	}

	if (zfs_macos_getacl(VTOZ(vp), &cur, B_TRUE, NULL) != 0)
		cur = NULL;
	if (cur != NULL && cur->acl_entrycount != KAUTH_FILESEC_NOACL)
		ncur = cur->acl_entrycount;

	acl = kauth_acl_alloc(nexplicit + ncur);
	if (acl != NULL) {
		for (i = 0; i < in->acl_entrycount; i++) {
			if (!(in->acl_ace[i].ace_flags & KAUTH_ACE_INHERITED))
				acl->acl_ace[n++] = in->acl_ace[i];
		}
		for (i = 0; i < ncur; i++)
			acl->acl_ace[n++] = cur->acl_ace[i];
		acl->acl_entrycount = n;
		acl->acl_flags = in->acl_flags;

		VATTR_INIT(&ava);
		VATTR_SET(&ava, va_acl, acl);
		sa.a_desc = &vnop_setattr_desc;
		sa.a_vp = vp;
		sa.a_vap = &ava;
		sa.a_context = ctx;
		if (zfs_vnop_setattr(&sa) == 0)
			VATTR_SET_SUPPORTED(vap, va_acl);
		kauth_acl_free(acl);
	}
	if (cur != NULL)
		kauth_acl_free(cur);
}

int
zfs_vnop_create(struct vnop_create_args *ap)
#if 0
	struct vnop_create_args {
		struct vnode	*a_dvp;
		struct vnode	**a_vpp;
		struct componentname *a_cnp;
		struct vnode_vattr *a_vap;
		vfs_context_t	a_context;
	};
#endif
{
	struct componentname *cnp = ap->a_cnp;
	vattr_t *vap = ap->a_vap;
	DECLARE_CRED(ap);
	vcexcl_t excl;
	int mode = 0;	/* FIXME */
	int error;
	znode_t *zp = NULL;

	dprintf("vnop_create: '%s'\n", cnp->cn_nameptr);

	if ((error = zfs_spotlight_refuse(ap->a_dvp, cnp)) != 0)
		return (error);

	/*
	 * extern int zfs_create(struct vnode *dvp, char *name, vattr_t *vap,
	 *     int excl, int mode, struct vnode **vpp, cred_t *cr);
	 */
	excl = (vap->va_vaflags & VA_EXCLUSIVE) ? EXCL : NONEXCL;

	/*
	 * This comment is from HFS: hfs_vnops.c
	 * Note that our [xnu] NFS server code does not set the
	 * VA_EXCLUSIVE flag so you cannot assume that callers don't want
	 * EEXIST errors if it's not set.  The common case, where users
	 * are calling open with the O_CREAT mode, is handled in VFS; when
	 * we return EEXIST, it will loop and do the look-up again.
	 */
	excl = EXCL;

	dprintf("*** %s: with %x: %s: mode supplied %o: UTIME_NULL is %s\n",
		__func__, excl,
		excl ? "EXCL" : "NONEXCL",
		vap->va_mode,
		vap->va_vaflags & VA_UTIMES_NULL ? "set" : "not set");

	if (VATTR_IS_ACTIVE(vap, va_access_time)) {
		ZFS_TIME_ENCODE(&vap->va_access_time, zp->z_atime);
	}


	error = zfs_create(VTOZ(ap->a_dvp), cnp->cn_nameptr, vap, excl, mode,
	    &zp, cr, 0, NULL);
	if (!error) {
		zfs_purge_negatives(ap->a_dvp);
		*ap->a_vpp = ZTOV(zp);

		// Also tell XNU what VAPs we handled.
		if (VATTR_IS_ACTIVE(vap, va_mode))
			VATTR_SET_SUPPORTED(vap, va_mode);
		if (VATTR_IS_ACTIVE(vap, va_data_size))
			VATTR_SET_SUPPORTED(vap, va_data_size);
		if (VATTR_IS_ACTIVE(vap, va_type))
			VATTR_SET_SUPPORTED(vap, va_type);
		if (VATTR_IS_ACTIVE(vap, va_uid))
			VATTR_SET_SUPPORTED(vap, va_uid);
		if (VATTR_IS_ACTIVE(vap, va_gid))
			VATTR_SET_SUPPORTED(vap, va_gid);
		if (VATTR_IS_ACTIVE(vap, va_flags))
			VATTR_SET_SUPPORTED(vap, va_flags);
		if (VATTR_IS_ACTIVE(vap, va_create_time))
			VATTR_SET_SUPPORTED(vap, va_create_time);
		if (VATTR_IS_ACTIVE(vap, va_access_time))
			VATTR_SET_SUPPORTED(vap, va_access_time);
		if (VATTR_IS_ACTIVE(vap, va_modify_time))
			VATTR_SET_SUPPORTED(vap, va_modify_time);
		if (VATTR_IS_ACTIVE(vap, va_change_time))
			VATTR_SET_SUPPORTED(vap, va_change_time);
		if (VATTR_IS_ACTIVE(vap, va_backup_time))
			VATTR_SET_SUPPORTED(vap, va_backup_time);
		zfs_vnop_newobj_acl(ZTOV(zp), vap, ap->a_context);

		uint64_t missing = 0;
		missing =
		    (vap->va_active ^ (vap->va_active & vap->va_supported));
		if (missing != 0) {
			dprintf("%s: asked %08llx replied %08llx "
			    " missing %08llx\n", __func__,
			    vap->va_active, vap->va_supported,
			    missing);
		}

		/* We need to update name here for NFS; issue #104 */
		vnode_update_identity(*ap->a_vpp, NULL,
			(const char *)ap->a_cnp->cn_nameptr,
			ap->a_cnp->cn_namelen, 0,
			VNODE_UPDATE_NAME);

		zfs_cache_created_name(zp, ap->a_dvp, cnp->cn_nameptr);
	}

	return (error);
}


/*
 * zfs_vfs_vget and getattr report the name cached by the last lookup of
 * vp (z_name_cache) and the directory of that name (z_finder_parentid)
 * as the file's name and parent.  A path built from the file id
 * (/.vol/<dev>/<id>, fsgetpath, F_GETPATH) is made of these two values.
 * When the cached name is removed, or another file is renamed over the
 * cached name, both values are cleared, and the next reader searches for
 * a name the file still has.  On a file system that folds case or
 * normalises names, the cached spelling may differ from the spelling
 * that was removed; there the two values are cleared whenever the
 * directory matches.  Clearing a pair that was still correct costs one
 * search.
 */
static void
zfs_forget_removed_name(struct vnode *vp, struct vnode *dvp, const char *name)
{
	znode_t *zp, *dzp;
	zfsvfs_t *zfsvfs;

	if (vp == NULL || dvp == NULL || name == NULL)
		return;
	zp = VTOZ(vp);
	dzp = VTOZ(dvp);
	if (zp == NULL || dzp == NULL || zfsctl_is_node(vp))
		return;
	zfsvfs = zp->z_zfsvfs;

	mutex_enter(&zp->z_lock);
	if (zp->z_name_cache[0] != 0 &&
	    (zp->z_finder_parentid == 0 ||
	    zp->z_finder_parentid == dzp->z_id) &&
	    (zfsvfs->z_case != ZFS_CASE_SENSITIVE || zfsvfs->z_norm != 0 ||
	    strcmp(zp->z_name_cache, name) == 0)) {
		zp->z_name_cache[0] = 0;
		zp->z_finder_parentid = 0;
	}
	mutex_exit(&zp->z_lock);
}

/* What zfs_fix_parent_to() found */
#define	ZFS_FIXP_NOT	0	/* the name is not this file's */
#define	ZFS_FIXP_OK	1	/* the parent names a directory with the file */
#define	ZFS_FIXP_LATER	2	/* the name is, but nothing was stored */

/*
 * A name of zp was removed from dzp, and dzp is the directory that the
 * stored parent of zp names.  If the entry 'name' in directory 'dir'
 * is zp, then either 'dir' is dzp and the stored parent is correct
 * (ZFS_FIXP_OK), or 'dir' is stored as the parent of zp (ZFS_FIXP_OK,
 * or ZFS_FIXP_LATER when no transaction could be assigned).  If the
 * entry is absent or is another file, ZFS_FIXP_NOT.
 */
static int
zfs_fix_parent_to(znode_t *zp, znode_t *dzp, uint64_t dir, char *name)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	znode_t *ldzp, *xzp = NULL;
	zfs_dirlock_t *dl;
	dmu_tx_t *tx;
	uint64_t parent;
	boolean_t waited = B_FALSE;
	int error, ret = ZFS_FIXP_NOT;

	/* The number 'dir' may by now belong to no object or to a new one */
	if (dir == dzp->z_id)
		ldzp = dzp;
	else if (zfs_zget(zfsvfs, dir, &ldzp) != 0)
		return (ZFS_FIXP_NOT);

	if (!vnode_isdir(ZTOV(ldzp)) || ldzp->z_unlinked ||
	    (ldzp->z_pflags & ZFS_XATTR))
		goto out;

top:
	xzp = NULL;
	if (zfs_dirent_lock(&dl, ldzp, name, &xzp, ZEXISTS | ZSHARED,
	    NULL, NULL) != 0)
		goto out;

	/*
	 * The directory entry is locked, so the entry names zp until
	 * the parent is stored.  A link made since the unlink has
	 * stored the new link's directory as the parent, which is a
	 * correct parent: 'dir' is stored only if the stored parent
	 * is still dzp.
	 *
	 * A transaction is not waited for while a directory entry is
	 * locked (see the top of zfs_vnops_os.c).  If the transaction
	 * cannot be assigned at once, the entry is unlocked, the wait
	 * is done, and the entry is locked and checked again, once.
	 */
	if (xzp == zp && ldzp == dzp) {
		ret = ZFS_FIXP_OK;
	} else if (xzp == zp) {
		ret = ZFS_FIXP_LATER;
		tx = dmu_tx_create(zfsvfs->z_os);
		dmu_tx_hold_sa(tx, zp->z_sa_hdl, B_FALSE);
		zfs_sa_upgrade_txholds(tx, zp);
		error = dmu_tx_assign(tx,
		    (waited ? DMU_TX_NOTHROTTLE : 0) | DMU_TX_NOWAIT);
		if (error == ERESTART && !waited) {
			zfs_dirent_unlock(dl);
			VN_RELE(ZTOV(xzp));
			waited = B_TRUE;
			dmu_tx_wait(tx);
			dmu_tx_abort(tx);
			ret = ZFS_FIXP_NOT;
			goto top;
		}
		if (error == 0) {
			mutex_enter(&zp->z_lock);
			if (sa_lookup(zp->z_sa_hdl, SA_ZPL_PARENT(zfsvfs),
			    &parent, sizeof (parent)) == 0 &&
			    parent == dzp->z_id)
				(void) sa_update(zp->z_sa_hdl,
				    SA_ZPL_PARENT(zfsvfs), &dir,
				    sizeof (dir), tx);
			mutex_exit(&zp->z_lock);
			dmu_tx_commit(tx);
			ret = ZFS_FIXP_OK;
		} else {
			dmu_tx_abort(tx);
		}
	}
	zfs_dirent_unlock(dl);
	VN_RELE(ZTOV(xzp));
out:
	if (ldzp != dzp)
		VN_RELE(ZTOV(ldzp));
	return (ret);
}

/*
 * A name of vp was removed from dvp, and vp has other names.
 * zfs_link_destroy() does not change the stored parent of vp, here as
 * in every other OpenZFS port.  If the stored parent names dvp and dvp
 * has no other entry for vp, the stored parent no longer leads to vp,
 * and nothing else on disk says which directories hold vp.
 *
 * The mount's table of hard links has a record for each name of vp that
 * was linked or looked up since the mount.  The directory of one such
 * name, checked under the directory entry lock, is stored as the new
 * parent.  Each record tried costs one lookup by name, so the cost does
 * not depend on the size of the directories.  A record whose name is no
 * longer an entry for vp is removed from the table.
 *
 * When the table has no record that is still true (the other links were
 * made before the mount and have not been looked up since), the stored
 * parent stays wrong until a lookup by name finds vp: see
 * zfs_cache_name() and zfs_znode_find_name().
 */
/*
 * No record of the table led to a name of zp.  Try the directories of
 * the file's hint (see zfs_vnops_osx_xattr.c), from which the name just
 * removed from dzp has been subtracted.
 *
 * An exact count for dzp says without a search whether zp has another
 * name in dzp.  Every other directory of the hint is searched for an
 * entry of zp, and the entry is locked and checked before the
 * directory is stored as the parent.  Directories that have no entry
 * for zp are taken out of the hint.
 *
 * The search of a directory costs time in proportion to the number of
 * entries of the directory.  A directory with more than
 * zfs_linkdirs_search_max entries is not searched here: the stored
 * parent stays as it is, the hint stays, ZFS_FIXP_LATER is returned,
 * and the first lookup of the file by id searches the directory (see
 * zfs_znode_find_name()).
 */
static int
zfs_fix_parent_hint(znode_t *zp, znode_t *dzp)
{
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	linkdir_t *ld;
	linkdir_op_t *ops;
	char *name;
	uint64_t c, entries;
	boolean_t later = B_FALSE, believed = B_FALSE;
	int n, i, nops = 0, r = ZFS_FIXP_NOT;

	n = zfs_linkdirs_get(zp, &ld);
	if (n == 0)
		return (r);
	name = kmem_alloc(MAXPATHLEN, KM_SLEEP);
	ops = kmem_alloc(n * sizeof (linkdir_op_t), KM_SLEEP);

	for (i = 0; i < n && r == ZFS_FIXP_NOT; i++) {
		c = ld[i].ld_count;
		if (ld[i].ld_dir == dzp->z_id &&
		    !(c & ZFS_LINKDIR_ATLEAST)) {
			/*
			 * The count says that another name is in dzp.
			 * A count can be too high (a subtraction lost
			 * in a crash, a name removed by another
			 * port): a small directory is searched, which
			 * ends at the first name of the file.
			 */
			if (c == 0)
				continue;
			if (zfs_dir_entries(zfsvfs, dzp->z_id,
			    &entries) == 0 &&
			    entries > zfs_linkdirs_search_max) {
				/*
				 * Too large to search.  While several
				 * names remain the count is believed.
				 * When one name is left the caller
				 * removes the hint if told that the
				 * parent is right: the other
				 * directories of the hint are searched
				 * first, and a name found in one of
				 * them is stored as the parent.
				 */
				if (zp->z_links > 1)
					r = ZFS_FIXP_OK;
				else
					believed = B_TRUE;
			} else if (zfs_dir_name_of(zfsvfs, dzp->z_id,
			    zp->z_id, name) == 0) {
				r = ZFS_FIXP_OK;
			} else {
				ops[nops].lo_op = LD_DROP;
				ops[nops++].lo_dir = dzp->z_id;
			}
			continue;
		}
		if (zfs_dir_entries(zfsvfs, ld[i].ld_dir, &entries) == 0 &&
		    entries > zfs_linkdirs_search_max) {
			later = B_TRUE;
			continue;
		}
		if (zfs_dir_name_of(zfsvfs, ld[i].ld_dir, zp->z_id,
		    name) == 0) {
			r = zfs_fix_parent_to(zp, dzp, ld[i].ld_dir, name);
		} else {
			ops[nops].lo_op = LD_DROP;
			ops[nops++].lo_dir = ld[i].ld_dir;
		}
	}
	if (nops > 0)
		(void) zfs_linkdirs_change(zp, ops, nops, B_TRUE);

	kmem_free(ops, n * sizeof (linkdir_op_t));
	kmem_free(name, MAXPATHLEN);
	zfs_linkdirs_free(ld, n);
	/*
	 * Nothing was seen.  If a directory of the hint was too large
	 * to search, the hint stays.  Otherwise a count for dzp that
	 * was believed is all that is known, and dzp is the parent.
	 */
	if (r == ZFS_FIXP_NOT && later)
		r = ZFS_FIXP_LATER;
	else if (r == ZFS_FIXP_NOT && believed)
		r = ZFS_FIXP_OK;
	return (r);
}

/*
 * Whether the directory that the stored parent of zp names holds a
 * name of zp, as far as that can be told cheaply: by a record of the
 * table that names the directory, or by a search of the directory if
 * the directory has at most zfs_linkdirs_search_max entries.
 */
static boolean_t
zfs_parent_holds_file(zfsvfs_t *zfsvfs, znode_t *zp, uint64_t parent)
{
	hardlink_ref_t refs[ZFS_HARDLINK_REFS];
	boolean_t found = B_FALSE;
	uint64_t count;
	int i, n;

	n = zfs_hardlink_list(zfsvfs, zp->z_id, refs, ZFS_HARDLINK_REFS);
	for (i = 0; i < n && !found; i++)
		found = (refs[i].hr_parent == parent &&
		    zfs_dir_has_name(zfsvfs, parent, refs[i].hr_name,
		    zp->z_id));
	zfs_hardlink_list_free(refs, n);
	if (!found && zfs_dir_entries(zfsvfs, parent, &count) == 0 &&
	    count <= zfs_linkdirs_search_max) {
		char *name = kmem_alloc(MAXPATHLEN, KM_SLEEP);

		found = (zfs_dir_name_of(zfsvfs, parent, zp->z_id,
		    name) == 0);
		kmem_free(name, MAXPATHLEN);
	}
	return (found);
}

static int
zfs_remove_fix_parent(struct vnode *vp, struct vnode *dvp)
{
	hardlink_ref_t refs[ZFS_HARDLINK_REFS];
	znode_t *zp, *dzp;
	zfsvfs_t *zfsvfs;
	uint64_t parent = 0;
	int i, n, gone, rounds = 0, r = ZFS_FIXP_NOT;

	if (vp == NULL || dvp == NULL || !vnode_isreg(vp))
		return (ZFS_FIXP_OK);
	zp = VTOZ(vp);
	dzp = VTOZ(dvp);
	if (zp == NULL || dzp == NULL || zfsctl_is_node(vp))
		return (ZFS_FIXP_OK);
	zfsvfs = zp->z_zfsvfs;

	if (zfs_enter_verify_zp(zfsvfs, zp, FTAG) != 0)
		return (ZFS_FIXP_OK);

	if (zp->z_unlinked || (zp->z_pflags & ZFS_XATTR) ||
	    zfs_is_readonly(zfsvfs) ||
	    sa_lookup(zp->z_sa_hdl, SA_ZPL_PARENT(zfsvfs),
	    &parent, sizeof (parent)) != 0) {
		zfs_exit(zfsvfs, FTAG);
		return (ZFS_FIXP_OK);
	}

	/*
	 * The name was not in the directory that the stored parent
	 * names.  While several names remain, nothing here depends on
	 * the stored parent.  When one name is left the caller removes
	 * the hint, which is right only if the stored parent names the
	 * directory of that name.  Another port, or an earlier unlink
	 * that ended with ZFS_FIXP_LATER, can have left the stored
	 * parent wrong: the hint is then the only pointer to the name
	 * and must stay.
	 */
	if (parent != dzp->z_id) {
		if (zp->z_links == 1 &&
		    !zfs_parent_holds_file(zfsvfs, zp, parent))
			r = ZFS_FIXP_LATER;
		else
			r = ZFS_FIXP_OK;
		zfs_exit(zfsvfs, FTAG);
		return (r);
	}

	/*
	 * The records are looked at a few at a time; one that is no
	 * longer true is dropped, so that the next few come up.
	 */
	do {
		gone = 0;
		n = zfs_hardlink_list(zfsvfs, zp->z_id, refs,
		    ZFS_HARDLINK_REFS);
		for (i = 0; i < n && r != ZFS_FIXP_OK; i++) {
			r = zfs_fix_parent_to(zp, dzp, refs[i].hr_parent,
			    refs[i].hr_name);
			if (r == ZFS_FIXP_NOT && zfs_hardlink_remove(zfsvfs,
			    refs[i].hr_parent, zp->z_id, refs[i].hr_name))
				gone++;
		}
		zfs_hardlink_list_free(refs, n);
	} while (r != ZFS_FIXP_OK && n == ZFS_HARDLINK_REFS && gone > 0 &&
	    ++rounds < 1024);

	if (r == ZFS_FIXP_NOT)
		r = zfs_fix_parent_hint(zp, dzp);

	zfs_exit(zfsvfs, FTAG);
	return (r);
}

/*
 * vp lost the name in dvp, to a remove or to a rename over it.
 */
static void
zfs_lost_name(struct vnode *vp, struct vnode *dvp, char *name)
{
	boolean_t last, later;

	if (vp == NULL || dvp == NULL || VTOZ(vp) == NULL ||
	    VTOZ(dvp) == NULL || !vnode_isreg(vp) || zfsctl_is_node(vp))
		return;

	(void) zfs_hardlink_remove(VTOZ(vp)->z_zfsvfs, VTOZ(dvp)->z_id,
	    VTOZ(vp)->z_id, name);
	zfs_forget_removed_name(vp, dvp, name);

	/*
	 * zfs_remove() or zfs_rename() took the name out of the file's
	 * hint in its transaction.  When one name is left the hint is
	 * removed below, after its last use.
	 *
	 * z_links is read without z_lock here.  Each unlink reads it
	 * after its own decrement, so of two unlinks at once the later
	 * one sees the final count; a link at the same moment can hide
	 * "one name left" from both, and the hint then stays, which
	 * costs space and not correctness.
	 */
	last = (VTOZ(vp)->z_links == 1);
	later = (zfs_remove_fix_parent(vp, dvp) == ZFS_FIXP_LATER);

	/*
	 * One name is left: the file is an ordinary file again, known
	 * by its file id, as on APFS.  The record of the remaining name
	 * stays, so that the link id the name had still leads to the
	 * file, also as on APFS.
	 */
	if (last && !VTOZ(vp)->z_unlinked) {
		/*
		 * The hint is still needed if the parent was not put
		 * right.  zfs_repair_parent() removes the hint at the
		 * next lookup of the name, while this znode is loaded.
		 */
		if (later)
			VTOZ(vp)->z_linkdirs_kept = B_TRUE;
		if (!later) {
			linkdir_op_t op = { LD_CLEAR, 0 };

			(void) zfs_linkdirs_change(VTOZ(vp), &op, 1,
			    B_TRUE);
		}
		mutex_enter(&VTOZ(vp)->z_lock);
		VTOZ(vp)->z_finder_hardlink = FALSE;
		mutex_exit(&VTOZ(vp)->z_lock);
	}
}

/*
 * A rename from one name of vp to another name of vp.  When the two
 * names are two directory entries, zfs_rename() changes nothing and
 * both names remain.  When the two names are one entry spelled
 * differently, on a file system that folds case, the entry is renamed.
 * In both cases 'name' in dvp is a name of vp afterwards, and no other
 * file lost a name.  Record the name; a record of the old spelling, if
 * any, is checked against the directory before use like every record.
 */
static void
zfs_renamed_same_file(struct vnode *vp, struct vnode *dvp, char *name)
{
	znode_t *zp;

	if (vp == NULL || dvp == NULL || VTOZ(vp) == NULL ||
	    VTOZ(dvp) == NULL || !vnode_isreg(vp) || zfsctl_is_node(vp) ||
	    zfsctl_is_node(dvp))
		return;
	zp = VTOZ(vp);
	if (zp->z_links > 1 && !(zp->z_pflags & ZFS_XATTR))
		(void) zfs_hardlink_add(zp->z_zfsvfs, VTOZ(dvp)->z_id,
		    zp->z_id, name, 0);
}

/*
 * A name of vp was renamed.  The record of the old name in the table of
 * hard links becomes the record of the new name and keeps the link id.
 * When the table had no record of the old name and vp has several
 * names, a record is made for the new name.
 */
static int zfs_rename_hardlink(struct vnode *vp, struct vnode *tvp,
    struct vnode *fdvp, struct vnode *tdvp,
    char *from, char *to)
{
	uint64_t parent_fid, parent_tid;
	znode_t *zp;
	zfsvfs_t *zfsvfs;

	if (!vp || !VTOZ(vp) || !vnode_isreg(vp) || zfsctl_is_node(vp))
		return (0);
	zp = VTOZ(vp);
	zfsvfs = zp->z_zfsvfs;

	if (!fdvp || !VTOZ(fdvp))
		return (0);
	parent_fid = VTOZ(fdvp)->z_id;

	if (!tdvp || !VTOZ(tdvp)) {
		parent_tid = parent_fid;
	} else {
		parent_tid = VTOZ(tdvp)->z_id;
	}

	/* zfs_rename() changed the file's hint in its transaction */

	if (zfs_hardlink_rename(zfsvfs, zp->z_id, parent_fid, from,
	    parent_tid, to))
		return (1);
	if (zp->z_links > 1)
		(void) zfs_hardlink_add(zfsvfs, parent_tid, zp->z_id, to, 0);
	return (0);
}

int
zfs_vnop_remove(struct vnop_remove_args *ap)
#if 0
	struct vnop_remove_args {
		struct vnode	*a_dvp;
		struct vnode	*a_vp;
		struct componentname *a_cnp;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_remove: %p (%s)\n", ap->a_vp, ap->a_cnp->cn_nameptr);

	/* The synthetic .metadata_never_index, or a real one it shadows */
	if (zfs_neverindex_is(ap->a_vp))
		return (SET_ERROR(EPERM));
	if ((error = zfs_spotlight_refuse_remove(ap->a_dvp, ap->a_cnp)) != 0)
		return (error);

	/*
	 * extern int zfs_remove ( struct vnode *dvp, char *name, cred_t *cr,
	 *     caller_context_t *ct, int flags);
	 */
	error = zfs_remove(VTOZ(ap->a_dvp), ap->a_cnp->cn_nameptr, cr,
	    /* flags */0);
	if (!error) {
		cache_purge(ap->a_vp);

		zfs_lost_name(ap->a_vp, ap->a_dvp, ap->a_cnp->cn_nameptr);
	} else {
		dprintf("%s error %d\n", __func__, error);
	}

	return (error);
}

int
zfs_vnop_mkdir(struct vnop_mkdir_args *ap)
#if 0
	struct vnop_mkdir_args {
		struct vnode	*a_dvp;
		struct vnode	**a_vpp;
		struct componentname *a_cnp;
		struct vnode_vattr *a_vap;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_mkdir '%s'\n", ap->a_cnp->cn_nameptr);

	/* .fseventsd and .Spotlight-V100, in the root directory only */
	if ((error = zfs_spotlight_refuse(ap->a_dvp, ap->a_cnp)) != 0)
		return (error);
	if (zfs_disable_trashes) {
		/* Let's deny OS X .trashes */
	    if (ap->a_cnp->cn_nameptr &&
		    strcmp(ap->a_cnp->cn_nameptr, ".Trashes") == 0)
			return (EINVAL);
	}
	/*
	 * extern int zfs_mkdir(struct vnode *dvp, char *dirname, vattr_t *vap,
	 *     struct vnode **vpp, cred_t *cr, caller_context_t *ct, int flags,
	 *     vsecattr_t *vsecp);
	 */
	znode_t *zp = NULL;
	ap->a_vap->va_mode |= S_IFDIR;
	error = zfs_mkdir(VTOZ(ap->a_dvp), ap->a_cnp->cn_nameptr, ap->a_vap,
	    &zp, cr, /* flags */0, /* vsecp */NULL);
	if (!error) {
		*ap->a_vpp = ZTOV(zp);
		zfs_purge_negatives(ap->a_dvp);
		vnode_update_identity(*ap->a_vpp, ap->a_dvp,
		    (const char *)ap->a_cnp->cn_nameptr, ap->a_cnp->cn_namelen,
		    0, VNODE_UPDATE_NAME);

		VERIFY3P(zp->z_zfsvfs, ==,
		    vfs_fsprivate(vnode_mount(*ap->a_vpp)));

		zfs_vnop_newobj_acl(*ap->a_vpp, ap->a_vap, ap->a_context);


	} else {
		dprintf("%s error %d\n", __func__, error);
	}

	return (error);
}

int
zfs_vnop_rmdir(struct vnop_rmdir_args *ap)
#if 0
	struct vnop_rmdir_args {
		struct vnode	*a_dvp;
		struct vnode	*a_vp;
		struct componentname *a_cnp;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_rmdir\n");

	if ((error = zfs_spotlight_refuse_remove(ap->a_dvp, ap->a_cnp)) != 0)
		return (error);

	/*
	 * extern int zfs_rmdir(struct vnode *dvp, char *name,
	 *     struct vnode *cwd, cred_t *cr, caller_context_t *ct, int flags);
	 */
	error = zfs_rmdir(VTOZ(ap->a_dvp), ap->a_cnp->cn_nameptr,
		/* cwd */NULL, cr, /* flags */0);
	if (!error) {
		cache_purge(ap->a_vp);
	} else {
		dprintf("%s error %d\n", __func__, error);
	}

	return (error);
}

int
zfs_vnop_readdir(struct vnop_readdir_args *ap)
#if 0
	struct vnop_readdir_args {
		struct vnode	a_vp;
		struct uio	*a_uio;
		int		a_flags;
		int		*a_eofflag;
		int		*a_numdirent;
		vfs_context_t	a_context;
	};
#endif
{
	int error;
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);

	dprintf("+readdir: %p\n", ap->a_vp);

	/*
	 * XXX This interface needs vfs_has_feature.
	 * XXX zfs_readdir() also needs to grow support for passing back the
	 * number of entries (OS X/FreeBSD) and cookies (FreeBSD). However,
	 * it should be the responsibility of the OS caller to malloc/free
	 * space for that.
	 */

	/*
	 * extern int zfs_readdir(struct vnode *vp, uio_t *uio, cred_t *cr,
	 *     int *eofp, int flags, int *a_numdirent);
	 */
	*ap->a_numdirent = 0;

	error = zfs_readdir(ap->a_vp, uio, cr, ap->a_eofflag, ap->a_flags,
	    ap->a_numdirent);

	/* .zfs dirs can be completely empty */
	if (*ap->a_numdirent == 0)
		*ap->a_numdirent = 2; /* . and .. */

	if (error) {
		dprintf("-readdir %d (nument %d)\n", error, *ap->a_numdirent);
	}
	return (error);
}

int
zfs_vnop_fsync(struct vnop_fsync_args *ap)
#if 0
	struct vnop_fsync_args {
		struct vnode	*a_vp;
		int		a_waitfor;
		vfs_context_t	a_context;
	};
#endif
{
	znode_t *zp = VTOZ(ap->a_vp);
	zfsvfs_t *zfsvfs;
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int err;

	/*
	 * Check if this znode has already been synced, freed, and recycled
	 * by znode_pageout_func.
	 *
	 * XXX What is this? Substitute for Illumos vn_has_cached_data()?
	 */
	if (zp == NULL)
		return (0);

	zfsvfs = zp->z_zfsvfs;

	if (!zfsvfs)
		return (0);

	/*
	 * If we come here via vnode_create()->vclean() we can not end up in
	 * zil_commit() or we will deadlock. But we know that vnop_reclaim will
	 * be called next, so we just return success.
	 */
	if (vnode_isrecycled(ap->a_vp))
		return (0);

	err = zfs_fsync(VTOZ(ap->a_vp), /* flag */0, cr);

	if (err) dprintf("%s err %d\n", __func__, err);

	return (err);
}

int
zfs_vnop_getattr(struct vnop_getattr_args *ap)
#if 0
	struct vnop_getattr_args {
		struct vnode	*a_vp;
		struct vnode_vattr *a_vap;
		vfs_context_t	a_context;
	};
#endif
{
	int error;
	DECLARE_CRED_AND_CONTEXT(ap);

	/* dprintf("+vnop_getattr zp %p vp %p\n", VTOZ(ap->a_vp), ap->a_vp); */

	/* If they want ADDEDTIME, make sure to ask for CRTIME */
	if (VATTR_IS_ACTIVE(ap->a_vap, va_addedtime))
		VATTR_WANTED(ap->a_vap, va_create_time);

	error = zfs_getattr(ap->a_vp, ap->a_vap, /* flags */0, cr, ct);

	if (error == 0) {
		error = zfs_getattr_znode_unlocked(ap->a_vp, ap->a_vap);
	}
	if (error)
		dprintf("-vnop_getattr '%p' %d\n", (ap->a_vp), error);

	return (error);
}

/*
 * cas_bsdflags is NULL for a plain setattr.  For FSIOC_CAS_BSDFLAGS it
 * points at the BSD flags the file must still have; if it has others,
 * nothing is set, they are returned there, and the result is 0.
 *
 * The flags are compared here first and, for good, in zfs_setattr_cas().
 * What a request for UF_TRACKED or UF_COMPRESSED does besides setting
 * the flag (a document id is written, the decmpfs xattrs are removed)
 * happens between the two, so it is done even if the second compare
 * then fails.  Both are harmless to repeat when the caller tries again.
 */
static int
zfs_vnop_setattr_cas(struct vnop_setattr_args *ap, uint32_t *cas_bsdflags)
#if 0
	struct vnop_setattr_args {
		struct vnode	*a_vp;
		struct vnode_vattr *a_vap;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	int error = 0;
	znode_t *zp = VTOZ(ap->a_vp);
	vattr_t *vap = ap->a_vap;
	xvattr_t xva; /* va_flags */

	/*
	 * Every file is in data protection class D, see
	 * zfs_getattr_znode_unlocked().  A request for that class is
	 * satisfied already; no other class can be given.
	 */
	if (VATTR_IS_ACTIVE(vap, va_dataprotect_class)) {
		if (vap->va_dataprotect_class != ZFS_PROTECTION_CLASS_D)
			return (SET_ERROR(ENOTSUP));
		VATTR_SET_SUPPORTED(vap, va_dataprotect_class);
		/* Nothing else to set: no transaction for it. */
		if ((vap->va_active & ~VNODE_ATTR_va_dataprotect_class) == 0)
			return (0);
	}

	if (VATTR_IS_ACTIVE(vap, va_access_time)) {
		ZFS_TIME_ENCODE(&vap->va_access_time, zp->z_atime);
	}
	/*
	 * A caller can set mode and ACL in one call: setattrlist(2) with
	 * ATTR_CMN_ACCESSMASK and ATTR_CMN_EXTENDED_SECURITY, as a Time Machine
	 * restore does for every item. zfs_setattr() keeps the current mode
	 * when va_acl is active, so the requested mode would be dropped
	 * without an error. Apply the mode first, on its own; the ACL is
	 * then set against the new mode.
	 */
	if (VATTR_IS_ACTIVE(vap, va_acl) && VATTR_IS_ACTIVE(vap, va_mode)) {
		vattr_t mva;

		VATTR_INIT(&mva);
		VATTR_SET(&mva, va_mode, vap->va_mode);
		error = zfs_setattr(zp, &mva, /* flag */0, cr);
		if (error != 0)
			return (error);
		VATTR_CLEAR_ACTIVE(vap, va_mode);
	}
	if (VATTR_IS_ACTIVE(vap, va_flags)) {
		/* One look at the flags, for the compare and the request. */
		uint64_t pflags = zp->z_pflags;

		if (cas_bsdflags != NULL &&
		    zfs_pflags_to_bsdflags(pflags) != *cas_bsdflags) {
			*cas_bsdflags = zfs_pflags_to_bsdflags(pflags);
			return (0);
		}

		/*
		 * If TRACKED is wanted, and not previously set,
		 * go set DocumentID
		 */
		if ((vap->va_flags & UF_TRACKED) &&
		    !(pflags & ZFS_TRACKED)) {
			zfs_setattr_generate_id(zp, 0, NULL);
			/* flags updated in vnops */
			zfs_setattr_set_documentid(zp, B_FALSE);
		}

#ifndef DECMPFS_XATTR_NAME
#define	DECMPFS_XATTR_NAME "com.apple.decmpfs"
#endif

		/* If they are trying to turn on compression.. */
		if (vap->va_flags & UF_COMPRESSED) {
			dprintf("setattr trying to set COMPRESSED!\n");

			vap->va_flags &= ~UF_COMPRESSED;

			if (zp->z_size == 0) {
				dprintf("zero-length file, returning EINVAL\n");
				return (EINVAL);
			}

			zp->z_skip_truncate_undo_decmpfs = B_TRUE;

			/* delete the xattr, can be either of 2 names */
			error = zpl_xattr_set(ap->a_vp, DECMPFS_XATTR_NAME,
			    NULL, 0, cr);
			dprintf("del xattr '%s': %d\n", DECMPFS_XATTR_NAME,
			    error);
			error = zpl_xattr_set(ap->a_vp, XATTR_RESOURCEFORK_NAME,
			    NULL, 0, cr);
			dprintf("del xattr '%s': %d\n", XATTR_RESOURCEFORK_NAME,
			    error);

			if (error != 0)
				dprintf("setattr failed to delete xattr?!\n");

		}

		/* Map OS X file flags to zfs file flags */
		error = zfs_pflags_setbsdflags(pflags, vap->va_flags, &xva);
		if (!error) {
			memcpy(&xva.xva_vattr, vap, sizeof (vattr_t));
			/* memcpy overwrote */
			xva.xva_vattr.va_mask |= ATTR_XVATTR;
			vap = (vattr_t *)&xva;
		}
	}

	/*
	 * If z_skip_truncate_undo_decmpfs is set, and they are trying to
	 * va_size == 0 (truncate), we undo the decmpfs work here. This is
	 * because we can not stop (no error, or !feature works) macOS from
	 * using decmpfs.
	 */
	if ((VATTR_IS_ACTIVE(vap, va_total_size) ||
	    VATTR_IS_ACTIVE(vap, va_data_size)) &&
		vap->va_size == 0 &&
	    zp->z_skip_truncate_undo_decmpfs) {
		zp->z_skip_truncate_undo_decmpfs = B_FALSE;

		dprintf("setattr setsize with compress attempted\n");

		/* Successfully deleted the XATTR - skip truncate */
		VATTR_CLEAR_ACTIVE(vap, va_total_size);
		VATTR_CLEAR_ACTIVE(vap, va_data_size);

	}

	error = zfs_setattr_cas(VTOZ(ap->a_vp), vap, /* flag */0, cr,
	    cas_bsdflags);

	dprintf("vnop_setattr: called on vp %p with mask %llx, err=%d\n",
	    ap->a_vp, vap->va_mask, error);

	if (!error) {
		/* If successful, tell OS X which fields ZFS set. */
		if (VATTR_IS_ACTIVE(vap, va_data_size)) {
			dprintf("ZFS: setattr new size %llx %llx\n",
			    vap->va_size, ubc_getsize(ap->a_vp));
			ubc_setsize(ap->a_vp, vap->va_size);
			VATTR_SET_SUPPORTED(vap, va_data_size);
		}
		if (VATTR_IS_ACTIVE(vap, va_mode))
			VATTR_SET_SUPPORTED(vap, va_mode);
		if (VATTR_IS_ACTIVE(vap, va_acl))
			VATTR_SET_SUPPORTED(vap, va_acl);
		/*
		 * Owner and group UUIDs are derived from uid and gid (see
		 * getattr). Left unsupported, XNU stores them in a filesec
		 * in the xattr com.apple.system.Security, never read back.
		 */
		if (VATTR_IS_ACTIVE(vap, va_uuuid))
			VATTR_SET_SUPPORTED(vap, va_uuuid);
		if (VATTR_IS_ACTIVE(vap, va_guuid))
			VATTR_SET_SUPPORTED(vap, va_guuid);
		if (VATTR_IS_ACTIVE(vap, va_uid))
			VATTR_SET_SUPPORTED(vap, va_uid);
		if (VATTR_IS_ACTIVE(vap, va_gid))
			VATTR_SET_SUPPORTED(vap, va_gid);
		if (VATTR_IS_ACTIVE(vap, va_access_time))
			VATTR_SET_SUPPORTED(vap, va_access_time);
		if (VATTR_IS_ACTIVE(vap, va_modify_time))
			VATTR_SET_SUPPORTED(vap, va_modify_time);
		if (VATTR_IS_ACTIVE(vap, va_change_time))
			VATTR_SET_SUPPORTED(vap, va_change_time);
		if (VATTR_IS_ACTIVE(vap, va_create_time))
			VATTR_SET_SUPPORTED(vap, va_create_time);
		if (VATTR_IS_ACTIVE(vap, va_backup_time))
			VATTR_SET_SUPPORTED(vap, va_backup_time);
		if (VATTR_IS_ACTIVE(vap, va_flags)) {
			VATTR_SET_SUPPORTED(vap, va_flags);
			/* Copy everything back from xvattr */
			/* Don't leak to XNU */
			xva.xva_vattr.va_mask &= ~ATTR_XVATTR;
			vap = ap->a_vap;
			memcpy(vap, &xva.xva_vattr, sizeof (vattr_t));
		}

		/*
		 * If we are told to ignore owners, we scribble over the uid
		 * and gid here unless root.
		 */
		if (((unsigned int)vfs_flags(zp->z_zfsvfs->z_vfs)) &
		    MNT_IGNORE_OWNERSHIP) {
			if (kauth_cred_getuid(cr) != 0) {
				vap->va_uid = UNKNOWNUID;
				vap->va_gid = UNKNOWNGID;
			}
		}
	}

#if 1
	uint64_t missing = 0;
	missing = (vap->va_active ^ (vap->va_active & vap->va_supported));
	if (missing != 0) {
		dprintf("vnop_setattr:: asked %08llx replied %08llx "
		    "missing %08llx\n", vap->va_active,
		    vap->va_supported, missing);
	}
#endif

	if (error)
		dprintf("ZFS: vnop_setattr return failure %d\n", error);
	return (error);
}

int
zfs_vnop_setattr(struct vnop_setattr_args *ap)
{
	return (zfs_vnop_setattr_cas(ap, NULL));
}

int
zfs_vnop_rename(struct vnop_rename_args *ap)
#if 0
	struct vnop_rename_args {
		struct vnode	*a_fdvp;
		struct vnode	*a_fvp;
		struct componentname *a_fcnp;
		struct vnode	*a_tdvp;
		struct vnode	*a_tvp;
		struct componentname *a_tcnp;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_rename\n");

	/* The synthetic .metadata_never_index, as source or target */
	if (zfs_neverindex_is(ap->a_fvp) || zfs_neverindex_is(ap->a_tvp))
		return (SET_ERROR(EPERM));

	/* Hidden names in the root directory, as source or target */
	if ((error = zfs_spotlight_refuse(ap->a_fdvp, ap->a_fcnp)) != 0 ||
	    (error = zfs_spotlight_refuse(ap->a_tdvp, ap->a_tcnp)) != 0)
		return (error);

	/*
	 * extern int zfs_rename(struct vnode *sdvp, char *snm,
	 *     struct vnode *tdvp, char *tnm, cred_t *cr, caller_context_t *ct,
	 *     int flags);
	 */
	error = zfs_rename(VTOZ(ap->a_fdvp), ap->a_fcnp->cn_nameptr,
		VTOZ(ap->a_tdvp), ap->a_tcnp->cn_nameptr, cr, /* flags */0,
	    /* rflags */ 0, NULL);

	if (!error) {
		zfs_purge_negatives(ap->a_fdvp);
		zfs_purge_negatives(ap->a_tdvp);
		cache_purge(ap->a_fvp);

		if (ap->a_tvp == ap->a_fvp) {
			zfs_renamed_same_file(ap->a_fvp, ap->a_tdvp,
			    ap->a_tcnp->cn_nameptr);
		} else {
			zfs_rename_hardlink(ap->a_fvp, ap->a_tvp,
			    ap->a_fdvp, ap->a_tdvp,
			    ap->a_fcnp->cn_nameptr,
			    ap->a_tcnp->cn_nameptr);
			if (ap->a_tvp) {
				cache_purge(ap->a_tvp);
				/* The file renamed over lost a name */
				zfs_lost_name(ap->a_tvp, ap->a_tdvp,
				    ap->a_tcnp->cn_nameptr);
			}
		}

#ifdef __APPLE__
		/*
		 * After a rename, the VGET path /.vol/$fsid/$ino fails for
		 * a short period on hardlinks (until someone calls lookup).
		 * So until we can figure out exactly why this is, we drive
		 * a lookup here to ensure that vget will work
		 * (Finder/Spotlight).
		 */
		if (ap->a_fvp && VTOZ(ap->a_fvp) &&
		    VTOZ(ap->a_fvp)->z_finder_hardlink) {
			struct vnode *vp;
			if (VOP_LOOKUP(ap->a_tdvp, &vp, ap->a_tcnp,
			    spl_vfs_context_kernel()) == 0)
				vnode_put(vp);
		}
#endif

	}

	if (error) dprintf("%s: error %d\n", __func__, error);
	return (error);
}

#if defined(MAC_OS_X_VERSION_10_12) && \
	(MAC_OS_X_VERSION_MIN_REQUIRED >= MAC_OS_X_VERSION_10_12)
int
zfs_vnop_renamex(struct vnop_renamex_args *ap)
#if 0
	struct vnop_renamex_args {
		struct vnode	*a_fdvp;
		struct vnode	*a_fvp;
		struct componentname *a_fcnp;
		struct vnode	*a_tdvp;
		struct vnode	*a_tvp;
		struct componentname *a_tcnp;
		struct vnode_attr *a_vap; // Reserved for future use
		vfs_rename_flags_t a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	vfs_rename_flags_t vflags = ap->a_flags & VFS_RENAME_FLAGS_MASK;
	uint64_t rflags = 0;
	int error;

	dprintf("vnop_renamex flags 0x%x\n", ap->a_flags);

	/* The synthetic .metadata_never_index, as source or target */
	if (zfs_neverindex_is(ap->a_fvp) || zfs_neverindex_is(ap->a_tvp))
		return (SET_ERROR(EPERM));

	/* Hidden names in the root directory, as source or target */
	if ((error = zfs_spotlight_refuse(ap->a_fdvp, ap->a_fcnp)) != 0 ||
	    (error = zfs_spotlight_refuse(ap->a_tdvp, ap->a_tcnp)) != 0)
		return (error);

	/*
	 * VFS_RENAME_SECLUDE (private) is not implemented and is treated
	 * as a plain rename, as before.
	 */
	if ((vflags & VFS_RENAME_SWAP) && (vflags & VFS_RENAME_EXCL))
		return (SET_ERROR(EINVAL));

	if (vflags & VFS_RENAME_EXCL)
		rflags |= RENAME_NOREPLACE;

	if (vflags & VFS_RENAME_SWAP) {
		/* XNU already returns ENOENT for this, but be sure. */
		if (ap->a_tvp == NULL)
			return (SET_ERROR(ENOENT));
		rflags |= RENAME_EXCHANGE;
	}

	error = zfs_rename(VTOZ(ap->a_fdvp), ap->a_fcnp->cn_nameptr,
		VTOZ(ap->a_tdvp), ap->a_tcnp->cn_nameptr, cr,
		0, rflags, NULL);

	if (!error) {
		zfs_purge_negatives(ap->a_fdvp);
		zfs_purge_negatives(ap->a_tdvp);
		cache_purge(ap->a_fvp);

		if (ap->a_tvp == ap->a_fvp) {
			zfs_renamed_same_file(ap->a_fvp, ap->a_tdvp,
			    ap->a_tcnp->cn_nameptr);
		} else {
			zfs_rename_hardlink(ap->a_fvp, ap->a_tvp,
			    ap->a_fdvp, ap->a_tdvp,
			    ap->a_fcnp->cn_nameptr,
			    ap->a_tcnp->cn_nameptr);
			if (ap->a_tvp) {
				cache_purge(ap->a_tvp);
				/* The file renamed over lost a name */
				if (!(rflags & RENAME_EXCHANGE))
					zfs_lost_name(ap->a_tvp, ap->a_tdvp,
					    ap->a_tcnp->cn_nameptr);
			}
		}

		if ((rflags & RENAME_EXCHANGE) && ap->a_tvp != ap->a_fvp) {
			/*
			 * The target now lives at the source name. XNU's
			 * renameat() only updates fvp's name and parent, so
			 * do tvp here, along with its hardlink entry.
			 */
			int update_flags = VNODE_UPDATE_NAME;

			if (ap->a_fdvp != ap->a_tdvp)
				update_flags |= VNODE_UPDATE_PARENT;

			zfs_rename_hardlink(ap->a_tvp, ap->a_fvp,
			    ap->a_tdvp, ap->a_fdvp,
			    ap->a_tcnp->cn_nameptr,
			    ap->a_fcnp->cn_nameptr);
			vnode_update_identity(ap->a_tvp, ap->a_fdvp,
			    ap->a_fcnp->cn_nameptr, ap->a_fcnp->cn_namelen,
			    0, update_flags);
		}

#ifdef __APPLE__
		/*
		 * After a rename, the VGET path /.vol/$fsid/$ino fails for
		 * a short period on hardlinks (until someone calls lookup).
		 * So until we can figure out exactly why this is, we drive
		 * a lookup here to ensure that vget will work
		 * (Finder/Spotlight).
		 */
		if (ap->a_fvp && VTOZ(ap->a_fvp) &&
		    VTOZ(ap->a_fvp)->z_finder_hardlink) {
			struct vnode *vp;
			if (VOP_LOOKUP(ap->a_tdvp, &vp, ap->a_tcnp,
			    spl_vfs_context_kernel()) == 0)
				vnode_put(vp);
		}
#endif

	}

	if (error) dprintf("%s: error %d\n", __func__, error);
	return (error);
}
#endif // vnop_renamex_args

int
zfs_vnop_symlink(struct vnop_symlink_args *ap)
#if 0
	struct vnop_symlink_args {
		struct vnode	*a_dvp;
		struct vnode	**a_vpp;
		struct componentname *a_cnp;
		struct vnode_vattr *a_vap;
		char		*a_target;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_symlink\n");

	if ((error = zfs_spotlight_refuse(ap->a_dvp, ap->a_cnp)) != 0)
		return (error);

	/*
	 * extern int zfs_symlink(struct vnode *dvp, struct vnode **vpp,
	 *     char *name, vattr_t *vap, char *link, cred_t *cr);
	 */

	/* OS X doesn't need to set vap->va_mode? */
	znode_t *zp = NULL;
    ap->a_vap->va_mode |= S_IFLNK;
	error = zfs_symlink(VTOZ(ap->a_dvp), ap->a_cnp->cn_nameptr,
	    ap->a_vap, ap->a_target, &zp, cr, 0);
	if (!error) {
		*ap->a_vpp = ZTOV(zp);
		zfs_purge_negatives(ap->a_dvp);
		vnode_update_identity(*ap->a_vpp, NULL,
			(const char *)ap->a_cnp->cn_nameptr,
			ap->a_cnp->cn_namelen, 0,
			VNODE_UPDATE_NAME);
	} else {
		dprintf("%s: error %d\n", __func__, error);
	}
	/* XXX zfs_attach_vnode()? */
	return (error);
}


int
zfs_vnop_readlink(struct vnop_readlink_args *ap)
#if 0
	struct vnop_readlink_args {
		struct vnode	*vp;
		struct uio	*uio;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);

	dprintf("vnop_readlink\n");

	/*
	 * extern int zfs_readlink(struct vnode *vp, uio_t *uio, cred_t *cr,
	 *     caller_context_t *ct);
	 */
	return (zfs_readlink(ap->a_vp, uio, cr));
}

int
zfs_vnop_link(struct vnop_link_args *ap)
#if 0
	struct vnop_link_args {
		struct vnode	*a_vp;
		struct vnode	*a_tdvp;
		struct componentname *a_cnp;
		vfs_context_t	a_context;
	};
#endif
{
//	DECLARE_CRED_AND_CONTEXT(ap);
	DECLARE_CRED(ap);
	int error;

	dprintf("vnop_link\n");

	if (zfs_neverindex_is(ap->a_vp))
		return (SET_ERROR(EPERM));

	/* The new name; the source is a vnode, not a name */
	if ((error = zfs_spotlight_refuse(ap->a_tdvp, ap->a_cnp)) != 0)
		return (error);

	/* XXX Translate this inside zfs_link() instead. */
	if (vnode_mount(ap->a_vp) != vnode_mount(ap->a_tdvp)) {
		dprintf("%s: vp and tdvp on different mounts\n", __func__);
		return (EXDEV);
	}

	/*
	 * XXX Understand why Apple made this comparison in so many places where
	 * others do not.
	 */
	if (ap->a_cnp->cn_namelen >= ZAP_MAXNAMELEN) {
		dprintf("%s: name too long %d\n", __func__,
		    ap->a_cnp->cn_namelen);
		return (ENAMETOOLONG);
	}

	/*
	 * extern int zfs_link(struct vnode *tdvp, struct vnode *svp,
	 *     char *name, cred_t *cr, caller_context_t *ct, int flags);
	 */
	/*
	 * zfs_link() makes the directory of the new name the file's one
	 * parent.  Record the new name in the table of hard links, and
	 * the name the file was last looked up by, which is the only
	 * other name known here.
	 */
	znode_t *szp = VTOZ(ap->a_vp);
	uint64_t odir;
	char *oname = kmem_alloc(MAXPATHLEN, KM_SLEEP);

	mutex_enter(&szp->z_lock);
	strlcpy(oname, szp->z_name_cache, MAXPATHLEN);
	odir = szp->z_finder_parentid;
	mutex_exit(&szp->z_lock);

	error = zfs_link(VTOZ(ap->a_tdvp), VTOZ(ap->a_vp),
		ap->a_cnp->cn_nameptr, cr, 0);
	if (!error && vnode_isreg(ap->a_vp)) {
		(void) zfs_hardlink_add(szp->z_zfsvfs, VTOZ(ap->a_tdvp)->z_id,
		    szp->z_id, ap->a_cnp->cn_nameptr, 0);
		if (oname[0] != 0 && odir != 0)
			(void) zfs_hardlink_add(szp->z_zfsvfs, odir,
			    szp->z_id, oname, 0);
		/* zfs_link() recorded the same in the file's hint */
	}
	kmem_free(oname, MAXPATHLEN);
	if (!error) {
		// Set source vnode to multipath too, zfs_get_vnode()
		// handles the target
		vnode_setmultipath(ap->a_vp);
		cache_purge(ap->a_vp);
		zfs_purge_negatives(ap->a_tdvp);
		vnode_update_identity(ap->a_vp, NULL,
			(const char *)ap->a_cnp->cn_nameptr,
			ap->a_cnp->cn_namelen, 0,
			VNODE_UPDATE_NAME);
	} else {
		dprintf("%s error %d\n", __func__, error);
	}

	return (error);
}

/*
 * Give back the pages of a page-in that cannot be done. XNU hands them
 * to zfs_vnop_pagein() busy and keeps them so until they are committed
 * or aborted, whatever the function returns; and it does not pass our
 * return value on to the fault, which fails only when it finds its page
 * marked as errored. So the pages are aborted with UPL_ABORT_ERROR, and
 * zeroed first, because such a page stays in the vnode's object until
 * the faulting thread frees it: see the comment on EOF below.
 */
static void
zfs_pagein_fail(upl_t upl, vm_offset_t upl_offset, size_t len, int flags)
{
	caddr_t vaddr = NULL;

	if (flags & UPL_NOCOMMIT)
		return;
	if (ubc_upl_map(upl, (vm_offset_t *)&vaddr) == KERN_SUCCESS) {
		memset(vaddr + upl_offset, 0, len);
		ubc_upl_unmap(upl);
	}
	ubc_upl_abort_range(upl, upl_offset, len,
	    (UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY));
}

int
zfs_vnop_pagein(struct vnop_pagein_args *ap)
#if 0
	struct vnop_pagein_args {
		struct vnode	*a_vp;
		upl_t		a_pl;
		vm_offset_t	a_pl_offset;
		off_t		a_foffset;
		size_t		a_size;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	/* XXX Crib this from the Apple zfs_vnops.c. */
	struct vnode *vp = ap->a_vp;
	offset_t off = ap->a_f_offset;
	size_t len = ap->a_size;
	upl_t upl = ap->a_pl;
	vm_offset_t upl_offset = ap->a_pl_offset;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	caddr_t vaddr = NULL;
	/* vm_offset_t vaddr = NULL; */
	int flags = ap->a_flags;
	int need_unlock = 0;
	int error = 0;
	uint64_t file_sz;

	dprintf("+vnop_pagein: %p/%p off 0x%llx size 0x%lx filesz 0x%llx\n",
			zp, vp, off, len, zp->z_size);

	if (upl == (upl_t)NULL)
		panic("zfs_vnop_pagein: no upl!");

	if (len <= 0) {
		dprintf("zfs_vnop_pagein: invalid size %ld", len);
		if (!(flags & UPL_NOCOMMIT))
			(void) ubc_upl_abort(upl, 0);
		return (EINVAL);
	}

	/*
	 * Do not sleep for the teardown lock with the pages in hand. They
	 * are busy, and whoever holds the lock as writer (rollback,
	 * receive, unmount) may have to wait for the file's busy pages:
	 * zfs_resume_fs() invalidates the pages of every file. If the
	 * lock is not to be had at once, give the pages back without the
	 * error flag, which frees them, and return: XNU finds no page
	 * and sends the fault here again. It does not look at what we
	 * return, except that for EAGAIN and EPERM it aborts the pages
	 * itself, so not those. Do not wait for the lock here even with
	 * our own pages given back: XNU's page list can hold further
	 * runs of busy pages that it has yet to call us for. One tick,
	 * so that the faulting thread does not spin.
	 */
	if (!ZFS_TEARDOWN_TRY_ENTER_READ(zfsvfs, FTAG)) {
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, len,
			    UPL_ABORT_FREE_ON_EMPTY);
		delay(1);
		return (EBUSY);
	}
	/*
	 * z_sa_hdl is NULL when a rollback or receive took the file away
	 * (zfs_rezget() failed): its object number may be free now, or
	 * belong to another file, whose data must not appear here.
	 */
	if (zfsvfs->z_unmounted || zp->z_sa_hdl == NULL) {
		zfs_exit(zfsvfs, FTAG);
		zfs_pagein_fail(upl, upl_offset, len, flags);
		return (SET_ERROR(EIO));
	}

	file_sz = zp->z_size;

	/* ASSERT(zp->z_dbuf_held && zp->z_phys); */
	if ((off < 0) || (len & PAGE_MASK) || (upl_offset & PAGE_MASK)) {
		dprintf("size error\n");
		zfs_exit(zfsvfs, FTAG);
		zfs_pagein_fail(upl, upl_offset, len, flags);
		return (EFAULT);
	}

	/*
	 * A fault past EOF will leave an errored page behind. Say where
	 * before reading the file size that the failure is then based on,
	 * so that whoever extends the file knows of it: see
	 * zfs_stale_pages_drop().
	 */
	if (off >= file_sz) {
		zfs_stale_pages_note(zp, off, off + len);
		file_sz = zp->z_size;
	}

	/*
	 * If we already own the lock, then we must be page faulting in the
	 * middle of a write to this file (i.e., we are writing to this file
	 * using data from a mapped region of the file).
	 */
	if (!rw_write_held(&zp->z_map_lock)) {
		rw_enter(&zp->z_map_lock, RW_WRITER);
		need_unlock = TRUE;
	}


	if (ubc_upl_map(upl, (vm_offset_t *)&vaddr) != KERN_SUCCESS) {
		dprintf("zfs_vnop_pagein: failed to ubc_upl_map");
		/*
		 * The pages cannot be zeroed, so they are not marked as
		 * errored: aborted like this they are freed, and the
		 * fault comes back for them. Only our range: the page
		 * list is XNU's, and it may call us again for another
		 * part of it.
		 */
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, len,
			    UPL_ABORT_FREE_ON_EMPTY);
		if (need_unlock)
			rw_exit(&zp->z_map_lock);
		zfs_exit(zfsvfs, FTAG);
		return (ENOMEM);
	}

	dprintf("vaddr %p with upl_off 0x%lx\n", vaddr, upl_offset);
	vaddr += upl_offset;

	/*
	 * Can't fault past EOF. The pages are given back marked as errored,
	 * and the one the fault is waiting for then stays in the vnode's
	 * object, errored but not absent, until the faulting thread frees
	 * it. Meanwhile the file may have grown again (we hold no lock
	 * against truncate), and mappedread() or update_pages() takes any
	 * page that is not absent as valid. So never give back a page that
	 * was not filled: zero the range first.
	 */
	if (off >= file_sz) {
		dprintf("passed EOF\n");
		memset(vaddr, 0, len);
		len = 0;
		error = SET_ERROR(EFAULT);
	} else if (off + len > file_sz) {
		/* Can't read beyond EOF - but zero those extra bytes. */
		uint64_t newend = file_sz - off;

		dprintf("ZFS: pagein zeroing offset 0x%llx for 0x%llx bytes.\n",
				newend, len - newend);
		memset(&vaddr[newend], 0, len - newend);
		len = newend;
	}
	/*
	 * Fill pages with data from the file.
	 */
	while (len > 0) {
		uint64_t readlen;

		readlen = MIN(PAGESIZE, len);

		dprintf("pagein from off 0x%llx len 0x%llx into "
		    "address %p (len 0x%lx)\n",
		    off, readlen, vaddr, len);

		error = dmu_read(zp->z_zfsvfs->z_os, zp->z_id, off, readlen,
		    (void *)vaddr, DMU_READ_PREFETCH);
		if (error) {
			printf("zfs_vnop_pagein: dmu_read err %d\n", error);
			/* As above: no unfilled page is given back. */
			memset(vaddr, 0, len);
			break;
		}
		off += readlen;
		vaddr += readlen;
		len -= readlen;
	}
	ubc_upl_unmap(upl);

	if (!(flags & UPL_NOCOMMIT)) {
		if (error)
			ubc_upl_abort_range(upl, upl_offset, ap->a_size,
			    (UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY));
		else
			ubc_upl_commit_range(upl, upl_offset, ap->a_size,
			    (UPL_COMMIT_CLEAR_DIRTY |
			    UPL_COMMIT_FREE_ON_EMPTY));
	}
	if (error == 0)
		ZFS_ACCESSTIME_STAMP(zfsvfs, zp);

	/*
	 * We can't grab the range lock for the page as reader which would stop
	 * truncation as this leads to deadlock. So file_sz may be out of date
	 * by now, in either direction; see the comment on EOF above.
	 */
	if (need_unlock)
		rw_exit(&zp->z_map_lock);

	zfs_exit(zfsvfs, FTAG);
	if (error) dprintf("%s error %d\n", __func__, error);
	return (error);
}




/*
 * Page-outs that arrived with a page list made by the caller, and how
 * many of them found the teardown lock held by a writer. With
 * VFC_VFSVNOP_PAGEOUTV2 XNU passes no page list for a file's own pages,
 * so both are expected to stay 0.
 */
uint64_t zfs_pageout_upl = 0;
uint64_t zfs_pageout_upl_busy = 0;

ZFS_MODULE_PARAM(zfs, zfs_, pageout_upl, U64, ZMOD_RD,
	"Page-outs with a page list made by the caller");
ZFS_MODULE_PARAM(zfs, zfs_, pageout_upl_busy, U64, ZMOD_RD,
	"Such page-outs given back because of rollback, receive or unmount");

static int
zfs_pageout(zfsvfs_t *zfsvfs, znode_t *zp, upl_t upl, vm_offset_t upl_offset,
    offset_t off, size_t size, int flags)
{
	dmu_tx_t *tx;
	zfs_locked_range_t *lr;
	uint64_t filesz;
	int err = 0;
	size_t len = size;

	dprintf("+vnop_pageout: %p/%p off 0x%llx len 0x%lx upl_off 0x%lx: "
	    "blksz 0x%x, z_size 0x%llx upl %p flags 0x%x\n", zp, ZTOV(zp),
	    off, len, upl_offset, zp->z_blksz,
	    zp->z_size, upl, flags);

	if (upl == (upl_t)NULL) {
		dprintf("ZFS: vnop_pageout: failed on NULL upl\n");
		return (EINVAL);
	}

	atomic_inc_64(&zfs_pageout_upl);

	/*
	 * The caller made the page list, so its pages are busy already.
	 * Whoever holds the teardown lock as writer (rollback, receive,
	 * unmount) may have to wait for a file's busy pages:
	 * zfs_resume_fs() invalidates the pages of every file. So do not
	 * wait for the lock here, as zfs_vnop_pagein() does not. Give the
	 * pages back still dirty, for a later page-out.
	 */
	if (!ZFS_TEARDOWN_TRY_ENTER_READ(zfsvfs, FTAG)) {
		atomic_inc_64(&zfs_pageout_upl_busy);
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, size,
			    UPL_ABORT_FREE_ON_EMPTY);
		return (SET_ERROR(EAGAIN));
	}
	if (zfsvfs->z_unmounted) {
		if (!(flags & UPL_NOCOMMIT))
			(void) ubc_upl_abort(upl,
			    UPL_ABORT_DUMP_PAGES|UPL_ABORT_FREE_ON_EMPTY);
		dprintf("ZFS: vnop_pageout: abort on z_unmounted\n");
		zfs_exit(zfsvfs, FTAG);
		return (SET_ERROR(EIO));
	}
	/* The file is gone (rollback, receive): see zfs_vnop_pageoutv2(). */
	if (zp->z_sa_hdl == NULL) {
		if (!(flags & UPL_NOCOMMIT))
			(void) ubc_upl_abort(upl,
			    UPL_ABORT_DUMP_PAGES|UPL_ABORT_FREE_ON_EMPTY);
		zfs_exit(zfsvfs, FTAG);
		return (SET_ERROR(EIO));
	}


	/* ASSERT(zp->z_dbuf_held); */ /* field no longer present in znode. */

	if (len <= 0) {
		if (!(flags & UPL_NOCOMMIT))
			(void) ubc_upl_abort(upl,
			    UPL_ABORT_DUMP_PAGES|UPL_ABORT_FREE_ON_EMPTY);
		err = EINVAL;
		goto exit;
	}
	if (vnode_vfsisrdonly(ZTOV(zp))) {
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, len,
			    UPL_ABORT_FREE_ON_EMPTY);
		err = EROFS;
		goto exit;
	}

	filesz = zp->z_size; /* get consistent copy of zp_size */

	if (off < 0 || off >= filesz || (off & PAGE_MASK_64) ||
	    (len & PAGE_MASK)) {
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, len,
			    UPL_ABORT_FREE_ON_EMPTY);
		err = EINVAL;
		goto exit;
	}

	uint64_t pgsize = roundup(filesz, PAGESIZE);

	/* Any whole pages beyond the end of the file while we abort */
	if ((size + off) > pgsize) {
		printf("ZFS: pageout abort outside pages (rounded 0x%llx > "
		    "UPLlen 0x%llx\n", pgsize, size + off);
		ubc_upl_abort_range(upl, pgsize,
		    pgsize - (size + off),
		    UPL_ABORT_FREE_ON_EMPTY);
	}

	dprintf("ZFS: starting with size %lx\n", len);

top:
	lr = zfs_rangelock_enter(&zp->z_rangelock, off, len, RL_WRITER);
	/*
	 * can't push pages passed end-of-file
	 */
	filesz = zp->z_size;
	if (off >= filesz) {
		/* ignore all pages */
		err = 0;
		goto out;
	} else if (off + len > filesz) {
#if 0
		int npages = btopr(filesz - off);
		page_t *trunc;

		page_list_break(&pp, &trunc, npages);
		/* ignore pages past end of file */
		if (trunc)
			pvn_write_done(trunc, flags);
#endif
		len = filesz - off;
	}

	tx = dmu_tx_create(zfsvfs->z_os);
	if (!tx) {
		dprintf("ZFS: zfs_vnops_osx: NULL TX encountered!\n");
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort_range(upl, upl_offset, len,
			    UPL_ABORT_FREE_ON_EMPTY);
		err = EINVAL;
		goto exit;
	}
	dmu_tx_hold_write(tx, zp->z_id, off, len);

	dmu_tx_hold_sa(tx, zp->z_sa_hdl, ZFS_SEQ_MAY_GROW(zp));
	zfs_sa_upgrade_txholds(tx, zp);
	err = dmu_tx_assign(tx, DMU_TX_WAIT);
	if (err != 0) {
		if (err == ERESTART) {
			zfs_rangelock_exit(lr);
			dmu_tx_wait(tx);
			dmu_tx_abort(tx);
			goto top;
		}
		dmu_tx_abort(tx);
		goto out;
	}

	caddr_t va;

	if (ubc_upl_map(upl, (vm_offset_t *)&va) != KERN_SUCCESS) {
		err = EINVAL;
		goto out;
	}

	va += upl_offset;
	while (len >= PAGESIZE) {
		ssize_t sz = PAGESIZE;

		dprintf("pageout: dmu_write off 0x%llx size 0x%lx\n", off, sz);

		dmu_write(zfsvfs->z_os, zp->z_id, off, sz, va, tx,
		    DMU_READ_NO_PREFETCH);
		va += sz;
		off += sz;
		len -= sz;
	}

	/*
	 * The last, possibly partial block needs to have the data zeroed that
	 * would extend past the size of the file.
	 */
	if (len > 0) {
		ssize_t sz = len;

		dprintf("pageout: dmu_writeX off 0x%llx size 0x%lx\n", off, sz);
		dmu_write(zfsvfs->z_os, zp->z_id, off, sz, va, tx,
		    DMU_READ_NO_PREFETCH);

		va += sz;
		off += sz;
		len -= sz;

		/*
		 * Zero out the remainder of the PAGE that didn't fit within
		 * the file size.
		 */
		// memset(va, 0, PAGESIZE-sz);
		// dprintf("zero last 0x%lx bytes.\n", PAGESIZE-sz);

	}
	ubc_upl_unmap(upl);

	if (err == 0) {
		uint64_t mtime[2], ctime[2];
		sa_bulk_attr_t bulk[4];
		int count = 0;

		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MTIME(zfsvfs), NULL,
		    &mtime, 16);
		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_CTIME(zfsvfs), NULL,
		    &ctime, 16);
		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs), NULL,
		    &zp->z_pflags, 8);
		zfs_tstamp_update_setup(zp, CONTENT_MODIFIED, mtime, ctime);
		ZFS_PERSIST_SEQ(zp, bulk, count);
		err = sa_bulk_update(zp->z_sa_hdl, bulk, count, tx);
		ASSERT0(err);
		zfs_log_write(zfsvfs->z_log, tx, TX_WRITE, zp, off, len, 0,
		    B_FALSE, NULL, NULL);
	}
	dmu_tx_commit(tx);

out:
	zfs_rangelock_exit(lr);
	if (flags & UPL_IOSYNC)
		err = zil_commit(zfsvfs->z_log, zp->z_id);

	if (!(flags & UPL_NOCOMMIT)) {
		if (err)
			ubc_upl_abort_range(upl, upl_offset, size,
			    (UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY));
		else
			ubc_upl_commit_range(upl, upl_offset, size,
			    (UPL_COMMIT_CLEAR_DIRTY |
			    UPL_COMMIT_FREE_ON_EMPTY));
	}
exit:
	zfs_exit(zfsvfs, FTAG);
	if (err) dprintf("%s err %d\n", __func__, err);
	return (err);
}



int
zfs_vnop_pageout(struct vnop_pageout_args *ap)
#if 0
	struct vnop_pageout_args {
		struct vnode	*a_vp;
		upl_t		a_pl;
		vm_offset_t	a_pl_offset;
		off_t		a_foffset;
		size_t		a_size;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	int flags = ap->a_flags;
	upl_t upl = ap->a_pl;
	vm_offset_t upl_offset = ap->a_pl_offset;
	size_t len = ap->a_size;
	offset_t off = ap->a_f_offset;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = NULL;
	int error;

	if (!zp || !zp->z_zfsvfs) {
		if (!(flags & UPL_NOCOMMIT))
			ubc_upl_abort(upl,
			    (UPL_ABORT_DUMP_PAGES|UPL_ABORT_FREE_ON_EMPTY));
		dprintf("ZFS: vnop_pageout: null zp or zfsvfs\n");
		return (ENXIO);
	}

	zfsvfs = zp->z_zfsvfs;

	dprintf("+vnop_pageout: off 0x%llx len 0x%lx upl_off 0x%lx: "
	    "blksz 0x%x, z_size 0x%llx\n", off, len, upl_offset, zp->z_blksz,
	    zp->z_size);

	/*
	 * XXX Crib this too, although Apple uses parts of zfs_putapage().
	 * Break up that function into smaller bits so it can be reused.
	 */
	error = zfs_pageout(zfsvfs, zp, upl, upl_offset, ap->a_f_offset,
	    len, flags);

	return (error);
}


static int bluster_pageout(zfsvfs_t *zfsvfs, znode_t *zp, upl_t upl,
    upl_offset_t upl_offset, off_t f_offset, int size,
    uint64_t filesize, int flags, caddr_t vaddr,
    dmu_tx_t *tx)
{
	int		io_size;
	int		rounded_size;
	off_t	max_size;
	int		is_clcommit = 0;

	if ((flags & UPL_NOCOMMIT) == 0)
		is_clcommit = 1;

	/*
	 * If they didn't specify any I/O, then we are done...
	 * we can't issue an abort because we don't know how
	 * big the upl really is
	 */
	if (size <= 0) {
		dprintf("%s invalid size %d\n", __func__, size);
		return (EINVAL);
	}

	if (vnode_vfsisrdonly(ZTOV(zp))) {
		if (is_clcommit)
			ubc_upl_abort_range(upl, upl_offset, size,
			    UPL_ABORT_FREE_ON_EMPTY);
		dprintf("%s: readonly fs\n", __func__);
		return (EROFS);
	}

	/*
	 * can't page-in from a negative offset
	 * or if we're starting beyond the EOF
	 * or if the file offset isn't page aligned
	 * or the size requested isn't a multiple of PAGE_SIZE
	 */
	if (f_offset < 0 || f_offset >= filesize ||
	    (f_offset & PAGE_MASK_64) || (size & PAGE_MASK)) {
		if (is_clcommit)
			ubc_upl_abort_range(upl, upl_offset, size,
			    UPL_ABORT_FREE_ON_EMPTY);
		dprintf("%s: invalid offset or size\n", __func__);
		return (EINVAL);
	}
	max_size = filesize - f_offset;

	if (size < max_size)
		io_size = size;
	else
		io_size = max_size;

	rounded_size = (io_size + (PAGE_SIZE - 1)) & ~PAGE_MASK;

	if (size > rounded_size) {
		if (is_clcommit)
			ubc_upl_abort_range(upl, upl_offset + rounded_size,
			    size - rounded_size, UPL_ABORT_FREE_ON_EMPTY);
	}

#if 1
	if (f_offset + size > filesize) {
		dprintf("ZFS: lowering size %u to %llu\n",
		    size, f_offset > filesize ? 0 : filesize - f_offset);
		if (f_offset > filesize)
			size = 0;
		else
			size = filesize - f_offset;
	}
#endif

	dmu_write(zfsvfs->z_os, zp->z_id, f_offset, size,
	    &vaddr[upl_offset], tx,
	    DMU_READ_NO_PREFETCH);

	return (0);
}




/*
 * In V2 of vnop_pageout, we are given a NULL upl, so that we can
 * grab the file locks first, then request the upl to lock down pages.
 */
int
zfs_vnop_pageoutv2(struct vnop_pageout_args *ap)
#if 0
	struct vnop_pageout_args {
		struct vnode	*a_vp;
		upl_t		a_pl;
		vm_offset_t	a_pl_offset;
		off_t		a_foffset;
		size_t		a_size;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	int a_flags = ap->a_flags;
	vm_offset_t a_pl_offset = ap->a_pl_offset;
	size_t a_size = ap->a_size;
	upl_t upl = ap->a_pl;
	upl_page_info_t *pl = NULL;

	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = NULL;

	int error = 0;
	int merror = 0;

	uint64_t filesize;
	zfs_locked_range_t *lr = NULL;
	dmu_tx_t *tx = NULL;

	caddr_t vaddr = NULL;
	vm_offset_t map_base = 0ULL;

	dprintf("ZPO2: enter off=0x%llx len=0x%lx pl=%p "
	    "pl_off=0x%lx flags=0x%x\n",
	    ap->a_f_offset, a_size, upl, a_pl_offset, a_flags);

	/*
	 * If some caller ever gives us a real UPL (non-v2 path),
	 * relay to old vnop_pageout().
	 */
	if (upl != NULL) {
		dprintf(
		    "ZPO2: Relaying vnop_pageoutv2 to vnop_pageout (upl=%p)\n",
		    upl);
		return (zfs_vnop_pageout(ap));
	}

	if (!zp || !zp->z_zfsvfs || ZTOV(zp) == NULL) {
		dprintf("ZPO2: bad zp/zfsvfs/vp\n");
		return (ENXIO);
	}

	if (vnode_get(ZTOV(zp)) != 0) {
		dprintf("ZPO2: vnode_get failed\n");
		return (ENXIO);
	}

	mutex_enter(&zp->z_lock);

	sa_handle_t *z_sa_hdl;
	z_sa_hdl = zp->z_sa_hdl;
	if (!z_sa_hdl) {
		mutex_exit(&zp->z_lock);
		vnode_put(ZTOV(zp));
		dprintf("ZFS: vnop_pageout: null sa_hdl\n");
		return (ENXIO);
	}

	zfsvfs = zp->z_zfsvfs;

	mutex_exit(&zp->z_lock);

	/*
	 * Must commit/abort any UPL we create, so after
	 * this point use goto paths
	 */
	if ((error = zfs_enter(zfsvfs, FTAG)) != 0) {
		dprintf("ZPO2: zfs_enter failed\n");
		zfsvfs = NULL;
		error = EIO;
		goto exit_abort;
	}
	/*
	 * The test of z_sa_hdl above was made before we had the teardown
	 * lock. A rollback or receive that held it meanwhile may have
	 * taken the file away (zfs_rezget() failed): z_sa_hdl is NULL
	 * then, and the object number may be free, or belong to another
	 * file, which these pages must not be written into.
	 * zfs_resume_fs() has thrown the pages of such a file away.
	 */
	if (zp->z_sa_hdl == NULL) {
		dprintf("ZPO2: file gone\n");
		error = SET_ERROR(EIO);
		goto exit_abort;
	}
    if (vfs_flags(zfsvfs->z_vfs) & MNT_RDONLY) {
		dprintf("ZPO2: readonly\n");
		error = EROFS;
		goto exit_abort;
	}

	lr = zfs_rangelock_enter(&zp->z_rangelock, ap->a_f_offset,
	    a_size, RL_WRITER);

	/* Ensure we control commit/abort */
	a_flags &= ~UPL_NOCOMMIT;
	a_pl_offset = 0;

	int request_flags;
	if (a_flags & UPL_MSYNC) {
		request_flags = UPL_UBC_MSYNC | UPL_RET_ONLY_DIRTY;
	} else {
		request_flags = UPL_UBC_PAGEOUT | UPL_RET_ONLY_DIRTY;
	}

	error = ubc_create_upl(vp, ap->a_f_offset, a_size, &upl, &pl,
	    request_flags);
	if (error || upl == NULL || pl == NULL) {
		dprintf("ZPO2: ubc_create_upl failed err=%d upl=%p pl=%p\n",
		    error, upl, pl);
		goto pageout_done;
	}

	tx = dmu_tx_create(zfsvfs->z_os);
	dmu_tx_hold_write(tx, zp->z_id, ap->a_f_offset, a_size);

	if (z_sa_hdl != NULL) {
		dmu_tx_hold_sa(tx, zp->z_sa_hdl, ZFS_SEQ_MAY_GROW(zp));
	}

	zfs_sa_upgrade_txholds(tx, zp);
	error = dmu_tx_assign(tx, DMU_TX_WAIT);
	if (error != 0) {
		dprintf("ZPO2: dmu_tx_assign failed %d\n", error);
		dmu_tx_abort(tx);
		tx = NULL;
		ubc_upl_abort(upl, (UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY));
		upl = NULL;
		goto pageout_done;
	}

	filesize = zp->z_size;

	off_t f_offset = ap->a_f_offset;
	int64_t offset = 0;
	int64_t isize = (int64_t)a_size;
	int64_t pg_index;
	boolean_t written = B_FALSE;

	/* Find last present page from the back (your safety logic) */
	for (pg_index = (isize / PAGE_SIZE); pg_index > 0; ) {
		if (upl_page_present(pl, --pg_index))
			break;
		if (pg_index == 0) {
			dprintf("ZPO2: no pages present\n");
			dmu_tx_commit(tx);
			tx = NULL;
			ubc_upl_abort_range(upl, 0, isize,
			    UPL_ABORT_FREE_ON_EMPTY);
			upl = NULL;
			goto pageout_done;
		}
	}

	/*
	 * IMPORTANT: Map using vm_upl_map_range with explicit prot.
	 * This avoids the SPTM “illegal SPRR index” via ubc_upl_map().
	 */
	dprintf("ZPO2: about to vm_upl_map_range upl=%p size=0x%lx\n",
	    upl, (unsigned long) a_size);

#if defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && \
	(__MAC_OS_X_VERSION_MIN_REQUIRED >= 120000)
	// macOS 12+ (Monterey+)
	// Map only the range you need; offset is upl-offset in bytes.
	// Make sure size is page-rounded as required by callers in XNU.
	vm_size_t map_len = (vm_size_t)round_page(a_size);
	int kr = ubc_upl_map_range(upl, (vm_offset_t)offset, map_len,
	    VM_PROT_READ, &map_base);
	if (kr != KERN_SUCCESS || map_base == 0) {
		dprintf("ZPO2: vm_upl_map_range failed error=%d vaddr=%p\n",
		    error, (void *)vaddr);
		error = EINVAL;
		dmu_tx_commit(tx);
		tx = NULL;
		goto out;
	}
	// already points at the start of the mapped range
	vaddr = (caddr_t)map_base;

#else
	// Catalina / older
	int kr = ubc_upl_map(upl, &map_base);
	if (kr != KERN_SUCCESS || map_base == 0) {
		dprintf("ZPO2: vm_upl_map_range failed error=%d vaddr=%p\n",
		    error, (void *)vaddr);
		error = EINVAL;
		dmu_tx_commit(tx);
		tx = NULL;
		goto out;
	}

	// adjust into the mapped UPL
	vaddr = (caddr_t)(map_base + offset);
#endif

	dprintf("ZPO2: mapped vaddr=%p\n", vaddr);

	/* Walk dirty runs */
	offset = 0;
	pg_index = 0;
	while (isize > 0) {
		int64_t xsize;
		int64_t num_of_pages;

		dprintf("ZPO2: walk: f_off=0x%llx offset=0x%llx remain=0x%llx"
		    " pg=%lld\n",
		    (unsigned long long)f_offset,
		    (unsigned long long)offset,
		    (unsigned long long)isize,
		    (long long)pg_index);

		if (!upl_page_present(pl, pg_index)) {
			f_offset += PAGE_SIZE;
			offset   += PAGE_SIZE;
			isize    -= PAGE_SIZE;
			pg_index++;
			continue;
		}

		if (!upl_dirty_page(pl, pg_index)) {
			dprintf(
			    "ZPO2: clean page at pg=%lld upl=%p (skipping)\n",
			    (long long)pg_index, upl);
			f_offset += PAGE_SIZE;
			offset   += PAGE_SIZE;
			isize    -= PAGE_SIZE;
			pg_index++;
			continue;
		}

		num_of_pages = 1;
		xsize = isize - PAGE_SIZE;

		while (xsize > 0) {
			if (!upl_dirty_page(pl, pg_index + num_of_pages))
				break;
			num_of_pages++;
			xsize -= PAGE_SIZE;
		}
		xsize = num_of_pages * PAGE_SIZE;

		dprintf("ZPO2: dirty-run pages=%lld xsize=0x%llx\n",
		    (long long)num_of_pages, (unsigned long long)xsize);

		merror = bluster_pageout(zfsvfs, zp, upl,
		    offset,
		    f_offset,
		    xsize,
		    filesize,
		    a_flags, vaddr, tx);

		if (error == 0 && merror)
			error = merror;
		written = B_TRUE;

		f_offset += xsize;
		offset   += xsize;
		isize    -= xsize;
		pg_index += num_of_pages;
	}

	dprintf("ZPO2: while complete error=%d\n", error);

	/* Times, log + commit tx. Nothing to record if no page was dirty. */
	if (error == 0 && written) {
		uint64_t mtime[2], ctime[2];
		sa_bulk_attr_t bulk[4];
		int count = 0;

		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_MTIME(zfsvfs), NULL,
		    &mtime, 16);
		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_CTIME(zfsvfs), NULL,
		    &ctime, 16);
		SA_ADD_BULK_ATTR(bulk, count, SA_ZPL_FLAGS(zfsvfs), NULL,
		    &zp->z_pflags, 8);

		zfs_tstamp_update_setup(zp, CONTENT_MODIFIED, mtime, ctime);
		ZFS_PERSIST_SEQ(zp, bulk, count);
		error = sa_bulk_update(zp->z_sa_hdl, bulk, count, tx);
		ASSERT0(error);
		/*
		 * When we will zil_commit() below, ask for WR_COPIED so the
		 * data is copied into the log record now, instead of being
		 * fetched later through zfs_get_data() and the rangelock.
		 */
		/*
		 * XNU asks for whole pages, but the file may end inside the
		 * last one. bluster_pageout() wrote up to filesize only, so
		 * log no more than that: a longer record would make replay
		 * extend the file to the page boundary.
		 */
		if (ap->a_f_offset < filesize) {
			zfs_log_write(zfsvfs->z_log, tx, TX_WRITE, zp,
			    ap->a_f_offset,
			    MIN(a_size, filesize - ap->a_f_offset),
			    (a_flags & UPL_IOSYNC) ? B_TRUE : B_FALSE, B_FALSE,
			    NULL, NULL);
		}
	}
	dmu_tx_commit(tx);
	tx = NULL;

out:

#if defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && \
	(__MAC_OS_X_VERSION_MIN_REQUIRED >= 120000)
	if (map_base) {
		dprintf("ZPO2: unmap range mapped=%p\n", (void *)map_base);
		(void) ubc_upl_unmap_range(upl, (vm_offset_t)offset,
		    map_len);
		map_base = 0;
	}
#else
	if (map_base) {
		dprintf("ZPO2: unmap range mapped=%p\n", (void *)map_base);
		(void) ubc_upl_unmap(upl);
		map_base = 0;
	}
#endif

	zfs_rangelock_exit(lr);
	lr = NULL;

	/*
	 * The data is in the DMU tx and logged, so release the pages before
	 * waiting on the ZIL. If zil_commit() needs the rangelock (via
	 * zfs_get_data()) while a zfs_write() holding it is blocked in
	 * ubc_create_upl() on these still-busy pages, we deadlock.
	 */
	if (error)
		ubc_upl_abort(upl, (UPL_ABORT_ERROR | UPL_ABORT_FREE_ON_EMPTY));
	else
		ubc_upl_commit_range(upl, 0, a_size, UPL_COMMIT_FREE_ON_EMPTY);

	dprintf("ZPO2: abort/commit err=%d upl=%p size=0x%lx\n", error,
	    upl, (unsigned long)a_size);
	upl = NULL;

	if (error == 0 && (a_flags & UPL_IOSYNC))
		error = zil_commit(zfsvfs->z_log, zp->z_id);

pageout_done:
	if (lr != NULL) {
		zfs_rangelock_exit(lr);
		lr = NULL;
	}

exit_abort:
	vnode_put(ZTOV(zp));

	if (zfsvfs != NULL) {
		zfs_exit(zfsvfs, FTAG);
	}

	if (error)
		dprintf("ZPO2: exit error=%d\n", error);

	return (error);
}


int
zfs_vnop_mmap(struct vnop_mmap_args *ap)
#if 0
	struct vnop_mmap_args {
		struct vnode	*a_vp;
		int		a_fflags;
		kauth_cred_t	a_cred;
		struct proc	*a_p;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	znode_t *zp = VTOZ(vp);

	if (!zp)
		return (ENODEV);

	dprintf("+vnop_mmap: %p\n", ap->a_vp);

	/*
	 * No zfs_enter() here. The kernel can call this with the lock of
	 * the process's address map held (macOS 27: vm_map_enter() ->
	 * memory_object_map() -> ubc_map()). A page fault of another thread
	 * of the process waits for that lock with a busy page of this file
	 * in hand, and a rollback or receive waits for that page with the
	 * teardown lock held as writer (zfs_rezget(),
	 * zfs_znode_pages_remove()): waiting for the teardown lock here
	 * would close the circle. Nothing below needs it.
	 */
	if (!vnode_isreg(vp))
		return (ENODEV);

	mutex_enter(&zp->z_lock);
	zp->z_is_mapped = 1;
	mutex_exit(&zp->z_lock);

	dprintf("-vnop_mmap\n");
	return (0);
}

int
zfs_vnop_mnomap(struct vnop_mnomap_args *ap)
#if 0
	struct vnop_mnomap_args {
		struct vnode	*a_vp;
		int		a_fflags;
		kauth_cred_t	a_cred;
		struct proc	*a_p;
	};
#endif
{
	struct vnode *vp = ap->a_vp;

	dprintf("+vnop_mnomap: %p\n", ap->a_vp);

	/*
	 * No zfs_enter() here, as in zfs_vnop_mmap(): the last unmap can
	 * come while a rollback or receive holds the teardown lock, and
	 * there is nothing to do under it.
	 *
	 * If a file as been mmaped even once, it needs to keep "z_is_mapped"
	 * high because it will potentially keep pages in the UPL cache we need
	 * to update on writes. We can either drop the UPL pages here, or simply
	 * keep updating both places on zfs_write().
	 */
	if (!vnode_isreg(vp))
		return (ENODEV);

	dprintf("-vnop_mnomap\n");
	return (0);
}

int
zfs_vnop_inactive(struct vnop_inactive_args *ap)
#if 0
	struct vnop_inactive_args {
		struct vnode	*a_vp;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	zfs_inactive(vp);
	return (0);
}



#ifdef _KERNEL
uint64_t vnop_num_reclaims = 0;
uint64_t vnop_num_vnodes = 0;
#endif


int
zfs_vnop_reclaim(struct vnop_reclaim_args *ap)
#if 0
	struct vnop_reclaim_args {
		struct vnode	*a_vp;
		vfs_context_t	a_context;
	};
#endif
{
	/*
	 * Care needs to be taken here, we may already have called reclaim
	 * from vnop_inactive, if so, very little needs to be done.
	 */

	struct vnode	*vp = ap->a_vp;
	znode_t	*zp = NULL;
	zfsvfs_t *zfsvfs = NULL;

	/* Destroy the vm object and flush associated pages. */
#ifndef __APPLE__
	vnode_destroy_vobject(vp);
#endif

	/* Already been released? */
	zp = VTOZ(vp);
	ASSERT(zp != NULL);
	dprintf("+vnop_reclaim zp %p/%p type %d\n", zp, vp, vnode_vtype(vp));
	if (!zp) goto out;

	zfsvfs = zp->z_zfsvfs;

	if (!zfsvfs) {
		dprintf("ZFS: vnop_reclaim with zfsvfs == NULL\n");
		return (0);
	}

	if (zfsctl_is_node(vp)) {
		dprintf("ZFS: vnop_reclaim with ctldir node\n");
		return (0);
	}

	ZTOV(zp) = NULL;

	/*
	 * Purge old data structures associated with the denode.
	 */
	vnode_clearfsnode(vp); /* vp->v_data = NULL */
	vnode_removefsref(vp); /* ADDREF from vnode_create */
	atomic_dec_64(&vnop_num_vnodes);

	dprintf("+vnop_reclaim zp %p/%p unlinked %d unmount "
		"%d sa_hdl %p\n", zp, vp, zp->z_unlinked,
	    zfsvfs->z_unmounted, zp->z_sa_hdl);

	rw_enter(&zfsvfs->z_teardown_inactive_lock, RW_READER);
	if (zp->z_sa_hdl == NULL) {
		zfs_znode_free(zp);
	} else {
		zfs_zinactive(zp);
		zfs_znode_free(zp);
	}
	rw_exit(&zfsvfs->z_teardown_inactive_lock);

#ifdef _KERNEL
	atomic_inc_64(&vnop_num_reclaims);
#endif

out:
	return (0);
}





int
zfs_vnop_mknod(struct vnop_mknod_args *ap)
#if 0
	struct vnop_mknod_args {
		struct vnode	*a_dvp;
		struct vnode	**a_vpp;
		struct componentname *a_cnp;
		struct vnode_vattr *vap;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnop_create_args create_ap;
	int error;

	dprintf("%s\n", __func__);

	memset(&create_ap, 0, sizeof (struct vnop_create_args));

	create_ap.a_dvp = ap->a_dvp;
	create_ap.a_vpp = ap->a_vpp;
	create_ap.a_cnp = ap->a_cnp;
	create_ap.a_vap = ap->a_vap;
	create_ap.a_context = ap->a_context;

	error = zfs_vnop_create(&create_ap);
	if (error) dprintf("%s error %d\n", __func__, error);
	return (error);
}

int
zfs_vnop_allocate(struct vnop_allocate_args *ap)
#if 0
	struct vnop_allocate_args {
		struct vnode	*a_vp;
		off_t		a_length;
		u_int32_t	a_flags;
		off_t		*a_bytesallocated;
		off_t		a_offset;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs;
	uint64_t wantedsize = 0, filesize = 0;
	int error = 0;

	dprintf("%s %llu %d %llu %llu: '%s'\n", __func__, ap->a_length,
	    ap->a_flags, (ap->a_bytesallocated ? *ap->a_bytesallocated : 0),
	    ap->a_offset, zp->z_name_cache);

	/*
	 * This code has been reverted:
	 * https://github.com/openzfsonosx/zfs/issues/631
	 * Most likely not correctly aligned, and too-large offsets.
	 */
	return (0);

	if (!zp || !zp->z_sa_hdl)
		return (ENODEV);

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);


//	*ap->a_bytesallocated = 0;

	if (!vnode_isreg(vp)) {
		zfs_exit(zfsvfs, FTAG);
		return (ENODEV);
	}

	filesize = zp->z_size;
	wantedsize = ap->a_length;

	if (ap->a_flags & ALLOCATEFROMPEOF)
		wantedsize += filesize;
	else if (ap->a_flags & ALLOCATEFROMVOL)
		/* blockhint = ap->a_offset / blocksize */  // yeah, no idea
		dprintf("%s: help, allocatefromvolume set?\n", __func__);

	dprintf("%s: filesize %llu wantedsize %llu\n", __func__,
		filesize, wantedsize);

	// If we are extending
	if (wantedsize > filesize) {

		error = zfs_freesp(zp, wantedsize, 0, FWRITE, B_TRUE);

		// If we are truncating, Apple claims this code is never called.
	} else if (wantedsize < filesize) {

		dprintf("%s: file shrinking branch taken?\n", __func__);

	}

	if (!error) {
		*(ap->a_bytesallocated) = wantedsize - filesize;
	}

	zfs_exit(zfsvfs, FTAG);
	dprintf("-%s: %d\n", __func__, error);
	return (error);
}

int
zfs_vnop_whiteout(struct vnop_whiteout_args *ap)
#if 0
	struct vnop_whiteout_args {
		struct vnode	*a_dvp;
		struct componentname *a_cnp;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	dprintf("vnop_whiteout: ENOTSUP\n");

	return (ENOTSUP);
}

int
zfs_vnop_pathconf(struct vnop_pathconf_args *ap)
#if 0
	struct vnop_pathconf_args {
		struct vnode	*a_vp;
		int		a_name;
		register_t	*a_retval;
		vfs_context_t	a_context;
	};
#endif
{
	int32_t  *valp = ap->a_retval;
	int error = 0;

	dprintf("+vnop_pathconf a_name %d\n", ap->a_name);

	switch (ap->a_name) {
	case _PC_LINK_MAX:
		*valp = INT_MAX;
		break;
	case _PC_PIPE_BUF:
		*valp = PIPE_BUF;
		break;
	case _PC_CHOWN_RESTRICTED:
		*valp = 200112;  /* POSIX */
		break;
	case _PC_NO_TRUNC:
		*valp = 200112;  /* POSIX */
		break;
	case _PC_NAME_MAX:
	case _PC_NAME_CHARS_MAX:
		*valp = ZAP_MAXNAMELEN - 1;  /* 255 */
		break;
	case _PC_PATH_MAX:
	case _PC_SYMLINK_MAX:
		*valp = PATH_MAX;  /* 1024 */
		break;
	case _PC_CASE_SENSITIVE:
	{
		znode_t *zp = VTOZ(ap->a_vp);
		*valp = 1;
		if (zp && zp->z_zfsvfs) {
			zfsvfs_t *zfsvfs = zp->z_zfsvfs;
			*valp = (zfsvfs->z_case == ZFS_CASE_SENSITIVE) ? 1 : 0;
		}
	}
		break;
	case _PC_CASE_PRESERVING:
		*valp = 1;
		break;
/*
 * OS X 10.6 does not define this.
 */
#ifndef	_PC_XATTR_SIZE_BITS
#define	_PC_XATTR_SIZE_BITS   26
#endif
/*
 * Even though ZFS has 64 bit limit on XATTR size, there would appear to be a
 * limit in SMB2 that the bit size returned has to be 18, or we will get an
 * error from most XATTR calls (STATUS_ALLOTTED_SPACE_EXCEEDED).
 */
#ifndef	AD_XATTR_SIZE_BITS
#define	AD_XATTR_SIZE_BITS 18
#endif
	case _PC_XATTR_SIZE_BITS:
		*valp = AD_XATTR_SIZE_BITS;
		break;
	case _PC_FILESIZEBITS:
		*valp = 64;
		break;
#ifdef _PC_MIN_HOLE_SIZE
	case _PC_MIN_HOLE_SIZE:
	{
		/*
		 * Advertise SEEK_HOLE/SEEK_DATA support (see the
		 * FSIOC_FIOSEEKHOLE/FSIOC_FIOSEEKDATA ioctls). zfs_holey()
		 * reports holes at the file's block size granularity, so
		 * follow FreeBSD: return z_blksz, except for files still
		 * within their first block (including new, empty copy
		 * destinations) where the eventual block size is unknown
		 * and we report the recordsize. copyfile(3), and so cp(1)
		 * and Finder, only attempt a sparse copy when both volumes
		 * return at least their statfs f_bsize; libarchive/tar(1)
		 * only looks for holes when the value is positive.
		 */
		znode_t *zp = VTOZ(ap->a_vp);
		zfsvfs_t *zfsvfs = (zp != NULL) ? zp->z_zfsvfs : NULL;

		if (zfsvfs == NULL) {
			error = EINVAL;
		} else if (vnode_isreg(ap->a_vp)) {
			uint64_t blksz = zp->z_blksz;
			if (zp->z_size <= blksz)
				blksz = MAX(blksz, zfsvfs->z_max_blksz);
			*valp = (int32_t)blksz;
		} else if (vnode_isdir(ap->a_vp)) {
			*valp = (int32_t)zfsvfs->z_max_blksz;
		} else {
			error = EINVAL;
		}
		break;
	}
#endif
	default:
		printf("ZFS: unknown pathconf %d called.\n", ap->a_name);
		error = EINVAL;
	}

	if (error) dprintf("%s vp %p : %d\n", __func__, ap->a_vp, error);
	return (error);
}

int
zfs_vnop_getxattr(struct vnop_getxattr_args *ap)
#if 0
	struct vnop_getxattr_args {
		struct vnodeop_desc *a_desc;
		struct vnode	*a_vp;
		char		*a_name;
		struct uio	*a_uio;
		size_t		*a_size;
		int		a_options;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	struct vnode *vp = ap->a_vp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);
	zfs_uio_t local_uio = { 0 };
	struct iovec iov;
	u_int32_t local_finderinfo[8] = {0};
	boolean_t is_finderinfo = B_FALSE;
	int  error = 0;
	uint64_t resid = ap->a_uio ? zfs_uio_resid(uio) : 0;
	ssize_t retsize;

	dprintf("%s: vp %p: '%s'\n", __func__, ap->a_vp, ap->a_name);

	/* xattrs disabled? */
	if (zfsvfs->z_xattr == B_FALSE)
		return (ENOTSUP);

	/*
	 * We need to do some special work on the finderinfo xattr in XNU.
	 * So it is better to read it into local memory, modify and copyout
	 * at the end. "resid" is set if we are going to read the value in,
	 * ie, not the a_uio == NULL case to read the size required.
	 */
	if (resid &&
		memcmp(XATTR_FINDERINFO_NAME, ap->a_name,
			sizeof (XATTR_FINDERINFO_NAME)) == 0) {

		/* Must be 32 bytes */
		if (resid != sizeof (emptyfinfo)) {
			return (ERANGE);
		}

		iov.iov_base = (void *)local_finderinfo;
		iov.iov_len = resid;

		zfs_uio_iovec_init(&local_uio, &iov, 1, 0, UIO_SYSSPACE,
		    resid, 0);

		is_finderinfo = B_TRUE;
	}


	error = zpl_xattr_get(vp, ap->a_name,
	    is_finderinfo ? &local_uio : uio, &retsize, cr);

	if (error != 0)
		return (error);

	if (ap->a_size)
		*ap->a_size = retsize;

	if (is_finderinfo) {

		/* According to HFS zero out some fields */
		finderinfo_update((uint8_t *)local_finderinfo, zp);

		/* If FinderInfo is empty > it doesn't exist */
		if (memcmp(emptyfinfo, local_finderinfo,
		    sizeof (emptyfinfo)) == 0) {
			error = ENOATTR;
		} else {
			error = zfs_uiomove(local_finderinfo, resid,
			    UIO_READ, uio);
		}
	}


	dprintf("%s: return 0 size %ld\n", __func__, retsize);

	return (0);
}

int
zfs_vnop_setxattr(struct vnop_setxattr_args *ap)
#if 0
	struct vnop_setxattr_args {
		struct vnodeop_desc *a_desc;
		struct vnode	*a_vp;
		char		*a_name;
		struct uio	*a_uio;
		int		a_options;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);
	struct vnode *vp = ap->a_vp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	int  error = 0;
	zfs_uio_t local_uio = { 0 };
	struct iovec iov;
	u_int32_t local_finderinfo[8] = {0};
	boolean_t is_finderinfo = B_FALSE;

	dprintf("+setxattr vp %p '%s' (enabled: %d) resid %lu\n", ap->a_vp,
		ap->a_name, zfsvfs->z_xattr, zfs_uio_resid(uio));

	/* xattrs disabled? */
	if (zfsvfs->z_xattr == B_FALSE)
		return (ENOTSUP);

	if (ap->a_name == NULL || ap->a_name[0] == '\0')
		return (EINVAL);  /* invalid name */

	if (strlen(ap->a_name) >= ZAP_MAXNAMELEN)
		return (ENAMETOOLONG);

	if (memcmp(XATTR_RESOURCEFORK_NAME, ap->a_name,
	    sizeof (XATTR_RESOURCEFORK_NAME)) == 0) {
		if (!vnode_isreg(vp))
			return (SET_ERROR(EPERM));
	}

	/*
	 * We need to do special work on the finderinfo when writing, so
	 * copyin to local buffer, and modify before passing to lower
	 */
	if (memcmp(XATTR_FINDERINFO_NAME, ap->a_name,
	    sizeof (XATTR_FINDERINFO_NAME)) == 0) {

		/* Must be 32 bytes */
		if (zfs_uio_resid(uio) != sizeof (emptyfinfo)) {
			return (ERANGE);
		}

		/* copyin finderinfo from userland */
		error = zfs_uiomove(local_finderinfo, sizeof (local_finderinfo),
		    UIO_WRITE, uio);

		/* According to HFS zero out some fields */
		finderinfo_update((uint8_t *)local_finderinfo, zp);

		/* If FinderInfo is empty > it doesn't exist - don't write */
		if (memcmp(emptyfinfo, local_finderinfo,
		    sizeof (emptyfinfo)) == 0) {

			/* But if there was one, delete it */
			(void) zpl_xattr_set(vp, ap->a_name, NULL, 0, cr);

			/* Pretend we wrote it fine. */
			return (0);

		}

		/* We read finderinfo, and possibly modified it, change uio */
		iov.iov_base = (void *)local_finderinfo;
		iov.iov_len = sizeof (local_finderinfo);

		zfs_uio_iovec_init(&local_uio, &iov, 1, 0, UIO_SYSSPACE,
			sizeof (local_finderinfo), 0);

		is_finderinfo = B_TRUE;
	}

	error = zpl_xattr_set(vp, ap->a_name,
	    is_finderinfo ? &local_uio : uio,
	    ap->a_options, cr);

	dprintf("zpl_xattr_set(%s) returned %d\n", ap->a_name, error);

	if (error < 0)
		return (-error);

	return (error);
}

int
zfs_vnop_removexattr(struct vnop_removexattr_args *ap)
#if 0
	struct vnop_removexattr_args {
		struct vnodeop_desc *a_desc;
		struct vnode	*a_vp;
		char		*a_name;
		int		a_options;
		vfs_context_t	a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	struct vnode *vp = ap->a_vp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	int error = 0;

	dprintf("+removexattr vp %p '%s'\n", ap->a_vp, ap->a_name);

	/* xattrs disabled? */
	if (zfsvfs->z_xattr == B_FALSE)
		return (ENOTSUP);

	error = zpl_xattr_set(vp, ap->a_name, NULL, 0, cr);

	if (error < 0)
		return (-error);

	return (error);

}

int
zfs_vnop_listxattr(struct vnop_listxattr_args *ap)
#if 0
	struct vnop_listxattr_args {
		struct vnodeop_desc *a_desc;
		vnode_t a_vp;
		uio_t a_uio;
		size_t *a_size;
		int a_options;
		vfs_context_t a_context;
	};
#endif
{
	DECLARE_CRED(ap);
	ZFS_UIO_INIT_XNU(uio, ap->a_uio);
	struct vnode *vp = ap->a_vp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	int  error = 0;
	ssize_t retsize;

	dprintf("+listxattr vp %p: resid %lu\n", ap->a_vp, zfs_uio_resid(uio));

	/* xattrs disabled? */
	if (zfsvfs->z_xattr == B_FALSE) {
		return (EINVAL);
	}

	/*
	 * Call the Linux helper functions to deal with the xattr.
	 * Note they return negative errors; ie -ERANGE
	 * Positive for size of xattr.
	 */
	error = zpl_xattr_list(vp, uio, &retsize, cr);

	if (error != 0)
		return (error);

	if (ap->a_size != NULL)
		*ap->a_size = retsize;

	dprintf("%s: size %lu\n", __func__, retsize);
	return (0);
}

#ifdef HAVE_NAMED_STREAMS
int
zfs_vnop_getnamedstream(struct vnop_getnamedstream_args *ap)
#if 0
	struct vnop_getnamedstream_args {
		struct vnode	*a_vp;
		struct vnode	**a_svpp;
		char		*a_name;
	};
#endif
{
	DECLARE_CRED(ap);
	struct vnode *vp = ap->a_vp;
	struct vnode **svpp = ap->a_svpp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	struct componentname cn = { 0 };
	int  error = 0;
	znode_t *xdzp = NULL;
	znode_t *xzp = NULL;

	dprintf("+getnamedstream vp %p '%s': op %u\n", ap->a_vp, ap->a_name,
		ap->a_operation);

	*svpp = NULLVP;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	/*
	 * Mac OS X only supports the "com.apple.ResourceFork" stream.
	 */
	if (memcmp(XATTR_RESOURCEFORK_NAME, ap->a_name,
	    sizeof (XATTR_RESOURCEFORK_NAME)) != 0) {
		error = ENOATTR;
		goto out;
	}

	/* Only regular files */
	if (!vnode_isreg(vp)) {
		error = EPERM;
		goto out;
	}

	/* Grab the hidden attribute directory vnode. */
	if ((error = zfs_get_xattrdir(zp, &xdzp, cr, 0)) != 0)
		goto out;

	const char *prefixed_name = zpl_xattr_prefixname(ap->a_name);

	cn.cn_namelen = strlen(prefixed_name) + 1;
	cn.cn_nameptr = (char *)kmem_zalloc(cn.cn_namelen, KM_SLEEP);
	const size_t free_buflen = cn.cn_namelen;

	/* Lookup the attribute name. */
	if ((error = zfs_dirlook(xdzp, (char *)prefixed_name, &xzp, 0, NULL,
	    &cn))) {
		if (error == ENOENT)
			error = SET_ERROR(ENOATTR);
	} else {
		*svpp = ZTOV(xzp);

		/*
		 * We have to update the name or mac_vnode_check_open()
		 * rejects it, hfs sets to name of "file/..namedfork/rsrc"
		 * But is it enough to just set it to RSRCFORKSPEC ?
		 */
		vnode_update_identity(ZTOV(xzp), vp,
			(const char *)ap->a_name,
			strlen(ap->a_name),
			0, VNODE_UPDATE_NAME);
	}

	spa_strfree(__DECONST(char *, prefixed_name));
	kmem_free(cn.cn_nameptr, free_buflen);

out:
	if (xdzp)
		zrele(xdzp);

	zfs_exit(zfsvfs, FTAG);
	if (error) dprintf("%s vp %p: error %d\n", __func__, ap->a_vp, error);
	return (SET_ERROR(error));
}

int
zfs_vnop_makenamedstream(struct vnop_makenamedstream_args *ap)
#if 0
	struct vnop_makenamedstream_args {
		struct vnode	*a_vp;
		struct vnode	**a_svpp;
		char		*a_name;
	};
#endif
{
	DECLARE_CRED(ap);
	struct vnode *vp = ap->a_vp;
	znode_t  *zp = VTOZ(vp);
	zfsvfs_t  *zfsvfs = zp->z_zfsvfs;
	struct componentname  cn;
	struct vnode_attr  vattr;
	int  error = 0;
	znode_t *xdzp = NULL;
	znode_t *xzp = NULL;

	dprintf("+makenamedstream vp %p: '%s'\n", ap->a_vp, ap->a_name);

	*ap->a_svpp = NULLVP;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	/* Only regular files can have a resource fork stream. */
	if (!vnode_isreg(vp)) {
		error = EPERM;
		goto out;
	}

	/*
	 * Mac OS X only supports the "com.apple.ResourceFork" stream.
	 */
	if (memcmp(XATTR_RESOURCEFORK_NAME, ap->a_name,
	    sizeof (XATTR_RESOURCEFORK_NAME)) != 0) {
		error = ENOATTR;
		goto out;
	}

	/* Grab the hidden attribute directory vnode. */
	if ((error = zfs_get_xattrdir(zp, &xdzp, cr, CREATE_XATTR_DIR)))
		goto out;

	const char *prefixed_name = zpl_xattr_prefixname(ap->a_name);

	memset(&cn, 0, sizeof (cn));
	cn.cn_nameiop = CREATE;
	cn.cn_flags = ISLASTCN;
	cn.cn_nameptr = (char *)prefixed_name;
	cn.cn_namelen = strlen(cn.cn_nameptr);

	VATTR_INIT(&vattr);
	VATTR_SET(&vattr, va_type, VREG);
	VATTR_SET(&vattr, va_mode,
	    S_IFREG |
	    S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);

	error = zfs_create(xdzp, (char *)prefixed_name, &vattr, NONEXCL,
	    VTOZ(vp)->z_mode, &xzp, cr, 0, NULL);

	if (error == 0) {
		*ap->a_svpp = ZTOV(xzp);
		/* It is interesting we don't need to set name here */
	}

	spa_strfree(__DECONST(char *, prefixed_name));

out:
	if (xdzp)
		zrele(xdzp);

	zfs_exit(zfsvfs, FTAG);
	if (error) dprintf("%s vp %p: error %d\n", __func__, ap->a_vp, error);
	return (error);
}

int
zfs_vnop_removenamedstream(struct vnop_removenamedstream_args *ap)
#if 0
	struct vnop_removenamedstream_args {
		struct vnode	*a_vp;
		struct vnode	**a_svpp;
		char		*a_name;
	};
#endif
{
	struct vnode *svp = ap->a_svp;
	znode_t *zp = VTOZ(svp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	int error = 0;

	dprintf("zfs_vnop_removenamedstream: %p '%s'\n",
		svp, ap->a_name);

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	/*
	 * Mac OS X only supports the "com.apple.ResourceFork" stream.
	 */
	if (memcmp(XATTR_RESOURCEFORK_NAME, ap->a_name,
	    sizeof (XATTR_RESOURCEFORK_NAME)) != 0) {
		error = ENOATTR;
		goto out;
	}

	/* ### MISING CODE ### */
	/*
	 * It turns out that even though APPLE uses makenamedstream() to
	 * create a stream, for example compression, they use vnop_removexattr
	 * to delete it, so this appears not in use.
	 */
	dprintf("zfs_vnop_removenamedstream\n");
	error = EPERM;
out:
	zfs_exit(zfsvfs, FTAG);
	return (error);
}
#endif /* HAVE_NAMED_STREAMS */

/*
 * The Darwin kernel's HFS+ appears to implement this by two methods,
 *
 * if (ap->a_options & FSOPT_EXCHANGE_DATA_ONLY) is set
 *	** Copy the data of the files over (including rsrc)
 *
 * if not set
 *	** exchange FileID between the two nodes, copy over vnode information
 *	   like that of *time records, uid/gid, flags, mode, linkcount,
 *	   finderinfo, c_desc, c_attr, c_flag, and cache_purge().
 *
 * This call is deprecated in 10.8
 */
int
zfs_vnop_exchange(struct vnop_exchange_args *ap)
#if 0
	struct vnop_exchange_args {
		struct vnode	*a_fvp;
		struct vnode	*a_tvp;
		int		a_options;
		vfs_context_t	a_context;
	};
#endif
{
	vnode_t *fvp = ap->a_fvp;
	vnode_t *tvp = ap->a_tvp;
	znode_t  *fzp;
	zfsvfs_t  *zfsvfs;
	int error = 0;

	/* The files must be on the same volume. */
	if (vnode_mount(fvp) != vnode_mount(tvp)) {
		dprintf("%s fvp and tvp not in same mountpoint\n",
		    __func__);
		return (EXDEV);
	}

	if (fvp == tvp) {
		dprintf("%s fvp == tvp\n", __func__);
		return (EINVAL);
	}

	/* Only normal files can be exchanged. */
	if (!vnode_isreg(fvp) || !vnode_isreg(tvp)) {
		dprintf("%s fvp or tvp is not a regular file\n",
		    __func__);
		return (EINVAL);
	}

	/* The synthetic .metadata_never_index; as fvp it has its own vnop */
	if (zfs_neverindex_is(tvp))
		return (SET_ERROR(EPERM));

	fzp = VTOZ(fvp);
	zfsvfs = fzp->z_zfsvfs;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	/* ADD MISSING CODE HERE */

	zfs_exit(zfsvfs, FTAG);
	printf("vnop_exchange: ENOTSUP\n");
	return (ENOTSUP);
}

int
zfs_vnop_revoke(struct vnop_revoke_args *ap)
#if 0
	struct vnop_revoke_args {
		struct vnode	*a_vp;
		int		a_flags;
		vfs_context_t	a_context;
	};
#endif
{
	return (vn_revoke(ap->a_vp, ap->a_flags, ap->a_context));
}

int
zfs_vnop_blktooff(struct vnop_blktooff_args *ap)
#if 0
	struct vnop_blktooff_args {
		struct vnode	*a_vp;
		daddr64_t	a_lblkno;
		off_t		*a_offset;
	};
#endif
{
	dprintf("vnop_blktooff: 0\n");
	return (ENOTSUP);
}

int
zfs_vnop_offtoblk(struct vnop_offtoblk_args *ap)
#if 0
	struct vnop_offtoblk_args {
		struct vnode	*a_vp;
		off_t		a_offset;
		daddr64_t	*a_lblkno;
	};
#endif
{
	dprintf("+vnop_offtoblk\n");
	return (ENOTSUP);
}

int
zfs_vnop_blockmap(struct vnop_blockmap_args *ap)
#if 0
	struct vnop_blockmap_args {
		struct vnode	*a_vp;
		off_t		a_foffset;
		size_t		a_size;
		daddr64_t	*a_bpn;
		size_t		*a_run;
		void		*a_poff;
		int		a_flags;
};
#endif
{
	dprintf("+vnop_blockmap\n");
	return (ENOTSUP);

#if 0
	znode_t *zp;
	zfsvfs_t *zfsvfs;

	ASSERT(ap);
	ASSERT(ap->a_vp);
	ASSERT(ap->a_size);

	if (!ap->a_bpn) {
		return (0);
	}

	if (vnode_isdir(ap->a_vp)) {
		return (ENOTSUP);
	}

	zp = VTOZ(ap->a_vp);
	if (!zp)
		return (ENODEV);

	zfsvfs = zp->z_zfsvfs;
	if (!zfsvfs)
		return (ENODEV);

	/* Return full request size as contiguous */
	if (ap->a_run) {
		// *ap->a_run = ap->a_size;
		*ap->a_run = 0;
	}
	if (ap->a_poff) {
		*((int *)(ap->a_poff)) = 0;
		/*
		 * returning offset of -1 asks the
		 * caller to zero the ranges
		 */
		// *((int *)(ap->a_poff)) = -1;
	}
	*ap->a_bpn = 0;
//	*ap->a_bpn = (daddr64_t)(ap->a_foffset / zfsvfs->z_max_blksz);

	dprintf("%s ret %lu %d %llu\n", __func__,
	    ap->a_size, *((int *)(ap->a_poff)), *((uint64_t *)(ap->a_bpn)));

	return (0);
#endif
}

int
zfs_vnop_strategy(struct vnop_strategy_args *ap)
#if 0
	struct vnop_strategy_args {
		struct buf	*a_bp;
	};
#endif
{
	dprintf("vnop_strategy: 0\n");
	return (ENOTSUP);
}

int
zfs_vnop_select(struct vnop_select_args *ap)
#if 0
	struct vnop_select_args {
		struct vnode	*a_vp;
		int		a_which;
		int		a_fflags;
		kauth_cred_t	a_cred;
		void		*a_wql;
		struct proc	*a_p;
	};
#endif
{
	dprintf("vnop_select: 1\n");
	return (1);
}

#ifdef WITH_READDIRATTR
int
zfs_vnop_readdirattr(struct vnop_readdirattr_args *ap)
#if 0
	struct vnop_readdirattr_args {
		struct vnodeop_desc *a_desc;
		struct vnode	*a_vp;
		struct attrlist	*a_alist;
		struct uio	*a_uio;
		ulong_t		a_maxcount;
		ulong_t		a_options;
		ulong_t		*a_newstate;
		int		*a_eofflag;
		ulong_t		*a_actualcount;
		vfs_context_t	a_context;
	};
#endif
{
	struct vnode *vp = ap->a_vp;
	struct attrlist *alp = ap->a_alist;
	struct uio *uio = ap->a_uio;
	znode_t *zp = VTOZ(vp);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	zap_cursor_t zc;
	zap_attribute_t zap;
	attrinfo_t attrinfo;
	int maxcount = ap->a_maxcount;
	uint64_t offset = (uint64_t)uio_offset(uio);
	u_int32_t fixedsize;
	u_int32_t maxsize;
	u_int32_t attrbufsize;
	void *attrbufptr = NULL;
	void *attrptr;
	void *varptr;  /* variable-length storage area */
	boolean_t user64 = vfs_context_is64bit(ap->a_context);
	int prefetch = 0;
	uint_t spotlight_bits = 0;
	int error = 0;

#if 0
	dprintf("+vnop_readdirattr\n");
#endif

	*(ap->a_actualcount) = 0;
	*(ap->a_eofflag) = 0;

	/*
	 * Check for invalid options or invalid uio.
	 */
	if (((ap->a_options & ~(FSOPT_NOINMEMUPDATE | FSOPT_NOFOLLOW)) != 0) ||
		(uio_resid(uio) <= 0) || (maxcount <= 0)) {
		dprintf("%s invalid argument\n");
		return (EINVAL);
	}
	/*
	 * Reject requests for unsupported attributes.
	 */
	if ((alp->bitmapcount != ZFS_ATTR_BIT_MAP_COUNT) ||
	    (alp->commonattr & ~ZFS_ATTR_CMN_VALID) ||
	    (alp->dirattr & ~ZFS_ATTR_DIR_VALID) ||
	    (alp->fileattr & ~ZFS_ATTR_FILE_VALID) ||
	    (alp->volattr != 0 || alp->forkattr != 0)) {
		dprintf("%s unsupported attr\n");
		return (EINVAL);
	}
	/*
	 * Check if we should prefetch znodes
	 */
	if ((alp->commonattr & ~ZFS_DIR_ENT_ATTRS) ||
		(alp->dirattr != 0) || (alp->fileattr != 0)) {
		prefetch = TRUE;
	}

	/*
	 * Setup a buffer to hold the packed attributes.
	 */
	fixedsize = sizeof (u_int32_t) + getpackedsize(alp, user64);
	maxsize = fixedsize;
	if (alp->commonattr & ATTR_CMN_NAME)
		maxsize += ZAP_MAXNAMELEN + 1;
	attrbufptr = (void*)kmem_zalloc(maxsize, KM_SLEEP);
	if (attrbufptr == NULL) {
		dprintf("%s kmem_zalloc failed\n");
		return (ENOMEM);
	}
	attrptr = attrbufptr;
	varptr = (char *)attrbufptr + fixedsize;

	attrinfo.ai_attrlist = alp;
	attrinfo.ai_varbufend = (char *)attrbufptr + maxsize;
	attrinfo.ai_context = ap->a_context;

	if ((error = zfs_enter(zfsvfs, FTAG)) != 0)
		return (error);

	/* As in zfs_readdir() */
	if (zp->z_id == zfsvfs->z_root)
		spotlight_bits = zfs_spotlight_bits(zfsvfs);

	/*
	 * Initialize the zap iterator cursor.
	 */

	if (offset <= 3) {
		/*
		 * Start iteration from the beginning of the directory.
		 */
		zap_cursor_init(&zc, zfsvfs->z_os, zp->z_id);
	} else {
		/*
		 * The offset is a serialized cursor.
		 */
		zap_cursor_init_serialized(&zc, zfsvfs->z_os, zp->z_id, offset);
	}

	while (1) {
		ino64_t objnum;
		enum vtype vtype = VNON;
		znode_t *tmp_zp = NULL;

		/*
		 * Note that the low 4 bits of the cookie returned by zap is
		 * always zero. This allows us to use the low nibble for
		 * "special" entries:
		 * We use 0 for '.', and 1 for '..' (ignored here).
		 * If this is the root of the filesystem, we use the offset 2
		 * for the *'.zfs' directory.
		 */
		if (offset <= 1) {
			offset = 2;
			continue;
		} else if (offset == 2 && zfs_show_ctldir(zp)) {
			(void) strlcpy(zap.za_name, ZFS_CTLDIR_NAME,
			    MAXNAMELEN);
			objnum = ZFSCTL_INO_ROOT;
			vtype = VDIR;
		} else {
			/*
			 * Grab next entry.
			 */
			if ((error = zap_cursor_retrieve(&zc, &zap))) {
				*(ap->a_eofflag) = (error == ENOENT);
				goto update;
			}

			if (zap.za_integer_length != 8 ||
				zap.za_num_integers != 1) {
				error = ENXIO;
				goto update;
			}

			objnum = ZFS_DIRENT_OBJ(zap.za_first_integer);
			vtype = DTTOVT(ZFS_DIRENT_TYPE(zap.za_first_integer));
			/* As in zfs_readdir(): leave out what lookup hides */
			if (spotlight_bits != 0 &&
			    zfs_spotlight_hidden(spotlight_bits,
			    zfs_spotlight_name(zp, zap.za_name,
			    strlen(zap.za_name)))) {
				zap_cursor_advance(&zc);
				offset = zap_cursor_serialize(&zc);
				continue;
			}
			/* Check if vtype is MIA */
			if ((vtype == 0) && !prefetch && (alp->dirattr ||
			    alp->fileattr ||
			    (alp->commonattr & ATTR_CMN_OBJTYPE))) {
				prefetch = 1;
			}
		}

		/* Grab znode if required */
		if (prefetch) {
			dmu_prefetch(zfsvfs->z_os, objnum, 0, 0);
			if ((error = zfs_zget(zfsvfs, objnum, &tmp_zp)) == 0) {
				if (vtype == VNON) {
					/* SA_LOOKUP? */
					vtype = IFTOVT(tmp_zp->z_mode);
				}
			} else {
				tmp_zp = NULL;
				error = ENXIO;
				goto skip_entry;
				/*
				 * Currently ".zfs" entry is skipped, as we have
				 * no methods to pack that into the attrs (all
				 * helper functions take znode_t *, and .zfs is
				 * not a znode_t *). Add dummy .zfs code here if
				 * it is desirable to show .zfs in Finder.
				 */
			}
		}

		/*
		 * Setup for the next item's attribute list
		 */
		*((u_int32_t *)attrptr) = 0; /* byte count slot */
		attrptr = ((u_int32_t *)attrptr) + 1; /* fixed attr start */
		attrinfo.ai_attrbufpp = &attrptr;
		attrinfo.ai_varbufpp = &varptr;

		/*
		 * Pack entries into attribute buffer.
		 */
		if (alp->commonattr) {
			commonattrpack(&attrinfo, zfsvfs, tmp_zp, zap.za_name,
			    objnum, vtype, user64);
		}
		if (alp->dirattr && vtype == VDIR) {
			dirattrpack(&attrinfo, tmp_zp);
		}
		if (alp->fileattr && vtype != VDIR) {
			fileattrpack(&attrinfo, zfsvfs, tmp_zp);
		}
		/* All done with tmp znode. */
		if (prefetch && tmp_zp) {
			vnode_put(ZTOV(tmp_zp));
			tmp_zp = NULL;
		}
		attrbufsize = ((char *)varptr - (char *)attrbufptr);

		/*
		 * Make sure there's enough buffer space remaining.
		 */
		if (uio_resid(uio) < 0 ||
			attrbufsize > (u_int32_t)uio_resid(uio)) {
			break;
		} else {
			*((u_int32_t *)attrbufptr) = attrbufsize;
			error = uiomove((caddr_t)attrbufptr, attrbufsize,
			    UIO_READ, uio);
			if (error != 0)
				break;
			attrptr = attrbufptr;
			/* Point to variable-length storage */
			varptr = (char *)attrbufptr + fixedsize;
			*(ap->a_actualcount) += 1;

			/*
			 * Move to the next entry, fill in the previous offset.
			 */
		skip_entry:
			if ((offset > 2) || ((offset == 2) &&
			    !zfs_show_ctldir(zp))) {
				zap_cursor_advance(&zc);
				offset = zap_cursor_serialize(&zc);
			} else {
				offset += 1;
			}

			/* Termination checks */
			if (--maxcount <= 0 || uio_resid(uio) < 0 ||
			    (u_int32_t)uio_resid(uio) < (fixedsize +
			    ZAP_AVENAMELEN)) {
				break;
			}
		}
	}
update:
	zap_cursor_fini(&zc);

	if (attrbufptr) {
		kmem_free(attrbufptr, maxsize);
	}
	if (error == ENOENT) {
		error = 0;
	}
	ZFS_ACCESSTIME_STAMP(zfsvfs, zp);

	/* XXX newstate TBD */
	*ap->a_newstate = zp->z_atime[0] + zp->z_atime[1];
	uio_setoffset(uio, offset);

	zfs_exit(zfsvfs, FTAG);
	dprintf("-readdirattr: error %d\n", error);
	return (error);
}
#endif


#ifdef WITH_SEARCHFS
int
zfs_vnop_searchfs(struct vnop_searchfs_args *ap)
#if 0
	struct vnop_searchfs_args {
		struct vnodeop_desc *a_desc;
		struct vnode	*a_vp;
		void		*a_searchparams1;
		void		*a_searchparams2;
		struct attrlist	*a_searchattrs;
		ulong_t		a_maxmatches;
		struct timeval	*a_timelimit;
		struct attrlist	*a_returnattrs;
		ulong_t		*a_nummatches;
		ulong_t		a_scriptcode;
		ulong_t		a_options;
		struct uio	*a_uio;
		struct searchstate *a_searchstate;
		vfs_context_t	a_context;
	};
#endif
{
	printf("vnop_searchfs called, type %d\n", vnode_vtype(ap->a_vp));

	*(ap->a_nummatches) = 0;

	return (ENOTSUP);
}
#endif

#ifdef VNODE_CLONEFILE_DEFAULT
int
zfs_vnop_clonefile(struct vnop_clonefile_args *ap)
#if 0
	struct vnop_clone_args {
		struct vnodeop_desc *a_desc;
		vnode_t a_fvp;
		vnode_t a_dvp;
		vnode_t *a_vpp;
		struct componentname *a_cnp;
		struct vnode_attr *a_vap;
		uint32_t a_flags;
		vfs_context_t a_context;
		/* funcptr only set for VDIR. VREG it is set to NULL, see XNU */
		int (*a_dir_clone_authorizer)(/* Authorization callback */
			struct vnode_attr *vap, /* attribute to be authorized */
			kauth_action_t action,
			struct vnode_attr *dvap, /* target directory attr */
			vnode_t sdvp, /* src dir vnode pointer (optional) */
			mount_t mp,   /* mount point of filesystem */
			dir_clone_authorizer_op_t vattr_op,
			uint32_t flags, /* needs value passed to a_flags */
			vfs_context_t ctx, /* As passed to VNOP */
			void *reserved); /* Always NULL */
		void *a_reserved; /* Currently unused */
	};
#endif
{
	DECLARE_CRED(ap);
	struct vnode *invp = ap->a_fvp;
	znode_t *inzp = NULL;
	znode_t *outzp = NULL;
	uint64_t inoff = 0ULL;
	uint64_t outoff = 0ULL;
	uint64_t len = 0ULL;
	int error;
	struct componentname *cnp = ap->a_cnp;
	vattr_t *vap = ap->a_vap;
	int mode = 0; /* FIXME */

	dprintf("+vnop_clonefile\n");

	if (invp == NULL)
		return (SET_ERROR(EINVAL));

	inzp = VTOZ(invp);
	if (inzp == NULL)
		return (SET_ERROR(EINVAL));

	/* XNU clonefile allows DIR and REG */
	if (!vnode_isreg(invp))
		return (SET_ERROR(EINVAL));

	/* The synthetic .metadata_never_index has no data to clone */
	if (zfs_neverindex_is(invp))
		return (SET_ERROR(EPERM));

	if ((error = zfs_spotlight_refuse(ap->a_dvp, cnp)) != 0)
		return (error);

	/*
	 * It seems FreeBSD is given two vnodes to open/existing files,
	 * and calls to clone between them.
	 * XNU gives us the source vnode, and the name of the dest, so
	 * we create a new entry like zfs_create().
	 */
	error = zfs_create(VTOZ(ap->a_dvp), cnp->cn_nameptr, vap, NONEXCL, mode,
	    &outzp, cr, 0, NULL);

	if (error != 0)
		return (SET_ERROR(error));

	/*
	 * Created entry, fix things up like zfs_create.
	 * Any failure exit out of here should release outzp
	 */

	zfs_purge_negatives(ap->a_dvp);

	// Also tell XNU what VAPs we handled.
	if (VATTR_IS_ACTIVE(vap, va_mode))
		VATTR_SET_SUPPORTED(vap, va_mode);
	if (VATTR_IS_ACTIVE(vap, va_data_size))
		VATTR_SET_SUPPORTED(vap, va_data_size);
	if (VATTR_IS_ACTIVE(vap, va_type))
		VATTR_SET_SUPPORTED(vap, va_type);
	if (VATTR_IS_ACTIVE(vap, va_uid))
		VATTR_SET_SUPPORTED(vap, va_uid);
	if (VATTR_IS_ACTIVE(vap, va_gid))
		VATTR_SET_SUPPORTED(vap, va_gid);
	if (VATTR_IS_ACTIVE(vap, va_flags))
		VATTR_SET_SUPPORTED(vap, va_flags);
	if (VATTR_IS_ACTIVE(vap, va_acl))
		VATTR_SET_SUPPORTED(vap, va_acl);
	if (VATTR_IS_ACTIVE(vap, va_create_time))
		VATTR_SET_SUPPORTED(vap, va_create_time);
	if (VATTR_IS_ACTIVE(vap, va_access_time))
		VATTR_SET_SUPPORTED(vap, va_access_time);
	if (VATTR_IS_ACTIVE(vap, va_modify_time))
		VATTR_SET_SUPPORTED(vap, va_modify_time);
	if (VATTR_IS_ACTIVE(vap, va_change_time))
		VATTR_SET_SUPPORTED(vap, va_change_time);
	if (VATTR_IS_ACTIVE(vap, va_backup_time))
		VATTR_SET_SUPPORTED(vap, va_backup_time);

	/* Print out any missing VAP flags, so we can fix them */
	uint64_t missing = 0;
	missing =
	    (vap->va_active ^ (vap->va_active & vap->va_supported));
	if (missing != 0) {
		dprintf("%s: asked %08llx replied %08llx "
			" missing %08llx\n", __func__,
			vap->va_active, vap->va_supported,
			missing);
	}


	/* Back to clonefile work */


	len = inzp->z_size;


	/*
	 * zfs_clone_range(znode_t *inzp, uint64_t *inoffp, znode_t *outzp,
	 *    uint64_t *outoffp, uint64_t *lenp, cred_t *cr)
	 */
	error = zfs_clone_range(inzp, &inoff, outzp, &outoff,
		&len, cr);

#if	defined(MAC_OS_X_VERSION_14) &&	\
	(MAC_OS_X_VERSION_MIN_REQUIRED >= MAC_OS_X_VERSION_14)
	/*
	 * From file_cmds-428 (Sonoma) if we return ENOTSUP, it will
	 * fallback to regular copy. Earlier macOS will just print
	 * error. We could consider an internal copy_file_range()
	 * here if we want to.
	 */
	if (error == EAGAIN)
		error = ENOTSUP;
#endif

	if (error == 0) {
		*ap->a_vpp = ZTOV(outzp);
		zfs_cache_created_name(outzp, ap->a_dvp, cnp->cn_nameptr);
	} else {
		if (outzp != NULL)
			zrele(outzp);

		/* clonefile failed, leave a 0-len file, or remove it ? */
		zfs_remove(VTOZ(ap->a_dvp), ap->a_cnp->cn_nameptr, cr, 0);
	}

	dprintf("-vnop_clonefile: %d\n", error);
	return (error);
}
#endif

/*
 * Predeclare these here so that the compiler assumes that this is an "old
 * style" function declaration that does not include arguments so that we won't
 * get type mismatch errors in the initializations that follow.
 */
static int zfs_inval(void);
static int zfs_isdir(void);

static int
zfs_inval()
{
	dprintf("ZFS: Bad vnop: returning EINVAL\n");
	return (EINVAL);
}

static int
zfs_isdir()
{
	dprintf("ZFS: Bad vnop: returning EISDIR\n");
	return (EISDIR);
}


#define	VOPFUNC int (*)(void *)

/* Directory vnode operations template */
int (**zfs_dvnodeops) (void *);
struct vnodeopv_entry_desc zfs_dvnodeops_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_lookup_desc,	(VOPFUNC)zfs_vnop_lookup},
	{&vnop_create_desc,	(VOPFUNC)zfs_vnop_create},
	{&vnop_whiteout_desc,	(VOPFUNC)zfs_vnop_whiteout},
	{&vnop_mknod_desc,	(VOPFUNC)zfs_vnop_mknod},
	{&vnop_open_desc,	(VOPFUNC)zfs_vnop_open},
	{&vnop_close_desc,	(VOPFUNC)zfs_vnop_close},
	{&vnop_access_desc,	(VOPFUNC)zfs_vnop_access},
	{&vnop_getattr_desc,	(VOPFUNC)zfs_vnop_getattr},
	{&vnop_setattr_desc,	(VOPFUNC)zfs_vnop_setattr},
	{&vnop_read_desc,	(VOPFUNC)zfs_isdir},
	{&vnop_write_desc,	(VOPFUNC)zfs_isdir},
	{&vnop_ioctl_desc,	(VOPFUNC)zfs_vnop_ioctl},
	{&vnop_select_desc,	(VOPFUNC)zfs_isdir},
	{&vnop_bwrite_desc, (VOPFUNC)zfs_isdir},
	{&vnop_fsync_desc,	(VOPFUNC)zfs_vnop_fsync},
	{&vnop_remove_desc,	(VOPFUNC)zfs_vnop_remove},
	{&vnop_link_desc,	(VOPFUNC)zfs_vnop_link},
	{&vnop_rename_desc,	(VOPFUNC)zfs_vnop_rename},
#if defined(MAC_OS_X_VERSION_10_12) &&        \
	(MAC_OS_X_VERSION_MIN_REQUIRED >= MAC_OS_X_VERSION_10_12)
	{&vnop_renamex_desc,	(VOPFUNC)zfs_vnop_renamex},
#endif
	{&vnop_mkdir_desc,	(VOPFUNC)zfs_vnop_mkdir},
	{&vnop_rmdir_desc,	(VOPFUNC)zfs_vnop_rmdir},
	{&vnop_symlink_desc,	(VOPFUNC)zfs_vnop_symlink},
	{&vnop_readdir_desc,	(VOPFUNC)zfs_vnop_readdir},
	{&vnop_inactive_desc,	(VOPFUNC)zfs_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{&vnop_revoke_desc,	(VOPFUNC)zfs_vnop_revoke},
	{&vnop_getxattr_desc,	(VOPFUNC)zfs_vnop_getxattr},
	{&vnop_setxattr_desc,	(VOPFUNC)zfs_vnop_setxattr},
	{&vnop_removexattr_desc, (VOPFUNC)zfs_vnop_removexattr},
	{&vnop_listxattr_desc,	(VOPFUNC)zfs_vnop_listxattr},
#ifdef WITH_READDIRATTR
	{&vnop_readdirattr_desc, (VOPFUNC)zfs_vnop_readdirattr},
#endif
#ifdef WITH_SEARCHFS
	{&vnop_searchfs_desc,	(VOPFUNC)zfs_vnop_searchfs},
#endif
#ifdef VNODE_CLONEFILE_DEFAULT
	{&vnop_clonefile_desc,	(VOPFUNC)zfs_vnop_clonefile},
#endif
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_dvnodeop_opv_desc =
{ &zfs_dvnodeops, zfs_dvnodeops_template };

/* Regular file vnode operations template */
int (**zfs_fvnodeops) (void *);
struct vnodeopv_entry_desc zfs_fvnodeops_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_whiteout_desc,	(VOPFUNC)zfs_vnop_whiteout},
	{&vnop_open_desc,	(VOPFUNC)zfs_vnop_open},
	{&vnop_close_desc,	(VOPFUNC)zfs_vnop_close},
	{&vnop_access_desc,	(VOPFUNC)zfs_vnop_access},
	{&vnop_getattr_desc,	(VOPFUNC)zfs_vnop_getattr},
	{&vnop_setattr_desc,	(VOPFUNC)zfs_vnop_setattr},
	{&vnop_read_desc,	(VOPFUNC)zfs_vnop_read},
	{&vnop_write_desc,	(VOPFUNC)zfs_vnop_write},
	{&vnop_ioctl_desc,	(VOPFUNC)zfs_vnop_ioctl},
	{&vnop_select_desc,	(VOPFUNC)zfs_vnop_select},
	{&vnop_fsync_desc,	(VOPFUNC)zfs_vnop_fsync},
	{&vnop_inactive_desc,	(VOPFUNC)zfs_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{&vnop_bwrite_desc, (VOPFUNC)zfs_inval},
	{&vnop_pagein_desc,	(VOPFUNC)zfs_vnop_pagein},
#if	HAVE_PAGEOUT_V2
	{&vnop_pageout_desc,	(VOPFUNC)zfs_vnop_pageoutv2},
#else
	{&vnop_pageout_desc,	(VOPFUNC)zfs_vnop_pageout},
#endif
	{&vnop_mmap_desc,	(VOPFUNC)zfs_vnop_mmap},
	{&vnop_mnomap_desc,	(VOPFUNC)zfs_vnop_mnomap},
	{&vnop_blktooff_desc,	(VOPFUNC)zfs_vnop_blktooff},
	{&vnop_offtoblk_desc,	(VOPFUNC)zfs_vnop_offtoblk},
	{&vnop_blockmap_desc,	(VOPFUNC)zfs_vnop_blockmap},
	{&vnop_strategy_desc,	(VOPFUNC)zfs_vnop_strategy},
	{&vnop_allocate_desc,   (VOPFUNC)zfs_vnop_allocate},
	{&vnop_revoke_desc,	(VOPFUNC)zfs_vnop_revoke},
	{&vnop_exchange_desc,	(VOPFUNC)zfs_vnop_exchange},
	{&vnop_getxattr_desc,	(VOPFUNC)zfs_vnop_getxattr},
	{&vnop_setxattr_desc,	(VOPFUNC)zfs_vnop_setxattr},
	{&vnop_removexattr_desc, (VOPFUNC)zfs_vnop_removexattr},
	{&vnop_listxattr_desc,	(VOPFUNC)zfs_vnop_listxattr},
#ifdef HAVE_NAMED_STREAMS
	{&vnop_getnamedstream_desc,	(VOPFUNC)zfs_vnop_getnamedstream},
	{&vnop_makenamedstream_desc,	(VOPFUNC)zfs_vnop_makenamedstream},
	{&vnop_removenamedstream_desc,	(VOPFUNC)zfs_vnop_removenamedstream},
#endif
#ifdef WITH_SEARCHFS
	{&vnop_searchfs_desc,	(VOPFUNC)zfs_vnop_searchfs},
#endif
#ifdef VNODE_CLONEFILE_DEFAULT
	{&vnop_clonefile_desc,	(VOPFUNC)zfs_vnop_clonefile},
#endif
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_fvnodeop_opv_desc =
{ &zfs_fvnodeops, zfs_fvnodeops_template };

/* Symbolic link vnode operations template */
int (**zfs_symvnodeops) (void *);
struct vnodeopv_entry_desc zfs_symvnodeops_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_open_desc,	(VOPFUNC)zfs_vnop_open},
	{&vnop_close_desc,	(VOPFUNC)zfs_vnop_close},
	{&vnop_access_desc,	(VOPFUNC)zfs_vnop_access},
	{&vnop_getattr_desc,	(VOPFUNC)zfs_vnop_getattr},
	{&vnop_setattr_desc,	(VOPFUNC)zfs_vnop_setattr},
	{&vnop_ioctl_desc,	(VOPFUNC)zfs_vnop_ioctl},
	{&vnop_readlink_desc,	(VOPFUNC)zfs_vnop_readlink},
	{&vnop_inactive_desc,	(VOPFUNC)zfs_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{&vnop_revoke_desc,	(VOPFUNC)zfs_vnop_revoke},
	{&vnop_getxattr_desc,	(VOPFUNC)zfs_vnop_getxattr},
	{&vnop_setxattr_desc,	(VOPFUNC)zfs_vnop_setxattr},
	{&vnop_removexattr_desc, (VOPFUNC)zfs_vnop_removexattr},
	{&vnop_listxattr_desc,	(VOPFUNC)zfs_vnop_listxattr},
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_symvnodeop_opv_desc =
{ &zfs_symvnodeops, zfs_symvnodeops_template };

/* Extended attribtue directory vnode operations template */
int (**zfs_xdvnodeops) (void *);
struct vnodeopv_entry_desc zfs_xdvnodeops_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_lookup_desc,	(VOPFUNC)zfs_vnop_lookup},
	{&vnop_create_desc,	(VOPFUNC)zfs_vnop_create},
	{&vnop_whiteout_desc,	(VOPFUNC)zfs_vnop_whiteout},
	{&vnop_mknod_desc,	(VOPFUNC)zfs_inval},
	{&vnop_open_desc,	(VOPFUNC)zfs_vnop_open},
	{&vnop_close_desc,	(VOPFUNC)zfs_vnop_close},
	{&vnop_access_desc,	(VOPFUNC)zfs_vnop_access},
	{&vnop_getattr_desc,	(VOPFUNC)zfs_vnop_getattr},
	{&vnop_setattr_desc,	(VOPFUNC)zfs_vnop_setattr},
	{&vnop_read_desc,	(VOPFUNC)zfs_vnop_read},
	{&vnop_write_desc,	(VOPFUNC)zfs_vnop_write},
	{&vnop_ioctl_desc,	(VOPFUNC)zfs_vnop_ioctl},
	{&vnop_select_desc,	(VOPFUNC)zfs_vnop_select},
	{&vnop_fsync_desc,	(VOPFUNC)zfs_vnop_fsync},
	{&vnop_remove_desc,	(VOPFUNC)zfs_vnop_remove},
	{&vnop_link_desc,	(VOPFUNC)zfs_vnop_link},
	{&vnop_rename_desc,	(VOPFUNC)zfs_vnop_rename},
	{&vnop_mkdir_desc,	(VOPFUNC)zfs_inval},
	{&vnop_rmdir_desc,	(VOPFUNC)zfs_vnop_rmdir},
	{&vnop_symlink_desc,	(VOPFUNC)zfs_inval},
	{&vnop_readdir_desc,	(VOPFUNC)zfs_vnop_readdir},
	{&vnop_inactive_desc,	(VOPFUNC)zfs_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_xdvnodeop_opv_desc =
{ &zfs_xdvnodeops, zfs_xdvnodeops_template };

/* Error vnode operations template */
int (**zfs_evnodeops) (void *);
struct vnodeopv_entry_desc zfs_evnodeops_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_inactive_desc,	(VOPFUNC)zfs_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_evnodeop_opv_desc =
{ &zfs_evnodeops, zfs_evnodeops_template };

int (**zfs_fifonodeops)(void *);
struct vnodeopv_entry_desc zfs_fifonodeops_template[] = {
	{ &vnop_default_desc, (VOPFUNC)vn_default_error },
	{ &vnop_lookup_desc, (VOPFUNC)fifo_lookup },
	{ &vnop_create_desc, (VOPFUNC)fifo_create },
	{ &vnop_mknod_desc, (VOPFUNC)fifo_mknod },
	{ &vnop_open_desc, (VOPFUNC)fifo_open },
	{ &vnop_close_desc, (VOPFUNC)fifo_close },
	{ &vnop_getattr_desc, (VOPFUNC)zfs_vnop_getattr },
	{ &vnop_setattr_desc, (VOPFUNC)zfs_vnop_setattr },
	{ &vnop_read_desc, (VOPFUNC)fifo_read },
	{ &vnop_write_desc, (VOPFUNC)fifo_write },
	{ &vnop_ioctl_desc, (VOPFUNC)fifo_ioctl },
	{ &vnop_select_desc, (VOPFUNC)fifo_select },
	{ &vnop_revoke_desc, (VOPFUNC)fifo_revoke },
	{ &vnop_mmap_desc, (VOPFUNC)fifo_mmap },
	{ &vnop_fsync_desc, (VOPFUNC)zfs_vnop_fsync },
	{ &vnop_remove_desc, (VOPFUNC)fifo_remove },
	{ &vnop_link_desc, (VOPFUNC)fifo_link },
	{ &vnop_rename_desc, (VOPFUNC)fifo_rename },
	{ &vnop_mkdir_desc, (VOPFUNC)fifo_mkdir },
	{ &vnop_rmdir_desc, (VOPFUNC)fifo_rmdir },
	{ &vnop_symlink_desc, (VOPFUNC)fifo_symlink },
	{ &vnop_readdir_desc, (VOPFUNC)fifo_readdir },
	{ &vnop_readlink_desc, (VOPFUNC)fifo_readlink },
	{ &vnop_inactive_desc, (VOPFUNC)zfs_vnop_inactive },
	{ &vnop_reclaim_desc, (VOPFUNC)zfs_vnop_reclaim },
	{ &vnop_strategy_desc, (VOPFUNC)fifo_strategy },
	{ &vnop_pathconf_desc, (VOPFUNC)fifo_pathconf },
	{ &vnop_advlock_desc, (VOPFUNC)err_advlock },
	{ &vnop_bwrite_desc, (VOPFUNC)zfs_inval },
	{ &vnop_pagein_desc, (VOPFUNC)zfs_vnop_pagein },
#if	HAVE_PAGEOUT_V2
	{ &vnop_pageout_desc, (VOPFUNC)zfs_vnop_pageoutv2 },
#else
	{ &vnop_pageout_desc, (VOPFUNC)zfs_vnop_pageout },
#endif
	{ &vnop_copyfile_desc, (VOPFUNC)err_copyfile },
	{ &vnop_blktooff_desc, (VOPFUNC)zfs_vnop_blktooff },
	{ &vnop_offtoblk_desc, (VOPFUNC)zfs_vnop_offtoblk },
	{ &vnop_blockmap_desc, (VOPFUNC)zfs_vnop_blockmap },
	{ &vnop_getxattr_desc, (VOPFUNC)zfs_vnop_getxattr},
	{ &vnop_setxattr_desc, (VOPFUNC)zfs_vnop_setxattr},
	{ &vnop_removexattr_desc, (VOPFUNC)zfs_vnop_removexattr},
	{ &vnop_listxattr_desc, (VOPFUNC)zfs_vnop_listxattr},
	{ (struct vnodeop_desc *)NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_fifonodeop_opv_desc =
	{ &zfs_fifonodeops, zfs_fifonodeops_template };


/*
 * .zfs/snapdir vnops
 */
int (**zfs_ctldirops) (void *);
struct vnodeopv_entry_desc zfs_ctldir_template[] = {
	{&vnop_default_desc, 	(VOPFUNC)vn_default_error },
	{&vnop_lookup_desc,		(VOPFUNC)zfsctl_vnop_lookup},
	{&vnop_getattr_desc,	(VOPFUNC)zfsctl_vnop_getattr},
	{&vnop_readdir_desc,	(VOPFUNC)zfsctl_vnop_readdir},
	{&vnop_mkdir_desc,		(VOPFUNC)zfsctl_vnop_mkdir},
	{&vnop_rmdir_desc,		(VOPFUNC)zfsctl_vnop_rmdir},
	/* We also need to define these for the top ones to work */
	{&vnop_open_desc,		(VOPFUNC)zfsctl_vnop_open},
	{&vnop_close_desc,		(VOPFUNC)zfsctl_vnop_close},
	{&vnop_access_desc,		(VOPFUNC)zfsctl_vnop_access},
	{&vnop_inactive_desc,	(VOPFUNC)zfsctl_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfsctl_vnop_reclaim},
	{&vnop_revoke_desc,		(VOPFUNC)err_revoke},
	{&vnop_fsync_desc,		(VOPFUNC)nop_fsync},
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_ctldir_opv_desc =
{ &zfs_ctldirops, zfs_ctldir_template };

/*
 * The synthetic .metadata_never_index (zfs_neverindex.c). Operations not
 * listed get ENOTSUP from vn_default_error.
 */
int (**zfs_neverindexops) (void *);
struct vnodeopv_entry_desc zfs_neverindex_template[] = {
	{&vnop_default_desc,	(VOPFUNC)vn_default_error },
	{&vnop_open_desc,	(VOPFUNC)zfs_neverindex_vnop_open},
	{&vnop_close_desc,	(VOPFUNC)zfs_neverindex_vnop_close},
	{&vnop_access_desc,	(VOPFUNC)zfs_neverindex_vnop_access},
	{&vnop_getattr_desc,	(VOPFUNC)zfs_neverindex_vnop_getattr},
	{&vnop_setattr_desc,	(VOPFUNC)zfs_neverindex_vnop_setattr},
	{&vnop_read_desc,	(VOPFUNC)zfs_neverindex_vnop_read},
	{&vnop_write_desc,	(VOPFUNC)zfs_neverindex_vnop_write},
	{&vnop_ioctl_desc,	(VOPFUNC)zfs_neverindex_vnop_ioctl},
	{&vnop_select_desc,	(VOPFUNC)zfs_neverindex_vnop_select},
	{&vnop_fsync_desc,	(VOPFUNC)zfs_neverindex_vnop_fsync},
	{&vnop_inactive_desc,	(VOPFUNC)zfs_neverindex_vnop_inactive},
	{&vnop_reclaim_desc,	(VOPFUNC)zfs_neverindex_vnop_reclaim},
	{&vnop_pathconf_desc,	(VOPFUNC)zfs_vnop_pathconf},
	{&vnop_pagein_desc,	(VOPFUNC)zfs_neverindex_vnop_pagein},
	{&vnop_pageout_desc,	(VOPFUNC)zfs_neverindex_vnop_pageout},
	{&vnop_mmap_desc,	(VOPFUNC)zfs_neverindex_vnop_mmap},
	{&vnop_mnomap_desc,	(VOPFUNC)zfs_neverindex_vnop_mnomap},
	{&vnop_allocate_desc,	(VOPFUNC)zfs_neverindex_vnop_allocate},
	{&vnop_revoke_desc,	(VOPFUNC)err_revoke},
	{&vnop_exchange_desc,	(VOPFUNC)zfs_neverindex_vnop_exchange},
	{&vnop_getxattr_desc,	(VOPFUNC)zfs_neverindex_vnop_getxattr},
	{&vnop_setxattr_desc,	(VOPFUNC)zfs_neverindex_vnop_setxattr},
	{&vnop_removexattr_desc, (VOPFUNC)zfs_neverindex_vnop_removexattr},
	{&vnop_listxattr_desc,	(VOPFUNC)zfs_neverindex_vnop_listxattr},
#ifdef HAVE_NAMED_STREAMS
	{&vnop_getnamedstream_desc,
	    (VOPFUNC)zfs_neverindex_vnop_getnamedstream},
	{&vnop_makenamedstream_desc,
	    (VOPFUNC)zfs_neverindex_vnop_makenamedstream},
	{&vnop_removenamedstream_desc,
	    (VOPFUNC)zfs_neverindex_vnop_removenamedstream},
#endif
	{NULL, (VOPFUNC)NULL }
};
struct vnodeopv_desc zfs_neverindex_opv_desc =
{ &zfs_neverindexops, zfs_neverindex_template };

/*
 * Get new vnode for znode.
 *
 * This function uses zp->z_zfsvfs, zp->z_mode, zp->z_flags, zp->z_id and sets
 * zp->z_vnode and zp->z_vid.
 */
int
zfs_znode_getvnode(znode_t *zp, zfsvfs_t *zfsvfs)
{
	struct vnode_fsparam vfsp;
	struct vnode *vp = NULL;

	dprintf("getvnode zp %p with vp %p zfsvfs %p vfs %p\n", zp, vp,
	    zfsvfs, zfsvfs->z_vfs);

	if (zp->z_vnode)
		panic("zp %p vnode already set\n", zp->z_vnode);

	memset(&vfsp, 0, sizeof (vfsp));
	vfsp.vnfs_str = "zfs";
	vfsp.vnfs_mp = zfsvfs->z_vfs;
	vfsp.vnfs_vtype = IFTOVT((mode_t)zp->z_mode);
	vfsp.vnfs_fsnode = zp;
	vfsp.vnfs_flags = VNFS_ADDFSREF;

	/* Tag root directory */
	if (zp->z_id == zfsvfs->z_root) {
		vfsp.vnfs_markroot = 1;
	}

	switch (vfsp.vnfs_vtype) {
	case VDIR:
		if (zp->z_pflags & ZFS_XATTR) {
			vfsp.vnfs_vops = zfs_xdvnodeops;
		} else {
			vfsp.vnfs_vops = zfs_dvnodeops;
		}
		zp->z_zn_prefetch = B_TRUE; /* z_prefetch default is enabled */
		break;
	case VBLK:
	case VCHR:
		{
			uint64_t rdev;
			VERIFY(sa_lookup(zp->z_sa_hdl, SA_ZPL_RDEV(zfsvfs),
			    &rdev, sizeof (rdev)) == 0);

			vfsp.vnfs_rdev = zfs_cmpldev(rdev);
		}
		/* FALLTHROUGH */
	case VSOCK:
		vfsp.vnfs_vops = zfs_fvnodeops;
		break;
	case VFIFO:
		vfsp.vnfs_vops = zfs_fifonodeops;
		break;
	case VREG:
		vfsp.vnfs_vops = zfs_fvnodeops;
		vfsp.vnfs_filesize = zp->z_size;
		break;
	case VLNK:
		vfsp.vnfs_vops = zfs_symvnodeops;
#if 0
		vfsp.vnfs_filesize = ???;
#endif
		break;
	default:
		vfsp.vnfs_vops = zfs_fvnodeops;
		printf("ZFS: Warning, error-vnops selected: vtype %d\n",
		    vfsp.vnfs_vtype);
		break;
	}

	/*
	 * vnode_create() has a habit of calling both vnop_reclaim() and
	 * vnop_fsync(), which can create havok as we are already holding locks.
	 */

	while (vnode_create(VNCREATE_FLAVOR, VCREATESIZE, &vfsp, &vp) != 0) {
		kpreempt(KPREEMPT_SYNC);
	}
	atomic_inc_64(&vnop_num_vnodes);

	dprintf("Assigned zp %p with vp %p zfsvfs %p\n", zp, vp, zp->z_zfsvfs);

	/*
	 * Unfortunately, when it comes to IOCTL_GET_BOOT_INFO and getting
	 * the volume finderinfo, XNU checks the tags, and only acts on
	 * HFS. So we have to set it to HFS on the root. It is pretty gross
	 * but until XNU adds supporting code..
	 * We no longer use tags in ZFS.
	 */
	if (zp->z_id == zfsvfs->z_root)
		vnode_settag(vp, VT_HFS);
	else
		vnode_settag(vp, VT_ZFS);

	zp->z_vid = vnode_vid(vp);
	zp->z_vnode = vp;

	/*
	 * OS X Finder is hardlink agnostic, so we need to mark vp's that
	 * are hardlinks, so that it forces a lookup each time, ignoring
	 * the name cache.
	 */
	if ((zp->z_links > 1) && (IFTOVT((mode_t)zp->z_mode) == VREG))
		vnode_setmultipath(vp);

	return (0);
}


/*
 * Called by taskq, to call zfs_znode_getvnode( vnode_create( - and
 * attach vnode to znode.
 */
void
zfs_znode_asyncgetvnode_impl(void *arg)
{
	znode_t *zp = (znode_t *)arg;
	VERIFY3P(zp, !=, NULL);
	zfsvfs_t *zfsvfs = zp->z_zfsvfs;
	VERIFY3P(zfsvfs, !=, NULL);

	// Attach vnode, done as different thread
	zfs_znode_getvnode(zp, zfsvfs);

	// Wake up anyone blocked on us
	mutex_enter(&zp->z_attach_lock);
	taskq_init_ent(&zp->z_attach_taskq);
	cv_broadcast(&zp->z_attach_cv);
	mutex_exit(&zp->z_attach_lock);

}


/*
 * If the znode's vnode is not yet attached (zp->z_vnode == NULL)
 * we call taskq_wait to wait for it to complete.
 * We guarantee znode has a vnode at the return of function only
 * when return is "0". On failure to wait, it returns -1, and caller
 * may consider waiting by other means.
 */
int
zfs_znode_asyncwait(zfsvfs_t *zfsvfs, znode_t *zp)
{
	int ret = -1;

	if (zp == NULL)
		return (ret);

	if (zfsvfs == NULL)
		return (ret);

	if (zfsvfs->z_os == NULL)
		goto out;

	// Work out if we need to block, that is, we have
	// no vnode AND a taskq was launched. Unsure if we should
	// look inside taskqent node like this.
	mutex_enter(&zp->z_attach_lock);
	if (zp->z_vnode == NULL &&
	    zp->z_attach_taskq.tqent_func != NULL) {
		// We need to block and wait for taskq to finish.
		cv_wait(&zp->z_attach_cv, &zp->z_attach_lock);
		ret = 0;
	}
	mutex_exit(&zp->z_attach_lock);

out:
	return (ret);
}

/*
 * Called in place of VN_RELE() for the places that uses ZGET_FLAG_ASYNC.
 */
void
zfs_znode_asyncput_impl(znode_t *zp)
{
	// Make sure the other thread finished zfs_znode_getvnode();
	// This may block, if waiting is required.
	zfs_znode_asyncwait(zp->z_zfsvfs, zp);

	// Safe to release now that it is attached.
	VN_RELE(ZTOV(zp));

}

/*
 * Called in place of VN_RELE() for the places that uses ZGET_FLAG_ASYNC,
 * where we also taskq it - as we come from reclaim.
 */
void
zfs_znode_asyncput(znode_t *zp)
{
	dsl_pool_t *dp = dmu_objset_pool(zp->z_zfsvfs->z_os);
	taskq_t *tq = dsl_pool_zrele_taskq(dp);
	vnode_t *vp = ZTOV(zp);

	VERIFY3P(tq, !=, NULL);

	/* If iocount > 1, AND, vp is set (not async_get) */
	if (vp != NULL && vnode_iocount(vp) > 1) {
		VN_RELE(vp);
		return;
	}

	VERIFY(taskq_dispatch(
	    (taskq_t *)tq,
	    (task_func_t *)zfs_znode_asyncput_impl, zp, TQ_SLEEP) != 0);
}

/*
 * Attach a new vnode to the znode asynchronically. We do this using
 * a taskq to call it, and then wait to release the iocount.
 * Called of zget_ext(..., ZGET_FLAG_ASYNC); will use
 * zfs_znode_asyncput(zp) instead of VN_RELE(vp).
 */
int
zfs_znode_asyncgetvnode(znode_t *zp, zfsvfs_t *zfsvfs)
{
	VERIFY(zp != NULL);
	VERIFY(zfsvfs != NULL);

	// We should not have a vnode here.
	VERIFY3P(ZTOV(zp), ==, NULL);

	dsl_pool_t *dp = dmu_objset_pool(zfsvfs->z_os);
	taskq_t *tq = dsl_pool_zrele_taskq(dp);
	VERIFY3P(tq, !=, NULL);

	mutex_enter(&zp->z_attach_lock);
	taskq_dispatch_ent(tq,
	    (task_func_t *)zfs_znode_asyncgetvnode_impl,
	    zp,
	    TQ_SLEEP,
	    &zp->z_attach_taskq);
	mutex_exit(&zp->z_attach_lock);
	return (0);
}



/*
 * Maybe these should live in vfsops
 */
int
zfs_vfsops_init(void)
{
	struct vfs_fsentry vfe;

	vnop_lookup_cache = kmem_cache_create("zfs_vnop_lookup",
	    MAXPATHLEN, 0, NULL, NULL, NULL, NULL, NULL, 0);

	/* Start thread to notify Finder of changes */
	zfs_start_notify_thread();

	/* Start thread that holds ZFS vnodes near zfs_vnode_target */
	zfs_start_vnode_cap_thread();

	vfe.vfe_vfsops = &zfs_vfsops_template;
	vfe.vfe_vopcnt = ZFS_VNOP_TBL_CNT;
	vfe.vfe_opvdescs = zfs_vnodeop_opv_desc_list;

	strlcpy(vfe.vfe_fsname, "zfs", MFSNAMELEN);

	/*
	 * Note: must set VFS_TBLGENERICMNTARGS with VFS_TBLLOCALVOL
	 * to suppress local mount argument handling.
	 */
	vfe.vfe_flags = VFS_TBLTHREADSAFE | VFS_TBLNOTYPENUM | VFS_TBLLOCALVOL |
	    VFS_TBL64BITREADY | VFS_TBLNATIVEXATTR | VFS_TBLGENERICMNTARGS |
	    VFS_TBLREADDIR_EXTENDED;

#if	HAVE_PAGEOUT_V2
	vfe.vfe_flags |= VFS_TBLVNOP_PAGEOUTV2;
#endif

#ifdef VFS_TBLCANMOUNTROOT  // From 10.12
	vfe.vfe_flags |= VFS_TBLCANMOUNTROOT;
#endif

	vfe.vfe_reserv[0] = 0;
	vfe.vfe_reserv[1] = 0;

	if (vfs_fsadd(&vfe, &zfs_vfsconf) != 0)
		return (KERN_FAILURE);
	else
		return (KERN_SUCCESS);
}

int
zfs_vfsops_fini(void)
{

	zfs_stop_notify_thread();
	zfs_stop_vnode_cap_thread();

	if (vnop_lookup_cache)
		kmem_cache_destroy(vnop_lookup_cache);
	vnop_lookup_cache = NULL;

	return (vfs_fsremove(zfs_vfsconf));
}
