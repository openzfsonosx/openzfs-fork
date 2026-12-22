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
 * Copyright (c) 2011, 2016 by Delphix. All rights reserved.
 */

#include <sys/zfs_context.h>
#include <sys/spa.h>
#include <sys/spa_impl.h>
#include <sys/vdev_file.h>
#include <sys/vdev_impl.h>
#include <sys/vdev_trim.h>
#include <sys/zio.h>
#include <sys/fs/zfs.h>
#include <sys/fm/fs/zfs.h>
#include <sys/abd.h>
#include <sys/fcntl.h>
#include <sys/vnode.h>


#ifdef CLOSE_ON_UNMOUNT
/*
 * This sucks!
 *
 * So vdev_file opens the file on an underlying file-system, which
 * means calling vnode_open("diskimage"), this will then hold a
 * v_usecount during the time that the pool is open (imported).
 * When it comes time to "reboot" the system, it only issues
 * unmount to all mounted file-systems. This is not an export.
 * The pool still has v_usecount on "diskimage", so vflush() of
 * that file-system can not complete, and we hang waiting forever
 * for the usecount to go down (.. and all file-systems to be unmounted)
 *
 * Sadly Apple has left us no way to know when the system is in
 * reboot/shutdown.
 *
 * So now, any unmount request for a dataset, it will run through
 * all the vdevs (in that pool), and if the vdev is one of "vdev_file",
 * we will close the underlying opened file. We do this "dirty".
 *
 * The next call to vdev_file_io_start() will notice the file is
 * not open, and reopen it.
 *
 * In theory, vdev_file pools are not common, and unmounting is not
 * common, so the penalty might not be too bad. Compared to reboots
 * that hang.
 *
 * vdev_disk gets away with it, as all open disks are in /dev/ mount,
 * which is not unmounted at reboot. (virtual filesystem).
 *
 * Linux and FreeBSD appear to get away with it by using
 * file-descriptor equivalent opens, which is flushed at the start of
 * reboots. Apple will not let us open files this way from within the
 * kernel.
 *
 */
static uint32_t vdev_file_close_on_unmount = 1;
ZFS_MODULE_PARAM(zfs_vdev_file, vdev_file_, close_on_unmount, UINT, ZMOD_RW,
	"close vdevs on unmount to avoid reboot hang");

static void
vdev_file_close_all_impl(vdev_t *vd)
{
	if (vd->vdev_ops->vdev_op_leaf) {
		if (vd->vdev_ops == &vdev_file_ops) {
			vdev_file_t *vf;
			vf = vd->vdev_tsd;
			if (vf != NULL) {
				zfs_file_t *fp = vf->vf_file;
				if (fp != NULL) {
					atomic_cas_ptr(&vf->vf_file, fp, NULL);
					if (vf->vf_file == NULL) {
						zfs_file_close(fp);
						printf("closed '%s' "
						    "(close_on_unmount)\n",
						    vd->vdev_path);
					}
				}
			}
		}
		return;
	}

	for (int c = 0; c < vd->vdev_children; c++)
		vdev_file_close_all_impl(vd->vdev_child[c]);
}

/* Is the file of any file vdev below vd open? */
static boolean_t
vdev_file_any_open(vdev_t *vd)
{
	if (vd->vdev_ops->vdev_op_leaf) {
		vdev_file_t *vf = vd->vdev_tsd;

		return (vd->vdev_ops == &vdev_file_ops && vf != NULL &&
		    vf->vf_file != NULL);
	}

	for (int c = 0; c < vd->vdev_children; c++) {
		if (vdev_file_any_open(vd->vdev_child[c]))
			return (B_TRUE);
	}

	return (B_FALSE);
}

void
vdev_file_close_all(objset_t *os)
{
	spa_t *spa = dmu_objset_spa(os);
	boolean_t any;

	if (!vdev_file_close_on_unmount)
		return;

	/*
	 * A pool without an open file vdev has nothing to wait for.
	 * SCL_STATE keeps vdev_file_close() from freeing vdev_tsd.
	 */
	spa_config_enter(spa, SCL_STATE, FTAG, RW_READER);
	any = vdev_file_any_open(spa->spa_root_vdev);
	spa_config_exit(spa, SCL_STATE, FTAG);
	if (!any)
		return;

	/*
	 * The I/O functions of vdev_file.c use vf_file without a lock
	 * of their own: a file closed under them fails the I/O, which
	 * can suspend the pool. Every zio on a vdev is made and runs
	 * with one of the SCL_STATE_ALL locks held as reader, which is
	 * why vdev_close() must hold all of them as writer. Do the same
	 * here, so that no I/O is under way when the files are closed.
	 * An I/O that starts afterwards finds vf_file NULL in
	 * vdev_file_os_io_start() and opens the file again.
	 */
	spa_config_enter(spa, SCL_STATE_ALL, FTAG, RW_WRITER);
	vdev_file_close_all_impl(spa->spa_root_vdev);
	spa_config_exit(spa, SCL_STATE_ALL, FTAG);
}

static mode_t
vdev_file_open_mode(spa_mode_t spa_mode)
{
	mode_t mode = 0;

	if ((spa_mode & SPA_MODE_READ) && (spa_mode & SPA_MODE_WRITE)) {
		mode = O_RDWR;
	} else if (spa_mode & SPA_MODE_READ) {
		mode = O_RDONLY;
	} else if (spa_mode & SPA_MODE_WRITE) {
		mode = O_WRONLY;
	}

	return (mode | O_LARGEFILE);
}

typedef struct vdev_file_reopen {
	vdev_t		*vr_vd;
	kmutex_t	vr_lock;
	kcondvar_t	vr_cv;
	boolean_t	vr_done;
} vdev_file_reopen_t;

static void
vdev_file_reopen_thread(void *arg)
{
	vdev_file_reopen_t *vr = arg;
	vdev_t *vd = vr->vr_vd;
	vdev_file_t *vf = vd->vdev_tsd;
	zfs_file_t *fp = NULL;

	if (vf->vf_file == NULL && zfs_file_open(vd->vdev_path,
	    vdev_file_open_mode(spa_mode(vd->vdev_spa)), 0, NULL, &fp) == 0) {
		/* Another reopen may have been first. */
		if (atomic_cas_ptr(&vf->vf_file, NULL, fp) != NULL)
			zfs_file_close(fp);
	}

	/* vr is on the waiter's stack: not used after the lock is dropped. */
	mutex_enter(&vr->vr_lock);
	vr->vr_done = B_TRUE;
	cv_signal(&vr->vr_cv);
	mutex_exit(&vr->vr_lock);

	thread_exit();
}

int
vdev_file_os_io_start(zio_t *zio)
{
	vdev_t *vd = zio->io_vd;
	vdev_file_t *vf = vd->vdev_tsd;

	if (vf != NULL && vf->vf_file == NULL) {
		vdev_file_reopen_t vr;

		/*
		 * This thread can belong to any process that reads or
		 * writes the pool, and vnode_open() would check the
		 * access of that process to the vdev's file: an
		 * unprivileged or sandboxed one is refused, and the I/O
		 * fails. The file was opened with sufficient rights at
		 * import, so open it again from a kernel thread.
		 *
		 * The thread is made for this one open. A task on
		 * system_taskq can end up on that queue's single
		 * backing thread, behind a task that waits for I/O on
		 * this pool, and that I/O may be the one waiting here.
		 * A reopen happens once after each close at unmount.
		 */
		vr.vr_vd = vd;
		vr.vr_done = B_FALSE;
		mutex_init(&vr.vr_lock, NULL, MUTEX_DEFAULT, NULL);
		cv_init(&vr.vr_cv, NULL, CV_DEFAULT, NULL);
		(void) thread_create(NULL, 0, vdev_file_reopen_thread, &vr,
		    0, &p0, TS_RUN, minclsyspri);
		mutex_enter(&vr.vr_lock);
		while (!vr.vr_done)
			cv_wait(&vr.vr_cv, &vr.vr_lock);
		mutex_exit(&vr.vr_lock);
		cv_destroy(&vr.vr_cv);
		mutex_destroy(&vr.vr_lock);

		if (vf->vf_file == NULL)
			return (ENXIO);
	}

	return (0);
}
#endif
