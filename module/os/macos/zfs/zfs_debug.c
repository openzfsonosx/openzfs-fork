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
 * Copyright (c) 2010, Oracle and/or its affiliates. All rights reserved.
 * Copyright (c) 2012, 2014 by Delphix. All rights reserved.
 */

#include <sys/zfs_context.h>
#include <sys/conf.h>
#include <sys/filio.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <miscfs/devfs/devfs.h>

typedef struct zfs_dbgmsg {
	list_node_t zdm_node;
	time_t zdm_timestamp;
	long zdm_nsec;
	uint64_t zdm_seq;
	int zdm_size;
	char zdm_msg[1]; /* variable length allocation */
} zfs_dbgmsg_t;

list_t zfs_dbgmsgs;
int zfs_dbgmsg_size;
kmutex_t zfs_dbgmsgs_lock;
static kcondvar_t zfs_dbgmsgs_cv;	/* a message was added */
static uint64_t zfs_dbgmsg_next_seq = 1;
int zfs_dbgmsg_maxsize = 4<<20; /* 4MB */
kstat_t *zfs_dbgmsg_kstat;

int zfs_dbgmsg_enable = 1;

static spl_bootlog_sink_t zfs_dbgmsg_bootlog;

static int
zfs_dbgmsg_headers(char *buf, size_t size)
{
	(void) snprintf(buf, size, "%-12s %-8s\n", "timestamp", "message");

	return (0);
}

static int
zfs_dbgmsg_data(char *buf, size_t size, void *data)
{
	zfs_dbgmsg_t *zdm = (zfs_dbgmsg_t *)data;

	(void) snprintf(buf, size, "%-12llu %-s\n",
	    (u_longlong_t)zdm->zdm_timestamp, zdm->zdm_msg);

	return (0);
}

static void *
zfs_dbgmsg_addr(kstat_t *ksp, loff_t n)
{
	zfs_dbgmsg_t *zdm = (zfs_dbgmsg_t *)ksp->ks_private;

	ASSERT(MUTEX_HELD(&zfs_dbgmsgs_lock));

	if (n == 0)
		ksp->ks_private = list_head(&zfs_dbgmsgs);
	else if (zdm)
		ksp->ks_private = list_next(&zfs_dbgmsgs, zdm);

	return (ksp->ks_private);
}

static void
zfs_dbgmsg_purge(int max_size)
{
	zfs_dbgmsg_t *zdm;
	int size;

	ASSERT(MUTEX_HELD(&zfs_dbgmsgs_lock));

	while (zfs_dbgmsg_size > max_size) {
		zdm = list_remove_head(&zfs_dbgmsgs);
		if (zdm == NULL)
			return;

		size = zdm->zdm_size;
		kmem_free(zdm, size);
		zfs_dbgmsg_size -= size;
	}
}

static int
zfs_dbgmsg_update(kstat_t *ksp, int rw)
{
	if (rw == KSTAT_WRITE) {
		zfs_dbgmsg_purge(0);
		cv_broadcast(&zfs_dbgmsgs_cv);
	}

	return (0);
}

/*
 * /dev/zfsdbgmsg: a read-only character device (root:wheel 0600) that
 * streams the message ring: first what the ring holds, then each new
 * message as it is logged.  One message per line:
 *
 *	<seq> <sec>.<nsec> <message>\n
 *
 * <seq> counts from 1 at kext load and is never reused; the time is the
 * wall-clock time the message was logged.  A newline or backslash inside
 * a message is written as the two characters \n or \\.  When messages a
 * reader had not yet read were purged from the ring, it gets one line
 *
 *	<seq> <sec>.<nsec> zfsdbgmsg: dropped <n> messages
 *
 * carrying the seq of the first lost message and the current time.
 *
 * Each open() gets its own minor (a devfs clone) and so its own position
 * (at most ZDD_MAXREADERS readers at once; one more open() gets EBUSY),
 * which starts at the oldest message held.  A reader holds only a
 * sequence number, never a pointer into the ring, so it pins no memory
 * and cannot delay the purge.  Lines are formatted into a bounce buffer
 * under zfs_dbgmsgs_lock and copied out after the lock is dropped.
 * read() returns whole lines only; with nothing new it blocks
 * interruptibly, or returns EAGAIN for a non-blocking descriptor.  A
 * buffer too small for the next line gets EINVAL.
 *
 * There is no real select/poll/kqueue support: struct selinfo is opaque
 * to kexts, so the device always reports itself readable.
 */
#define	ZDD_MAXREADERS	16
#define	ZDD_BUFSIZE	(64 * 1024)
#define	ZDD_PREFIXLEN	128	/* fits the longest "dropped" line */

typedef struct zdd_reader {
	int zr_minor;		/* 0: slot is free */
	uint64_t zr_seq;	/* next sequence number to hand out */
} zdd_reader_t;

#define	ZDD_MINOR_MAX	0xffffff

static zdd_reader_t zdd_readers[ZDD_MAXREADERS];
static int zdd_next_minor;
static int zdd_major = -1;
static void *zdd_devnode;
static boolean_t zdd_closing;
static int zdd_nopen;
static volatile uint64_t zdd_inflight;

static zdd_reader_t *
zdd_reader(int m)
{
	ASSERT(MUTEX_HELD(&zfs_dbgmsgs_lock));

	for (int i = 0; i < ZDD_MAXREADERS; i++) {
		if (zdd_readers[i].zr_minor == m)
			return (&zdd_readers[i]);
	}
	return (NULL);
}

/*
 * devfs asks for a minor on every lookup of the node, whether an open()
 * follows (cat) or not (ls -l), so handing one out must cost nothing:
 * minors come from a counter and a reader slot is taken only in
 * zdd_open().  This must never fail: after a clone function returns -1,
 * XNU's devfs leaves the node busy and every later lookup of it sleeps
 * for good in devfs_dntovn().
 */
static int
zdd_clone(__unused dev_t dev, int action)
{
	int m;

	if (action != DEVFS_CLONE_ALLOC)
		return (-1);

	mutex_enter(&zfs_dbgmsgs_lock);
	do {
		if (++zdd_next_minor > ZDD_MINOR_MAX)
			zdd_next_minor = 1;
		m = zdd_next_minor;
	} while (zdd_reader(m) != NULL);
	mutex_exit(&zfs_dbgmsgs_lock);
	return (m);
}

static int
zdd_open(dev_t dev, __unused int flags, __unused int devtype,
    __unused struct proc *p)
{
	int m = minor(dev);
	zdd_reader_t *zr;
	int error = 0;

	if (m == 0)
		return (ENXIO);

	mutex_enter(&zfs_dbgmsgs_lock);
	if (zdd_closing) {
		error = ENXIO;
	} else if (zdd_reader(m) != NULL) {
		error = EBUSY;
	} else if ((zr = zdd_reader(0)) == NULL) {
		error = EBUSY;	/* ZDD_MAXREADERS readers already */
	} else {
		zr->zr_minor = m;
		zr->zr_seq = 0;	/* before any message: the oldest held */
		zdd_nopen++;
	}
	mutex_exit(&zfs_dbgmsgs_lock);
	return (error);
}

static int
zdd_close(dev_t dev, __unused int flags, __unused int devtype,
    __unused struct proc *p)
{
	int m = minor(dev);
	zdd_reader_t *zr;

	mutex_enter(&zfs_dbgmsgs_lock);
	if (m != 0 && (zr = zdd_reader(m)) != NULL) {
		zr->zr_minor = 0;
		zdd_nopen--;
	}
	cv_broadcast(&zfs_dbgmsgs_cv);
	mutex_exit(&zfs_dbgmsgs_lock);
	return (0);
}

/*
 * Format as many whole lines as fit into buf, starting at the reader's
 * position, and advance the position.  Returns the number of bytes.
 * If not even the first line fits, returns 0 and sets *need to the
 * size of that line.
 */
static size_t
zdd_fill(zdd_reader_t *zr, char *buf, size_t size, size_t *need)
{
	char prefix[ZDD_PREFIXLEN];
	zfs_dbgmsg_t *zdm, *head;
	uint64_t head_seq;
	size_t len = 0;

	ASSERT(MUTEX_HELD(&zfs_dbgmsgs_lock));
	*need = 0;

	head = list_head(&zfs_dbgmsgs);
	head_seq = (head != NULL) ? head->zdm_seq : zfs_dbgmsg_next_seq;

	if (zr->zr_seq == 0) {
		/* First read after open: start at the oldest held. */
		zr->zr_seq = head_seq;
	} else if (zr->zr_seq < head_seq) {
		struct timespec now;
		int n;

		gethrestime(&now);
		n = snprintf(prefix, sizeof (prefix),
		    "%llu %lld.%09ld zfsdbgmsg: dropped %llu messages\n",
		    (u_longlong_t)zr->zr_seq, (longlong_t)now.tv_sec,
		    (long)now.tv_nsec,
		    (u_longlong_t)(head_seq - zr->zr_seq));
		if ((size_t)n > size) {
			*need = n;
			return (0);
		}
		memcpy(buf, prefix, n);
		len = n;
		zr->zr_seq = head_seq;
	}

	if (zr->zr_seq >= zfs_dbgmsg_next_seq)
		return (len);

	/*
	 * Sequence numbers in the ring are contiguous, so walk to the
	 * reader's entry from whichever end is nearer.  A reader that
	 * keeps up is at or next to the tail.
	 */
	if (zr->zr_seq - head_seq < zfs_dbgmsg_next_seq - zr->zr_seq) {
		for (zdm = head; zdm != NULL && zdm->zdm_seq < zr->zr_seq;
		    zdm = list_next(&zfs_dbgmsgs, zdm))
			;
	} else {
		for (zdm = list_tail(&zfs_dbgmsgs);
		    zdm != NULL && zdm->zdm_seq > zr->zr_seq;
		    zdm = list_prev(&zfs_dbgmsgs, zdm))
			;
	}

	for (; zdm != NULL; zdm = list_next(&zfs_dbgmsgs, zdm)) {
		size_t plen, mlen = 0;
		const char *s;
		char *d;

		plen = snprintf(prefix, sizeof (prefix), "%llu %lld.%09ld ",
		    (u_longlong_t)zdm->zdm_seq,
		    (longlong_t)zdm->zdm_timestamp, zdm->zdm_nsec);
		for (s = zdm->zdm_msg; *s != '\0'; s++)
			mlen += (*s == '\n' || *s == '\\') ? 2 : 1;

		if (len + plen + mlen + 1 > size) {
			if (len == 0)
				*need = plen + mlen + 1;
			break;
		}

		memcpy(buf + len, prefix, plen);
		d = buf + len + plen;
		for (s = zdm->zdm_msg; *s != '\0'; s++) {
			if (*s == '\n' || *s == '\\') {
				*d++ = '\\';
				*d++ = (*s == '\n') ? 'n' : '\\';
			} else {
				*d++ = *s;
			}
		}
		*d++ = '\n';
		len = d - buf;
		zr->zr_seq = zdm->zdm_seq + 1;
	}

	return (len);
}

static int
zdd_read(dev_t dev, struct uio *uio, int ioflag)
{
	int m = minor(dev);
	zdd_reader_t *zr;
	size_t resid, size, len = 0, need = 0;
	char *buf;
	int error = 0;

	if (m == 0)
		return (ENXIO);
	if (uio_resid(uio) <= 0)
		return (0);

	atomic_inc_64(&zdd_inflight);
	resid = uio_resid(uio);
	size = MIN(resid, ZDD_BUFSIZE);
	buf = kmem_alloc(size, KM_SLEEP);

	mutex_enter(&zfs_dbgmsgs_lock);
	for (;;) {
		/* Unloading, or closed under us: end of file. */
		if (zdd_closing || (zr = zdd_reader(m)) == NULL)
			break;

		len = zdd_fill(zr, buf, size, &need);
		if (len > 0)
			break;

		if (need > 0) {
			/* One line longer than the bounce buffer. */
			if (need > resid) {
				error = EINVAL;
				break;
			}
			mutex_exit(&zfs_dbgmsgs_lock);
			kmem_free(buf, size);
			size = need;
			buf = kmem_alloc(size, KM_SLEEP);
			mutex_enter(&zfs_dbgmsgs_lock);
			continue;
		}

		if (ioflag & IO_NDELAY) {
			error = EAGAIN;
			break;
		}
		if (cv_wait_sig(&zfs_dbgmsgs_cv, &zfs_dbgmsgs_lock) == 0) {
			error = EINTR;
			break;
		}
	}
	mutex_exit(&zfs_dbgmsgs_lock);

	/* Copy out with the lock dropped: a fault must not stall logging. */
	if (error == 0 && len > 0)
		error = uiomove(buf, (int)len, uio);

	kmem_free(buf, size);
	atomic_dec_64(&zdd_inflight);
	return (error);
}

static int
zdd_ioctl(__unused dev_t dev, ulong_t cmd, __unused caddr_t data,
    __unused int flag, __unused struct proc *p)
{
	/* fcntl(F_SETFL) passes these down; nothing to do for either. */
	if (cmd == FIONBIO || cmd == FIOASYNC)
		return (0);
	return (ENOTTY);
}

static int
zdd_select(__unused dev_t dev, __unused int which, __unused void *wql,
    __unused struct proc *p)
{
	return (1);
}

static struct cdevsw zdd_cdevsw = {
	.d_open		= zdd_open,
	.d_close	= zdd_close,
	.d_read		= zdd_read,
	.d_write	= eno_rdwrt,
	.d_ioctl	= zdd_ioctl,
	.d_stop		= eno_stop,
	.d_reset	= eno_reset,
	.d_ttys		= NULL,
	.d_select	= zdd_select,
	.d_mmap		= eno_mmap,
	.d_strategy	= eno_strat,
	.d_reserved_1	= eno_getc,
	.d_reserved_2	= eno_putc,
	.d_type		= 0
};

static void
zdd_init(void)
{
	zdd_closing = B_FALSE;
	zdd_nopen = 0;
	zdd_next_minor = 0;
	memset(zdd_readers, 0, sizeof (zdd_readers));

	zdd_major = cdevsw_add(-1, &zdd_cdevsw);
	if (zdd_major < 0) {
		printf("ZFS: no major number for /dev/zfsdbgmsg\n");
		return;
	}

	zdd_devnode = devfs_make_node_clone(makedev(zdd_major, 0),
	    DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, zdd_clone, "zfsdbgmsg");
	if (zdd_devnode == NULL) {
		printf("ZFS: devfs_make_node_clone(zfsdbgmsg) failed\n");
		(void) cdevsw_remove(zdd_major, &zdd_cdevsw);
		zdd_major = -1;
	}
}

static void
zdd_fini(void)
{
	if (zdd_major < 0)
		return;

	/* No new opens, then no new calls into this file. */
	if (zdd_devnode != NULL) {
		devfs_remove(zdd_devnode);
		zdd_devnode = NULL;
	}
	(void) cdevsw_remove(zdd_major, &zdd_cdevsw);
	zdd_major = -1;

	/*
	 * Wake blocked readers (they return end of file) and wait until
	 * none is left inside zdd_read().  Descriptors still open after
	 * this get ENODEV from the kernel's own stubs.
	 */
	mutex_enter(&zfs_dbgmsgs_lock);
	zdd_closing = B_TRUE;
	cv_broadcast(&zfs_dbgmsgs_cv);
	mutex_exit(&zfs_dbgmsgs_lock);

	while (zdd_inflight != 0) {
		delay(MAX(hz / 100, 1));
		mutex_enter(&zfs_dbgmsgs_lock);
		cv_broadcast(&zfs_dbgmsgs_cv);
		mutex_exit(&zfs_dbgmsgs_lock);
	}
}

/*
 * Debug logging is enabled by default for production kernel builds.
 * The overhead for this is negligible and the logs can be valuable when
 * debugging.  For non-production user space builds all debugging except
 * logging is enabled since performance is no longer a concern.
 */
void
zfs_dbgmsg_init(void)
{
	list_create(&zfs_dbgmsgs, sizeof (zfs_dbgmsg_t),
	    offsetof(zfs_dbgmsg_t, zdm_node));
	mutex_init(&zfs_dbgmsgs_lock, NULL, MUTEX_DEFAULT, NULL);
	cv_init(&zfs_dbgmsgs_cv, NULL, CV_DEFAULT, NULL);
	zfs_dbgmsg_next_seq = 1;

	zfs_dbgmsg_kstat = kstat_create("zfs", 0, "dbgmsg", "misc",
	    KSTAT_TYPE_RAW, 0, KSTAT_FLAG_VIRTUAL);
	if (zfs_dbgmsg_kstat) {
		zfs_dbgmsg_kstat->ks_lock = &zfs_dbgmsgs_lock;
		zfs_dbgmsg_kstat->ks_ndata = UINT32_MAX;
		zfs_dbgmsg_kstat->ks_private = NULL;
		zfs_dbgmsg_kstat->ks_update = zfs_dbgmsg_update;
		kstat_set_raw_ops(zfs_dbgmsg_kstat, zfs_dbgmsg_headers,
		    zfs_dbgmsg_data, zfs_dbgmsg_addr);
		kstat_install(zfs_dbgmsg_kstat);
	}

	zdd_init();

	spl_bootlog_set_sink(zfs_dbgmsg_bootlog);
}

void
zfs_dbgmsg_fini(void)
{
	zfs_dbgmsg_t *zdm;

	spl_bootlog_set_sink(NULL);
	zdd_fini();

	if (zfs_dbgmsg_kstat)
		kstat_delete(zfs_dbgmsg_kstat);

	while ((zdm = list_remove_head(&zfs_dbgmsgs)) != NULL) {
		int size = sizeof (zfs_dbgmsg_t) + strlen(zdm->zdm_msg);
		kmem_free(zdm, size);
		zfs_dbgmsg_size -= size;
	}
	cv_destroy(&zfs_dbgmsgs_cv);
	mutex_destroy(&zfs_dbgmsgs_lock);
	ASSERT0(zfs_dbgmsg_size);
}

void
__set_error(const char *file, const char *func, int line, int err)
{
	/*
	 * To enable this:
	 *
	 * $ echo 512 >/sys/module/zfs/parameters/zfs_flags
	 */
	if (zfs_flags & ZFS_DEBUG_SET_ERROR)
		__dprintf(B_FALSE, file, func, line, "error %d", err);
}

/*
 * Print these messages by running:
 * echo ::zfs_dbgmsg | mdb -k
 *
 * Monitor these messages by running:
 * dtrace -qn 'zfs-dbgmsg{printf("%s\n", stringof(arg0))}'
 *
 * When used with libzpool, monitor with:
 * dtrace -qn 'zfs$pid::zfs_dbgmsg:probe1{printf("%s\n", copyinstr(arg1))}'
 */

/*
 * MacOS X's dtrace doesn't handle the PROBEs, so
 * we have a utility function that we can watch with
 * sudo dtrace -qn '__zfs_dbgmsg:entry{printf("%s\n", stringof(arg0));}'
 */
static void
zfs_dbgmsg_add(const char *buf, const struct timespec *when)
{
	int size = sizeof (zfs_dbgmsg_t) + strlen(buf);
	zfs_dbgmsg_t *zdm = kmem_zalloc(size, KM_SLEEP);
	struct timespec ts;
	zdm->zdm_size = size;
	strlcpy(zdm->zdm_msg, buf, size);

	mutex_enter(&zfs_dbgmsgs_lock);
	/*
	 * Stamped under the lock, so seq and time rise together.  Only
	 * the replay of the SPL boot log brings its own, earlier times,
	 * and that is done before anything else is logged.
	 */
	if (when != NULL)
		ts = *when;
	else
		gethrestime(&ts);
	zdm->zdm_timestamp = ts.tv_sec;
	zdm->zdm_nsec = ts.tv_nsec;
	zdm->zdm_seq = zfs_dbgmsg_next_seq++;
	list_insert_tail(&zfs_dbgmsgs, zdm);
	zfs_dbgmsg_size += size;
	zfs_dbgmsg_purge(MAX(zfs_dbgmsg_maxsize, 0));
	if (zdd_nopen > 0)
		cv_broadcast(&zfs_dbgmsgs_cv);
	mutex_exit(&zfs_dbgmsgs_lock);
}

noinline void
__zfs_dbgmsg(char *buf)
{
	zfs_dbgmsg_add(buf, NULL);
}

/*
 * The SPL boot log's messages (spl_bootlog(), kstat.spl.misc.bootlog)
 * are logged here as well: those from before this ring existed with the
 * time at which they were printed (when != NULL), later ones as they
 * come.
 */
static void
zfs_dbgmsg_bootlog(const char *msg, const struct timespec *when)
{
	if (!zfs_dbgmsg_enable)
		return;
	if (when != NULL)
		zfs_dbgmsg_add(msg, when);
	else
		__zfs_dbgmsg((char *)(uintptr_t)msg);
}

void
__dprintf(boolean_t dprint, const char *file, const char *func,
    int line, const char *fmt, ...)
{
	int size, i;
	va_list adx;
	char *buf, *nl;
	char *prefix = (dprint) ? "dprintf: " : "";
	const char *newfile;

	/*
	 * Get rid of annoying prefix to filename.
	 */
	newfile = strrchr(file, '/');
	if (newfile != NULL) {
		newfile = newfile + 1; /* Get rid of leading / */
	} else {
		newfile = file;
	}

	va_start(adx, fmt);
	size = vsnprintf(NULL, 0, fmt, adx);
	va_end(adx);

	size += snprintf(NULL, 0, "%s%s:%d:%s(): ", prefix, newfile, line,
	    func);

	size++; /* null byte in the "buf" string */

	/*
	 * There is one byte of string in sizeof (zfs_dbgmsg_t), used
	 * for the terminating null.
	 */
	buf = kmem_alloc(size, KM_SLEEP);

	va_start(adx, fmt);
	i = snprintf(buf, size + 1, "%s%s:%d:%s(): ",
	    prefix, newfile, line, func);
	(void) vsnprintf(buf + i, size -i + 1, fmt, adx);
	va_end(adx);

	/*
	 * Get rid of trailing newline for dprintf logs.
	 */
	if (dprint && buf[0] != '\0') {
		nl = &buf[strlen(buf) - 1];
		if (*nl == '\n')
			*nl = '\0';
	}

	DTRACE_PROBE1(zfs__dbgmsg, char *, zdm->zdm_msg);

	__zfs_dbgmsg(buf);

	/* Also emit string to log/console */
	printf("%s\n", buf);

	kmem_free(buf, size);
}

void
zfs_dbgmsg_print(const char *tag)
{
	zfs_dbgmsg_t *zdm;

	(void) printf("ZFS_DBGMSG(%s):\n", tag);
	mutex_enter(&zfs_dbgmsgs_lock);
	for (zdm = list_head(&zfs_dbgmsgs); zdm;
	    zdm = list_next(&zfs_dbgmsgs, zdm))
		(void) printf("%s\n", zdm->zdm_msg);
	mutex_exit(&zfs_dbgmsgs_lock);
}
