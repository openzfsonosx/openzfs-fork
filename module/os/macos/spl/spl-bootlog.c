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
 * SPL boot log.
 *
 * Messages printed while the kext loads are easy to lose: on a busy boot
 * the kernel's os_log queue can overflow before logd drains it, and the
 * kernel message buffer (dmesg) is a ring that later traffic overwrites.
 * zfs_dbgmsg() is no help either, as it is not set up until ZFS module
 * init, well after spl_start() has done its work.
 *
 * spl_bootlog() prints a message exactly as printf() would, and also
 * appends it, with a seconds-since-boot timestamp, to a small static
 * buffer that lives as long as the kext is loaded.  The buffer needs no
 * allocation and no SPL subsystem, so it can be used from the very first
 * line of spl_start().  It keeps the *first* SPL_BOOTLOG_SIZE bytes:
 * once full, further messages are still printed but are only counted.
 *
 * The buffer is exported as a raw kstat once kstats exist:
 *
 *	sysctl kstat.spl.misc.bootlog.verbose=1 \
 *	    kstat.spl.misc.bootlog.bootlog \
 *	    kstat.spl.misc.bootlog.verbose=0
 *
 * (like zfs dbgmsg, raw kstats only produce output while verbose is set)
 *
 * The messages are also passed to the zfs_dbgmsg ring once that exists,
 * so that /dev/zfsdbgmsg shows them in place with everything else.
 * zfs_dbgmsg_init() registers a sink with spl_bootlog_set_sink(): the
 * lines already in the buffer are handed to it with the time at which
 * each was logged, and every later message is handed to it as it is
 * printed.  The ring purges its oldest entries as it fills, these
 * included; the buffer here is not affected by that and keeps what it
 * has for as long as the kext is loaded.
 */

#include <sys/types.h>
#include <sys/systm.h>
#include <sys/cmn_err.h>
#include <sys/debug.h>
#include <sys/kstat.h>
#include <sys/mutex.h>
#include <sys/time.h>
#include <sys/atomic.h>
#include <sys/condvar.h>
#include <kern/clock.h>
#include <stdarg.h>

#define	SPL_BOOTLOG_SIZE	(16 * 1024)
#define	SPL_BOOTLOG_LINE	256
#define	SPL_BOOTLOG_STAMP	24

static char spl_bootlog_buf[SPL_BOOTLOG_SIZE];
static size_t spl_bootlog_len;
static uint64_t spl_bootlog_msgs;
static uint64_t spl_bootlog_dropped;

/*
 * Writers may run before lck_grp_alloc_init() or the SPL mutex subsystem
 * is usable, so the buffer is guarded by a bare test-and-set flag.  The
 * critical section is a bounds check and a copy of at most
 * SPL_BOOTLOG_STAMP + SPL_BOOTLOG_LINE bytes, and there are only a few
 * dozen messages in a boot, so spinning is acceptable.
 */
static volatile int spl_bootlog_busy;

/*
 * The sink is set and cleared under the same flag.  A message appended
 * while there is no sink is in the buffer and is replayed when one is
 * set; a message appended while there is one is passed to it by the
 * writer, after the flag is released, as the sink may sleep.  So every
 * message reaches the sink once.  spl_bootlog_sink_calls counts the
 * writers that are on their way into the sink or inside it.
 */
static spl_bootlog_sink_t *spl_bootlog_sink;
static volatile uint64_t spl_bootlog_sink_calls;

static kstat_t *spl_bootlog_ksp;
static kmutex_t spl_bootlog_kstat_lock;

static void
spl_bootlog_lock(void)
{
	while (__atomic_test_and_set(&spl_bootlog_busy, __ATOMIC_ACQUIRE))
		;
}

static void
spl_bootlog_unlock(void)
{
	__atomic_clear(&spl_bootlog_busy, __ATOMIC_RELEASE);
}

static spl_bootlog_sink_t *
spl_bootlog_append(const char *msg, size_t msglen)
{
	spl_bootlog_sink_t *sink;
	char stamp[SPL_BOOTLOG_STAMP];
	uint64_t ns;
	size_t stamplen, need;
	boolean_t addnl;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	stamplen = snprintf(stamp, sizeof (stamp), "[%6llu.%06llu] ",
	    (u_longlong_t)(ns / NANOSEC),
	    (u_longlong_t)((ns % NANOSEC) / 1000));
	if (stamplen >= sizeof (stamp))
		stamplen = sizeof (stamp) - 1;

	addnl = (msglen == 0 || msg[msglen - 1] != '\n');
	need = stamplen + msglen + (addnl ? 1 : 0);

	spl_bootlog_lock();
	if (spl_bootlog_len + need > SPL_BOOTLOG_SIZE) {
		spl_bootlog_dropped++;
	} else {
		char *p = spl_bootlog_buf + spl_bootlog_len;

		memcpy(p, stamp, stamplen);
		memcpy(p + stamplen, msg, msglen);
		if (addnl)
			p[stamplen + msglen] = '\n';
		spl_bootlog_len += need;
		spl_bootlog_msgs++;
	}
	sink = spl_bootlog_sink;
	if (sink != NULL)
		atomic_inc_64(&spl_bootlog_sink_calls);
	spl_bootlog_unlock();

	return (sink);
}

void
spl_vbootlog(const char *fmt, va_list ap)
{
	char line[SPL_BOOTLOG_LINE];
	spl_bootlog_sink_t *sink;
	int n;

	n = vsnprintf(line, sizeof (line), fmt, ap);
	if (n < 0)
		return;
	if (n >= (int)sizeof (line)) {
		/* truncated: keep it on one line */
		n = sizeof (line) - 1;
		line[n - 1] = '\n';
	}

	printf("%s", line);
	sink = spl_bootlog_append(line, n);
	if (sink != NULL) {
		while (n > 0 && line[n - 1] == '\n')
			line[--n] = '\0';
		if (n > 0)
			sink(line, NULL);
		atomic_dec_64(&spl_bootlog_sink_calls);
	}
}

void
spl_bootlog(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	spl_vbootlog(fmt, ap);
	va_end(ap);
}

/*
 * Read the "[sec.usec] " that spl_bootlog_append() puts before a
 * message.  Returns its length, or 0 if the line does not start with
 * one (the second line of a message that had a newline inside).
 */
static size_t
spl_bootlog_stamp(const char *p, size_t len, uint64_t *nsp)
{
	uint64_t sec = 0, usec = 0;
	size_t i = 0, digits;

	if (len == 0 || p[i++] != '[')
		return (0);
	while (i < len && p[i] == ' ')
		i++;
	for (digits = 0; i < len && p[i] >= '0' && p[i] <= '9'; i++, digits++)
		sec = sec * 10 + (p[i] - '0');
	if (digits == 0 || i >= len || p[i++] != '.')
		return (0);
	for (digits = 0; i < len && p[i] >= '0' && p[i] <= '9'; i++, digits++)
		usec = usec * 10 + (p[i] - '0');
	if (digits != 6 || i + 1 >= len || p[i] != ']' || p[i + 1] != ' ')
		return (0);
	*nsp = sec * NANOSEC + usec * 1000;
	return (i + 2);
}

/*
 * Hand the lines in [from, to) of the buffer to the sink, each with the
 * wall-clock time that corresponds to its time since boot.  The text
 * below spl_bootlog_len is never rewritten, so it is read unlocked.
 */
static void
spl_bootlog_replay(spl_bootlog_sink_t *sink, size_t from, size_t to)
{
	char line[SPL_BOOTLOG_STAMP + SPL_BOOTLOG_LINE];
	struct timespec now, ts;
	uint64_t upns, wallns, stampns = 0;

	gethrestime(&now);
	absolutetime_to_nanoseconds(mach_absolute_time(), &upns);
	wallns = (uint64_t)now.tv_sec * NANOSEC + now.tv_nsec;

	while (from < to) {
		const char *p = spl_bootlog_buf + from;
		size_t len = 0, skip;
		uint64_t ago, t;

		while (from + len < to && p[len] != '\n')
			len++;
		from += len + 1;

		skip = spl_bootlog_stamp(p, len, &stampns);
		p += skip;
		len -= skip;
		if (len == 0)
			continue;
		if (len > sizeof (line) - 1)
			len = sizeof (line) - 1;
		memcpy(line, p, len);
		line[len] = '\0';

		ago = (upns > stampns) ? upns - stampns : 0;
		t = (wallns > ago) ? wallns - ago : 0;
		ts.tv_sec = t / NANOSEC;
		ts.tv_nsec = t % NANOSEC;
		sink(line, &ts);
	}
}

/*
 * Set the function that gets a copy of every message, or clear it with
 * NULL.  When one is set, what the buffer holds is replayed to it first
 * (when != NULL in the sink); later messages come with when == NULL,
 * meaning now.  The sink may sleep.  After clearing, no call into the
 * old sink is running or will be made.
 */
void
spl_bootlog_set_sink(spl_bootlog_sink_t *sink)
{
	size_t done = 0, len;

	if (sink == NULL) {
		spl_bootlog_lock();
		spl_bootlog_sink = NULL;
		spl_bootlog_unlock();
		while (spl_bootlog_sink_calls != 0)
			delay(MAX(hz / 100, 1));
		return;
	}

	for (;;) {
		spl_bootlog_lock();
		len = spl_bootlog_len;
		if (done == len)
			spl_bootlog_sink = sink;
		spl_bootlog_unlock();
		if (done == len)
			break;
		spl_bootlog_replay(sink, done, len);
		done = len;
	}
}

static int
spl_bootlog_kstat_headers(char *buf, size_t size)
{
	uint64_t msgs, dropped;
	size_t len;

	spl_bootlog_lock();
	len = spl_bootlog_len;
	msgs = spl_bootlog_msgs;
	dropped = spl_bootlog_dropped;
	spl_bootlog_unlock();

	(void) snprintf(buf, size,
	    "%llu messages, %lu of %lu bytes, %llu dropped (buffer full)\n",
	    (u_longlong_t)msgs, (unsigned long)len,
	    (unsigned long)SPL_BOOTLOG_SIZE, (u_longlong_t)dropped);

	return (0);
}

static int
spl_bootlog_kstat_data(char *buf, size_t size, void *data)
{
	size_t len;

	spl_bootlog_lock();
	len = spl_bootlog_len;
	spl_bootlog_unlock();

	/* the caller doubles the buffer, up to KSTAT_RAW_MAX, on ENOMEM */
	if (len + 1 > size)
		return (ENOMEM);

	/* text before len is never rewritten, so it can be copied unlocked */
	memcpy(buf, data, len);
	buf[len] = '\0';

	return (0);
}

static void *
spl_bootlog_kstat_addr(kstat_t *ksp, loff_t n)
{
	return (n == 0 ? spl_bootlog_buf : NULL);
}

void
spl_bootlog_kstat_init(void)
{
	mutex_init(&spl_bootlog_kstat_lock, "spl_bootlog_kstat_lock",
	    MUTEX_DEFAULT, NULL);

	spl_bootlog_ksp = kstat_create("spl", 0, "bootlog", "misc",
	    KSTAT_TYPE_RAW, 0, KSTAT_FLAG_VIRTUAL);
	if (spl_bootlog_ksp != NULL) {
		spl_bootlog_ksp->ks_lock = &spl_bootlog_kstat_lock;
		spl_bootlog_ksp->ks_ndata = 1;
		spl_bootlog_ksp->ks_private = NULL;
		kstat_set_raw_ops(spl_bootlog_ksp, spl_bootlog_kstat_headers,
		    spl_bootlog_kstat_data, spl_bootlog_kstat_addr);
		kstat_install(spl_bootlog_ksp);
	}
}

void
spl_bootlog_kstat_fini(void)
{
	if (spl_bootlog_ksp != NULL) {
		kstat_delete(spl_bootlog_ksp);
		spl_bootlog_ksp = NULL;
	}
	mutex_destroy(&spl_bootlog_kstat_lock);
}
