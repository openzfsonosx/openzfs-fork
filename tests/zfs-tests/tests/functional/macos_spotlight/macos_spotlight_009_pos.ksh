#!/bin/ksh -p
# SPDX-License-Identifier: CDDL-1.0
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# https://opensource.org/license/CDDL-1.0.
#

#
# Copyright (c) 2026 by Sean Doran. All rights reserved.
#

. $STF_SUITE/tests/functional/macos_spotlight/macos_spotlight.kshlib

#
# DESCRIPTION:
# With Spotlight let in (tunable 0, property off) and indexing switched on
# for the test datasets, unmounting, mounting, exporting and importing
# still return in reasonable time.  This test is about Spotlight, not the
# property: it has its own runfile section and tag (macos_spotlight_free)
# and a longer timeout, so it can be selected or left out.
#
# STRATEGY:
# 1. Tunable 0; property off on the pool's root dataset and inherited by
#    $TESTPOOL/$TESTFS.
# 2. mdutil -i on both mountpoints (unsupported if that fails); write a few
#    hundred small files; wait for mds and fseventsd to work.
# 3. $CYCLES times: zfs unmount / zfs mount of $TESTPOOL/$TESTFS, then
#    zpool export / zpool import; re-enable indexing after the import.
#    Each command runs under timeout; one that has not returned after
#    $LIMIT seconds fails the test.  A command that fails quickly is
#    logged and retried with -f (unmount, export).  Durations are logged.
# 4. Restore: indexing off, property full on the pool, tunable as before.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
NFILES=300
CYCLES=5
SETTLE=30
LIMIT=120

function cleanup
{
	poolexists $TESTPOOL || timeout $LIMIT zpool import $TESTPOOL
	ismounted $FS || timeout $LIMIT zfs mount $FS
	for mnt in $(get_prop mountpoint $TESTPOOL) $TESTDIR; do
		timeout $LIMIT mdutil -i off $mnt
	done
	rm -rf $TESTDIR/spl.files
	spl_clean_root $FS inherit
	spl_clean_root $TESTPOOL full
	spl_restore_tunable
}

log_onexit cleanup

#
# Run a command under timeout and wait for it in the background, so that
# even a process stuck in the kernel beyond timeout's signals cannot hold
# up the test: the test fails once LIMIT (plus a grace for timeout's KILL)
# has passed.  Logs the duration; returns the command's exit status.
#
# $1 label, $2-$@ command
#
function timed
{
	typeset label=$1
	shift
	typeset -i t0 t1 rc waited=0
	typeset -i grace=$(( LIMIT + 15 ))
	typeset pid

	t0=$(date +%s)
	timeout -k 10 $LIMIT "$@" &
	pid=$!
	while kill -0 $pid 2>/dev/null; do
		if (( waited >= grace )); then
			log_fail "$label: '$*' still running after ${waited}s" \
			    "(pid $pid); it is hung"
		fi
		sleep 1
		(( waited += 1 ))
	done
	wait $pid
	rc=$?
	t1=$(date +%s)
	log_note "$label: '$*' exited $rc after $(( t1 - t0 ))s"
	if (( rc == 124 || rc == 137 )); then
		log_fail "$label: '$*' did not return within ${LIMIT}s"
	fi
	return $rc
}

log_assert "With Spotlight indexing on, unmount and export do not hang"

spl_tunable_zero
spl_clean_root $FS inherit
spl_clean_root $TESTPOOL off
spl_expect "$FS value" "$(get_prop $SPL_PROP $FS)" "off"
POOLMNT=$(get_prop mountpoint $TESTPOOL)

for mnt in $POOLMNT $TESTDIR; do
	if ! mdutil -i on $mnt; then
		log_unsupported "mdutil -i on $mnt failed"
	fi
	mdutil -s $mnt
done

log_must mkdir -p $TESTDIR/spl.files
typeset -i n=0
while (( n < NFILES )); do
	echo "file $n: the quick brown fox jumps over the lazy dog" \
	    > $TESTDIR/spl.files/f$n || log_fail "write f$n"
	(( n += 1 ))
done
log_note "Wrote $NFILES files; waiting ${SETTLE}s for mds and fseventsd"
sleep $SETTLE
ls -a $POOLMNT $TESTDIR

typeset -i c=0
while (( c < CYCLES )); do
	(( c += 1 ))
	log_note "== cycle $c of $CYCLES"

	if ! timed "unmount $c" zfs unmount $FS; then
		log_must timed "unmount -f $c" zfs unmount -f $FS
	fi
	log_mustnot ismounted $FS
	log_must timed "mount $c" zfs mount $FS

	if ! timed "export $c" zpool export $TESTPOOL; then
		log_must timed "export -f $c" zpool export -f $TESTPOOL
	fi
	log_mustnot poolexists $TESTPOOL
	log_must timed "import $c" zpool import $TESTPOOL
	log_must ismounted $FS

	for mnt in $POOLMNT $TESTDIR; do
		timed "mdutil $c" mdutil -i on $mnt
	done
	spl_expect "files after cycle $c" \
	    "$(ls $TESTDIR/spl.files | wc -l | tr -d ' ')" "$NFILES"
	sleep 5
done

log_pass "With Spotlight indexing on, unmount and export do not hang"
