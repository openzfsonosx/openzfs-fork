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
# Using the synthetic .metadata_never_index does not get in the way of
# unmounting, forced unmounting, exporting or rolling back the dataset,
# and the file is there again after each.
#
# STRATEGY:
# 1. Tunable 0, property full on $TESTPOOL/$TESTFS (and inherited full on
#    the pool's root dataset from setup).
# 2. stat and cat the file, unmount, mount: file back.
# 3. Hold it open: a plain unmount fails (busy); close it: unmount works;
#    mount: file back.
# 4. stat and cat, forced unmount, mount: file back.
# 5. Hold it open, forced unmount, close, mount: file back.
# 6. stat and cat, export the pool, import it: file back on both roots.
# 7. stat, snapshot, write a file, stat again, roll back: the file written
#    is gone, the synthetic file is there.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR
NI=$MNT/$SPL_NI
SNAP=$FS@spl_rb

function cleanup
{
	exec 5<&-
	poolexists $TESTPOOL || zpool import $TESTPOOL
	ismounted $FS || zfs mount $FS
	datasetexists $SNAP && destroy_dataset $SNAP
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP=full: unmount, export and rollback after using" \
    "the synthetic file"

function use_ni
{
	log_must stat $NI
	log_must cat $NI
	log_must spl_listed $MNT $SPL_NI
}

function remount_check
{
	log_must zfs mount $FS
	log_must ismounted $FS
	spl_wait_mode $MNT full
	spl_verify_synthetic_attrs $NI
}

spl_tunable_zero
spl_clean_root $FS off
spl_set $FS full
spl_expect "$TESTPOOL value" "$(get_prop $SPL_PROP $TESTPOOL)" "full"

# 2
use_ni
log_must zfs unmount $FS
log_mustnot ismounted $FS
remount_check

# 3
use_ni
exec 5<$NI
log_mustnot zfs unmount $FS
log_must ismounted $FS
exec 5<&-
log_must zfs unmount $FS
remount_check

# 4
use_ni
log_must zfs unmount -f $FS
log_mustnot ismounted $FS
remount_check

# 5
use_ni
exec 5<$NI
log_must zfs unmount -f $FS
log_mustnot ismounted $FS
exec 5<&-
remount_check

# 6
use_ni
log_must stat $(get_prop mountpoint $TESTPOOL)/$SPL_NI
log_must zpool export $TESTPOOL
log_mustnot poolexists $TESTPOOL
log_must zpool import $TESTPOOL
log_must ismounted $FS
spl_wait_mode $MNT full
spl_verify_synthetic_attrs $NI
spl_wait_mode $(get_prop mountpoint $TESTPOOL) full
spl_verify_synthetic_attrs $(get_prop mountpoint $TESTPOOL)/$SPL_NI

# 7
use_ni
log_must zfs snapshot $SNAP
log_must eval "echo after > $MNT/spl.after"
use_ni
log_must zfs rollback $SNAP
log_mustnot test -e $MNT/spl.after
spl_wait_mode $MNT full
spl_verify_synthetic_attrs $NI
use_ni

log_pass "$SPL_PROP=full: unmount, export and rollback after using" \
    "the synthetic file"
