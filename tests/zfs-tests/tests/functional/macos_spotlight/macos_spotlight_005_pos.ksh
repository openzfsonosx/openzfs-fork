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
# The synthetic .metadata_never_index is shown on a dataset with
# readonly=on, in a child that inherits the value on, and in a mounted
# snapshot.  A mounted snapshot keeps the value its filesystem had when it
# was mounted; the tunable applies to it at once.
#
# STRATEGY:
# 1. Tunable 0.  Set the property to on for $TESTPOOL/$TESTFS, create a
#    child: it inherits it and shows the file.
# 2. Set readonly=on on the child: the file is still shown with the same
#    attributes; writing and removing it fail.
# 3. Snapshot the filesystem while it is on, snapdir=visible, open the
#    snapshot by path: its root shows the file.  Set off on the filesystem:
#    the mounted snapshot still shows it.
# 4. Snapshot again while off and open it: no file.  Tunable 1: the file
#    shows in it.  Tunable 0: gone again.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR
CHILD=$FS/spl_ro
SNAP1=spl_snap1
SNAP2=spl_snap2
SNAPROOT=$MNT/.zfs/snapshot

function cleanup
{
	datasetexists $FS@$SNAP1 && zfs destroy -f $FS@$SNAP1
	datasetexists $FS@$SNAP2 && zfs destroy -f $FS@$SNAP2
	datasetexists $CHILD && destroy_dataset $CHILD
	zfs inherit snapdir $FS
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP=on: readonly datasets, inherited, and snapshots"

spl_tunable_zero
spl_clean_root $FS off

# 1. Inherited by a child
spl_set $FS on
log_must zfs create $CHILD
CMNT=$(get_prop mountpoint $CHILD)
spl_expect "$CHILD value" "$(get_prop $SPL_PROP $CHILD)" "on"
spl_expect "$CHILD source" "$(zfs get -Ho source $SPL_PROP $CHILD)" \
    "inherited from $FS"
spl_wait_mode $CMNT on
spl_verify_synthetic_attrs $CMNT/$SPL_NI

# 2. readonly=on
log_must zfs set readonly=on $CHILD
spl_wait_mode $CMNT on
spl_verify_synthetic_attrs $CMNT/$SPL_NI
log_must spl_listed $CMNT $SPL_NI
log_mustnot ksh -c "echo x > $CMNT/$SPL_NI"
log_mustnot rm -f $CMNT/$SPL_NI
log_mustnot mkdir $CMNT/$SPL_FSE

# 3. Snapshot taken and mounted while it is on
log_must zfs set snapdir=visible $FS
log_must zfs snapshot $FS@$SNAP1
log_must spl_wait_for $SPL_WAIT ls $SNAPROOT/$SNAP1
spl_wait_mode $SNAPROOT/$SNAP1 on
spl_verify_synthetic_attrs $SNAPROOT/$SNAP1/$SPL_NI
log_must spl_listed $SNAPROOT/$SNAP1 $SPL_NI
# No attempt to remove it here: on macOS unlink(2) of any name in an
# automounted snapshot fails with ENOENT and unmounts the snapshot.
# The snapshot keeps the value it was mounted with
spl_set $FS off
log_must spl_is_synthetic $SNAPROOT/$SNAP1/$SPL_NI

# 4. Snapshot mounted while off; the tunable reaches it
log_must zfs snapshot $FS@$SNAP2
log_must spl_wait_for $SPL_WAIT ls $SNAPROOT/$SNAP2
log_must spl_not_synthetic $SNAPROOT/$SNAP2/$SPL_NI
log_mustnot spl_listed $SNAPROOT/$SNAP2 $SPL_NI
spl_set_tunable 1
spl_wait_mode $SNAPROOT/$SNAP2 on
spl_verify_synthetic_attrs $SNAPROOT/$SNAP2/$SPL_NI
spl_wait_mode $MNT on
spl_set_tunable 0
spl_wait_mode $SNAPROOT/$SNAP2 off
spl_wait_mode $MNT off

log_pass "$SPL_PROP=on: readonly datasets, inherited, and snapshots"
