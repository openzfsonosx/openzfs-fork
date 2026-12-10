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
# The zfs_disable_spotlight tunable at 1 makes every mounted dataset
# behave as com.apple.disable.spotlight=on whatever its property; at 2
# every dataset hides the two directories (as "dirs") and shows the
# synthetic file only where the property is on or neverindex; back at 0
# each follows its property again.  Toggling the tunable and the
# property many times while other processes look the names up neither
# hangs nor panics, and ends in the state the last settings say.
#
# STRATEGY:
# 1. Tunable 0.  Property off on the pool's root dataset (so
#    $TESTPOOL/$TESTFS and a child inherit off) and explicitly off on a
#    second child.  None shows the synthetic file.
# 2. Tunable 1: all four roots show the file and refuse mkdir of
#    .fseventsd and .Spotlight-V100 (EINVAL).
#    Tunable 2: no root shows the file, mkdir is still refused; a
#    dataset set to on, and one set to neverindex, shows the file with
#    mkdir still refused, and loses it when set to off.
# 3. Tunable 0: the file is gone everywhere, mkdir is allowed again.
# 4. Start a background loop that stats the three names and lists the
#    roots; 50 times set the tunable to 1, the property to on, the
#    tunable to 0 and the property to off, each under timeout.
# 5. The loop is still running; stop it.  Tunable 0 and property off:
#    no file.  Property on: file.
# 6. Names that xnu has in its name cache change with the mode, checked
#    once after a fixed pause and not by polling: the two directories,
#    looked up while off, are not found under on and are found again
#    under off; a real .metadata_never_index, read while off, is
#    replaced by the synthetic file under on and is back, intact,
#    under off; a name that was looked up and not found while off is
#    found under on.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
CHILD1=$FS/spl_c1
CHILD2=$TESTPOOL/spl_c2
LOOPS=50
PAUSE=3
bgpid=""

function cleanup
{
	if [[ -n $bgpid ]]; then
		kill $bgpid 2>/dev/null
		wait $bgpid 2>/dev/null
	fi
	datasetexists $CHILD1 && destroy_dataset $CHILD1
	datasetexists $CHILD2 && destroy_dataset $CHILD2
	spl_clean_root $FS inherit
	spl_clean_root $TESTPOOL on
	spl_restore_tunable
}

log_onexit cleanup

log_assert "zfs_disable_spotlight tunable overrides the property on every" \
    "mounted dataset"

spl_tunable_zero
spl_clean_root $FS inherit
spl_clean_root $TESTPOOL off
log_must zfs create $CHILD1
log_must zfs create -o $SPL_PROP=off $CHILD2

set -A dss $TESTPOOL $FS $CHILD1 $CHILD2
mnts=""
for ds in ${dss[@]}; do
	spl_expect "$ds value" "$(get_prop $SPL_PROP $ds)" "off"
	mnts="$mnts $(get_prop mountpoint $ds)"
done
log_note "Mountpoints:$mnts"

# 1
for mnt in $mnts; do
	spl_wait_mode $mnt off
	log_mustnot spl_listed $mnt $SPL_NI
done

# 2
spl_set_tunable 1
spl_expect "tunable" "$(spl_tunable)" "1"
for mnt in $mnts; do
	spl_wait_mode $mnt on
	spl_verify_synthetic_attrs $mnt/$SPL_NI
	log_must spl_listed $mnt $SPL_NI
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt/$SPL_FSE
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt/$SPL_V100
done
for ds in ${dss[@]}; do
	spl_expect "$ds value under tunable" "$(get_prop $SPL_PROP $ds)" "off"
done

mnt2=$(get_prop mountpoint $CHILD2)
spl_set_tunable 2
spl_expect "tunable" "$(spl_tunable)" "2"
for mnt in $mnts; do
	spl_wait_mode $mnt dirs
	log_mustnot spl_listed $mnt $SPL_NI
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt/$SPL_FSE
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt/$SPL_V100
done
for value in on neverindex; do
	spl_set $CHILD2 $value
	spl_verify_synthetic_attrs $mnt2/$SPL_NI
	log_must spl_listed $mnt2 $SPL_NI
	# neverindex hides nothing itself; the tunable at 2 adds dirs
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt2/$SPL_FSE
	log_mustnot_expect "$SPL_EINVAL" mkdir $mnt2/$SPL_V100
	spl_set $CHILD2 off
	log_mustnot spl_listed $mnt2 $SPL_NI
done

# 3
spl_set_tunable 0
for mnt in $mnts; do
	spl_wait_mode $mnt off
	log_mustnot spl_listed $mnt $SPL_NI
done
# With the tunable 0 and the property off, mds may create the directory
# first and fill it: only require that the name can exist and is listed.
log_must mkdir -p $mnt2/$SPL_V100
log_must spl_listed $mnt2 $SPL_V100

# 4
(
	while true; do
		for mnt in $mnts; do
			stat $mnt/$SPL_NI
			stat $mnt/$SPL_FSE
			stat $mnt/$SPL_V100
			cat $mnt/$SPL_NI
			ls -a $mnt
		done
	done
) >/dev/null 2>&1 &
bgpid=$!
log_note "Background lookup loop: pid $bgpid"

typeset -i i=0
while (( i < LOOPS )); do
	spl_set_tunable 1
	log_must timeout 60 zfs set $SPL_PROP=on $FS
	spl_set_tunable 0
	log_must timeout 60 zfs set $SPL_PROP=off $FS
	(( i += 1 ))
done
log_note "$LOOPS toggles done"

# 5
log_must kill -0 $bgpid
kill $bgpid
wait $bgpid
bgpid=""

spl_expect "tunable" "$(spl_tunable)" "0"
spl_expect "$FS value" "$(get_prop $SPL_PROP $FS)" "off"
spl_wait_mode $TESTDIR off
log_mustnot spl_listed $TESTDIR $SPL_NI
spl_set $FS on
spl_verify_synthetic_attrs $TESTDIR/$SPL_NI
for mnt in $(get_prop mountpoint $TESTPOOL) $(get_prop mountpoint $CHILD2); do
	spl_wait_mode $mnt off
done

# 6
log_must zfs set $SPL_PROP=off $FS
sleep $PAUSE
log_must mkdir -p $TESTDIR/$SPL_FSE $TESTDIR/$SPL_V100
log_must stat $TESTDIR/$SPL_FSE
log_must stat $TESTDIR/$SPL_V100
log_mustnot stat $TESTDIR/$SPL_NI
log_must zfs set $SPL_PROP=on $FS
sleep $PAUSE
log_mustnot stat $TESTDIR/$SPL_FSE
log_mustnot stat $TESTDIR/$SPL_V100
log_must spl_is_synthetic $TESTDIR/$SPL_NI
log_must zfs set $SPL_PROP=off $FS
sleep $PAUSE
log_must stat $TESTDIR/$SPL_FSE
log_must stat $TESTDIR/$SPL_V100
log_mustnot stat $TESTDIR/$SPL_NI
log_must eval "echo real > $TESTDIR/$SPL_NI"
log_must eval "[[ \$(cat $TESTDIR/$SPL_NI) == real ]]"
log_must zfs set $SPL_PROP=on $FS
sleep $PAUSE
log_must spl_is_synthetic $TESTDIR/$SPL_NI
log_must zfs set $SPL_PROP=off $FS
sleep $PAUSE
log_must spl_not_synthetic $TESTDIR/$SPL_NI
log_must eval "[[ \$(cat $TESTDIR/$SPL_NI) == real ]]"
log_must rm $TESTDIR/$SPL_NI

log_pass "zfs_disable_spotlight tunable overrides the property on every" \
    "mounted dataset"
