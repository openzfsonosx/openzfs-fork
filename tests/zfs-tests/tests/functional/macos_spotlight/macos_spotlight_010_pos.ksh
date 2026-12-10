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
# With com.apple.disable.spotlight=neverindex the root directory shows the
# synthetic .metadata_never_index, with the same attributes and refusals
# as under on, but hides nothing: .fseventsd and .Spotlight-V100 can be
# created in the root, are listed, and ones that already exist stay
# usable.  Switching to on hides them and switching back shows them again;
# off removes the synthetic file.  A real .metadata_never_index is
# shadowed and back intact after off.  A child inherits the value.
#
# STRATEGY:
# 1. Tunable 0, property off; set neverindex: the synthetic file has the
#    attributes of spl_verify_synthetic_attrs, is listed once and refuses
#    every change (spl_verify_synthetic_refusals).
# 2. Every way of creating .fseventsd and .Spotlight-V100 in the root
#    succeeds and the name is listed (spl_verify_create_allowed).
# 3. Make both directories, each holding a file: they are listed and
#    usable.
# 4. Set on: both are blocked (spl_verify_existing_blocked), the
#    synthetic file is still shown.
# 5. Set neverindex: both are usable again with their contents, the
#    synthetic file is still shown.
# 6. A child created below inherits neverindex, shows the synthetic file
#    and lets .Spotlight-V100 be made in its root.
# 7. Set off: the synthetic file is gone, both directories are usable.
# 8. Make a real file with content while off; set neverindex: the
#    synthetic file shows, listed once, and rm is refused; set off: the
#    real file is back with its content and mode.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR
NI=$MNT/$SPL_NI
CHILD=$FS/spl_ni_child

function cleanup
{
	datasetexists $CHILD && destroy_dataset $CHILD
	rm -f $MNT/spl.clone $MNT/spl.hard $MNT/spl.moved
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP=neverindex: the synthetic $SPL_NI only, nothing" \
    "hidden"

spl_tunable_zero
spl_clean_root $FS off

# 1. The synthetic file, as under on
spl_set $FS neverindex
spl_verify_synthetic_attrs $NI
log_must spl_listed $MNT $SPL_NI
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"
spl_verify_synthetic_refusals $MNT

# 2. The two directory names can be created in the root
for name in $SPL_FSE $SPL_V100; do
	# fseventsd may make .fseventsd as soon as the dataset is open to it
	log_must rm -rf $MNT/$name
	spl_verify_create_allowed $MNT $name
done

# 3. Existing directories are listed and usable
spl_make_existing $MNT $SPL_FSE "fse-data"
spl_make_existing $MNT $SPL_V100 "spotlight-data"
log_must touch $MNT/$SPL_FSE/no_log
spl_verify_existing_usable $MNT $SPL_FSE "fse-data"
spl_verify_existing_usable $MNT $SPL_V100 "spotlight-data"
log_must spl_is_synthetic $NI

# 4. neverindex -> on hides them
spl_set $FS on
spl_verify_existing_blocked $MNT $SPL_FSE "fse-data"
spl_verify_existing_blocked $MNT $SPL_V100 "spotlight-data"
spl_verify_synthetic_attrs $NI

# 5. on -> neverindex shows them again
spl_set $FS neverindex
spl_verify_existing_usable $MNT $SPL_FSE "fse-data"
spl_verify_existing_usable $MNT $SPL_V100 "spotlight-data"
spl_verify_synthetic_attrs $NI
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"

# 6. Inherited by a child
log_must zfs create $CHILD
CMNT=$(get_prop mountpoint $CHILD)
spl_expect "$CHILD value" "$(get_prop $SPL_PROP $CHILD)" "neverindex"
spl_expect "$CHILD source" "$(zfs get -Ho source $SPL_PROP $CHILD)" \
    "inherited from $FS"
spl_wait_mode $CMNT neverindex
spl_verify_synthetic_attrs $CMNT/$SPL_NI
# mds may make the directory first: only require that it can exist
log_must mkdir -p $CMNT/$SPL_V100
log_must spl_listed $CMNT $SPL_V100
log_must test -d $CMNT/$SPL_V100
destroy_dataset $CHILD

# 7. neverindex -> off removes the synthetic file
spl_set $FS off
log_mustnot test -e $NI
log_mustnot spl_listed $MNT $SPL_NI
spl_verify_existing_usable $MNT $SPL_FSE "fse-data"
spl_verify_existing_usable $MNT $SPL_V100 "spotlight-data"

# 8. Shadowing a real file
log_must eval "echo real-content > $NI"
log_must chmod 640 $NI
spl_set $FS neverindex
spl_verify_synthetic_attrs $NI
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"
log_mustnot_expect "$SPL_EPERM" rm -f $NI
log_mustnot_expect "$SPL_EPERM" ksh -c "echo x > $NI"
spl_verify_existing_usable $MNT $SPL_FSE "fse-data"
spl_verify_existing_usable $MNT $SPL_V100 "spotlight-data"
spl_set $FS off
log_must spl_not_synthetic $NI
spl_expect "real $SPL_NI content" "$(cat $NI)" "real-content"
spl_expect "real $SPL_NI mode" "$(stat -f %Lp $NI)" "640"
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"
log_must rm $NI

log_pass "$SPL_PROP=neverindex: the synthetic $SPL_NI only, nothing" \
    "hidden"
