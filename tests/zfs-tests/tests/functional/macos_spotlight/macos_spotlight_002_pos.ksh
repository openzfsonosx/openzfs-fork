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
# With com.apple.disable.spotlight=dirs, fseventsd or index, the blocked
# names (.fseventsd, .Spotlight-V100) cannot be created in the root
# directory of the dataset by any operation (EINVAL); the names that the
# value does not block can; in a subdirectory every name can; after 'off'
# every name can be created in the root again.  (on and neverindex also
# show a synthetic .metadata_never_index; see tests 004 and 010.)
#
# STRATEGY:
# 1. Tunable 0, so that the property alone decides.
# 2. For each of dirs, fseventsd and index: mkdir, touch, open(O_CREAT),
#    ln -s, ln, mv of a file, mv of a directory and cp -c onto each blocked
#    name in the root fail with EINVAL and leave nothing; the unblocked
#    names, .metadata_never_index included, can be created and removed;
#    in a subdirectory all three names can be created.
# 3. Set off: all names can be created in the root.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR
SUB=$MNT/spl.sub

function cleanup
{
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP: blocked names cannot be created in the root only"

spl_tunable_zero
spl_clean_root $FS off
log_must mkdir -p $SUB

for value in dirs fseventsd index; do
	case $value in
	dirs)		blocked="$SPL_FSE $SPL_V100"; open="" ;;
	fseventsd)	blocked="$SPL_FSE"; open="$SPL_V100" ;;
	index)		blocked="$SPL_V100"; open="$SPL_FSE" ;;
	esac

	log_note "== $SPL_PROP=$value"
	spl_set $FS $value

	for name in $blocked; do
		spl_verify_create_refused $MNT $name "$SPL_EINVAL"
	done
	for name in $open $SPL_NI; do
		spl_verify_create_allowed $MNT $name
	done
	for name in $SPL_FSE $SPL_V100 $SPL_NI; do
		spl_verify_create_allowed $SUB $name
	done
done

log_note "== $SPL_PROP=off"
spl_set $FS off
# fseventsd may make .fseventsd as soon as the dataset is open to it
log_must rm -rf $MNT/$SPL_FSE
for name in $SPL_FSE $SPL_V100 $SPL_NI; do
	spl_verify_create_allowed $MNT $name
done

log_must rm -rf $SUB

log_pass "$SPL_PROP: blocked names cannot be created in the root only"
