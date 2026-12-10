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
# A .fseventsd or .Spotlight-V100 directory that already exists in the
# root of a dataset behaves, while the property blocks its name, as the
# policy in spl_verify_existing_blocked() says (as drafted: hidden, not
# listed, not found).  The name the value does not block stays usable.
# After 'off' both directories and their contents are back intact.
#
# STRATEGY:
# 1. Tunable 0.  With the property off, make both directories in the
#    root, each holding a file, plus .fseventsd/no_log and a real
#    .metadata_never_index to keep fseventsd and Spotlight away.
# 2. For each of fseventsd, index, dirs, on and neverindex: set it, check
#    the blocked directories with spl_verify_existing_blocked and the
#    others as usable (neverindex blocks neither); set off and check both
#    are usable with their contents.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR

function cleanup
{
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP: existing blocked directories (policy" \
    "'$SPL_EXISTING_POLICY'), contents intact after off"

spl_tunable_zero
spl_clean_root $FS off
spl_make_existing $MNT $SPL_FSE "fse-data"
spl_make_existing $MNT $SPL_V100 "spotlight-data"
# While the property is off, keep fseventsd (no_log) and Spotlight (a real
# .metadata_never_index) from adopting or clearing these directories.
log_must touch $MNT/$SPL_FSE/no_log
log_must touch $MNT/$SPL_NI

for value in fseventsd index dirs on neverindex; do
	case $value in
	dirs|on)	blocked="$SPL_FSE $SPL_V100"; open="" ;;
	fseventsd)	blocked="$SPL_FSE"; open="$SPL_V100" ;;
	index)		blocked="$SPL_V100"; open="$SPL_FSE" ;;
	neverindex)	blocked=""; open="$SPL_FSE $SPL_V100" ;;
	esac

	log_note "== $SPL_PROP=$value"
	spl_set $FS $value

	for name in $blocked; do
		if [[ $name == $SPL_FSE ]]; then
			spl_verify_existing_blocked $MNT $name "fse-data"
		else
			spl_verify_existing_blocked $MNT $name "spotlight-data"
		fi
	done
	for name in $open; do
		if [[ $name == $SPL_FSE ]]; then
			spl_verify_existing_usable $MNT $name "fse-data"
		else
			spl_verify_existing_usable $MNT $name "spotlight-data"
		fi
	done

	log_note "== $SPL_PROP=off after $value"
	spl_set $FS off
	spl_verify_existing_usable $MNT $SPL_FSE "fse-data"
	spl_verify_existing_usable $MNT $SPL_V100 "spotlight-data"
done

log_pass "$SPL_PROP: existing blocked directories (policy" \
    "'$SPL_EXISTING_POLICY'), contents intact after off"
