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
# On datasets with casesensitivity=insensitive or mixed the special names
# match without regard to case: differently cased names are refused,
# hidden and shadowed too.  On a casesensitivity=sensitive dataset the
# differently cased names are ordinary.
#
# STRATEGY:
# 1. Tunable 0.  Create an insensitive, a mixed and a sensitive dataset.
# 2. Insensitive and mixed, value on: mkdir/touch/ln -s of .FSEVENTSD,
#    .FsEventsD and .spotlight-v100 fail with EINVAL.
# 3. Insensitive: .fseventsd made while off is looked up as .FSEVENTSD
#    while on (policy-dependent check).  Mixed: .FSEVENTSD, a name of its
#    own there, made while off, is blocked too.
# 4. Insensitive and mixed, value full: .METADATA_NEVER_INDEX is the
#    synthetic file; on insensitive a real .Metadata_Never_Index made while
#    off is shadowed (one entry listed) and back after off.
# 5. Sensitive, value full: .FSEVENTSD, .spotlight-v100 and
#    .METADATA_NEVER_INDEX can be created and are ordinary.
#

verify_runnable "global"

spl_require_macos

CI=$TESTPOOL/spl_ci
MX=$TESTPOOL/spl_mx
CS=$TESTPOOL/spl_cs

function cleanup
{
	typeset ds
	for ds in $CI $MX $CS; do
		datasetexists $ds && destroy_dataset $ds
	done
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP: names match without regard to case on" \
    "insensitive and mixed datasets only"

spl_tunable_zero

log_must zfs create -o casesensitivity=insensitive -o $SPL_PROP=off $CI
log_must zfs create -o casesensitivity=mixed -o $SPL_PROP=off $MX
log_must zfs create -o casesensitivity=sensitive -o $SPL_PROP=off $CS
CIMNT=$(get_prop mountpoint $CI)
MXMNT=$(get_prop mountpoint $MX)
CSMNT=$(get_prop mountpoint $CS)

# 2. Creation refused under any case
for ds in $CI $MX; do
	mnt=$(get_prop mountpoint $ds)
	spl_set $ds on
	for name in .FSEVENTSD .FsEventsD .spotlight-v100 .SPOTLIGHT-V100; do
		log_mustnot_expect "$SPL_EINVAL" mkdir $mnt/$name
		log_mustnot_expect "$SPL_EINVAL" touch $mnt/$name
		log_mustnot_expect "$SPL_EINVAL" ln -s x $mnt/$name
		log_mustnot spl_listed -i $mnt $name
	done
	spl_clean_root $ds off
done

# 3. Existing directories, looked up under another case
spl_make_existing $CIMNT $SPL_FSE "ci-data"
log_must touch $CIMNT/$SPL_FSE/no_log
spl_set $CI on
spl_verify_existing_blocked $CIMNT .FSEVENTSD "ci-data" $SPL_FSE
spl_verify_existing_blocked $CIMNT $SPL_FSE "ci-data"
spl_set $CI off
spl_verify_existing_usable $CIMNT $SPL_FSE "ci-data"
log_must test -d $CIMNT/.FSEVENTSD
spl_expect "$CIMNT/.FSEVENTSD/data" "$(cat $CIMNT/.FSEVENTSD/data)" "ci-data"
spl_clean_root $CI off

spl_make_existing $MXMNT .FSEVENTSD "mx-data"
spl_set $MX on
spl_verify_existing_blocked $MXMNT .FSEVENTSD "mx-data"
spl_set $MX off
spl_verify_existing_usable $MXMNT .FSEVENTSD "mx-data"
log_must rm -rf $MXMNT/.FSEVENTSD
spl_clean_root $MX off

# 4. The synthetic file under another case
for ds in $CI $MX; do
	mnt=$(get_prop mountpoint $ds)
	spl_set $ds full
	log_must spl_is_synthetic $mnt/.METADATA_NEVER_INDEX
	log_must spl_is_synthetic $mnt/.Metadata_Never_Index
	log_mustnot_expect "$SPL_EPERM" rm -f $mnt/.METADATA_NEVER_INDEX
	log_mustnot_expect "$SPL_EPERM" ksh -c "echo x > $mnt/.Metadata_Never_Index"
	spl_expect "entries named $SPL_NI on $ds" \
	    "$(spl_count_listed $mnt $SPL_NI)" "1"
	spl_clean_root $ds off
done

log_must eval "echo ci-real > $CIMNT/.Metadata_Never_Index"
spl_set $CI full
spl_verify_synthetic_attrs $CIMNT/$SPL_NI
spl_expect "entries named $SPL_NI on $CI" \
    "$(spl_count_listed $CIMNT $SPL_NI)" "1"
spl_set $CI off
log_must spl_not_synthetic $CIMNT/$SPL_NI
spl_expect "real file on $CI" "$(cat $CIMNT/$SPL_NI)" "ci-real"
log_must spl_listed $CIMNT .Metadata_Never_Index
log_must rm $CIMNT/.Metadata_Never_Index

# 5. Case-sensitive: other cases are ordinary names
spl_set $CS full
for name in .FSEVENTSD .spotlight-v100; do
	spl_verify_create_allowed $CSMNT $name
done
log_must eval "echo cs > $CSMNT/.METADATA_NEVER_INDEX"
log_must spl_not_synthetic $CSMNT/.METADATA_NEVER_INDEX
spl_expect "$CS .METADATA_NEVER_INDEX" \
    "$(cat $CSMNT/.METADATA_NEVER_INDEX)" "cs"
log_must rm $CSMNT/.METADATA_NEVER_INDEX
log_must spl_is_synthetic $CSMNT/$SPL_NI
log_mustnot_expect "$SPL_EINVAL" mkdir $CSMNT/$SPL_FSE

log_pass "$SPL_PROP: names match without regard to case on" \
    "insensitive and mixed datasets only"
