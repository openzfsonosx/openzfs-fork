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
# com.apple.disable.spotlight takes the values off, fseventsd, index, dirs,
# neverindex and on, rejects anything else (the old names fsevents, v100
# and full included), defaults to off, is inherited, and can be set on
# filesystems only.
#
# STRATEGY:
# 1. Inherit the property on the pool's root dataset: off, source default.
# 2. Set each valid value on a filesystem; it reads back, source local.
# 3. Setting invalid values fails and leaves the value unchanged.
# 4. A child created below a filesystem with index inherits index, and
#    then neverindex when the parent is set to it; after 'zfs inherit' on
#    the parent both inherit from the pool.
# 5. 'zfs create -o' sets the property.
# 6. Setting it on a volume or on a snapshot fails.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
CHILD=$FS/spl_child
OPTFS=$TESTPOOL/spl_opt
VOL=$TESTPOOL/spl_vol
SNAP=$FS@spl_snap

function cleanup
{
	datasetexists $SNAP && destroy_dataset $SNAP
	datasetexists $CHILD && destroy_dataset $CHILD
	datasetexists $OPTFS && destroy_dataset $OPTFS
	datasetexists $VOL && destroy_dataset $VOL
	zfs inherit $SPL_PROP $FS
	zfs set $SPL_PROP=on $TESTPOOL
}

log_onexit cleanup

log_assert "$SPL_PROP: values, default, inheritance, filesystems only"

# 1. Default
log_must zfs inherit $SPL_PROP $TESTPOOL
spl_expect "default value" "$(get_prop $SPL_PROP $TESTPOOL)" "off"
spl_expect "default source" \
    "$(zfs get -Ho source $SPL_PROP $TESTPOOL)" "default"
log_must zfs inherit $SPL_PROP $FS
spl_expect "$FS inherited value" "$(get_prop $SPL_PROP $FS)" "off"

# 2. Valid values
for value in fseventsd index dirs neverindex on off; do
	log_must zfs set $SPL_PROP=$value $FS
	spl_expect "$FS value" "$(get_prop $SPL_PROP $FS)" $value
	spl_expect "$FS source" "$(zfs get -Ho source $SPL_PROP $FS)" "local"
done

# 3. Invalid values
log_must zfs set $SPL_PROP=fseventsd $FS
for value in yes no 1 2 5 ON Dirs NeverIndex spotlight fsevents v100 full \
    fseventsd2 never_index "" "on,dirs"; do
	log_mustnot zfs set "$SPL_PROP=$value" $FS
	spl_expect "$FS after bad value '$value'" \
	    "$(get_prop $SPL_PROP $FS)" "fseventsd"
done

# 4. Inheritance
log_must zfs set $SPL_PROP=index $FS
log_must zfs create $CHILD
spl_expect "$CHILD value" "$(get_prop $SPL_PROP $CHILD)" "index"
spl_expect "$CHILD source" "$(zfs get -Ho source $SPL_PROP $CHILD)" \
    "inherited from $FS"
log_must zfs set $SPL_PROP=neverindex $FS
spl_expect "$CHILD value" "$(get_prop $SPL_PROP $CHILD)" "neverindex"
spl_expect "$CHILD source" "$(zfs get -Ho source $SPL_PROP $CHILD)" \
    "inherited from $FS"
log_must zfs set $SPL_PROP=on $TESTPOOL
log_must zfs inherit $SPL_PROP $FS
spl_expect "$FS value after inherit" "$(get_prop $SPL_PROP $FS)" "on"
spl_expect "$FS source after inherit" \
    "$(zfs get -Ho source $SPL_PROP $FS)" "inherited from $TESTPOOL"
spl_expect "$CHILD value after inherit" "$(get_prop $SPL_PROP $CHILD)" "on"
spl_expect "$CHILD source after inherit" \
    "$(zfs get -Ho source $SPL_PROP $CHILD)" "inherited from $TESTPOOL"
log_must zfs inherit -r $SPL_PROP $FS

# 5. zfs create -o
log_must zfs create -o $SPL_PROP=fseventsd $OPTFS
spl_expect "$OPTFS value" "$(get_prop $SPL_PROP $OPTFS)" "fseventsd"
spl_expect "$OPTFS source" "$(zfs get -Ho source $SPL_PROP $OPTFS)" "local"

# 6. Filesystems only
log_must zfs create -s -V 64m $VOL
for value in dirs neverindex on; do
	log_mustnot zfs set $SPL_PROP=$value $VOL
done
log_mustnot zfs create -s -V 64m -o $SPL_PROP=on $TESTPOOL/spl_vol2
log_mustnot datasetexists $TESTPOOL/spl_vol2
log_must zfs snapshot $SNAP
for value in dirs neverindex on; do
	log_mustnot zfs set $SPL_PROP=$value $SNAP
done

log_pass "$SPL_PROP: values, default, inheritance, filesystems only"
