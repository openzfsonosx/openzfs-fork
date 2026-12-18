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

. $STF_SUITE/include/libtest.shlib

#
# DESCRIPTION:
# com.apple.zvol.hwtype takes the values default and sas, is inherited by
# zvols from file systems, and decides how IOKit describes the device of a
# zvol: "Disk Image" by default, "SAS" with sas.  A change makes the device
# again at once when nobody has the zvol open, and otherwise applies when
# the device is next created.
#
# STRATEGY:
# 1. Check the default, a refused value, and inheritance from a file system.
# 2. Create a zvol with the default, one below a file system set to sas, and
#    one with -o; check the protocol diskutil reports for each.
# 3. Set sas on the first zvol while nobody has it open: the protocol
#    changes.
# 4. Hold the device open and inherit the default again: the protocol stays,
#    and changes after export and import.
#

verify_runnable "global"

is_macos || log_unsupported "com.apple.zvol.hwtype is macOS only"

PROP=com.apple.zvol.hwtype
PARENT=$TESTPOOL/hwtype
VOLDEF=$TESTPOOL/hwvol
VOLSAS=$PARENT/hwvol
VOLOPT=$TESTPOOL/hwvolopt

function cleanup
{
	exec 3<&-
	datasetexists $VOLOPT && destroy_dataset $VOLOPT
	datasetexists $VOLDEF && destroy_dataset $VOLDEF
	datasetexists $PARENT && destroy_dataset $PARENT -r
}

# The "Protocol" line of diskutil info for the device of zvol $1
function zvol_protocol
{
	typeset dev=$(readlink $ZVOL_DEVDIR/$1)
	[[ -n $dev ]] || return 1
	/usr/sbin/diskutil info $dev | \
	    awk -F': *' '/^ *Protocol:/ { print $2 }'
}

# The device may be made again after a change, so allow it a few seconds
function check_protocol # zvol expected
{
	typeset got
	typeset -i i=0
	while (( i < 20 )); do
		got=$(zvol_protocol $1)
		[[ $got == "$2" ]] && break
		sleep 0.5
		(( i += 1 ))
	done
	[[ $got == "$2" ]] || \
	    log_fail "protocol of $1 is '$got', expected '$2'"
	log_note "protocol of $1 is '$got'"
}

function check_prop # dataset value source
{
	typeset val=$(zfs get -H -o value $PROP $1)
	typeset src=$(zfs get -H -o source $PROP $1)
	[[ $val == "$2" ]] || log_fail "$PROP of $1 is $val, expected $2"
	[[ $src == $3* ]] || log_fail "$PROP source of $1 is $src, expected $3"
}

log_assert "$PROP selects how IOKit describes a zvol"
log_onexit cleanup

check_prop $TESTPOOL default default
log_mustnot zfs set $PROP=scsi $TESTPOOL
log_mustnot zfs set $PROP=on $TESTPOOL

log_must zfs create $PARENT
log_must zfs set $PROP=sas $PARENT
check_prop $PARENT sas local

log_must zfs create -V 64M $VOLDEF
log_must zfs create -V 64M $VOLSAS
log_must zfs create -V 64M -o $PROP=sas $VOLOPT
check_prop $VOLDEF default default
check_prop $VOLSAS sas inherited
check_prop $VOLOPT sas local
check_protocol $VOLDEF "Disk Image"
check_protocol $VOLSAS "SAS"
check_protocol $VOLOPT "SAS"

# Nobody has the zvol open: the change applies at once
sleep 5
log_must zfs set $PROP=sas $VOLDEF
check_prop $VOLDEF sas local
check_protocol $VOLDEF "SAS"

# The zvol is open: the device stays until it is next created
sleep 5
exec 3<$ZVOL_RDEVDIR/$VOLDEF || log_fail "cannot open $ZVOL_RDEVDIR/$VOLDEF"
log_must zfs inherit $PROP $VOLDEF
check_prop $VOLDEF default default
sleep 3
check_protocol $VOLDEF "SAS"
exec 3<&-
log_must zpool export $TESTPOOL
# A pool on files (zfs-tests.sh -f) is found only when its directory is named
if [[ -f ${DISKS%% *} ]]; then
	log_must zpool import -d $(dirname ${DISKS%% *}) $TESTPOOL
else
	log_must zpool import $TESTPOOL
fi
check_protocol $VOLDEF "Disk Image"
check_protocol $VOLSAS "SAS"
check_protocol $VOLOPT "SAS"

# Inherited by the zvol below the file system
log_must zfs inherit $PROP $PARENT
check_prop $VOLSAS default default
check_protocol $VOLSAS "Disk Image"

log_pass "$PROP selects how IOKit describes a zvol"
