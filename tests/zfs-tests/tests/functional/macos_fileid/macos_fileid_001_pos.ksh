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
# A file with several names is still found by its file id after one of
# the names has been removed.  /.vol/<dev>/<id> makes the kernel fetch the
# vnode by id and build its path from the name the file system reports,
# so a name that is no longer there shows as ENOENT.
#
# STRATEGY:
# In one directory, for a file with two names: remove the first name, or
# the second, or the first after a stat, or a name the first was renamed
# to; with three names remove the first.  With the names in two
# directories remove none, or the older name, or rename another file
# over it, or remove the newer, or the newer and then move the older to
# a third directory.  With the names in three directories remove two,
# so that the oldest or the middle one is left.  Each time read the file
# through /.vol before anything looks up a remaining name.  Read the
# last two of the files with names in two directories again after the
# pool was exported and imported, and a third file, made like the first
# of the two, only then.  Last, for a file with one name and a file with
# two names that were made before the export and not touched since, make
# a name in another directory as the first thing done to the file after
# the import, read the file, remove the new name and read again.  And
# for files with names in two and in three directories, all made before
# the export: after the import remove the name in the directory of the
# newest name, then the next, without looking another name up, and read
# the file each time.  Only what is stored with the file can lead to
# the remaining name then.
#

verify_runnable "global"

is_macos || log_unsupported "file ids through /.vol are macOS only"

DIR=$TESTDIR/fileid.$$

function cleanup
{
	rm -rf $DIR
}

log_onexit cleanup

log_assert "a file is found by id after one of its names is removed"

#
# By-id read of the file whose ids are in $dev and $ino
#
function check_byid # <what>
{
	typeset got

	got=$(cat /.vol/$dev/$ino 2>&1)
	[[ "$got" == "hi" ]] || log_fail "$1: by-id read gave '$got'"
	log_note "$1: found by id"
}

function new_file # <path>
{
	echo hi > $1 || log_fail "cannot create $1"
	dev=$(/usr/bin/stat -f %d $1)
	ino=$(/usr/bin/stat -f %i $1)
}

log_must mkdir -p $DIR/a $DIR/b $DIR/c

new_file $DIR/t1
log_must ln $DIR/t1 $DIR/f1
log_must rm $DIR/t1
check_byid "first of two names removed"

new_file $DIR/t2
log_must ln $DIR/t2 $DIR/f2
log_must /usr/bin/stat -f %l $DIR/t2
log_must rm $DIR/t2
check_byid "first of two names removed after stat"

new_file $DIR/t3
log_must ln $DIR/t3 $DIR/f3
log_must rm $DIR/f3
check_byid "second of two names removed"

new_file $DIR/t4
log_must ln $DIR/t4 $DIR/f4
log_must ln $DIR/t4 $DIR/g4
log_must rm $DIR/t4
check_byid "first of three names removed"

new_file $DIR/t5
log_must ln $DIR/t5 $DIR/f5
log_must mv $DIR/t5 $DIR/r5
log_must rm $DIR/r5
check_byid "first name renamed, then removed"

new_file $DIR/a/t11
log_must ln $DIR/a/t11 $DIR/b/f11
check_byid "name made in another directory, none removed"

new_file $DIR/a/t6
log_must ln $DIR/a/t6 $DIR/b/f6
log_must rm $DIR/a/t6
check_byid "older name removed, newer in another directory"

new_file $DIR/a/t10
log_must ln $DIR/a/t10 $DIR/b/f10
echo x > $DIR/a/o10
log_must mv $DIR/a/o10 $DIR/a/t10
check_byid "older name replaced by a rename, newer in another directory"

new_file $DIR/a/t12
log_must ln $DIR/a/t12 $DIR/b/f12
log_must ln $DIR/a/t12 $DIR/c/g12
log_must rm $DIR/a/t12
log_must rm $DIR/c/g12
check_byid "three directories, oldest and newest names removed"

new_file $DIR/a/t13
log_must ln $DIR/a/t13 $DIR/b/f13
log_must ln $DIR/b/f13 $DIR/c/g13
log_must rm $DIR/c/g13
log_must rm $DIR/b/f13
check_byid "three directories, newest and middle names removed"

new_file $DIR/a/t7
log_must ln $DIR/a/t7 $DIR/b/f7
log_must rm $DIR/b/f7
check_byid "newer name removed, older in another directory"

ino7=$ino

new_file $DIR/a/t8
log_must ln $DIR/a/t8 $DIR/b/f8
log_must rm $DIR/b/f8
log_must mv $DIR/a/t8 $DIR/c/t8
check_byid "newer name removed, older moved to a third directory"

ino8=$ino

new_file $DIR/a/t9
log_must ln $DIR/a/t9 $DIR/b/f9
log_must rm $DIR/b/f9

ino9=$ino

new_file $DIR/a/t14
ino14=$ino

new_file $DIR/c/t15
log_must ln $DIR/c/t15 $DIR/a/f15
ino15=$ino

new_file $DIR/a/t16
log_must ln $DIR/a/t16 $DIR/b/f16
ino16=$ino

new_file $DIR/a/t17
log_must ln $DIR/a/t17 $DIR/b/f17
log_must ln $DIR/a/t17 $DIR/c/g17
ino17=$ino

ino=$ino9

log_must zpool export $TESTPOOL
# A pool on files (zfs-tests.sh -f) is found only when its directory is named
if [[ -f ${DISKS%% *} ]]; then
	log_must zpool import -d $(dirname ${DISKS%% *}) $TESTPOOL
else
	log_must zpool import $TESTPOOL
fi
dev=$(/usr/bin/stat -f %d $DIR)
check_byid "file in the older directory, not read by id before the export"
ino=$ino8
check_byid "moved file after export and import"
ino=$ino7
check_byid "file in the older directory after export and import"

log_must ln $DIR/a/t14 $DIR/b/f14
ino=$ino14
check_byid "one name, first thing after import a name in another directory"
log_must rm $DIR/b/f14
check_byid "one name, the new name removed again"

log_must ln $DIR/c/t15 $DIR/b/g15
ino=$ino15
check_byid "two names, first thing after import a third in another directory"
log_must rm $DIR/b/g15
check_byid "two names, the new name removed again"

log_must rm $DIR/b/f16
ino=$ino16
check_byid "two directories, after import the newer name removed"

log_must rm $DIR/c/g17
ino=$ino17
check_byid "three directories, after import the newest name removed"
log_must rm $DIR/b/f17
check_byid "three directories, then the middle name removed"

log_pass "a file is found by id after one of its names is removed"
