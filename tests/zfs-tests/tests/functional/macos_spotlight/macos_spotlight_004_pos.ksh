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
# With com.apple.disable.spotlight=full the root directory shows an empty
# .metadata_never_index: a regular file, size 0, mode 0444, owned by
# root:wheel (0:0), flag schg, listed, readable, and impossible to write,
# remove, rename, link, clone or change, even for root.  No AppleDouble
# file appears for it.  A real file of that name is shadowed while full
# and is back intact after off.  After off the synthetic file is gone.
#
# STRATEGY:
# 1. Tunable 0, property off, no real file; set full.
# 2. Check the attributes, the listing and an empty read.
# 3. Write, append, touch, rm, mv away, mv onto, ln from, ln/ln -s/mkdir
#    onto, cp -c from and onto, chmod, chown, chgrp, chflags and xattr -w
#    all fail; it is unchanged afterwards and no ._ file exists.
# 4. Set off: the name is gone.
# 5. Make a real file with content while off; set full: the synthetic file
#    shows, listed once, and rm is refused; set off: the real file is back
#    with its content.
#

verify_runnable "global"

spl_require_macos

FS=$TESTPOOL/$TESTFS
MNT=$TESTDIR
NI=$MNT/$SPL_NI
SRC=$MNT/spl.src

function cleanup
{
	rm -f $MNT/spl.clone $MNT/spl.hard $MNT/spl.moved
	spl_clean_root $FS inherit
	spl_restore_tunable
}

log_onexit cleanup

log_assert "$SPL_PROP=full: the synthetic $SPL_NI and what it refuses"

spl_tunable_zero
spl_clean_root $FS off
log_must eval "echo source > $SRC"

# 1, 2
spl_set $FS full
spl_verify_synthetic_attrs $NI
log_must spl_listed $MNT $SPL_NI
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"

# 3. Refusals.  Error texts: EPERM where xnu or the file refuses a change
# of an immutable file, EEXIST where the name is taken.
log_mustnot_expect "$SPL_EPERM" ksh -c "echo x > $NI"
log_mustnot_expect "$SPL_EPERM" ksh -c "echo x >> $NI"
log_mustnot_expect "$SPL_EPERM" touch $NI
log_mustnot_expect "$SPL_EPERM" rm -f $NI
log_mustnot_expect "$SPL_EPERM" mv $NI $MNT/spl.moved
log_mustnot_expect "$SPL_EPERM" mv $SRC $NI
log_mustnot_expect "$SPL_EPERM" ln $NI $MNT/spl.hard
log_mustnot_expect "$SPL_EEXIST" ln $SRC $NI
log_mustnot_expect "$SPL_EEXIST" ln -s spl.src $NI
log_mustnot_expect "$SPL_EEXIST" mkdir $NI
log_mustnot cp -c $NI $MNT/spl.clone
log_mustnot cp -c $SRC $NI
log_mustnot_expect "$SPL_EPERM" chmod 644 $NI
log_mustnot_expect "$SPL_EPERM" chown 1 $NI
log_mustnot_expect "$SPL_EPERM" chgrp 1 $NI
log_mustnot_expect "$SPL_EPERM" chflags noschg $NI
log_mustnot_expect "$SPL_EPERM" chflags hidden $NI
log_mustnot xattr -w com.openzfs.spl.test value $NI

log_mustnot test -e $MNT/spl.moved
log_mustnot test -e $MNT/spl.hard
log_must test -f $SRC
spl_expect "$SRC content" "$(cat $SRC)" "source"
log_must test ! -e $MNT/._$SPL_NI
log_mustnot spl_listed $MNT ._$SPL_NI
spl_expect "xattrs of $NI" "$(xattr $NI | wc -l | tr -d ' ')" "0"
spl_verify_synthetic_attrs $NI

# 4. Gone after off
spl_set $FS off
log_mustnot test -e $NI
log_mustnot spl_listed $MNT $SPL_NI

# 5. Shadowing a real file
log_must eval "echo real-content > $NI"
log_must chmod 640 $NI
spl_set $FS full
spl_verify_synthetic_attrs $NI
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"
log_mustnot_expect "$SPL_EPERM" rm -f $NI
log_mustnot_expect "$SPL_EPERM" ksh -c "echo x > $NI"
spl_set $FS off
log_must spl_not_synthetic $NI
spl_expect "real $SPL_NI content" "$(cat $NI)" "real-content"
spl_expect "real $SPL_NI mode" "$(stat -f %Lp $NI)" "640"
spl_expect "entries named $SPL_NI" "$(spl_count_listed $MNT $SPL_NI)" "1"
log_must rm $NI
log_must rm $SRC

log_pass "$SPL_PROP=full: the synthetic $SPL_NI and what it refuses"
