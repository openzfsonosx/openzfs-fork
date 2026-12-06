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
# Create the pool and $TESTPOOL/$TESTFS.  The pool's root dataset gets
# com.apple.disable.spotlight=full, so that between tests (when a test has
# set the tunable to 0) Spotlight and fseventsd leave the test datasets
# alone; each test sets the values it needs on its own datasets.
#

verify_runnable "global"

spl_require_macos

DISK=${DISKS%% *}
default_setup_noexit $DISK
log_must zfs set $SPL_PROP=full $TESTPOOL

log_pass
