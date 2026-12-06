#!/bin/sh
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
# Copyright (c) 2026 by Sean Doran
#
# Build a small permission tree on a volume and ask the volume, with
# bulkaccess_test (same directory), which files root and an unprivileged
# user may read, through Spotlight's two bulk access fsctls. Run it on an
# HFS+ image (forms: hfs), an APFS image (apfs) and a ZFS dataset (both)
# and compare the tables.
#
# Usage, as root:
#	sh bulkaccess_compare.sh MOUNTPOINT [UID GID [FORMS]]
# UID/GID default to nobody (-2/-2); FORMS is hfs, apfs or both (default).
#
# It creates MOUNTPOINT/bulkaccess-tree and refuses to run if that exists
# (remove it yourself between runs). It changes nothing else.
#
# Expected for the unprivileged user (root gets 0 everywhere a file
# exists; under the HFS rule root gets 0 even for the missing id):
#	open/file			0
#	open/dir			0	(a directory as the item)
#	open/private			EACCES	(0600 root file: item check)
#	closed/file			EACCES	(0700 root directory above)
#	acldeny/file			EACCES	(ACL denies search above)
#	deep/d1/.../d20/file		0	(20 levels)
#	deepclosed/d1/.../d20/file	EACCES	(d10 is 0700 root)
#	id:N (deleted file)		ENOENT
#	.  (the volume root)		0
#	hard link: 0 if the kernel checks it through linkopen/, EACCES
#	through linkclosed/. It checks the one parent it has recorded; on
#	ZFS that is the directory of the last VNOP_LOOKUP of the link, which
#	XNU's name cache can skip, so batches A and B may not differ.

set -u

MNT=${1:?usage: sh bulkaccess_compare.sh MOUNTPOINT [UID GID [FORMS]]}
TUID=${2:--2}
TGID=${3:--2}
FORMS=${4:-both}
HERE=$(cd "$(dirname "$0")" && pwd)
PROG=$HERE/bulkaccess_test
TOP=bulkaccess-tree
T=$MNT/$TOP

if [ "$(id -u)" != 0 ]; then
	echo "run as root" >&2
	exit 2
fi
if [ ! -x "$PROG" ]; then
	echo "build $PROG first: cc -Wall -o $PROG $HERE/bulkaccess_test.c" >&2
	exit 2
fi
if [ -e "$T" ]; then
	echo "$T exists; remove it first" >&2
	exit 2
fi
TNAME=$(id -un "$TUID" 2>/dev/null) || TNAME=""
if [ -z "$TNAME" ]; then
	echo "uid $TUID has no user name (needed for the ACL)" >&2
	exit 2
fi

# The tree. Everything 0755/0644 and owned by root unless said.
umask 022
mkdir "$T" "$T/open" "$T/open/dir" "$T/closed" "$T/acldeny" \
    "$T/linkopen" "$T/linkclosed" || exit 2
echo data > "$T/open/file"
echo data > "$T/open/private"
chmod 0600 "$T/open/private"
echo data > "$T/closed/file"
chmod 0700 "$T/closed"
echo data > "$T/acldeny/file"
chmod +a "user:$TNAME deny list,search" "$T/acldeny" || exit 2
echo data > "$T/linkopen/hl"
ln "$T/linkopen/hl" "$T/linkclosed/hl" || exit 2
chmod 0700 "$T/linkclosed"

deep=deep
deepc=deepclosed
mkdir "$T/$deep" "$T/$deepc"
i=1
while [ $i -le 20 ]; do
	deep=$deep/d$i
	deepc=$deepc/d$i
	mkdir "$T/$deep" "$T/$deepc"
	[ $i -eq 10 ] && chmod 0700 "$T/$deepc"
	i=$((i + 1))
done
echo data > "$T/$deep/file"
echo data > "$T/$deepc/file"

echo data > "$T/gone"
GONE=$(stat -f %i "$T/gone")
rm "$T/gone"

PATHS="$TOP/open/file $TOP/open/dir $TOP/open/private $TOP/closed/file
    $TOP/acldeny/file $TOP/$deep/file $TOP/$deepc/file id:$GONE ."
# The hard link is listed last, so which of its two names was looked up
# last differs between the two batches.
LINK_A="$TOP/linkclosed/hl $TOP/linkopen/hl"
LINK_B="$TOP/linkopen/hl $TOP/linkclosed/hl"

OUT=$(mktemp -d /tmp/bulkaccess.XXXXXX) || exit 2

run() {	# name, then bulkaccess_test arguments
	name=$1
	shift
	"$PROG" -f "$FORMS" "$@" > "$OUT/$name" 2>&1
	echo "exit $?" >> "$OUT/$name"
}

# shellcheck disable=SC2086
{
	run rootA "$MNT" $PATHS $LINK_A
	run userA -u "$TUID" -g "$TGID" "$MNT" $PATHS $LINK_A
	run rootB "$MNT" $LINK_B
	run userB -u "$TUID" -g "$TGID" "$MNT" $LINK_B
}

for f in rootA userA rootB userB; do
	echo "== $f"
	cat "$OUT/$f"
done

# One table: rows of the result lines of each run, side by side.
echo
echo "== summary (columns: hfs apfs, as root then as uid $TUID)"
for b in A B; do
	awk -v r="$OUT/root$b" -v u="$OUT/user$b" '
	function load(file, arr,   line, n, f) {
		n = 0
		while ((getline line < file) > 0) {
			split(line, f, " ")
			if (f[1] == "path") { on = 1; continue }
			if (!on || f[3] == "" || index(line, "bitmap:")) continue
			arr[++n] = sprintf("%-8s %-8s", f[3], f[4])
			p[n] = f[1]
		}
		on = 0
		return n
	}
	BEGIN {
		n = load(r, R); load(u, U)
		for (i = 1; i <= n; i++)
			printf "%-44s %s | %s\n", p[i], R[i], U[i]
	}'
done

echo
echo "raw output kept in $OUT"
