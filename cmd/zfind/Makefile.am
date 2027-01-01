# SPDX-License-Identifier: CDDL-1.0
# Proof of concept for "zfs find": built only by "make zfind", not installed.
zfind_CPPFLAGS = $(AM_CPPFLAGS) $(LIBZPOOL_CPPFLAGS)

EXTRA_PROGRAMS = zfind
CPPCHECKTARGETS += zfind

zfind_SOURCES = \
	%D%/zfind.c

zfind_LDADD = \
	libzpool.la \
	libzfs_core.la \
	libnvpair.la \
	libbtree.la \
	librange_tree.la

zfind_LDADD += $(LIBCRYPTO_LIBS)
