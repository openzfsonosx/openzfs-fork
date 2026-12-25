// SPDX-License-Identifier: CDDL-1.0
/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * https://opensource.org/license/CDDL-1.0.
 */
/*
 * Copyright (c) 2011, Lawrence Livermore National Security, LLC.
 *
 * Extended attributes (xattr) on Solaris are implemented as files
 * which exist in a hidden xattr directory.  These extended attributes
 * can be accessed using the attropen() system call which opens
 * the extended attribute.  It can then be manipulated just like
 * a standard file descriptor.  This has a couple advantages such
 * as practically no size limit on the file, and the extended
 * attributes permissions may differ from those of the parent file.
 * This interface is really quite clever, but it's also completely
 * different than what is supported on Linux.  It also comes with a
 * steep performance penalty when accessing small xattrs because they
 * are not stored with the parent file.
 *
 * Under Linux extended attributes are manipulated by the system
 * calls getxattr(2), setxattr(2), and listxattr(2).  They consider
 * extended attributes to be name/value pairs where the name is a
 * NULL terminated string.  The name must also include one of the
 * following namespace prefixes:
 *
 *   user     - No restrictions and is available to user applications.
 *   trusted  - Restricted to kernel and root (CAP_SYS_ADMIN) use.
 *   system   - Used for access control lists (system.nfs4_acl, etc).
 *   security - Used by SELinux to store a files security context.
 *
 * The value under Linux to limited to 65536 bytes of binary data.
 * In practice, individual xattrs tend to be much smaller than this
 * and are typically less than 100 bytes.  A good example of this
 * are the security.selinux xattrs which are less than 100 bytes and
 * exist for every file when xattr labeling is enabled.
 *
 * The Linux xattr implementation has been written to take advantage of
 * this typical usage.  When the dataset property 'xattr=sa' is set,
 * then xattrs will be preferentially stored as System Attributes (SA).
 * This allows tiny xattrs (~100 bytes) to be stored with the dnode and
 * up to 64k of xattrs to be stored in the spill block.  If additional
 * xattr space is required, which is unlikely under Linux, they will
 * be stored using the traditional directory approach.
 *
 * This optimization results in roughly a 3x performance improvement
 * when accessing xattrs because it avoids the need to perform a seek
 * for every xattr value.  When multiple xattrs are stored per-file
 * the performance improvements are even greater because all of the
 * xattrs stored in the spill block will be cached.
 *
 * However, by default SA based xattrs are disabled in the Linux port
 * to maximize compatibility with other implementations.  If you do
 * enable SA based xattrs then they will not be visible on platforms
 * which do not support this feature.
 *
 * NOTE: One additional consequence of the xattr directory implementation
 * is that when an extended attribute is manipulated an inode is created.
 * This inode will exist in the Linux inode cache but there will be no
 * associated entry in the dentry cache which references it.  This is
 * safe but it may result in some confusion.  Enabling SA based xattrs
 * largely avoids the issue except in the overflow case.
 */
/*
 * Large Block Coment about differences on XNU goes here, etc.
 */

#include <sys/types.h>
#include <sys/zfs_znode.h>
#include <sys/zfs_vfsops.h>
#include <sys/zfs_vnops.h>
#include <sys/zap.h>
#include <sys/vfs.h>
#include <sys/zpl.h>
#include <sys/xattr.h>

#define	XATTR_USER_PREFIX		"macos:"
#define	XATTR_USER_PREFIX_LEN	strlen("macos:")

enum xattr_permission {
	XAPERM_DENY,
	XAPERM_ALLOW,
	XAPERM_COMPAT,
};

static unsigned int zfs_xattr_compat = 0;

static enum xattr_permission
zpl_xattr_permission(struct vnode *dvp, zfs_uio_t *uio, const char *name,
    int name_len)
{
	if (xattr_protected(name))
		return (XAPERM_DENY);
	return (zfs_xattr_compat ? XAPERM_COMPAT : XAPERM_ALLOW);
}

/*
 * Determine is a given xattr name should be visible and if so copy it
 * in to the provided buffer (xf->buf).
 */
static int
zpl_xattr_filldir(struct vnode *dvp, zfs_uio_t *uio, const char *name,
    int name_len)
{
	enum xattr_permission perm;

	/* Check permissions using the per-namespace list xattr handler. */
	perm = zpl_xattr_permission(dvp, uio, name, name_len);
	if (perm == XAPERM_DENY)
		return (0);

	/* If it starts with "macos:", skip past it. */
	if (perm != XAPERM_COMPAT) {
		if (name_len >= XATTR_USER_PREFIX_LEN &&
		    strncmp(XATTR_USER_PREFIX, name,
		    XATTR_USER_PREFIX_LEN) == 0) {
			name += XATTR_USER_PREFIX_LEN;
			name_len -= XATTR_USER_PREFIX_LEN;
		}
	}

	/* When resid is 0 only calculate the required size. */
	if (uio == NULL || zfs_uio_resid(uio) == 0) {
		zfs_uio_setoffset(uio, zfs_uio_offset(uio) +
		    name_len + 1);
		return (0);
	}

	if (name_len + 1 > zfs_uio_resid(uio))
		return (ERANGE);

	zfs_uiomove((void *)name, name_len + 1, UIO_READ, uio);

	return (0);
}

/*
 * Read as many directory entry names as will fit in to the provided buffer,
 * or when no buffer is provided calculate the required buffer size.
 */
static int
zpl_xattr_readdir(struct vnode *dxip, struct vnode *dvp, zfs_uio_t *uio)
{
	zap_cursor_t zc;
	zap_attribute_t	*zap = zap_attribute_alloc();
	int error;

	zap_cursor_init(&zc, ITOZSB(dxip)->z_os, ITOZ(dxip)->z_id);

	while ((error = zap_cursor_retrieve(&zc, zap)) == 0) {

		if (zap->za_integer_length != 8 || zap->za_num_integers != 1) {
			error = ENXIO;
			break;
		}

		error = zpl_xattr_filldir(dvp, uio,
		    zap->za_name, strlen(zap->za_name));

		if (error)
			break;

		zap_cursor_advance(&zc);
	}

	zap_cursor_fini(&zc);
	zap_attribute_free(zap);

	if (error == ENOENT)
		error = 0;

	return (error);
}

static ssize_t
zpl_xattr_list_dir(struct vnode *dvp, zfs_uio_t *uio, cred_t *cr)
{
	struct vnode *dxip = NULL;
	znode_t *dxzp;
	int error;

	/* Lookup the xattr directory */
	error = zfs_lookup(ITOZ(dvp), NULL, &dxzp, LOOKUP_XATTR,
	    cr, NULL, NULL);
	if (error) {
		if (error == ENOENT)
			error = 0;
		return (error);
	}

	dxip = ZTOI(dxzp);
	error = zpl_xattr_readdir(dxip, dvp, uio);
	VN_RELE(dxip);

	return (error);
}

static ssize_t
zpl_xattr_list_sa(struct vnode *dvp, zfs_uio_t *uio)
{
	znode_t *zp = ITOZ(dvp);
	nvpair_t *nvp = NULL;
	int error = 0;

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	ASSERT(zp->z_xattr_cached);

	while ((nvp = nvlist_next_nvpair(zp->z_xattr_cached, nvp)) != NULL) {
		ASSERT3U(nvpair_type(nvp), ==, DATA_TYPE_BYTE_ARRAY);

		error = zpl_xattr_filldir(dvp, uio, nvpair_name(nvp),
		    strlen(nvpair_name(nvp)));
		if (error)
			return (error);
	}

	return (0);
}

int
zpl_xattr_list(struct vnode *dvp, zfs_uio_t *uio, ssize_t *size, cred_t *cr)
{
	znode_t *zp = ITOZ(dvp);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error = 0;

	if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		return (error);
	rw_enter(&zp->z_xattr_lock, RW_READER);

	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_list_sa(dvp, uio);
		if (error)
			goto out;
	}

	error = zpl_xattr_list_dir(dvp, uio, cr);
	if (error)
		goto out;

	if (size)
		*size = zfs_uio_offset(uio);

out:

	rw_exit(&zp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);

	return (error);
}

static int
zpl_xattr_get_dir(struct vnode *ip, const char *name, zfs_uio_t *uio,
    ssize_t *size, cred_t *cr)
{
	znode_t *dxzp = NULL;
	znode_t *xzp = NULL;
	int error;

	/* Lookup the xattr directory */
	error = zfs_lookup(ITOZ(ip), NULL, &dxzp, LOOKUP_XATTR,
	    cr, NULL, NULL);
	if (error)
		goto out;

	if (size)
		*size = 0; // NA

	/* Lookup a specific xattr name in the directory */
	error = zfs_lookup(dxzp, (char *)name, &xzp, 0, cr, NULL, NULL);
	if (error)
		goto out;

	if (size)
		*size = xzp->z_size;

	if (uio == NULL || zfs_uio_resid(uio) == 0)
		goto out;

	if (zfs_uio_resid(uio) < xzp->z_size) {
		error = ERANGE;
		goto out;
	}

	error = zfs_read(xzp, uio, 0, cr);

	if (size)
		*size = xzp->z_size - zfs_uio_resid(uio);

out:
	if (xzp)
		zrele(xzp);

	if (dxzp)
		zrele(dxzp);

	return (error);
}

static int
zpl_xattr_get_sa(struct vnode *ip, const char *name, zfs_uio_t *uio,
    ssize_t *size)
{
	znode_t *zp = ITOZ(ip);
	uchar_t *nv_value;
	uint_t nv_size;
	int error = 0;

	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	if (size)
		*size = 0; // NA

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	ASSERT(zp->z_xattr_cached);
	error = nvlist_lookup_byte_array(zp->z_xattr_cached, name,
	    &nv_value, &nv_size);
	if (error)
		return (error);

	if (size)
		*size = nv_size;

	if (uio == NULL || zfs_uio_resid(uio) == 0)
		return (0);

	if (zfs_uio_resid(uio) < nv_size)
		return (ERANGE);

	zfs_uiomove(nv_value, nv_size, UIO_READ, uio);

	if (size)
		*size = nv_size - zfs_uio_resid(uio);

	return (0);
}

static int
__zpl_xattr_get(struct vnode *ip, const char *name, zfs_uio_t *uio,
    ssize_t *retsize, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error;

	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_get_sa(ip, name, uio, retsize);
		if (error != ENOENT)
			goto out;
	}

	/* Known to have no xattr directory; skip the directory lookup. */
	if (zp->z_xattr_dir_absent) {
		error = ENOENT;
		goto out;
	}

	error = zpl_xattr_get_dir(ip, name, uio, retsize, cr);

out:
	if (error == ENOENT)
		error = ENOATTR;

	return (error);
}

#define	XATTR_NOENT	0x0
#define	XATTR_IN_SA	0x1
#define	XATTR_IN_DIR	0x2
/* check where the xattr resides */
static int
__zpl_xattr_where(struct vnode *ip, const char *name, int *where, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error;
	ssize_t retsize;

	ASSERT(where);
	ASSERT(RW_LOCK_HELD(&zp->z_xattr_lock));

	*where = XATTR_NOENT;
	if (zfsvfs->z_use_sa && zp->z_is_sa) {
		error = zpl_xattr_get_sa(ip, name, NULL, &retsize);
		if (error == 0)
			*where |= XATTR_IN_SA;
		else if (error != ENOENT)
			return (error);
	}

	error = zpl_xattr_get_dir(ip, name, NULL, &retsize, cr);
	if (error == 0)
		*where |= XATTR_IN_DIR;
	else if (error != ENOENT)
		return (error);

	if (*where == (XATTR_IN_SA|XATTR_IN_DIR))
		cmn_err(CE_WARN, "ZFS: inode %p has xattr \"%s\""
		    " in both SA and dir", ip, name);
	if (*where == XATTR_NOENT)
		error = ENOATTR;
	else
		error = 0;

	return (error);
}

int
zpl_xattr_get(struct vnode *ip, const char *name, zfs_uio_t *uio,
    ssize_t *retsize, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int error;

	if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		return (error);

	rw_enter(&zp->z_xattr_lock, RW_READER);
	/*
	 * Try to look up the name with the namespace prefix first for
	 * compatibility with xattrs from this platform.  If that fails,
	 * try again without the namespace prefix for compatibility with
	 * other platforms.
	 */
	char *xattr_name = kmem_asprintf("%s%s", XATTR_USER_PREFIX, name);
	error = __zpl_xattr_get(ip, xattr_name, uio, retsize, cr);
	kmem_strfree(xattr_name);

	if (error == ENOATTR)
		error = __zpl_xattr_get(ip, name, uio, retsize, cr);

	rw_exit(&zp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);

	return (error);
}

static int
zpl_xattr_set_dir(struct vnode *ip, const char *name, zfs_uio_t *uio,
    int flags, cred_t *cr)
{
	znode_t *dxzp = NULL;
	znode_t *xzp = NULL;
	int lookup_flags, error;
	const int xattr_mode = S_IFREG | 0644;

	/*
	 * Lookup the xattr directory.  When we're adding an entry pass
	 * CREATE_XATTR_DIR to ensure the xattr directory is created.
	 * When removing an entry this flag is not passed to avoid
	 * unnecessarily creating a new xattr directory.
	 */
	lookup_flags = LOOKUP_XATTR;
	if (uio != NULL)
		lookup_flags |= CREATE_XATTR_DIR;

	error = zfs_lookup(ITOZ(ip), NULL, &dxzp, lookup_flags,
	    cr, NULL, NULL);
	if (error)
		goto out;

	/* Lookup a specific xattr name in the directory */
	error = zfs_lookup(dxzp, (char *)name, &xzp, 0, cr, NULL, NULL);

	if (error && (error != ENOENT))
		goto out;

	error = 0;

	/* Remove a specific name xattr when value is set to NULL. */
	if (uio == NULL) {
		if (xzp)
			error = zfs_remove(dxzp, (char *)name, cr, 0);

		goto out;
	}

	/* Lookup failed create a new xattr. */
	if (xzp == NULL) {
		struct vnode_attr  vattr;
		/* Set va_size and 0 - skip zfs_freesp below? */
		VATTR_INIT(&vattr);
		VATTR_SET(&vattr, va_type, VREG);
		VATTR_SET(&vattr, va_mode, xattr_mode);
		VATTR_SET(&vattr, va_uid, crgetfsuid(cr));
		VATTR_SET(&vattr, va_gid, crgetfsgid(cr));

		error = zfs_create(dxzp, (char *)name, &vattr, 0, 0644, &xzp,
		    cr, 0, NULL);
		if (error)
			goto out;
	}

	ASSERT(xzp != NULL);

	error = zfs_freesp(xzp, 0, 0, xattr_mode, TRUE);
	if (error)
		goto out;

	error = zfs_write(xzp, uio, 0, cr);

out:
	if (error == 0) {
		/*
		 * ip->z_ctime = current_time(ip);
		 * zfs_mark_inode_dirty(ip);
		 */
	}

	if (xzp)
		zrele(xzp);

	if (dxzp)
		zrele(dxzp);

	if (error == ENOENT)
		error = ENOATTR;

	return (error);
}

static int
zpl_xattr_set_sa(struct vnode *ip, const char *name, zfs_uio_t *uio,
    int flags, cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	nvlist_t *nvl;
	size_t sa_size;
	int error = 0;
	void *buf = NULL;
	int len = 0;
	size_t used;
	int allocated = 0;

	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);

	if (error)
		return (error);

	/*
	 * We have to be careful not to "consume" the uio,
	 * in the error cases, as it is to be used next in
	 * xattr=dir.
	 * This only supports "one iovec" for the data
	 */
	if (uio != NULL) {
		buf = zfs_uio_iovbase(uio, 0);
		len = zfs_uio_iovlen(uio, 0);
	}

	ASSERT(zp->z_xattr_cached);
	nvl = zp->z_xattr_cached;

	if (uio == NULL) {
		error = nvlist_remove(nvl, name, DATA_TYPE_BYTE_ARRAY);
		if (error == ENOENT)
			error = zpl_xattr_set_dir(ip, name, NULL, flags, cr);
	} else {
		/* Limited to 32k to keep nvpair memory allocations small */
		if (zfs_uio_resid(uio) > DXATTR_MAX_ENTRY_SIZE)
			return (EFBIG);

		/* Prevent the DXATTR SA from consuming the entire SA region */
		error = nvlist_size(nvl, &sa_size, NV_ENCODE_XDR);
		if (error)
			return (error);

		if (sa_size > DXATTR_MAX_SA_SIZE)
			return (EFBIG);

		/*
		 * Allocate memory to copyin, which is a shame as nvlist
		 * will also allocate memory to hold it. Could consider a
		 * nvlist_add_byte_array_uio() so the memcpy(KM_SLEEP);
		 * zfs_uiomove(buf, ) uses uiomove()
		 * instead.
		 */
		if (zfs_uio_segflg(uio) != UIO_SYSSPACE) {
			allocated = 1;
			buf = kmem_alloc(len, KM_SLEEP);
			/* Don't consume uio yet; uiocopy, not uiomove */
			zfs_uiocopy(buf, len, UIO_WRITE, uio, &used);
		}

		error = nvlist_add_byte_array(nvl, name,
		    (uchar_t *)buf, len);

		/* Free this after zfs_sa_set_xattr() */

	}

	/*
	 * Update the SA for additions, modifications, and removals. On
	 * error drop the inconsistent cached version of the nvlist, it
	 * will be reconstructed from the ARC when next accessed.
	 */
	if (error == 0) {
		error = zfs_sa_set_xattr(zp, name, buf, len);
	}

	if (allocated == 1)
		kmem_free(buf, len);

	if (error) {
		nvlist_free(nvl);
		zp->z_xattr_cached = NULL;
	} else if (uio != NULL) {
		/* Finally consume uio */
		zfs_uio_advance(uio, len);
	}

	return (error);
}

static int
_zpl_xattr_set(struct vnode *ip, const char *name, zfs_uio_t *uio, int flags,
    cred_t *cr)
{
	znode_t *zp = ITOZ(ip);
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int where;
	int error;

	if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
		goto out1;
	rw_enter(&zp->z_xattr_lock, RW_WRITER);

	/*
	 * Before setting the xattr check to see if it already exists.
	 * This is done to ensure the following optional flags are honored.
	 *
	 *   XATTR_CREATE: fail if xattr already exists
	 *   XATTR_REPLACE: fail if xattr does not exist
	 *
	 * We also want to know if it resides in sa or dir, so we can make
	 * sure we don't end up with duplicate in both places.
	 */

	error = __zpl_xattr_where(ip, name, &where, cr);
	if (error != 0) {
		if (error != ENOATTR)
			goto out;
		if (flags & XATTR_REPLACE)
			goto out;

		/* The xattr to be removed already doesn't exist */
		error = 0;
	} else {
		error = EEXIST;
		if (flags & XATTR_CREATE)
			goto out;
	}

	/*
	 * Preferentially store the xattr as a SA for better performance
	 * We must not do this for "com.apple.ResourceFork" as it can
	 * be opened as a vnode.
	 */
	if (zfsvfs->z_use_sa && zp->z_is_sa &&
	    (zfsvfs->z_xattr_sa ||
	    (uio == NULL && where & XATTR_IN_SA))) {
		error = zpl_xattr_set_sa(ip, name, uio, flags, cr);
		if (error == 0) {
			/*
			 * Successfully put into SA, we need to clear the one
			 * in dir.
			 */
			if (where & XATTR_IN_DIR)
				zpl_xattr_set_dir(ip, name, NULL, 0, cr);
			goto out;
		}
	}

	error = zpl_xattr_set_dir(ip, name, uio, flags, cr);

	/*
	 * Successfully put into dir, we need to clear the one in SA.
	 */
	if (error == 0 && (where & XATTR_IN_SA))
		zpl_xattr_set_sa(ip, name, NULL, 0, cr);
out:
	rw_exit(&zp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);
out1:

	return (error);
}

/*
 * Return an allocated (caller free()s) string potentially prefixed
 * based on the xattr_compat tunable.
 */
const char *
zpl_xattr_prefixname(const char *name)
{
	if (zfs_xattr_compat) {
		return (spa_strdup(name));
	} else {
		return (kmem_asprintf("%s%s", XATTR_USER_PREFIX, name));
	}
}

int
zpl_xattr_set(struct vnode *ip, const char *name, zfs_uio_t *uio, int flags,
    cred_t *cr)
{
	int error;

	/*
	 * Remove alternate compat version of the xattr so we only set the
	 * version specified by the zfs_xattr_compat tunable.
	 *
	 * The following flags must be handled correctly:
	 *
	 *   XATTR_CREATE: fail if xattr already exists
	 *   XATTR_REPLACE: fail if xattr does not exist
	 */

	char *prefixed_name = kmem_asprintf("%s%s", XATTR_USER_PREFIX, name);
	const char *clear_name, *set_name;
	if (zfs_xattr_compat) {
		clear_name = prefixed_name;
		set_name = name;
	} else {
		clear_name = name;
		set_name = prefixed_name;
	}

	/*
	 * Clear the old value with the alternative name format, if it exists.
	 */
	error = _zpl_xattr_set(ip, clear_name, NULL, flags, cr);

	/*
	 * XATTR_CREATE was specified and we failed to clear the xattr
	 * because it already exists.  Stop here.
	 */
	if (error == EEXIST)
		goto out;

	/*
	 * If XATTR_REPLACE was specified and we succeeded to clear
	 * an xattr, we don't need to replace anything when setting
	 * the new value.  If we failed with -ENODATA that's fine,
	 * there was nothing to be cleared and we can ignore the error.
	 */
	if (error == 0)
		flags &= ~XATTR_REPLACE;

	/*
	 * Special case for macOS com.apple.ResourceFork
	 */
	if (memcmp(XATTR_RESOURCEFORK_NAME, name,
	    sizeof (XATTR_RESOURCEFORK_NAME)) == 0) {
		znode_t *zp = ITOZ(ip);
		zfsvfs_t *zfsvfs = ZTOZSB(zp);

		/*
		 * Unlike the other calls here, these two helpers are the
		 * inner (locked) versions - so take z_xattr_lock, and
		 * teardown protection, the same way _zpl_xattr_set() does.
		 */
		if ((error = zfs_enter_verify_zp(zfsvfs, zp, FTAG)) != 0)
			goto out;
		rw_enter(&zp->z_xattr_lock, RW_WRITER);
		/* Clear any SA */
		(void) zpl_xattr_set_sa(ip, set_name, NULL, flags, cr);
		/* Always create DIR */
		error = zpl_xattr_set_dir(ip, set_name, uio, flags, cr);
		rw_exit(&zp->z_xattr_lock);
		zfs_exit(zfsvfs, FTAG);
		goto out;
	}

	/*
	 * Set the new value with the configured name format.
	 */
	error = _zpl_xattr_set(ip, set_name, uio, flags, cr);
out:
	kmem_strfree(prefixed_name);
	return (error);
}

/*
 * The size of the buffer zpl_xattr_clone() copies values through.  It
 * is larger than DXATTR_MAX_ENTRY_SIZE: a value that does not fit is
 * therefore one that only the xattr directory can hold.
 */
#define	ZPL_XATTR_CLONE_BUFSIZE	(128 * 1024)

/*
 * Look up the file that holds the value of xattr `name' in the xattr
 * directory of vp: under this platform's name first, then, if `plain'
 * is set, under the name as given, the order zpl_xattr_get() uses.
 */
static int
zpl_xattr_dirfile(struct vnode *vp, const char *name, boolean_t plain,
    znode_t **xzpp, cred_t *cr)
{
	znode_t *dxzp = NULL;
	char *pname;
	int error;

	*xzpp = NULL;
	error = zfs_lookup(ITOZ(vp), NULL, &dxzp, LOOKUP_XATTR, cr,
	    NULL, NULL);
	if (error != 0)
		return (error);

	pname = kmem_asprintf("%s%s", XATTR_USER_PREFIX, name);
	error = zfs_lookup(dxzp, plain || !zfs_xattr_compat ? pname :
	    (char *)name, xzpp, 0, cr, NULL, NULL);
	if (error == ENOENT && plain)
		error = zfs_lookup(dxzp, (char *)name, xzpp, 0, cr,
		    NULL, NULL);
	kmem_strfree(pname);
	zrele(dxzp);
	return (error);
}

/*
 * Copy a value too large for buf.  Only the xattr directory can hold
 * it, so it is read from the file there in pieces.  The first piece
 * is set with zpl_xattr_set(), which makes the value a file in the
 * xattr directory of dvp and settles its name; the rest is written to
 * that file.
 *
 * The source's z_xattr_lock is held as reader, inside zfs_enter(),
 * for the whole copy, as zpl_xattr_get() holds it for the whole read
 * of a value of any size.  Without it a setxattr on the source between
 * two pieces gives the clone a mix of two values, or a value cut
 * short, which no getxattr can return.
 */
static int
zpl_xattr_clone_large(struct vnode *svp, struct vnode *dvp,
    const char *name, void *buf, cred_t *cr)
{
	znode_t *szp = ITOZ(svp);
	zfsvfs_t *zfsvfs = ZTOZSB(szp);
	znode_t *sxzp = NULL, *dxzp = NULL;
	struct iovec iov;
	zfs_uio_t uio;
	uint64_t off = 0;
	ssize_t got;
	int error;

	if ((error = zfs_enter_verify_zp(zfsvfs, szp, FTAG)) != 0)
		return (error);
	rw_enter(&szp->z_xattr_lock, RW_READER);

	error = zpl_xattr_dirfile(svp, name, B_TRUE, &sxzp, cr);
	if (error != 0)
		goto out;

	for (;;) {
		iov.iov_base = buf;
		iov.iov_len = ZPL_XATTR_CLONE_BUFSIZE;
		zfs_uio_iovec_init(&uio, &iov, 1, off, UIO_SYSSPACE,
		    ZPL_XATTR_CLONE_BUFSIZE, 0);
		error = zfs_read(sxzp, &uio, 0, cr);
		if (error != 0)
			break;
		got = ZPL_XATTR_CLONE_BUFSIZE - zfs_uio_resid(&uio);
		if (got == 0 && off != 0)
			break;

		iov.iov_base = buf;
		iov.iov_len = got;
		zfs_uio_iovec_init(&uio, &iov, 1, off, UIO_SYSSPACE, got, 0);
		if (off == 0) {
			error = zpl_xattr_set(dvp, name, &uio, 0, cr);
			if (error < 0)
				error = -error;
			if (error == 0)
				error = zpl_xattr_dirfile(dvp, name, B_FALSE,
				    &dxzp, cr);
		} else {
			error = zfs_write(dxzp, &uio, 0, cr);
		}
		if (error != 0 || got < ZPL_XATTR_CLONE_BUFSIZE)
			break;
		off += got;
	}

out:
	if (dxzp != NULL)
		zrele(dxzp);
	if (sxzp != NULL)
		zrele(sxzp);
	rw_exit(&szp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);
	return (error);
}

/*
 * Give dvp, the file clonefile(2) has just made, the extended
 * attributes of svp: clonefile(2) copies them along with the data, as
 * APFS does, and ditto, cp -c and Finder copy through it.  Only the
 * names a listing shows are copied; the com.apple.system. names this
 * port keeps for itself (the link hint) are not.  Values are copied as
 * stored, so com.apple.FinderInfo is not passed through
 * finderinfo_update().  An xattr removed while we copy is skipped.
 */
int
zpl_xattr_clone(struct vnode *svp, struct vnode *dvp, cred_t *cr)
{
	struct iovec iov;
	zfs_uio_t uio;
	ssize_t lsize = 0, got;
	char *names = NULL, *name, *end;
	void *buf = NULL;
	int error, tries = 0;

again:
	iov.iov_base = NULL;
	iov.iov_len = 0;
	zfs_uio_iovec_init(&uio, &iov, 1, 0, UIO_SYSSPACE, 0, 0);
	error = zpl_xattr_list(svp, &uio, &lsize, cr);
	if (error != 0 || lsize == 0)
		return (error);

	names = kmem_alloc(lsize, KM_SLEEP);
	iov.iov_base = names;
	iov.iov_len = lsize;
	zfs_uio_iovec_init(&uio, &iov, 1, 0, UIO_SYSSPACE, lsize, 0);
	error = zpl_xattr_list(svp, &uio, NULL, cr);
	if (error == ERANGE && ++tries < 3) {
		/* An xattr was added meanwhile */
		kmem_free(names, lsize);
		goto again;
	}
	if (error != 0)
		goto out;

	buf = vmem_alloc(ZPL_XATTR_CLONE_BUFSIZE, KM_SLEEP);
	end = names + (lsize - zfs_uio_resid(&uio));

	for (name = names; name < end; name += strlen(name) + 1) {
		tries = 0;
retry:
		/*
		 * Read into the whole buffer, not one sized by an earlier
		 * call: zpl_xattr_get() reads a value at once, under the
		 * xattr lock, and fails with ERANGE only when the value is
		 * larger than the buffer.  What was read is counted from
		 * the buffer, because the size zpl_xattr_get() reports is
		 * right only when the buffer is exactly the value's size.
		 */
		iov.iov_base = buf;
		iov.iov_len = ZPL_XATTR_CLONE_BUFSIZE;
		zfs_uio_iovec_init(&uio, &iov, 1, 0, UIO_SYSSPACE,
		    ZPL_XATTR_CLONE_BUFSIZE, 0);
		error = zpl_xattr_get(svp, name, &uio, NULL, cr);
		if (error == 0) {
			got = ZPL_XATTR_CLONE_BUFSIZE - zfs_uio_resid(&uio);
			iov.iov_base = buf;
			iov.iov_len = got;
			zfs_uio_iovec_init(&uio, &iov, 1, 0, UIO_SYSSPACE,
			    got, 0);
			error = zpl_xattr_set(dvp, name, &uio, 0, cr);
			if (error < 0)
				error = -error;
		} else if (error == ERANGE) {
			error = zpl_xattr_clone_large(svp, dvp, name, buf, cr);
			/* Rewritten small meanwhile, now in the SA */
			if (error == ENOENT && ++tries < 3)
				goto retry;
		}
		if (error == ENOATTR || error == ENOENT)
			error = 0;
		if (error != 0)
			break;
	}

out:
	if (buf != NULL)
		vmem_free(buf, ZPL_XATTR_CLONE_BUFSIZE);
	kmem_free(names, lsize);
	return (error);
}

/*
 * The directories of a hard-linked file: a per-file hint.
 *
 * ZFS stores one parent directory per file.  For a regular file that
 * has, or had, more than one name, this port also keeps a list of the
 * directories that hold a name of the file, in the SA xattr
 * ZFS_LINKDIRS_XATTR.  The value is an array of linkdir_t: the object
 * number of a directory, and the number of names the file has in that
 * directory, both little-endian.  The bit ZFS_LINKDIR_ATLEAST in the
 * count says that the entry was made by a lookup and not by a link, so
 * the count is a lower bound.  A file with one name has no hint.
 *
 * The hint is advisory.  Other OpenZFS ports and older builds of this
 * port do not maintain the hint: files linked, unlinked and renamed
 * there come back with a hint that is out of date.  FreeBSD shows the
 * xattr in the user namespace and Linux as
 * user.com.apple.system.zfs.linkdirs; the owner of the file can read
 * and replace the value on both.  A value set on Linux is stored under
 * the Linux form of the name, which this port does not read as a hint.
 * Changes of the hint reach the disk in four ways:
 * - link, unlink and rename change the hint in the transaction that
 *   changes the directory entry (zfs_linkdirs_tx_prepare());
 * - a lookup by name that adds its directory (zfs_linkdirs_seen()),
 * - the removal of directories found to hold no name of the file, and
 * - the removal of the hint from a file that is back to one name
 *   each use a transaction of their own, which does not wait when the
 *   caller cannot.
 * A change of the last three kinds can therefore be missing after a
 * crash or on a busy pool, and the stored parent is corrected in yet
 * another transaction.  Every user
 * of the hint therefore treats each directory number as a candidate
 * only, and checks the directory before use: see
 * zfs_dir_name_of() and zfs_fix_parent_to().  A value whose size is not
 * a whole number of entries, or which has more than
 * ZFS_LINKDIRS_HARDMAX entries, is ignored.
 *
 * The name begins with "com.apple.system.", which xnu refuses to
 * userland and which zpl_xattr_filldir() leaves out of listings.
 *
 * The hint is kept only where xattrs are stored in the SA (xattr=sa).
 * Changing the hint does not change the file's ctime and is not
 * logged in the ZIL.
 *
 * Files linked without the hint.  Link, unlink and rename of this port
 * keep the hint, and a file needs nothing else unless one of these
 * holds:
 * - names of the file were made, removed or renamed by another OpenZFS
 *   port or by a build of this port without the hint;
 * - names were changed while the hint was not kept (xattr=dir or off,
 *   or zfs_linkdirs_max 0);
 * - the file has names in more directories than zfs_linkdirs_max;
 * - a change of the hint was not stored because the value did not
 *   fit (see Costs below).
 * Such a file is found by id while the stored parent or a record of
 * the in-memory table leads to a name.  When neither does, a lookup by
 * id fails with ENOENT until one lookup by name of the file; with the
 * default of zfs_linkdirs_lazy that lookup by name records its
 * directory in the hint.
 *
 * To prepare a whole file system of such files once, so that later
 * mounts find the files by id:
 *
 *	sysctl kstat.zfs.darwin.tunable.zfs.linkdirs_lazy=2
 *	find -x <mountpoint> -links +1 > /dev/null
 *	sysctl kstat.zfs.darwin.tunable.zfs.linkdirs_lazy=1
 *
 * With 2 every lookup by name of a multiply-linked file records its
 * directory, which writes to each such file once (about 68 bytes a
 * file).  Without the first line the find fills the in-memory table
 * only, which is empty again at the next mount.  The preparation is
 * needed again for files that another port or an older build links or
 * unlinks afterwards.
 *
 * Limits.  The hint counts directories, not names.  A file may have
 * any number of names; the hint has one entry of 16 bytes for each
 * different directory that holds at least one of the names, up to
 * zfs_linkdirs_max directories (512, 8 KiB).  The tunable cannot
 * exceed ZFS_LINKDIRS_HARDMAX (2,048 directories, 32 KiB), and a
 * stored value with more entries is not believed.
 *
 * A file with names in more directories than the limit:
 * - A directory that gets a name of the file while the hint is full is
 *   not recorded.  An entry becomes free when the last name in the
 *   entry's directory is removed, and a later lookup by name of the
 *   file in an unrecorded directory then records that directory.
 * - The file is found by id as long as the stored parent, a record of
 *   the in-memory table, or a recorded directory leads to a name.  The
 *   file is not found by id when the names that remain are all in
 *   unrecorded directories, the stored parent names none of those
 *   directories, and the table has no record; a lookup by name of any
 *   remaining name ends that state.
 *
 * Costs that grow with the number of recorded directories:
 * - Every change rewrites the whole value, and with the value all SA
 *   xattrs of the file.  The value shares the SA xattr space of the
 *   file (64 KiB) with the file's own xattrs.  A change that does not
 *   fit is not stored, and the hint on disk is then out of date.
 * - An unlink that takes the name out of the directory of the stored
 *   parent, when neither the table nor an exact count gives another
 *   name, searches recorded directories for an entry of the file until
 *   one is found.  A directory that does hold a name ends the search;
 *   a directory that holds none costs a search of all of its entries
 *   and is then taken out of the hint.  zfs_linkdirs_search_max (2,048)
 *   is a number of entries of one directory, counting every entry of
 *   the directory whatever the entry names; the limit is not a number
 *   of directories, of hard-linked files or of names of one file.
 *   The unlink passes over larger directories.  The most
 *   one unlink can examine is zfs_linkdirs_max directories of
 *   zfs_linkdirs_search_max entries each.
 * - A lookup by id of a file whose stored parent is wrong searches the
 *   recorded directories in the same way, without the limit on the
 *   size of a directory.  A directory found to hold no name is taken
 *   out of the hint, so the search is not repeated.
 *
 * The value has no version field.  A value whose size is not a whole
 * number of entries, or is more than ZFS_LINKDIRS_HARDMAX entries, is
 * not believed.  A different format must use a different name.
 *
 * A link, an unlink and a rename change the hint in their own
 * transaction (see zfs_linkdirs_tx_prepare(), zfs_link(), zfs_remove()
 * and zfs_rename()), so the change of the names and the change of the
 * hint reach the disk together, and an operation replayed from the
 * intent log changes the hint in the same way.  What lookups add, what
 * a search finds untrue, and the removal of the hint when one name is
 * left are transactions of their own and are not logged; the
 * correction of the stored parent is one too.
 */
#define	ZFS_LINKDIRS_XATTR	"com.apple.system.zfs.linkdirs"
/* Directories in one hint: ceiling of zfs_linkdirs_max */
#define	ZFS_LINKDIRS_HARDMAX	2048

/*
 * Different directories a file's hint records at most; 0 switches the
 * hint off.  Not a limit on the number of names of a file.
 */
uint_t zfs_linkdirs_max = 512;
/*
 * When a lookup by name adds the directory of a name that the hint
 * does not know: 0 never; 1 only for a file that a lookup by id did
 * not find since the file was loaded (z_linkdirs_wanted); 2 at every
 * such lookup.  With 2, reading files that were linked without the
 * hint writes to each of them once.  z_linkdirs_wanted stays set until
 * the znode is reclaimed: a file that was not found once has a hint
 * that is incomplete, and each directory seen later is added once.
 */
uint_t zfs_linkdirs_lazy = 1;
/*
 * All entries of one directory, of any kind (the directory's entry
 * count); not a number of directories, of hard-linked files or of
 * names of one file.  An unlink searches a directory of the hint for
 * a name of the file only if the directory has at most this many
 * entries, because the search reads every entry.  A larger directory
 * is left for the first lookup of the file by id to search.
 */
uint_t zfs_linkdirs_search_max = 2048;

static boolean_t
zfs_linkdirs_usable(znode_t *zp)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);

	return (zp->z_is_sa && zp->z_sa_hdl != NULL && zfsvfs->z_use_sa &&
	    zfsvfs->z_xattr_sa && !(zp->z_pflags & ZFS_XATTR));
}

/*
 * Read the hint; z_xattr_lock is held.  Returns the number of entries,
 * or -1 when the file's xattrs cannot be read.  *ldp gets an array
 * with room for the entries and 'extra' more, or NULL when both are 0.
 */
static int
zfs_linkdirs_load(znode_t *zp, linkdir_t **ldp, int extra)
{
	uchar_t *val = NULL;
	uint_t size = 0;
	linkdir_t *ld;
	int error = 0, n = 0, i;

	*ldp = NULL;
	mutex_enter(&zp->z_lock);
	if (zp->z_xattr_cached == NULL)
		error = zfs_sa_get_xattr(zp);
	mutex_exit(&zp->z_lock);
	if (error != 0)
		return (-1);

	if (nvlist_lookup_byte_array(zp->z_xattr_cached, ZFS_LINKDIRS_XATTR,
	    &val, &size) == 0 && size != 0 &&
	    size % sizeof (linkdir_t) == 0 &&
	    size / sizeof (linkdir_t) <= ZFS_LINKDIRS_HARDMAX)
		n = size / sizeof (linkdir_t);

	if (n + extra == 0)
		return (0);
	ld = kmem_alloc((n + extra) * sizeof (linkdir_t), KM_SLEEP);
	for (i = 0; i < n; i++) {
		memcpy(&ld[i], val + i * sizeof (linkdir_t),
		    sizeof (linkdir_t));
		ld[i].ld_dir = LE_64(ld[i].ld_dir);
		ld[i].ld_count = LE_64(ld[i].ld_count);
	}
	*ldp = ld;
	return (n);
}

/*
 * A copy of the file's hint.  Returns the number of entries; give the
 * array back with zfs_linkdirs_free().  The caller must not hold
 * z_lock.
 */
int
zfs_linkdirs_get(znode_t *zp, linkdir_t **ldp)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	int n;

	*ldp = NULL;
	if (zfs_enter_verify_zp(zfsvfs, zp, FTAG) != 0)
		return (0);
	if (!zfs_linkdirs_usable(zp)) {
		zfs_exit(zfsvfs, FTAG);
		return (0);
	}
	rw_enter(&zp->z_xattr_lock, RW_READER);
	n = zfs_linkdirs_load(zp, ldp, 0);
	rw_exit(&zp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);
	return (MAX(n, 0));
}

void
zfs_linkdirs_free(linkdir_t *ld, int n)
{
	if (ld != NULL)
		kmem_free(ld, n * sizeof (linkdir_t));
}

/*
 * Store the file's xattrs as z_xattr_cached has them; z_xattr_lock is
 * held as writer.  As zfs_sa_set_xattr(), without the change of ctime
 * and without a ZIL record, and without waiting if 'wait' is not set.
 */
static int
zfs_linkdirs_store(znode_t *zp, boolean_t wait)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	dmu_tx_t *tx;
	char *obj;
	size_t size;
	int error;

	error = nvlist_size(zp->z_xattr_cached, &size, NV_ENCODE_XDR);
	if (error == 0 && size > SA_ATTR_MAX_LEN)
		error = SET_ERROR(EFBIG);
	if (error != 0)
		return (error);

	obj = vmem_alloc(size, KM_SLEEP);
	error = nvlist_pack(zp->z_xattr_cached, &obj, &size, NV_ENCODE_XDR,
	    KM_SLEEP);
	if (error == 0) {
		tx = dmu_tx_create(zfsvfs->z_os);
		dmu_tx_hold_sa_create(tx, size);
		dmu_tx_hold_sa(tx, zp->z_sa_hdl, B_TRUE);
		error = dmu_tx_assign(tx,
		    wait ? DMU_TX_WAIT : DMU_TX_NOWAIT);
		if (error != 0) {
			dmu_tx_abort(tx);
		} else {
			error = sa_update(zp->z_sa_hdl,
			    SA_ZPL_DXATTR(zfsvfs), obj, size, tx);
			dmu_tx_commit(tx);
		}
	}
	vmem_free(obj, size);
	return (error);
}

/*
 * Apply 'nops' changes to the file's hint in z_xattr_cached;
 * z_xattr_lock is held as writer.  *changedp says whether the hint is
 * now different from the stored one.  After an error, and when a
 * changed hint is then not stored, the caller drops z_xattr_cached
 * (zfs_linkdirs_uncache()).
 */
static int
zfs_linkdirs_apply(znode_t *zp, const linkdir_op_t *ops, int nops,
    boolean_t *changedp)
{
	linkdir_t *ld = NULL;
	boolean_t changed = B_FALSE;
	int n, n0, max, i, j, error = 0;
	uint64_t dir;

	*changedp = B_FALSE;
	max = MIN(zfs_linkdirs_max, ZFS_LINKDIRS_HARDMAX);
	n0 = n = zfs_linkdirs_load(zp, &ld, nops);
	if (n < 0)
		return (SET_ERROR(EIO));

	for (i = 0; i < nops; i++) {
		dir = ops[i].lo_dir;
		if (ops[i].lo_op == LD_CLEAR) {
			/*
			 * The caller saw one name left, without this
			 * lock.  zfs_link() holds this lock from before
			 * the new name is counted until the hint with
			 * the directories of the new name is stored: a
			 * link made since the caller looked has put
			 * directories into the hint that must stay.
			 */
			if (zp->z_links != 1)
				continue;
			changed = changed || (n != 0);
			n = 0;
			continue;
		}
		if (dir == 0)
			continue;
		for (j = 0; j < n; j++) {
			if (ld[j].ld_dir == dir)
				break;
		}
		switch (ops[i].lo_op) {
		case LD_ADD:
			if (j < n) {
				ld[j].ld_count++;
				changed = B_TRUE;
			} else if (n < max) {
				ld[n].ld_dir = dir;
				ld[n].ld_count = 1;
				n++;
				changed = B_TRUE;
			}
			break;
		case LD_SEEN:
		case LD_SEEN1:
			if (j == n && n < max) {
				ld[n].ld_dir = dir;
				ld[n].ld_count = 1 |
				    (ops[i].lo_op == LD_SEEN ?
				    ZFS_LINKDIR_ATLEAST : 0);
				n++;
				changed = B_TRUE;
			}
			break;
		case LD_SUB:
			if (j == n)
				break;
			if (ld[j].ld_count & ZFS_LINKDIR_ATLEAST) {
				/*
				 * A lower bound of one name, less one
				 * name, says nothing: the entry stays
				 * until a search finds it untrue.
				 */
				if ((ld[j].ld_count &
				    ~ZFS_LINKDIR_ATLEAST) > 1) {
					ld[j].ld_count--;
					changed = B_TRUE;
				}
			} else if (ld[j].ld_count > 1) {
				ld[j].ld_count--;
				changed = B_TRUE;
			} else {
				ld[j] = ld[--n];
				changed = B_TRUE;
			}
			break;
		case LD_DROP:
			if (j < n) {
				ld[j] = ld[--n];
				changed = B_TRUE;
			}
			break;
		default:
			break;
		}
	}

	if (changed) {
		if (n == 0) {
			(void) nvlist_remove_all(zp->z_xattr_cached,
			    ZFS_LINKDIRS_XATTR);
		} else {
			for (i = 0; i < n; i++) {
				ld[i].ld_dir = LE_64(ld[i].ld_dir);
				ld[i].ld_count = LE_64(ld[i].ld_count);
			}
			/* A stored list may allow two pairs of one name */
			(void) nvlist_remove_all(zp->z_xattr_cached,
			    ZFS_LINKDIRS_XATTR);
			error = nvlist_add_byte_array(zp->z_xattr_cached,
			    ZFS_LINKDIRS_XATTR, (uchar_t *)ld,
			    n * sizeof (linkdir_t));
		}
	}
	if (ld != NULL)
		kmem_free(ld, (n0 + nops) * sizeof (linkdir_t));
	*changedp = changed;
	return (error);
}

/* z_xattr_cached is not what is stored: read it again when next wanted */
static void
zfs_linkdirs_uncache(znode_t *zp)
{
	if (zp->z_xattr_cached != NULL) {
		nvlist_free(zp->z_xattr_cached);
		zp->z_xattr_cached = NULL;
	}
}

/*
 * Apply 'nops' changes to the file's hint and store the hint, in a
 * transaction of its own, if any of the changes altered the hint.
 * Nothing is done on a read-only file system, in a snapshot, or for a
 * file without SA xattrs.
 */
int
zfs_linkdirs_change(znode_t *zp, const linkdir_op_t *ops, int nops,
    boolean_t wait)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	boolean_t changed;
	int error;

	if (zfs_enter_verify_zp(zfsvfs, zp, FTAG) != 0)
		return (SET_ERROR(EIO));
	if (!zfs_linkdirs_usable(zp) || zfs_is_readonly(zfsvfs) ||
	    zfsvfs->z_issnap || zp->z_unlinked) {
		zfs_exit(zfsvfs, FTAG);
		return (SET_ERROR(ENOTSUP));
	}

	rw_enter(&zp->z_xattr_lock, RW_WRITER);
	error = zfs_linkdirs_apply(zp, ops, nops, &changed);
	if (error == 0 && changed)
		error = zfs_linkdirs_store(zp, wait);
	if (error != 0)
		zfs_linkdirs_uncache(zp);
	rw_exit(&zp->z_xattr_lock);
	zfs_exit(zfsvfs, FTAG);
	return (error);
}

/*
 * The same change made in a transaction of the caller, for zfs_link(),
 * zfs_remove() and zfs_rename():
 *
 *	zfs_linkdirs_tx_prepare(zp, ops, nops, &lt);
 *	tx = dmu_tx_create(...);
 *	dmu_tx_hold_sa(tx, zp->z_sa_hdl, ... || lt.lt_obj != NULL);
 *	zfs_linkdirs_tx_hold(&lt, tx);
 *	if (dmu_tx_assign(tx, ...) != 0) {
 *		zfs_linkdirs_tx_done(zp, &lt, NULL);
 *		...
 *	}
 *	...
 *	zfs_linkdirs_tx_done(zp, &lt, done ? tx : NULL);
 *	dmu_tx_commit(tx);
 *
 * The caller is inside zfs_enter() with zp verified.  prepare takes
 * z_xattr_lock as writer when there is something to store, and done
 * releases the lock; done with a NULL tx abandons the change.  When
 * nothing is to be stored (no SA xattrs, read-only, hint off or full,
 * the value would not fit) lt_obj is NULL and hold and done do nothing.
 */
void
zfs_linkdirs_tx_prepare(znode_t *zp, const linkdir_op_t *ops, int nops,
    linkdirs_tx_t *lt)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	boolean_t changed;
	size_t size;
	char *obj;

	lt->lt_obj = NULL;
	lt->lt_size = 0;
	if (!zfs_linkdirs_usable(zp) || zfs_is_readonly(zfsvfs) ||
	    zfsvfs->z_issnap || zp->z_unlinked)
		return;

	rw_enter(&zp->z_xattr_lock, RW_WRITER);
	if (zfs_linkdirs_apply(zp, ops, nops, &changed) != 0) {
		zfs_linkdirs_uncache(zp);
		rw_exit(&zp->z_xattr_lock);
		return;
	}
	if (!changed) {
		rw_exit(&zp->z_xattr_lock);
		return;
	}
	if (nvlist_size(zp->z_xattr_cached, &size, NV_ENCODE_XDR) != 0 ||
	    size > SA_ATTR_MAX_LEN) {
		zfs_linkdirs_uncache(zp);
		rw_exit(&zp->z_xattr_lock);
		return;
	}
	obj = vmem_alloc(size, KM_SLEEP);
	lt->lt_size = size;
	if (nvlist_pack(zp->z_xattr_cached, &obj, &size, NV_ENCODE_XDR,
	    KM_SLEEP) != 0) {
		vmem_free(obj, lt->lt_size);
		lt->lt_size = 0;
		zfs_linkdirs_uncache(zp);
		rw_exit(&zp->z_xattr_lock);
		return;
	}
	lt->lt_obj = obj;
}

void
zfs_linkdirs_tx_hold(linkdirs_tx_t *lt, dmu_tx_t *tx)
{
	if (lt->lt_obj != NULL)
		dmu_tx_hold_sa_create(tx, lt->lt_size);
}

void
zfs_linkdirs_tx_done(znode_t *zp, linkdirs_tx_t *lt, dmu_tx_t *tx)
{
	if (lt->lt_obj == NULL)
		return;
	if (tx == NULL || sa_update(zp->z_sa_hdl,
	    SA_ZPL_DXATTR(ZTOZSB(zp)), lt->lt_obj, lt->lt_size, tx) != 0)
		zfs_linkdirs_uncache(zp);
	rw_exit(&zp->z_xattr_lock);
	vmem_free(lt->lt_obj, lt->lt_size);
	lt->lt_obj = NULL;
	lt->lt_size = 0;
}

/*
 * A lookup found a name of a multiply-linked file in 'dir'.  If the
 * hint does not have 'dir', and the exact counts in the hint do not
 * account for every name of the file, add 'dir' with a lower bound of
 * one name.  The directory that the stored parent names is added like
 * any other, because the next link or rename stores another parent.
 * The transaction does not wait; a later lookup tries again.
 * zfs_linkdirs_lazy says for which files this is done.
 */
void
zfs_linkdirs_seen(znode_t *zp, uint64_t dir)
{
	zfsvfs_t *zfsvfs = ZTOZSB(zp);
	linkdir_t *ld;
	linkdir_op_t op;
	uint64_t sum = 0;
	boolean_t known = B_FALSE;
	int n, i;

	if (zfs_linkdirs_lazy == 0 || dir == 0 || zfs_is_readonly(zfsvfs) ||
	    zfsvfs->z_issnap)
		return;
	if (zfs_linkdirs_lazy == 1 && !zp->z_linkdirs_wanted)
		return;
	if (zfs_enter_verify_zp(zfsvfs, zp, FTAG) != 0)
		return;
	if (zp->z_unlinked || !zfs_linkdirs_usable(zp)) {
		zfs_exit(zfsvfs, FTAG);
		return;
	}

	n = zfs_linkdirs_get(zp, &ld);
	for (i = 0; i < n; i++) {
		if (ld[i].ld_dir == dir)
			known = B_TRUE;
		if (!(ld[i].ld_count & ZFS_LINKDIR_ATLEAST))
			sum += ld[i].ld_count;
	}
	zfs_linkdirs_free(ld, n);

	if (!known && sum < zp->z_links) {
		op.lo_op = LD_SEEN;
		op.lo_dir = dir;
		(void) zfs_linkdirs_change(zp, &op, 1, B_FALSE);
	}
	zfs_exit(zfsvfs, FTAG);
}

ZFS_MODULE_PARAM(zfs, zfs_, linkdirs_max, UINT, ZMOD_RW,
	"Most different directories recorded in a file's hard link hint");
ZFS_MODULE_PARAM(zfs, zfs_, linkdirs_search_max, UINT, ZMOD_RW,
	"Most entries of a directory that an unlink searches for a name");
ZFS_MODULE_PARAM(zfs, zfs_, linkdirs_lazy, UINT, ZMOD_RW,
	"A lookup adds its directory to a hard-linked file's hint: "
	"0 never, 1 after a lookup by id failed, 2 always");

ZFS_MODULE_PARAM(zfs, zfs_, xattr_compat, UINT, ZMOD_RW,
	"Use legacy ZFS xattr naming for writing new user namespace xattrs");
