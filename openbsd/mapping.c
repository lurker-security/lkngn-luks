// SPDX-License-Identifier: GPL-2.0-or-later
/* Name and discover live mappings without persistent state files. */

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <miscfs/fuse/fusefs.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapping.h"

int mapping_paths(struct mapping_paths *paths, const char *name)
{
	static const char valid[] =
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+.-";

	if (!name || !name[0] || name[0] == '.' || strspn(name, valid) != strlen(name))
		return -EINVAL;
	if (strlen(name) >= MAPPING_NAME_LEN)
		return -ENAMETOOLONG;
	snprintf(paths->base, sizeof(paths->base), "%s/%s", MAPPING_ROOT, name);
	return 0;
}

/* VNDIOCGET cannot report its backing path after a FUSE worker dies.
 * Retain the unit in the kernel mount table even in that case. */
int mapping_set_unit(struct mapping_paths *paths, int unit)
{
	int n;

	_Static_assert(sizeof(paths->dir) <= MNAMELEN, "mount path must fit statfs");
	n = snprintf(paths->dir, sizeof(paths->dir), "%s/%d", paths->base, unit);
	if (n < 0 || (size_t)n >= sizeof(paths->dir))
		return -ENAMETOOLONG;
	snprintf(paths->disk, sizeof(paths->disk), "%s/disk", paths->dir);
	snprintf(paths->info, sizeof(paths->info), "%s/info", paths->dir);
	return 0;
}

/* Keep name lookups and vnd transitions separate from key derivation. */
int mapping_lock(void)
{
	struct stat st;
	int fd, error;

	if (geteuid())
		return -EACCES;
	if (mkdir(MAPPING_ROOT, 0700) < 0 && errno != EEXIST)
		return -errno;
	fd = open(MAPPING_ROOT, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) < 0)
		error = errno;
	else if (st.st_uid || (st.st_mode & 0777) != 0700)
		error = EACCES;
	else if (flock(fd, LOCK_EX) < 0)
		error = errno;
	else
		return fd;
	close(fd);
	return -error;
}

/* A dead OpenBSD FUSE mount retains its device minor, which can be
 * reassigned before unmount. Cleaning up that mount while a new daemon
 * owns the minor can disconnect the new daemon too. Under the namespace
 * lock, reject new activations with unmatched mounts or devices. For a
 * disconnected unmount require that no other FUSE daemon can be affected.
 * VFS_CONF uses the kernel's dynamic type number, not a fixed fuse ID. */
int mapping_check_fuse(bool recovering)
{
	int mib[4] = { CTL_VFS, VFS_GENERIC, VFS_MAXTYPENUM };
	struct vfsconf conf;
	int limit, devices;
	size_t len = sizeof(limit);

	if (sysctl(mib, 3, &limit, &len, NULL, 0) < 0)
		return -errno;
	mib[2] = VFS_CONF;
	for (mib[3] = 1; mib[3] <= limit; mib[3]++) {
		len = sizeof(conf);
		if (sysctl(mib, 4, &conf, &len, NULL, 0) < 0) {
			if (errno == EOPNOTSUPP)
				continue;
			return -errno;
		}
		if (strcmp(conf.vfc_name, MOUNT_FUSEFS))
			continue;
		mib[1] = conf.vfc_typenum;
		mib[2] = FUSEFS_OPENDEVS;
		len = sizeof(devices);
		if (sysctl(mib, 3, &devices, &len, NULL, 0) < 0)
			return -errno;
		return devices == (recovering ? 0 : (int)conf.vfc_refcount) ? 0 : -EBUSY;
	}
	return -ENOTSUP;
}

/* Called with the namespace lock held. Reject ambiguous mount points. */
int mapping_lookup(struct mapping_paths *paths)
{
	struct statfs *mounts;
	const char *err, *path;
	size_t len = strlen(paths->base);
	int i, unit = -ENODEV, count = getmntinfo(&mounts, MNT_NOWAIT);

	if (!count)
		return -EIO;
	for (i = 0; i < count; i++) {
		path = mounts[i].f_mntonname;
		if (strncmp(path, paths->base, len) || path[len] != '/')
			continue;
		if (unit >= 0 || strcmp(mounts[i].f_fstypename, MOUNT_FUSEFS))
			return -EBUSY;
		unit = strtonum(path + len + 1, 0, INT_MAX, &err);
		if (err || mapping_set_unit(paths, unit) || strcmp(path, paths->dir))
			return -ESTALE;
	}
	return unit;
}

/* An interrupted detach may have left a private mount after releasing a
 * vnd. Reserve its unit until cleanup to keep crash recovery unambiguous. */
int mapping_unit_count(int unit)
{
	struct statfs *mounts;
	const char *path, *last;
	char suffix[16];
	int i, matches = 0, count = getmntinfo(&mounts, MNT_NOWAIT);

	if (!count)
		return -EIO;
	snprintf(suffix, sizeof(suffix), "/%d", unit);
	for (i = 0; i < count; i++) {
		path = mounts[i].f_mntonname;
		if (strncmp(path, MAPPING_ROOT "/", sizeof(MAPPING_ROOT)))
			continue;
		last = strchr(path + sizeof(MAPPING_ROOT), '/');
		if (last && !strcmp(last, suffix))
			matches++;
	}
	return matches;
}

int mapping_mounted(const struct mapping_paths *paths)
{
	struct statfs *mounts;
	int i, count = getmntinfo(&mounts, MNT_NOWAIT);

	if (!count)
		return -EIO;
	for (i = 0; i < count; i++)
		if (!strcmp(mounts[i].f_mntonname, paths->dir))
			return !strcmp(mounts[i].f_fstypename, MOUNT_FUSEFS) ? 1 : -EBUSY;
	return 0;
}

static int read_info(const char *path, struct mapping_info *info)
{
	ssize_t n;
	int fd, r;

	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	do {
		n = read(fd, info, sizeof(*info));
	} while (n < 0 && errno == EINTR);
	r = n < 0 ? -errno : 0;
	close(fd);
	if (r)
		return r;
	if (n != sizeof(*info) || info->version != MAPPING_VERSION || info->worker < 2 ||
	    info->name[sizeof(info->name) - 1] || info->path[sizeof(info->path) - 1] ||
	    info->cipher[sizeof(info->cipher) - 1] || info->mode[sizeof(info->mode) - 1] ||
	    info->uuid[sizeof(info->uuid) - 1])
		return -EPROTO;
	return 0;
}

int mapping_read(const struct mapping_paths *paths, struct mapping_info *info)
{
	struct mapping_paths check;
	int r = mapping_mounted(paths);

	if (r <= 0)
		return r ? r : -ENODEV;
	r = read_info(paths->info, info);
	if (!r && (mapping_paths(&check, info->name) || strcmp(paths->base, check.base)))
		return -EPROTO;
	return r;
}

/* The namespace lock serializes this comparison with all activations and
 * closes. Use identities from the actual descriptors, even for hard links,
 * renamed images and deleted paths. Do not recurse into getmntinfo(). */
int mapping_check_image(struct mapping_info *info, int fd)
{
	struct statfs *mounts;
	struct stat st;
	struct mapping_info active;
	char path[MNAMELEN + 5];
	int i, count, r;

	if (fstat(fd, &st) < 0)
		return -errno;
	info->image_dev = st.st_dev;
	info->image_ino = st.st_ino;
	count = getmntinfo(&mounts, MNT_NOWAIT);
	if (!count)
		return -EIO;
	for (i = 0; i < count; i++) {
		if (strncmp(mounts[i].f_mntonname, MAPPING_ROOT "/", sizeof(MAPPING_ROOT)))
			continue;
		if (strcmp(mounts[i].f_fstypename, MOUNT_FUSEFS))
			return -EBUSY;
		snprintf(path, sizeof(path), "%s/info", mounts[i].f_mntonname);
		r = read_info(path, &active);
		if (r < 0)
			return r;
		if (active.image_dev == st.st_dev && active.image_ino == st.st_ino)
			return -EBUSY;
	}
	return 0;
}

int mapping_query(const char *name, struct mapping_info *info, int *unit, bool *busy)
{
	struct mapping_paths paths;
	int lock, r;

	r = mapping_paths(&paths, name);
	if (r < 0)
		return r;
	lock = mapping_lock();
	if (lock < 0)
		return lock;
	r = mapping_lookup(&paths);
	if (r >= 0) {
		*unit = r;
		r = mapping_read(&paths, info);
		if (!r) {
			r = vnd_check(paths.disk, *unit);
			if (r == -ENODEV)
				r = -ESTALE;
		}
		if (!r && busy) {
			r = vnd_busy(*unit, -1);
			if (r >= 0) {
				*busy = r != 0;
				r = 0;
			}
		}
	}
	close(lock);
	return r;
}
