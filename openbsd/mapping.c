// SPDX-License-Identifier: GPL-2.0-or-later
/* Name and discover live mappings without persistent state files. */

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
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
	_Static_assert(sizeof(paths->dir) <= MNAMELEN, "mount path must fit statfs");
	snprintf(paths->dir, sizeof(paths->dir), "%s/%s", MAPPING_ROOT, name);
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

int mapping_read(const struct mapping_paths *paths, struct mapping_info *info)
{
	struct mapping_paths check;
	ssize_t n;
	int fd, r;

	r = mapping_mounted(paths);
	if (r <= 0)
		return r ? r : -ENODEV;
	fd = open(paths->info, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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
	    info->uuid[sizeof(info->uuid) - 1] || mapping_paths(&check, info->name) ||
	    strcmp(paths->dir, check.dir))
		return -EPROTO;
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
	r = vnd_find(paths.disk);
	if (r >= 0) {
		*unit = r;
		r = mapping_read(&paths, info);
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
