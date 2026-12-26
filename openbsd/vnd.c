// SPDX-License-Identifier: GPL-2.0-or-later
/* Native vnode disk control. No kernel encryption or loop devices. */

#include <sys/types.h>
#include <sys/disklabel.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <dev/vndioctl.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "libcryptsetup_macros.h"
#include "vnd.h"

static int control_fd(int unit)
{
	char path[64];
	int fd;

	snprintf(path, sizeof(path), VND_RAW, unit);
	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
	return fd < 0 ? -errno : fd;
}

/* VNDIOCGET also returns ENXIO for a configured disk whose backing
 * filesystem died. An openable control node lets us skip that disk. */
int vnd_available(int first)
{
	struct vnd_user u;
	int fd, unit, r;

	for (unit = first; ; unit++) {
		fd = control_fd(unit);
		if (fd == -ENOENT || fd == -ENXIO)
			return -ENOSPC;
		if (fd < 0)
			return fd;

		memset(&u, 0, sizeof(u));
		u.vnu_unit = -1;
		if (ioctl(fd, VNDIOCGET, &u) < 0)
			r = errno == ENXIO ? 1 : -errno;
		else
			r = u.vnu_file[0] ? 1 : vnd_busy(unit, fd);
		close(fd);
		if (r <= 0)
			return r < 0 ? r : unit;
	}
}

static int check_backing(int fd, const char *disk, bool disconnected)
{
	struct vnd_user u = { .vnu_unit = -1 };
	struct stat st;

	if (ioctl(fd, VNDIOCGET, &u) < 0) {
		if (errno != ENXIO || !disconnected)
			return -errno;
		/* The controller has verified a unique, disconnected FUSE mount
		 * for this unit. Require the same failure from its disk vnode. */
		return stat(disk, &st) < 0 && errno == ENXIO ? 0 : -ESTALE;
	}
	if (!u.vnu_file[0])
		return -ENODEV;
	if (disconnected || strcmp(u.vnu_file, disk))
		return -ESTALE;
	if (stat(disk, &st) < 0)
		return -errno;
	return st.st_dev == u.vnu_dev && st.st_ino == u.vnu_ino ? 0 : -ESTALE;
}

int vnd_check(const char *disk, int unit)
{
	int fd, r;

	fd = control_fd(unit);
	if (fd < 0)
		return fd;
	r = check_backing(fd, disk, false);
	close(fd);
	return r;
}

/* VNDIOCCLR protects mounted partitions but can detach an open raw 'c'.
 * Check the entire unit, including descriptors in the calling process. */
static int open_handles(int unit, int control, dev_t raw, dev_t block)
{
	int mib[] = { CTL_KERN, KERN_FILE, KERN_FILE_BYPID, -1, sizeof(struct kinfo_file), 0 };
	struct kinfo_file *files, *f;
	size_t bytes, i;
	int r, retries = 3;
	pid_t self = getpid();

	for (;;) {
		mib[5] = 0;
		if (sysctl(mib, 6, NULL, &bytes, NULL, 0) < 0)
			return -errno;
		files = malloc(bytes);
		if (!files)
			return -ENOMEM;
		mib[5] = bytes / sizeof(*files);
		if (sysctl(mib, 6, files, &bytes, NULL, 0) == 0)
			break;
		r = -errno;
		free(files);
		if (r != -ENOMEM || !--retries)
			return r;
	}
	r = 0;
	for (i = 0; i < bytes / sizeof(*files); i++) {
		f = &files[i];
		if (f->f_type != DTYPE_VNODE || (f->p_pid == (uint32_t)self && f->fd_fd == control))
			continue;
		if ((int)DISKUNIT(f->va_rdev) != unit)
			continue;
		if ((S_ISCHR(f->va_mode) && major(f->va_rdev) == major(raw)) ||
		    (S_ISBLK(f->va_mode) && major(f->va_rdev) == major(block))) {
			r = 1;
			break;
		}
	}
	free(files);
	return r;
}

int vnd_busy(int unit, int control)
{
	struct stat raw, block;
	struct statfs *mounts;
	char path[64];
	int count, i, n;

	snprintf(path, sizeof(path), VND_RAW, unit);
	if (stat(path, &raw) < 0)
		return -errno;
	snprintf(path, sizeof(path), VND_BLOCK, unit);
	if (stat(path, &block) < 0)
		return -errno;
	if (!S_ISBLK(block.st_mode) || !S_ISCHR(raw.st_mode))
		return -ENODEV;
	n = snprintf(path, sizeof(path), "/dev/vnd%d", unit);
	count = getmntinfo(&mounts, MNT_NOWAIT);
	if (!count)
		return -EIO;
	for (i = 0; i < count; i++) {
		const char *src = mounts[i].f_mntfromname;

		if (!strncmp(src, path, n) && src[n] && !src[n + 1])
			return 1;
	}
	return open_handles(unit, control, raw.st_rdev, block.st_rdev);
}

/* A disklabel in the decrypted image can make any partition accessible.
 * Check all standard device nodes before exposing the volume. Do not
 * change system permissions or prevent closing an existing mapping. */
static int check_permissions(int unit)
{
	struct group *group = getgrnam("operator");
	struct stat st;
	char path[64];
	int part, raw;

	for (raw = 0; raw < 2; raw++) {
		for (part = 0; part < MAXPARTITIONS; part++) {
			snprintf(path, sizeof(path), "/dev/%svnd%d%c",
				 raw ? "r" : "", unit, DL_PARTNUM2NAME(part));
			if (lstat(path, &st) < 0) {
				if (errno == ENOENT && part != RAW_PART)
					continue;
				return -errno;
			}
			if ((raw ? !S_ISCHR(st.st_mode) : !S_ISBLK(st.st_mode)) ||
			    (int)DISKUNIT(st.st_rdev) != unit || (int)DISKPART(st.st_rdev) != part)
				return -ENODEV;
			if (st.st_uid || (st.st_mode & (S_IWGRP | S_IRWXO)) ||
			    ((st.st_mode & S_IRGRP) && (!group || st.st_gid != group->gr_gid)))
				return -EACCES;
		}
	}
	return 0;
}

int vnd_attach(const char *disk, off_t size, int unit)
{
	struct vnd_ioctl v = {
		.vnd_file = (char *)disk,
		.vnd_secsize = SECTOR_SIZE,
		.vnd_nsectors = 100,
		.vnd_ntracks = 1,
		.vnd_type = DTYPE_VND
	};
	int fd, r;

	fd = control_fd(unit);
	if (fd < 0)
		return fd;
	r = vnd_busy(unit, fd);
	if (r > 0)
		r = -EBUSY;
	if (!r)
		r = check_permissions(unit);
	if (!r && ioctl(fd, VNDIOCSET, &v) < 0)
		r = -errno;
	if (!r && v.vnd_size != size) {
		ioctl(fd, VNDIOCCLR, &v);
		r = -EIO;
	}
	close(fd);
	return r < 0 ? r : unit;
}

int vnd_detach(const char *disk, int unit, bool disconnected)
{
	struct vnd_ioctl v = { 0 };
	int fd, r;

	fd = control_fd(unit);
	if (fd < 0)
		return fd;
	r = vnd_busy(unit, fd);
	if (r > 0)
		r = -EBUSY;
	if (!r)
		r = check_backing(fd, disk, disconnected);
	if (!r && ioctl(fd, VNDIOCCLR, &v) < 0)
		r = -errno;
	close(fd);
	return r;
}
