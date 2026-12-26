// SPDX-License-Identifier: GPL-2.0-or-later
/* Native file and GEOM provider access. No intermediate loop device. */

#include <errno.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include "internal.h"
#include "utils_device_locking.h"

struct device {
	char *path;
	int ro_fd, rw_fd;
	struct stat identity;
	struct crypt_lock_handle *lock;
};

static bool same_object(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	       (a->st_mode & S_IFMT) == (b->st_mode & S_IFMT) &&
	       (!S_ISCHR(a->st_mode) || a->st_rdev == b->st_rdev);
}

/* Verify every new open against the object from which the header was read. */
static int open_checked(struct device *dev, int flags)
{
	struct stat st;
	unsigned sector;
	int fd, error;

	fd = open(dev->path, flags | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return -1;

	if (fstat(fd, &st))
		goto fail;
	if (dev->identity.st_mode && !same_object(&st, &dev->identity)) {
		errno = ESTALE;
		goto fail;
	}
	if (!S_ISREG(st.st_mode) && (!S_ISCHR(st.st_mode) ||
	    ioctl(fd, DIOCGSECTORSIZE, &sector) || sector != SECTOR_SIZE)) {
		errno = ENOTBLK;
		goto fail;
	}

	dev->identity = st;
	return fd;
fail:
	error = errno;
	close(fd);
	errno = error;
	return -1;
}

static int lock_exclusive(int fd)
{
	if (!flock(fd, LOCK_EX | LOCK_NB))
		return 0;
	if (errno == EWOULDBLOCK)
		errno = EBUSY;
	return -1;
}

int device_open(struct crypt_device *cd, struct device *dev, int flags)
{
	bool writing = (flags & O_ACCMODE) != O_RDONLY;
	int fd, error;

	if (!dev) {
		errno = EINVAL;
		return -1;
	}

	if (!writing && dev->ro_fd != -1)
		return dev->ro_fd;
	if (writing && dev->rw_fd != -1)
		return dev->rw_fd;

	/* Synchronous metadata writes report allocation and writeback failures
	 * before a keyslot is enabled. The payload has its own flush protocol. */
	fd = open_checked(dev, writing ? O_RDWR | O_SYNC : O_RDONLY);
	if (fd == -1)
		return -1;

	if (writing && !device_is_locked(dev) && lock_exclusive(fd)) {
		error = errno;
		close(fd);
		errno = error;
		return -1;
	}

	if (writing)
		dev->rw_fd = fd;
	else
		dev->ro_fd = fd;
	return fd;
}

int device_alloc_no_check(struct device **dev, const char *path)
{
	struct device *d;

	*dev = NULL;
	if (!path)
		return 0;

	d = calloc(1, sizeof(*d));
	if (!d)
		return -ENOMEM;
	d->path = strdup(path);
	if (!d->path) {
		free(d);
		return -ENOMEM;
	}
	d->ro_fd = d->rw_fd = -1;
	*dev = d;
	return 0;
}

int device_alloc(struct crypt_device *cd, struct device **dev, const char *path)
{
	int r = device_alloc_no_check(dev, path);

	if (r || !*dev)
		return r;

	if (device_open(cd, *dev, O_RDONLY) < 0) {
		log_err(cd, _("Cannot open device %s: %s."), path, strerror(errno));
		device_free(cd, *dev);
		*dev = NULL;
		return -ENOTBLK;
	}
	return 0;
}

void device_close(struct crypt_device *cd, struct device *dev)
{
	if (!dev)
		return;
	if (dev->ro_fd != -1)
		close(dev->ro_fd);
	if (dev->rw_fd != -1)
		close(dev->rw_fd);
	dev->ro_fd = dev->rw_fd = -1;
}

void device_free(struct crypt_device *cd, struct device *dev)
{
	if (!dev)
		return;
	assert(!device_is_locked(dev));
	device_close(cd, dev);
	free(dev->path);
	free(dev);
}

const char *device_path(const struct device *dev)
{
	return dev ? dev->path : NULL;
}

const char *device_block_path(const struct device *dev)
{
	return device_path(dev);
}

int device_is_identical(struct device *a, struct device *b)
{
	return a && b && a->identity.st_mode && same_object(&a->identity, &b->identity);
}

bool device_is_locked(struct device *dev)
{
	return dev && device_locked(dev->lock);
}

void device_set_lock_handle(struct device *dev, struct crypt_lock_handle *lock)
{
	dev->lock = lock;
}

struct crypt_lock_handle *device_get_lock_handle(struct device *dev)
{
	return dev ? dev->lock : NULL;
}

int device_open_locked(struct crypt_device *cd, struct device *dev, int flags)
{
	int fd;

	if (device_is_locked(dev) && (flags & O_ACCMODE) != O_RDONLY &&
	    device_locked_readonly(dev->lock))
		return -EAGAIN;

	fd = device_open(cd, dev, flags);
	if (fd >= 0 && device_is_locked(dev) && device_locked_verify(cd, fd, dev->lock))
		return -EINVAL;
	return fd;
}

int device_read_lock(struct crypt_device *cd, struct device *dev)
{
	return dev && crypt_metadata_locking_enabled() ? device_read_lock_internal(cd, dev) : 0;
}

int device_write_lock(struct crypt_device *cd, struct device *dev)
{
	if (device_is_locked(dev) && device_locked_readonly(dev->lock))
		return -EAGAIN;
	return dev && crypt_metadata_locking_enabled() ? device_write_lock_internal(cd, dev) : 0;
}

void device_read_unlock(struct crypt_device *cd, struct device *dev)
{
	if (device_is_locked(dev))
		device_unlock_internal(cd, dev);
}

void device_write_unlock(struct crypt_device *cd, struct device *dev)
{
	device_read_unlock(cd, dev);
}
