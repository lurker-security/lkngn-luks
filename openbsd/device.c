// SPDX-License-Identifier: GPL-2.0-or-later
/* Regular file backend for the upstream LUKS1 metadata routines. */

#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <string.h>

#include "device.h"

struct device {
	char *path;
	int pin;
	int fd;
	int lock;
	int mode;
	int sync_error;
};

static int open_regular(const char *path, int mode)
{
	struct stat st;
	int fd, error;

	if (lstat(path, &st) < 0)
		return -errno;
	if (!S_ISREG(st.st_mode))
		return -ENOTSUP;
	fd = open(path, mode | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) < 0)
		error = errno;
	else if (!S_ISREG(st.st_mode))
		error = ENOTSUP;
	else
		return fd;
	close(fd);
	return -error;
}

int device_alloc(struct crypt_device *cd, struct device **out, const char *path)
{
	struct device *dev;
	int fd, error;

	if (!out || !path || !*path)
		return -EINVAL;
	fd = open_regular(path, O_RDONLY);
	if (fd < 0)
		return fd;
	dev = calloc(1, sizeof(*dev));
	if (!dev || !(dev->path = realpath(path, NULL))) {
		error = errno;
		close(fd);
		free(dev);
		return -error;
	}
	dev->pin = fd;
	dev->fd = -1;
	*out = dev;
	return 0;
}

void device_free(struct crypt_device *cd, struct device *dev)
{
	if (!dev)
		return;
	if (dev->fd >= 0)
		close(dev->fd);
	close(dev->pin);
	free(dev->path);
	free(dev);
}

const char *device_path(const struct device *dev)
{
	return dev ? dev->path : NULL;
}

bool container_matches(const struct device *dev, dev_t image_dev, ino_t image_ino)
{
	struct stat st;

	return dev && !fstat(dev->pin, &st) && st.st_dev == image_dev && st.st_ino == image_ino;
}

int container_lock(struct device *dev, int mode, int lock)
{
	struct stat pinned, current;
	int fd, error;

	if (!dev || dev->fd >= 0 || (mode != O_RDWR && mode != O_RDONLY) ||
	    (lock != LOCK_EX && lock != LOCK_SH))
		return -EINVAL;

	fd = open_regular(dev->path, mode | (mode == O_RDWR ? O_SYNC : 0));
	if (fd < 0)
		return fd;

	/* Refuse a replacement even if the file changed while prompting. */
	if (fstat(dev->pin, &pinned) < 0 || fstat(fd, &current) < 0)
		error = errno;
	else if (current.st_dev != pinned.st_dev || current.st_ino != pinned.st_ino)
		error = ESTALE;
	else if (flock(fd, lock | LOCK_NB) < 0)
		error = errno == EWOULDBLOCK ? EBUSY : errno;
	else {
		dev->fd = fd;
		dev->lock = lock;
		dev->mode = mode;
		dev->sync_error = 0;
		return 0;
	}
	close(fd);
	return -error;
}

int container_release(struct device *dev, int result)
{
	/* Do not explicitly unlock. A successful activation keeps a reference. */
	if (close(dev->fd) < 0 && result >= 0)
		result = -errno;
	dev->fd = -1;
	dev->lock = 0;
	return dev->sync_error ? -dev->sync_error : result;
}

bool device_is_locked(struct device *dev)
{
	return dev && dev->lock;
}

/* A live payload uses a shared lock to exclude metadata writers while
 * permitting header reads. Only the activation helper uses this descriptor
 * for writing, and it checks inode uniqueness before exposing a disk. */
int container_payload_fd(struct device *dev, int mode)
{
	if (!dev || dev->lock != LOCK_SH || dev->mode != mode)
		return -EACCES;
	return dev->sync_error ? -dev->sync_error : dev->fd;
}

int device_open(struct crypt_device *cd, struct device *dev, int flags)
{
	if (!device_is_locked(dev) || (flags != O_RDONLY &&
	    (flags != O_RDWR || dev->mode != O_RDWR || dev->lock != LOCK_EX))) {
		errno = EACCES;
		return -1;
	}
	if (dev->sync_error) {
		errno = dev->sync_error;
		return -1;
	}
	return dev->fd;
}

int device_open_locked(struct crypt_device *cd, struct device *dev, int flags)
{
	return device_open(cd, dev, flags);
}

int device_size(struct device *dev, uint64_t *size)
{
	struct stat st;

	if (!dev || !size)
		return -EINVAL;
	if (fstat(dev->fd >= 0 ? dev->fd : dev->pin, &st) < 0)
		return -errno;
	*size = st.st_size;
	return 0;
}

void device_sync(struct crypt_device *cd, struct device *dev)
{
	/* Preserve the first error and prevent any subsequent header commit. */
	if (!dev->sync_error && dev->mode == O_RDWR && fsync(dev->fd) < 0)
		dev->sync_error = errno;
}

size_t device_block_size(struct crypt_device *cd, struct device *dev)
{
	return SECTOR_SIZE;
}

size_t device_alignment(struct device *dev)
{
	return sizeof(void *);
}

void device_disable_direct_io(struct device *dev)
{
	/* OpenBSD regular files always use buffered I/O. */
}

int device_fallocate(struct device *dev, uint64_t size)
{
	/* Never grow a short container to fit untrusted header offsets. */
	return -ENOTSUP;
}

int device_is_rotational(struct device *dev)
{
	/* Unknown for files. Keep the full upstream keyslot erase sequence. */
	return 1;
}

size_t size_round_up(size_t size, size_t block)
{
	if (!block || size > SIZE_MAX - (block - 1))
		return 0;
	return (size + block - 1) / block * block;
}
