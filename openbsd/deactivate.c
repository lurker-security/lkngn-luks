// SPDX-License-Identifier: GPL-2.0-or-later
/* Orderly removal of one named vnd and its private FUSE mount. */

#include <sys/types.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "mapping.h"

static int watch_worker(pid_t worker)
{
	struct kevent event;
	int queue, r;

	queue = kqueue1(O_CLOEXEC);
	if (queue < 0)
		return -errno;
	EV_SET(&event, worker, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
	if (kevent(queue, &event, 1, NULL, 0, NULL) < 0) {
		r = -errno;
		close(queue);
		return r;
	}
	return queue;
}

static int wait_worker(int queue)
{
	struct kevent event;
	const struct timespec timeout = { .tv_sec = 5 };
	int n;

	do {
		n = kevent(queue, NULL, 0, &event, 1, &timeout);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		return -errno;
	if (!n)
		return -ETIMEDOUT;
	return event.fflags & NOTE_EXIT ? 0 : -EIO;
}

/* Neither GET nor stat can return the backing identity after FUSE dies.
 * Only accept the kernel-recorded unit of one unambiguous private mount.
 * Always tell the caller that final data synchronization was impossible. */
static int disconnected(struct crypt_device *cd, const struct mapping_paths *paths, int unit)
{
	int r = mapping_unit_count(unit);

	if (r != 1)
		return r < 0 ? r : -ESTALE;
	r = mapping_check_fuse(true);
	if (r == -EBUSY)
		crypt_logf(cd, CRYPT_LOG_ERROR,
			   "Worker disconnected. Finish other FUSE sessions before retrying close.");
	if (r < 0)
		return r;
	r = vnd_detach(paths->disk, unit, true);
	if (r < 0 && r != -ENODEV)
		return r;
	if (unmount(paths->dir, 0) < 0 || rmdir(paths->dir) < 0 || rmdir(paths->base) < 0)
		return -errno;
	crypt_logf(cd, CRYPT_LOG_ERROR,
		   "Disconnected vnd%d detached. Final synchronization could not be verified.", unit);
	return -EIO;
}

static int detach(struct crypt_device *cd, struct mapping_paths *paths)
{
	struct mapping_info info;
	int unit, queue, r;

	unit = mapping_lookup(paths);
	if (unit < 0)
		return unit;
	r = mapping_read(paths, &info);
	if (r == -ENXIO)
		return disconnected(cd, paths, unit);
	if (r < 0 || info.sync_error)
		return r < 0 ? r : -info.sync_error;
	queue = watch_worker(info.worker);
	if (queue < 0)
		return queue;

	/* ENODEV means a previous close released the vnd but was interrupted
	 * before unmounting. A retry can finish that operation. */
	r = vnd_detach(paths->disk, unit, false);
	if (r < 0 && r != -ENODEV)
		goto out;
	if (!r) {
		/* Check for errors from the kernel's final vnd writes. */
		r = mapping_read(paths, &info);
		if (r < 0)
			goto out;
		if (info.sync_error) {
			r = -info.sync_error;
			goto out;
		}
	}
	if (unmount(paths->dir, 0) < 0) {
		r = -errno;
		goto out;
	}
	/* unmount(2) returns before the worker drops the image lock. */
	r = wait_worker(queue);
	if ((rmdir(paths->dir) < 0 || rmdir(paths->base) < 0) && !r)
		r = -errno;
	if (!r && info.io_error) {
		crypt_logf(cd, CRYPT_LOG_ERROR, "vnd%d detached after an earlier I/O error.", unit);
		r = -info.io_error;
	}
out:
	close(queue);
	return r;
}

int crypt_deactivate_by_name(struct crypt_device *cd, const char *name, uint32_t flags)
{
	struct mapping_paths paths;
	int lock, r;

	if (flags)
		return -ENOTSUP;
	r = mapping_paths(&paths, name);
	if (r < 0)
		return r;
	lock = mapping_lock();
	if (lock < 0)
		return lock;
	r = detach(cd, &paths);
	close(lock);
	return r;
}

int crypt_deactivate(struct crypt_device *cd, const char *name)
{
	return crypt_deactivate_by_name(cd, name, 0);
}
