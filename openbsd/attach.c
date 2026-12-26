// SPDX-License-Identifier: GPL-2.0-or-later
/* Short-lived, non-setuid controller for a single native vnd activation. */

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapping.h"

static int start_worker(const struct mapping_paths *paths, struct mapping_info *info,
			int lock, int unit, pid_t *worker)
{
	int ready[2], r;
	ssize_t n;

	if (pipe(ready) < 0)
		return -errno;
	*worker = fork();
	if (*worker < 0) {
		r = -errno;
		close(ready[0]);
		close(ready[1]);
		return r;
	}
	if (!*worker) {
		close(lock);
		close(ready[0]);
		r = bridge_serve(paths->dir, info, ready[1]);
		/* On success bridge_serve already signalled readiness and closed
		 * the pipe. On startup failure report the specific error. */
		if (r < 0)
			write(ready[1], &r, sizeof(r));
		_exit(r < 0);
	}
	close(ready[1]);
	close(MAPPING_IMAGE_FD);
	do {
		n = read(ready[0], &r, sizeof(r));
	} while (n < 0 && errno == EINTR);
	close(ready[0]);
	if (n != sizeof(r))
		return -EIO;
	if (r < 0)
		return r;
	r = mapping_read(paths, info);
	if (r < 0)
		return r;
	r = mapping_check_fuse(false);
	if (r < 0)
		return r;
	return vnd_attach(paths->disk, info->size, unit);
}

static void rollback(const struct mapping_paths *paths, pid_t worker, int unit)
{
	/* Never force a detach if the new disk has already been opened. */
	if (unit >= 0 && vnd_detach(paths->disk, unit, false) < 0)
		return;
	if (mapping_mounted(paths) == 1 && unmount(paths->dir, 0) < 0)
		return;
	if (worker > 0)
		while (waitpid(worker, NULL, 0) < 0 && errno == EINTR)
			;
	rmdir(paths->dir);
	rmdir(paths->base);
}

/* A crash between mkdir and mount, or unmount and rmdir, can leave the
 * private directories behind. Called only after excluding live mounts
 * under the namespace lock. Never follow links or remove file contents. */
static int prepare_directory(const char *base, int lock)
{
	struct stat root, st;
	struct dirent *de;
	DIR *dir;
	char stale[16] = "";
	const char *err;
	int fd, unit, r = -EEXIST;

	if (!mkdir(base, 0700))
		return 0;
	if (errno != EEXIST || fstat(lock, &root) < 0)
		return -errno;
	fd = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	dir = fdopendir(fd);
	if (!dir) {
		r = -errno;
		close(fd);
		return r;
	}
	if (fstat(fd, &st) < 0 || st.st_dev != root.st_dev || st.st_uid ||
	    (st.st_mode & 07777) != 0700)
		goto out;
	for (;;) {
		errno = 0;
		de = readdir(dir);
		if (!de) {
			if (errno)
				goto out;
			break;
		}
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		unit = strtonum(de->d_name, 0, INT_MAX, &err);
		if (stale[0] || err)
			goto out;
		snprintf(stale, sizeof(stale), "%d", unit);
		if (strcmp(stale, de->d_name) ||
		    fstatat(fd, stale, &st, AT_SYMLINK_NOFOLLOW) < 0 ||
		    st.st_dev != root.st_dev || st.st_uid || !S_ISDIR(st.st_mode) ||
		    (st.st_mode & 07777) != 0700)
			goto out;
	}
	if (!stale[0] || !unlinkat(fd, stale, AT_REMOVEDIR))
		r = 0;
out:
	closedir(dir);
	return r;
}

static int attach(void)
{
	struct mapping_info info;
	struct mapping_paths paths;
	pid_t worker = -1;
	int lock, r, ack, unit;

	/* Reject old layouts before reading the variable-sized description.
	 * The following bytes belong exclusively to the key-holding worker. */
	if (recv(MAPPING_CONTROL_FD, &info.version, sizeof(info.version),
		 MSG_PEEK | MSG_WAITALL) != sizeof(info.version))
		return -EPIPE;
	if (info.version != MAPPING_VERSION)
		return -EPROTO;
	if (recv(MAPPING_CONTROL_FD, &info, sizeof(info), MSG_WAITALL) != sizeof(info))
		return -EPIPE;
	if (info.version != MAPPING_VERSION || info.flags & ~CRYPT_ACTIVATE_READONLY ||
	    info.name[sizeof(info.name) - 1] || info.path[sizeof(info.path) - 1] ||
	    info.cipher[sizeof(info.cipher) - 1] || info.mode[sizeof(info.mode) - 1] ||
	    info.uuid[sizeof(info.uuid) - 1])
		return -EINVAL;
	r = mapping_paths(&paths, info.name);
	if (r < 0)
		return r;

	lock = mapping_lock();
	if (lock < 0)
		return lock;
	r = mapping_lookup(&paths);
	if (r != -ENODEV)
		return r >= 0 ? -EEXIST : r;
	r = mapping_check_fuse(false);
	if (r < 0)
		return r;
	r = mapping_check_image(&info, MAPPING_IMAGE_FD);
	if (r < 0)
		return r;
	unit = -1;
	do {
		unit = vnd_available(unit + 1);
		if (unit < 0)
			return unit;
		r = mapping_unit_count(unit);
		if (r < 0)
			return r;
	} while (r);
	r = mapping_set_unit(&paths, unit);
	if (r < 0)
		return r;
	r = prepare_directory(paths.base, lock);
	if (r < 0)
		return r;
	if (mkdir(paths.dir, 0700) < 0) {
		r = -errno;
		rmdir(paths.base);
		return r;
	}
	r = start_worker(&paths, &info, lock, unit, &worker);
	if (r < 0) {
		rollback(&paths, worker, r);
		return r;
	}

	/* If the caller died during setup, undo the unclaimed mapping while
	 * we still own the namespace lock. */
	if (send(MAPPING_CONTROL_FD, &r, sizeof(r), MSG_NOSIGNAL) != sizeof(r) ||
	    recv(MAPPING_CONTROL_FD, &ack, sizeof(ack), MSG_WAITALL) != sizeof(ack) ||
	    ack != r) {
		rollback(&paths, worker, r);
		return -EPIPE;
	}
	return 0;
}

int main(void)
{
	struct rlimit limit = { 0, 0 };
	sigset_t mask;
	int r;

	closefrom(MAPPING_IMAGE_FD + 1);
	umask(077);
	sigemptyset(&mask);
	signal(SIGCHLD, SIG_DFL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	if (geteuid())
		r = -EACCES;
	else if (setrlimit(RLIMIT_CORE, &limit) < 0 || setsid() < 0 || chdir("/") < 0 ||
		 sigprocmask(SIG_SETMASK, &mask, NULL) < 0)
		r = -errno;
	else
		r = attach();
	if (r < 0)
		send(MAPPING_CONTROL_FD, &r, sizeof(r), MSG_NOSIGNAL);
	return r < 0;
}
