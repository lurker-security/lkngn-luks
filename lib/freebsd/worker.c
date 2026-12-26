// SPDX-License-Identifier: GPL-2.0-or-later
/* Local GEOM Gate worker, started through a private socketpair only. */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/mdioctl.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#include "io.h"

static int protect_memory(void)
{
	struct rlimit limit = { 0, 0 };
	int ctl = PROC_TRACE_CTL_DISABLE;

	if (setrlimit(RLIMIT_CORE, &limit) || procctl(P_PID, getpid(), PROC_TRACE_CTL, &ctl))
		return -errno;

	/* FreeBSD's usual login limit is smaller than a single MAXPHYS BIO. */
	limit.rlim_cur = limit.rlim_max = 64 * 1024 * 1024;
	if (setrlimit(RLIMIT_MEMLOCK, &limit) || mlockall(MCL_CURRENT | MCL_FUTURE))
		return -errno;
	return 0;
}

static int prepare(struct gate_start *start, struct gate_io *io, struct g_gate_ctl_create *create)
{
	struct gate_mapping *map = &start->map;
	struct stat st;
	off_t bytes;
	unsigned int maxphys;
	size_t len = sizeof(maxphys);
	int r;

	if (recv(GATE_CONTROL_FD, start, sizeof(*start), 0) != sizeof(*start) ||
	    start->version != GATE_PROTOCOL || !map->key_bytes || map->key_bytes > GATE_KEY_MAX ||
	    map->offset > UINT32_MAX || !map->sectors ||
	    map->sectors > (INT64_MAX >> SECTOR_SHIFT) - map->offset)
		return -EINVAL;

	if (map->name[sizeof(map->name) - 1] || map->path[sizeof(map->path) - 1] ||
	    map->uuid[sizeof(map->uuid) - 1] || map->cipher[sizeof(map->cipher) - 1] ||
	    map->mode[sizeof(map->mode) - 1] ||
	    strncmp(map->name, GATE_PREFIX, strlen(GATE_PREFIX)) ||
	    gate_name(map->name + strlen(GATE_PREFIX), create->gctl_name) ||
	    strcmp(map->name, create->gctl_name))
		return -EINVAL;

	if (fstat(io->fd, &st))
		return -errno;
	if (S_ISCHR(st.st_mode)) {
		if (ioctl(io->fd, DIOCGMEDIASIZE, &bytes))
			return -errno;
	} else if (S_ISREG(st.st_mode)) {
		io->file_fd = io->fd;
		bytes = st.st_size;
	} else
		return -ENOTBLK;

	io->readonly = map->readonly;
	io->start = map->offset << SECTOR_SHIFT;
	io->length = map->sectors << SECTOR_SHIFT;
	if (bytes < io->start + io->length)
		return -EINVAL;

	if (sysctlbyname("kern.maxphys", &maxphys, &len, NULL, 0))
		return -errno;
	io->capacity = maxphys;
	create->gctl_mediasize = io->length;
	create->gctl_flags = io->readonly ? G_GATE_FLAG_READONLY : 0;
	r = crypt_backend_init();
	if (r)
		return r;
	return crypt_storage_init(&io->storage, SECTOR_SIZE, map->cipher, map->mode,
				  start->key, map->key_bytes, false);
}

static int confine_and_create(int ctl, int mdctl, const struct gate_io *io,
			      struct g_gate_ctl_create *create)
{
	cap_rights_t rights;
	const cap_ioctl_t gate_ops[] = { G_GATE_CMD_CREATE, G_GATE_CMD_DESTROY,
					G_GATE_CMD_START, G_GATE_CMD_DONE };
	const cap_ioctl_t md_ops[] = { MDIOCQUERY, MDIOCDETACH };
	const cap_ioctl_t disk_ops[] = { DIOCGMEDIASIZE, DIOCGFLUSH };

	cap_rights_init(&rights, CAP_IOCTL, CAP_FLOCK);
	if (cap_rights_limit(ctl, &rights) ||
	    cap_ioctls_limit(ctl, gate_ops, ARRAY_SIZE(gate_ops)))
		return -errno;

	if (mdctl >= 0) {
		cap_rights_init(&rights, CAP_IOCTL);
		if (cap_rights_limit(mdctl, &rights) ||
		    cap_ioctls_limit(mdctl, md_ops, ARRAY_SIZE(md_ops)))
			return -errno;
		cap_rights_init(&rights, CAP_FSTAT);
		if (cap_rights_limit(io->file_fd, &rights))
			return -errno;
	}
	cap_rights_init(&rights, CAP_PREAD, CAP_IOCTL);
	if (!io->readonly)
		cap_rights_set(&rights, CAP_PWRITE);
	if (cap_ioctls_limit(io->fd, disk_ops, io->readonly ? 1 : ARRAY_SIZE(disk_ops)) ||
	    cap_rights_limit(io->fd, &rights) || cap_enter() ||
	    ioctl(ctl, G_GATE_CMD_CREATE, create))
		return -errno;

	/* Drop CREATE before accepting the first BIO. */
	if (cap_ioctls_limit(ctl, gate_ops + 1, ARRAY_SIZE(gate_ops) - 1)) {
		int r = -errno;
		struct g_gate_ctl_destroy destroy = {
			.gctl_version = G_GATE_VERSION,
			.gctl_unit = create->gctl_unit,
			.gctl_force = 1
		};
		ioctl(ctl, G_GATE_CMD_DESTROY, &destroy);
		return r;
	}
	return 0;
}

static volatile sig_atomic_t stop_requested;

static void wake_start(int sig)
{
	/* Also interrupt G_GATE_CMD_START if the signal arrived just before
	 * entering the ioctl. SIGALRM itself only wakes the worker. */
	if (sig == SIGTERM) {
		stop_requested = 1;
		alarm(1);
	}
}

static bool stop_if_idle(int ctl, int unit, const struct gate_io *io)
{
	struct g_gate_ctl_destroy destroy = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = unit
	};

	/* Never wait behind a concurrent close that needs us to serve a
	 * flush. GEOM atomically rejects removal of an in-use provider. */
	if (flock(ctl, LOCK_EX | LOCK_NB))
		return false;
	if (!gate_io_sync(io) && !ioctl(ctl, G_GATE_CMD_DESTROY, &destroy))
		return true; /* Keep the lock until teardown is complete. */
	flock(ctl, LOCK_UN);
	return false;
}

static int serve(int ctl, int unit, struct gate_io *io, void *buffer)
{
	struct g_gate_ctl_io bio = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = unit,
		.gctl_data = buffer
	};
	bool published = false;
	char ready;
	ssize_t n;
	int r;

	for (;;) {
		/* GEOM may taste the device before devfs publishes it. Answer
		 * those reads while the opener waits for the device node. */
		if (!published) {
			do {
				n = recv(GATE_CONTROL_FD, &ready, sizeof(ready), MSG_DONTWAIT);
			} while (n < 0 && errno == EINTR);
			if (n == sizeof(ready) && ready == 1) {
				published = true;
				alarm(0);
				close(GATE_CONTROL_FD);
			} else if (n < 0 && errno == EAGAIN)
				alarm(1);
			else
				return -EPIPE;
		}
		if (published && stop_requested) {
			stop_requested = 0;
			if (stop_if_idle(ctl, unit, io))
				return 0;
		}
		bio.gctl_length = io->capacity;
		bio.gctl_error = 0;
		if (ioctl(ctl, G_GATE_CMD_START, &bio)) {
			if (errno == EINTR)
				continue;
			return errno == ENXIO ? 0 : -errno;
		}
		if (bio.gctl_error)
			return bio.gctl_error == ECANCELED ? 0 : -bio.gctl_error;

		bio.gctl_error = gate_io_request(io, &bio);
		/* GATE treats EAGAIN as a request to put the BIO back on the queue. */
		if (bio.gctl_error == EAGAIN)
			bio.gctl_error = EIO;
		do {
			r = ioctl(ctl, G_GATE_CMD_DONE, &bio);
		} while (r < 0 && errno == EINTR);
		if (bio.gctl_length > 0 && (uint64_t)bio.gctl_length <= io->capacity)
			crypt_backend_memzero(buffer, bio.gctl_length);
		if (r < 0)
			return errno == ENOENT ? 0 : -errno;
	}
}

int main(void)
{
	struct g_gate_ctl_create create = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = G_GATE_NAME_GIVEN,
		.gctl_sectorsize = SECTOR_SIZE,
		.gctl_maxcount = G_GATE_MAX_QUEUE_SIZE,
		.gctl_timeout = 60
	};
	struct g_gate_ctl_destroy destroy = { .gctl_version = G_GATE_VERSION };
	struct gate_io io = { .fd = GATE_BACKING_FD, .file_fd = -1 };
	struct gate_md md = {};
	struct gate_start start;
	struct sigaction wake = { .sa_handler = wake_start };
	void *buffer = NULL;
	int ctl = -1, mdctl = -1, r;
	ssize_t n;

	if (geteuid() || daemon(0, 0))
		return EXIT_FAILURE;
	signal(SIGXFSZ, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	if (sigaction(SIGALRM, &wake, NULL) || sigaction(SIGTERM, &wake, NULL))
		return EXIT_FAILURE;

	r = protect_memory();
	if (!r)
		r = prepare(&start, &io, &create);
	crypt_backend_memzero(start.key, sizeof(start.key));
	if (r)
		goto report;

	setproctitle("%s", create.gctl_name);
	buffer = malloc(io.capacity);
	if (!buffer) {
		r = -ENOMEM;
		goto report;
	}
	ctl = open("/dev/" G_GATE_CTL_NAME, O_RDWR | O_CLOEXEC);
	if (ctl < 0) {
		r = -errno;
		goto report;
	}
	if (io.file_fd >= 0) {
		mdctl = open("/dev/" MDCTL_NAME, O_RDWR | O_CLOEXEC);
		if (mdctl < 0) {
			r = -errno;
			goto report;
		}
		io.fd = gate_md_attach(mdctl, &md, start.map.path, io.file_fd, io.readonly);
		if (io.fd < 0) {
			r = io.fd;
			goto report;
		}
	}
	r = gate_encode(&start.map, GATE_BACKING_FD, &md, create.gctl_info);
	if (!r)
		r = confine_and_create(ctl, mdctl, &io, &create);

report:
	do {
		n = send(GATE_CONTROL_FD, &r, sizeof(r), MSG_NOSIGNAL);
	} while (n < 0 && errno == EINTR);
	if (!r) {
		destroy.gctl_unit = create.gctl_unit;
		r = n == sizeof(r) ? serve(ctl, create.gctl_unit, &io, buffer) : -EPIPE;
		/* An interrupted opener never published this mapping. */
		destroy.gctl_force = r == -EPIPE;
		if (r)
			ioctl(ctl, G_GATE_CMD_DESTROY, &destroy);
		if (gate_io_sync(&io))
			r = -EIO;
	}
	if (buffer) {
		crypt_backend_memzero(buffer, io.capacity);
		free(buffer);
	}
	if (io.fd >= 0 && io.fd != GATE_BACKING_FD)
		close(io.fd);
	if (mdctl >= 0) {
		if (gate_md_detach(mdctl, &md))
			r = -EIO;
		close(mdctl);
	}
	close(GATE_BACKING_FD);
	if (ctl >= 0)
		close(ctl);
	crypt_storage_destroy(io.storage);
	crypt_backend_destroy();
	return r ? EXIT_FAILURE : EXIT_SUCCESS;
}
