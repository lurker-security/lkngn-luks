// SPDX-License-Identifier: GPL-2.0-or-later
/* Provider lifetime is controlled through GEOM, never by signalling a PID. */
#include <errno.h>
#include <stdio.h>
#include <sys/disk.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/mdioctl.h>
#include <sys/wait.h>

#include "internal.h"
#include "gate.h"

/* Serialize create and destroy across cryptsetup processes, including the
 * wait for the old worker to release its backing descriptor. */
int gate_control(struct crypt_device *cd)
{
	int fd, r;

	fd = open("/dev/" G_GATE_CTL_NAME, O_RDWR | O_CLOEXEC);
	if (fd == -1) {
		r = -errno;
		log_err(cd, _("Cannot open GEOM Gate control device. Check permissions and load geom_gate."));
		return r;
	}
	if (flock(fd, LOCK_EX)) {
		r = -errno;
		close(fd);
		return r;
	}
	return fd;
}

static int flush_provider(const char *provider)
{
	char path[PATH_MAX];
	int fd, r;

	snprintf(path, sizeof(path), "/dev/%s", provider);
	fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	do {
		r = ioctl(fd, DIOCGFLUSH);
	} while (r < 0 && errno == EINTR);
	if (r < 0)
		r = -errno;
	close(fd);
	return r;
}

static int wait_exit(int kq)
{
	const struct timespec timeout = { .tv_sec = 10 };
	struct kevent ev;
	int r;

	do {
		r = kevent(kq, NULL, 0, &ev, 1, &timeout);
	} while (r < 0 && errno == EINTR);
	if (r < 0)
		return -errno;
	if (!r)
		return -ETIMEDOUT;
	return WIFEXITED(ev.data) && WEXITSTATUS(ev.data) == 0 ? 0 : -EIO;
}

static int remove_orphan_md(struct crypt_device *cd, const struct gate_md *md)
{
	int ctl, r;

	ctl = open("/dev/" MDCTL_NAME, O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		r = -errno;
	else {
		r = gate_md_detach(ctl, md);
		close(ctl);
	}
	if (r)
		log_err(cd, _("Cannot release temporary md%u: %s."), md->unit, strerror(-r));
	return r;
}

int dm_remove_device(struct crypt_device *cd, const char *name, uint32_t flags)
{
	struct g_gate_ctl_destroy destroy = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = G_GATE_NAME_GIVEN
	};
	struct gate_state state;
	struct kevent ev;
	int ctl, kq = -1, r;

	if (flags)
		return -ENOTSUP;
	ctl = gate_control(cd);
	if (ctl < 0)
		return ctl;

	r = gate_lookup(name, &state);
	if (r)
		goto out;
	if (state.busy) {
		r = -EBUSY;
		goto out;
	}

	kq = kqueue();
	if (kq < 0) {
		r = -errno;
		goto out;
	}
	EV_SET(&ev, state.worker, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
	if (kevent(kq, &ev, 1, NULL, 0, NULL)) {
		if (errno != ESRCH) {
			r = -errno;
			goto out;
		}
		/* A killed worker cannot answer a flush. Allow an idle orphan to
		 * be removed without waiting for GEOM's request timeout. */
		log_err(cd, _("Worker for %s exited unexpectedly. Check the filesystem before use."), name);
		close(kq);
		kq = -1;
	} else if (!state.map.readonly) {
		r = flush_provider(state.map.name);
		if (r)
			goto out;
	}

	/* GEOM checks the current access counts atomically. Never force a
	 * removal, even if the provider was idle when we queried it. */
	strlcpy(destroy.gctl_name, state.map.name, sizeof(destroy.gctl_name));
	if (ioctl(ctl, G_GATE_CMD_DESTROY, &destroy)) {
		r = -errno;
		goto out;
	}
	if (kq >= 0)
		r = wait_exit(kq);
	if (state.md.id && (kq < 0 || r == -EIO)) {
		int cleanup = remove_orphan_md(cd, &state.md);
		if (!r)
			r = cleanup;
	}
out:
	if (kq >= 0)
		close(kq);
	close(ctl);
	if (r < 0 && r != -EBUSY)
		log_err(cd, _("Failed to close %s: %s."), name, strerror(-r));
	return r;
}
