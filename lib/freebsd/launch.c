// SPDX-License-Identifier: GPL-2.0-or-later
/* Start with a clean address space, without copying the caller's other
 * credentials, passphrases, environment or open descriptors into the worker. */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gate.h"

static int spawn_worker(int socket, int backing, pid_t *pid)
{
	char *argv[] = { "cryptsetup-ggate", NULL };
	char *env[] = { NULL };
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attr;
	sigset_t mask;
	int s, b, r;

	/* Sources must not alias either destination, even if the application
	 * passed us a descriptor in the range 0..4. */
	s = fcntl(socket, F_DUPFD_CLOEXEC, GATE_BACKING_FD + 1);
	if (s < 0)
		return -errno;
	b = fcntl(backing, F_DUPFD_CLOEXEC, GATE_BACKING_FD + 1);
	if (b < 0) {
		r = errno;
		goto out;
	}

	r = posix_spawn_file_actions_init(&actions);
	if (r)
		goto out;
	r = posix_spawnattr_init(&attr);
	if (r)
		goto out_actions;
	sigemptyset(&mask);
	if (!(r = posix_spawnattr_setsigmask(&attr, &mask)) &&
	    !(r = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK)) &&
	    !(r = posix_spawn_file_actions_adddup2(&actions, s, GATE_CONTROL_FD)) &&
	    !(r = posix_spawn_file_actions_adddup2(&actions, b, GATE_BACKING_FD)) &&
	    !(r = posix_spawn_file_actions_addclosefrom_np(&actions, GATE_BACKING_FD + 1)))
		r = posix_spawn(pid, CRYPTSETUP_GATE_WORKER, &actions, &attr, argv, env);
	posix_spawnattr_destroy(&attr);
out_actions:
	posix_spawn_file_actions_destroy(&actions);
out:
	if (b >= 0)
		close(b);
	close(s);
	return -r;
}

int gate_launch(int fd, const struct gate_start *start)
{
	int ipc[2], r, status;
	pid_t pid;
	ssize_t n;

	if (socketpair(AF_LOCAL, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ipc))
		return -errno;
	r = spawn_worker(ipc[1], fd, &pid);
	close(ipc[1]);
	if (r)
		goto out;

	/* Only the daemon's initial parent is our child. The acknowledgement
	 * comes from the process actually serving the mapping. */
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	do {
		n = send(ipc[0], start, sizeof(*start), MSG_NOSIGNAL);
	} while (n < 0 && errno == EINTR);
	if (n != sizeof(*start)) {
		r = n < 0 ? -errno : -EIO;
		goto out;
	}
	do {
		n = recv(ipc[0], &r, sizeof(r), 0);
	} while (n < 0 && errno == EINTR);
	if (n != sizeof(r))
		r = n < 0 ? -errno : -EIO;
out:
	close(ipc[0]);
	return r;
}
