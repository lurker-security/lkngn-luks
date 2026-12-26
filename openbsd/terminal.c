// SPDX-License-Identifier: GPL-2.0-or-later
/* Canonical terminal input for the OpenBSD CLI. */

#include <sys/types.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t cancelled;

static void cancel_read(int sig)
{
	cancelled = 1;
}

/* With stdout captured, sudo can start the command in a background pty
 * group with SIGTTIN ignored. Request the foreground before changing any
 * terminal settings. Never take it from another group with tcsetpgrp. */
static int foreground(int fd)
{
	struct sigaction action = { .sa_handler = SIG_DFL }, saved;
	pid_t group = tcgetpgrp(fd);

	if (group < 0)
		return -1;
	if (group == getpgrp())
		return 0;
	if (sigaction(SIGTTIN, &action, &saved) < 0)
		return -1;
	raise(SIGTTIN);
	if (sigaction(SIGTTIN, &saved, NULL) < 0)
		return -1;
	return tcgetpgrp(fd) == getpgrp() ? 0 : -1;
}

/* The common password reader allocates maxlen + 1 bytes. Require a complete
 * line including its delimiter so that no prefix can become a credential. */
int interactive_pass(const char *prompt, char *pass, size_t maxlen, long timeout)
{
	static const int signals[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP };
	struct sigaction action = { .sa_handler = cancel_read };
	struct sigaction original[sizeof(signals) / sizeof(signals[0])];
	struct timespec limit = { .tv_sec = timeout };
	struct pollfd pfd = { .events = POLLIN };
	struct termios saved, hidden;
	sigset_t previous, pending;
	size_t installed = 0;
	ssize_t n;
	int r = -1;

	pfd.fd = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (pfd.fd < 0)
		return -1;
	sigfillset(&pending);
	if (foreground(pfd.fd) < 0 || sigprocmask(SIG_SETMASK, &pending, &previous) < 0) {
		close(pfd.fd);
		return -1;
	}
	cancelled = 0;
	while (installed < sizeof(signals) / sizeof(signals[0])) {
		if (sigaction(signals[installed], &action, &original[installed]) < 0)
			goto out;
		sigdelset(&pending, signals[installed++]);
	}
	if (tcgetpgrp(pfd.fd) != getpgrp() || tcgetattr(pfd.fd, &saved) < 0)
		goto out;
	hidden = saved;
	hidden.c_lflag |= ICANON;
	hidden.c_lflag &= ~(ECHO | ECHONL);
	if (tcsetattr(pfd.fd, TCSAFLUSH, &hidden) < 0)
		goto out;

	/* Unblock cancellation only inside ppoll. A pending interrupt cannot
	 * race the start of a blocking read or interrupt echo restoration. */
	if (write(pfd.fd, prompt, strlen(prompt)) == (ssize_t)strlen(prompt) &&
	    ppoll(&pfd, 1, timeout ? &limit : NULL, &pending) == 1 &&
	    !cancelled && (pfd.revents & POLLIN)) {
		n = read(pfd.fd, pass, maxlen + 1);
		if (n > 0 && pass[n - 1] == '\n' && !memchr(pass, '\0', n)) {
			pass[n - 1] = '\0';
			r = 0;
		}
	}
	if (tcsetattr(pfd.fd, TCSAFLUSH, &saved) < 0)
		r = -1;
	(void)write(pfd.fd, "\n", 1);
out:
	while (installed) {
		installed--;
		sigaction(signals[installed], &original[installed], NULL);
	}
	close(pfd.fd);
	sigprocmask(SIG_SETMASK, &previous, NULL);
	return r;
}
