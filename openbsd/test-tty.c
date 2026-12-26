// SPDX-License-Identifier: GPL-2.0-or-later
/* Drive the real CLI from a private controlling terminal. */

#include <sys/types.h>
#include <sys/wait.h>
#include <assert.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <util.h>

static char image[] = "/tmp/cryptsetup-tty.XXXXXXXX";
static const char pass[] = "tty-only-secret\n";
static int master, slave;
static pid_t child;

static void start(int format, int background)
{
	struct termios attr;
	pid_t command;
	int status;

	assert(!openpty(&master, &slave, NULL, NULL, NULL));
	assert(!tcgetattr(slave, &attr) && (attr.c_lflag & ECHO));
	child = fork();
	assert(child >= 0);
	if (child)
		return;
	close(master);
	if (login_tty(slave) < 0)
		_exit(127);
	/* Keep the session alive so the slave is not revoked before checking
	 * that the CLI restored echo. */
	signal(SIGINT, SIG_IGN);
	command = fork();
	if (command < 0)
		_exit(127);
	if (command) {
		if (background) {
			if (waitpid(command, &status, WUNTRACED) != command ||
			    !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTTIN ||
			    tcsetpgrp(STDIN_FILENO, command) || kill(command, SIGCONT))
				_exit(126);
		}
		if (waitpid(command, &status, 0) != command || !WIFEXITED(status) ||
		    tcgetattr(STDIN_FILENO, &attr) || !(attr.c_lflag & ECHO))
			_exit(126);
		_exit(WEXITSTATUS(status));
	}
	signal(SIGINT, SIG_DFL);
	if (background) {
		if (setpgid(0, 0))
			_exit(127);
		signal(SIGTTIN, SIG_IGN);
	}
	if (format)
		execl("./cryptsetup", "cryptsetup", "luksFormat", "--pbkdf-force-iterations",
		    "10000", image, NULL);
	else
		execl("./cryptsetup", "cryptsetup", "open", "--test-passphrase", "-T", "2",
		    "--timeout", "1", image, NULL);
	_exit(127);
}

static void prompt(const char *suffix, int echo)
{
	struct pollfd pfd = { .fd = master, .events = POLLIN };
	char line[4096] = { 0 };
	struct termios attr;
	ssize_t n;
	size_t pos = 0;

	while (!strstr(line, suffix)) {
		assert(poll(&pfd, 1, 5000) == 1);
		n = read(master, line + pos, sizeof(line) - pos - 1);
		assert(n > 0);
		pos += n;
		assert(!strstr(line, "tty-only-secret"));
	}
	assert(!tcgetattr(slave, &attr));
	assert(!!(attr.c_lflag & ECHO) == echo);
}

static void answer(const char *text)
{
	assert(write(master, text, strlen(text)) == (ssize_t)strlen(text));
}

static void finish(int success)
{
	int status;

	struct pollfd pfd = { .fd = master, .events = POLLIN };
	char output[4096] = { 0 };
	size_t pos = 0;
	ssize_t n;
	pid_t done;

	/* OpenBSD drains the controlling tty before the session leader exits. */
	while (!(done = waitpid(child, &status, WNOHANG))) {
		if (poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
			n = read(master, output + pos, sizeof(output) - pos - 1);
			if (n > 0)
				pos += n;
		}
	}
	assert(done == child && !strstr(output, "tty-only-secret"));
	assert(WIFEXITED(status) && WEXITSTATUS(status) < 126);
	assert((WEXITSTATUS(status) == 0) == success);
	close(master);
	close(slave);
}

static void create(const char *first, int match)
{
	start(1, 0);
	prompt("capital letters): ", 1);
	answer("YES\n");
	prompt("Enter new passphrase: ", 0);
	answer(first);
	prompt("Verify passphrase: ", 0);
	answer(match ? first : "mismatch\n");
	finish(match);
}

int main(void)
{
	int fd;
	const char binary[] = "tty-only-secret\0ignored\n";
	char boundary[DEFAULT_PASSPHRASE_SIZE_MAX + 3];

	alarm(20);
	fd = mkstemp(image);
	assert(fd >= 0 && !ftruncate(fd, 8 * 1024 * 1024));
	close(fd);
	create(pass, 0);
	create(pass, 1);

	start(0, 1);
	prompt(": ", 0);
	answer("wrong\n");
	prompt(": ", 0);
	answer(pass);
	finish(1);

	start(0, 0);
	prompt(": ", 0);
	answer("\003");
	finish(0);

	start(0, 0);
	prompt(": ", 0);
	finish(0); /* timeout */

	start(0, 0);
	prompt(": ", 0);
	assert(write(master, binary, sizeof(binary) - 1) == (ssize_t)sizeof(binary) - 1);
	finish(0);

	memset(boundary, 'A', sizeof(boundary));
	strcpy(boundary + DEFAULT_PASSPHRASE_SIZE_MAX, "\n");
	create(boundary, 1);
	start(0, 0);
	prompt(": ", 0);
	answer(boundary);
	finish(1);
	strcpy(boundary + DEFAULT_PASSPHRASE_SIZE_MAX, "B\n");
	start(0, 0);
	prompt(": ", 0);
	answer(boundary);
	finish(0);

	assert(!unlink(image));
	puts("Interactive confirmation, verification, retries, cancellation and echo restoration passed");
	return 0;
}
