// SPDX-License-Identifier: GPL-2.0-or-later
/* Concurrent writers share a file but update disjoint parts of each FFS block. */

#include <sys/types.h>
#include <sys/wait.h>
#include <err.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

enum { WRITERS = 4, BLOCKS = 256 };

static void write_range(int src, int dst, int writer)
{
	char buf[4096];
	off_t offset;
	int i;

	for (i = 0; i < BLOCKS; i++) {
		offset = (i * WRITERS + writer) * sizeof(buf);
		if (pread(src, buf, sizeof(buf), offset) != sizeof(buf))
			err(1, "pread");
		if (pwrite(dst, buf, sizeof(buf), offset) != sizeof(buf))
			err(1, "pwrite");
		if (i % 16 == 15 && fsync(dst) < 0)
			err(1, "fsync");
	}
	_exit(0);
}

int main(int argc, char **argv)
{
	int src, dst, i, status, bad = 0;
	pid_t pid;

	if (argc != 3)
		errx(1, "expected a 4 MiB input and a new output path");
	src = open(argv[1], O_RDONLY | O_NOFOLLOW);
	dst = open(argv[2], O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (src < 0 || dst < 0)
		err(1, "open");
	for (i = 0; i < WRITERS; i++) {
		pid = fork();
		if (pid < 0)
			break;
		if (!pid)
			write_range(src, dst, i);
	}
	bad = i != WRITERS;
	while (i--)
		if (wait(&status) < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
			bad = 1;
	if (fsync(dst) < 0 || close(dst) < 0)
		err(1, "sync output");
	close(src);
	return bad;
}
