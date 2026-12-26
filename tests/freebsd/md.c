// SPDX-License-Identifier: GPL-2.0-or-later
/* Explicit root test for the MD_VNODE ownership checks. */
#include <sys/disk.h>
#include <sys/mdioctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "freebsd/gate.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s failed\n", #x); goto out; } } while (0)

int main(void)
{
	char path[] = "/var/tmp/cryptsetup-md.XXXXXXXX";
	struct gate_md md = {}, wrong;
	FILE *other = NULL;
	int ctl = -1, backing = -1, fd = -1, result = 1;
	off_t bytes;

	CHECK(!geteuid());
	ctl = open("/dev/" MDCTL_NAME, O_RDWR);
	CHECK(ctl >= 0);
	backing = mkstemp(path);
	CHECK(backing >= 0 && !ftruncate(backing, 8 << 20));
	other = tmpfile();
	CHECK(other && !ftruncate(fileno(other), 8 << 20));

	/* Simulate replacing a pathname between unlock and MDIOCATTACH. */
	fd = gate_md_attach(ctl, &md, path, fileno(other), false);
	CHECK(fd == -ESTALE);
	CHECK(!gate_md_detach(ctl, &md));
	fd = gate_md_attach(ctl, &md, path, backing, true);
	CHECK(fd >= 0);
	CHECK(!ioctl(fd, DIOCGMEDIASIZE, &bytes) && bytes == (8 << 20));
	wrong = md;
	wrong.id = md.id == 1 ? 2 : 1;
	CHECK(!ftruncate(backing, 12 << 20));
	CHECK(gate_md_grow(ctl, &wrong, 12 << 20) == -ESTALE);
	CHECK(!gate_md_grow(ctl, &md, 12 << 20));
	CHECK(!ioctl(fd, DIOCGMEDIASIZE, &bytes) && bytes == (12 << 20));
	close(fd);
	fd = -1;
	CHECK(gate_md_detach(ctl, &wrong) == -ESTALE);
	result = 0;
out:
	if (fd >= 0)
		close(fd);
	if (gate_md_detach(ctl, &md))
		result = 1;
	if (ctl >= 0)
		close(ctl);
	if (other)
		fclose(other);
	if (backing >= 0) {
		close(backing);
		unlink(path);
	}
	return result;
}
