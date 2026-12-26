// SPDX-License-Identifier: GPL-2.0-or-later
/* A user thread writing a regular file on UFS can block in
 * waitrunningbufspace() behind the very BIO that it must complete. The
 * native MD_VNODE kernel thread has TDP_NORUNNINGBUF for this reason. */
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/mdioctl.h>
#include <sys/stat.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "gate.h"

static void md_label(char label[PATH_MAX], const struct gate_md *md)
{
	snprintf(label, PATH_MAX, "cryptsetup-%016" PRIx64, md->id);
}

int gate_md_detach(int ctl, const struct gate_md *md)
{
	char label[PATH_MAX], file[PATH_MAX], expected[PATH_MAX];
	struct md_ioctl query = {
		.md_version = MDIOVERSION,
		.md_unit = md->unit,
		.md_file = file,
		.md_label = label
	};
	struct md_ioctl detach = { .md_version = MDIOVERSION, .md_unit = md->unit };
	int i;

	if (!md->id)
		return 0;
	md_label(expected, md);
	for (i = 0; i < 100; i++) {
		/* A unit number can be reused after external removal. Never
		 * force removal or detach a provider we do not own. */
		if (ioctl(ctl, MDIOCQUERY, &query))
			return errno == ENOENT ? 0 : -errno;
		if (query.md_type != MD_VNODE || strcmp(expected, label))
			return -ESTALE;
		if (!ioctl(ctl, MDIOCDETACH, &detach))
			return 0;
		if (errno != EBUSY)
			return -errno;
		/* GEOM may still be tasting the last writer's changes. */
		usleep(10000);
	}
	return -EBUSY;
}

int gate_md_attach(int ctl, struct gate_md *md, char *path, int backing, bool readonly)
{
	char label[PATH_MAX], node[64], ident[DISK_IDENT_SIZE], expected[DISK_IDENT_SIZE];
	struct md_ioctl attach = {
		.md_version = MDIOVERSION,
		.md_type = MD_VNODE,
		.md_file = path,
		.md_sectorsize = SECTOR_SIZE,
		.md_options = MD_AUTOUNIT | (readonly ? MD_READONLY : 0),
		.md_label = label
	};
	struct stat st;
	int fd, r, i;

	if (fstat(backing, &st))
		return -errno;
	if (!S_ISREG(st.st_mode) || st.st_size < SECTOR_SIZE)
		return -EINVAL;
	attach.md_mediasize = st.st_size - st.st_size % SECTOR_SIZE;
	do {
		arc4random_buf(&md->id, sizeof(md->id));
	} while (!md->id);
	md_label(label, md);
	if (ioctl(ctl, MDIOCATTACH, &attach)) {
		md->id = 0;
		return -errno;
	}
	md->unit = attach.md_unit;
	snprintf(node, sizeof(node), "/dev/" MD_NAME "%u", md->unit);
	for (i = 0; i < 100; i++) {
		fd = open(node, (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NOFOLLOW);
		if (fd >= 0 || errno != ENOENT)
			break;
		usleep(10000);
	}
	if (fd < 0)
		return -errno;

	/* MDIOCATTACH reopens by pathname. Compare the kernel's actual
	 * vnode identity with the locked file before permitting any I/O. */
	snprintf(expected, sizeof(expected), "MD-DEV%ju-INO%ju",
		 (uintmax_t)st.st_dev, (uintmax_t)st.st_ino);
	if (ioctl(fd, DIOCGIDENT, ident))
		r = -errno;
	else if (strcmp(expected, ident))
		r = -ESTALE;
	else if (flock(fd, LOCK_EX | LOCK_NB) || fchmod(fd, 0600))
		r = -errno;
	else
		return fd;
	close(fd);
	return r;
}
