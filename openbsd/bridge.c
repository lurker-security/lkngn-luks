// SPDX-License-Identifier: GPL-2.0-or-later
/* Serve exactly one vnd image and a read-only description in memory. */

#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <errno.h>
#include <fuse.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "libcryptsetup_macros.h"
#include "mapping.h"
#include "payload.h"

/* Each activation has a separate process and a single-threaded fuse_loop. */
static struct mapping_info state;
static struct payload volume;

static int bridge_getattr(const char *path, struct stat *st)
{
	memset(st, 0, sizeof(*st));
	st->st_blksize = SECTOR_SIZE;
	st->st_nlink = 1;
	if (!strcmp(path, "/")) {
		st->st_mode = S_IFDIR | 0700;
		st->st_nlink = 2;
	} else if (!strcmp(path, "/disk")) {
		st->st_mode = S_IFREG | (volume.readonly ? 0400 : 0600);
		st->st_size = volume.size;
	} else if (!strcmp(path, "/info")) {
		st->st_mode = S_IFREG | 0400;
		st->st_size = sizeof(state);
	} else
		return -ENOENT;
	st->st_blocks = ROUND_SECTOR(st->st_size);
	return 0;
}

static int bridge_open(const char *path, struct fuse_file_info *fi)
{
	if (strcmp(path, "/disk") && strcmp(path, "/info"))
		return -ENOENT;
	if ((fi->flags & O_ACCMODE) != O_RDONLY && (volume.readonly || !strcmp(path, "/info")))
		return -EROFS;
	if (fi->flags & (O_TRUNC | O_APPEND))
		return -EINVAL;
	return 0;
}

static int bridge_read(const char *path, char *buf, size_t n, off_t off, struct fuse_file_info *fi)
{
	if (!strcmp(path, "/disk"))
		return payload_read(&volume, buf, n, off);
	if (strcmp(path, "/info"))
		return -ENOENT;
	if (off < 0)
		return -EINVAL;
	if ((uint64_t)off >= sizeof(state))
		return 0;
	if (n > sizeof(state) - off)
		n = sizeof(state) - off;
	/* Report current synchronization failures separately from earlier I/O
	 * errors, including those from the final vnd flush during detach. */
	state.sync_error = -payload_sync(&volume);
	state.io_error = volume.io_error;
	memcpy(buf, (char *)&state + off, n);
	return (int)n;
}

static int bridge_write(const char *path, const char *buf, size_t n, off_t off,
			struct fuse_file_info *fi)
{
	if (strcmp(path, "/disk"))
		return -EROFS;
	return payload_write(&volume, buf, n, off);
}

static int bridge_flush(const char *path, struct fuse_file_info *fi)
{
	return payload_sync(&volume);
}

static int bridge_fsync(const char *path, int data_only, struct fuse_file_info *fi)
{
	return payload_sync(&volume);
}

static int bridge_statfs(const char *path, struct statvfs *st)
{
	memset(st, 0, sizeof(*st));
	st->f_bsize = st->f_frsize = SECTOR_SIZE;
	st->f_blocks = volume.size / SECTOR_SIZE;
	st->f_files = 2;
	st->f_namemax = 4;
	return 0;
}

static void bridge_destroy(void *unused)
{
	payload_destroy(&volume);
	close(volume.fd);
}

static const struct fuse_operations operations = {
	.getattr = bridge_getattr,
	.open = bridge_open,
	.read = bridge_read,
	.write = bridge_write,
	.flush = bridge_flush,
	.fsync = bridge_fsync,
	.statfs = bridge_statfs,
	.destroy = bridge_destroy
};

static int restrict_worker(void)
{
	struct passwd *pw = getpwnam("nobody");

	if (!pw || !pw->pw_uid || !pw->pw_gid)
		return -EACCES;
	if (chroot("/var/empty") < 0 || chdir("/") < 0 ||
	    setgroups(1, &pw->pw_gid) < 0 ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) < 0 ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) < 0)
		return -errno;
	if (pledge("stdio", NULL) < 0)
		return -errno;
	return 0;
}

/* Only this worker receives the volume key. The controller can then perform
 * VNDIOCSET while the worker services the kernel's initial disklabel reads. */
int bridge_serve(const char *dir, const struct mapping_info *info, int ready)
{
	char *argv[] = { "cryptsetup-vnd", "-o", "ro", NULL };
	bool readonly = info->flags & CRYPT_ACTIVATE_READONLY;
	struct fuse_args args = FUSE_ARGS_INIT(readonly ? 3 : 1, argv);
	struct fuse_chan *channel;
	struct fuse *fs;
	char key[64];
	int r;

	if (!info->key_bytes || info->key_bytes > sizeof(key))
		return -EINVAL;
	if (mlockall(MCL_CURRENT | MCL_FUTURE) < 0)
		return -errno;
	r = crypt_backend_init();
	if (r < 0)
		return r;
	if (recv(MAPPING_CONTROL_FD, key, info->key_bytes, MSG_WAITALL) != info->key_bytes)
		r = -EPIPE;
	else
		r = payload_init(&volume, MAPPING_IMAGE_FD, info->start, readonly,
				 info->cipher, info->mode, key, info->key_bytes);
	explicit_bzero(key, sizeof(key));
	close(MAPPING_CONTROL_FD);
	if (r < 0)
		return r;
	state = *info;
	state.worker = getpid();
	state.size = volume.size;
	setproctitle("%s", state.name);

	channel = fuse_mount(dir, &args);
	if (!channel)
		return -EIO;
	fs = fuse_new(channel, &args, &operations, sizeof(operations), NULL);
	fuse_opt_free_args(&args);
	if (!fs) {
		fuse_unmount(dir, channel);
		return -EIO;
	}

	r = restrict_worker();
	if (r < 0)
		return r;
	if (write(ready, &r, sizeof(r)) != sizeof(r))
		return -EPIPE;
	close(ready);
	r = fuse_loop(fs);
	/* OpenBSD can return ENOENT on the last read after unmount(2). */
	if (r < 0 && errno == ENOENT)
		r = 0;
	fuse_destroy(fs);
	return r;
}
