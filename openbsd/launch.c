// SPDX-License-Identifier: GPL-2.0-or-later
/* Give the mapping process only the locked image and an anonymous channel. */

#include <sys/socket.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "context.h"
#include "mapping.h"

static void exec_helper(int control, int image)
{
	char *const argv[] = { "cryptsetup-vnd", NULL };
	char *const env[] = { NULL };
	int fd, duplicate, r;

	/* Move the source descriptors out of the way before replacing 0..4.
	 * The caller may have any number of standard descriptors closed. */
	duplicate = fcntl(control, F_DUPFD_CLOEXEC, MAPPING_IMAGE_FD + 1);
	if (duplicate < 0)
		goto fail;
	control = duplicate;
	duplicate = fcntl(image, F_DUPFD_CLOEXEC, MAPPING_IMAGE_FD + 1);
	if (duplicate < 0 || dup2(control, MAPPING_CONTROL_FD) < 0 ||
	    dup2(duplicate, MAPPING_IMAGE_FD) < 0)
		goto fail;
	control = MAPPING_CONTROL_FD;
	closefrom(MAPPING_IMAGE_FD + 1);
	fd = open("/dev/null", O_RDWR);
	if (fd < 0 || dup2(fd, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0 ||
	    dup2(fd, STDERR_FILENO) < 0)
		goto fail;
	if (fd > STDERR_FILENO)
		close(fd);
	execve(CRYPTSETUP_VND, argv, env);
fail:
	r = -errno;
	send(control, &r, sizeof(r), MSG_NOSIGNAL);
	_exit(1);
}

static int request(int fd, const struct mapping_info *info, const char *key)
{
	int unit;
	ssize_t n;

	/* The key is never part of the status structure, argv or environment.
	 * Close the write side on a short send so the peer cannot wait for us. */
	if (send(fd, info, sizeof(*info), MSG_NOSIGNAL) != sizeof(*info) ||
	    send(fd, key, info->key_bytes, MSG_NOSIGNAL) != info->key_bytes)
		shutdown(fd, SHUT_WR);
	do {
		n = recv(fd, &unit, sizeof(unit), MSG_WAITALL);
	} while (n < 0 && errno == EINTR);
	if (n != sizeof(unit))
		return -EPIPE;
	if (unit < 0)
		return unit;
	if (send(fd, &unit, sizeof(unit), MSG_NOSIGNAL) != sizeof(unit))
		return -EPIPE;
	return 0;
}

int mapping_launch(struct crypt_device *cd, const char *name, const struct volume_key *vk,
		   uint32_t flags)
{
	struct mapping_info info = {
		.version = MAPPING_VERSION,
		.flags = flags,
		.start = (off_t)cd->hdr.payloadOffset * SECTOR_SIZE,
		.key_bytes = cd->hdr.keyBytes
	};
	int sv[2], image, r, status;
	pid_t pid, done;

	if (!vk || info.key_bytes != crypt_volume_key_length(vk) ||
	    info.key_bytes > 64 || crypt_is_cipher_null(cd->hdr.cipherName))
		return -ENOTSUP;
	if (strlcpy(info.name, name, sizeof(info.name)) >= sizeof(info.name) ||
	    strlcpy(info.path, device_path(cd->dev), sizeof(info.path)) >= sizeof(info.path))
		return -ENAMETOOLONG;
	strlcpy(info.cipher, cd->hdr.cipherName, sizeof(info.cipher));
	strlcpy(info.mode, cd->hdr.cipherMode, sizeof(info.mode));
	strlcpy(info.uuid, cd->hdr.uuid, sizeof(info.uuid));

	image = container_payload_fd(cd->dev, flags & CRYPT_ACTIVATE_READONLY ? O_RDONLY : O_RDWR);
	if (image < 0)
		return image;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0)
		return -errno;
	pid = fork();
	if (!pid)
		exec_helper(sv[1], image);
	r = pid < 0 ? -errno : 0;
	close(sv[1]);
	if (pid > 0)
		r = request(sv[0], &info, crypt_volume_key_get_key(vk));
	close(sv[0]);
	if (pid > 0) {
		do {
			done = waitpid(pid, &status, 0);
		} while (done < 0 && errno == EINTR);
		if (done == pid && status && !r)
			r = -EIO;
	}
	return r;
}
