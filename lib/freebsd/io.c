// SPDX-License-Identifier: GPL-2.0-or-later
/* One ordered GEOM request stream per mapping. */
#include <errno.h>
#include <sys/types.h>
#include <sys/bio.h>
#include <sys/disk.h>
#include <sys/stat.h>
#include <unistd.h>

#include "io.h"

int gate_io_sync(const struct gate_io *io)
{
	int r;

	if (io->readonly)
		return 0;
	do {
		r = ioctl(io->fd, DIOCGFLUSH);
	} while (r < 0 && errno == EINTR);
	return r < 0 ? errno : 0;
}

static int transfer(int fd, char *data, size_t length, off_t offset, bool write)
{
	ssize_t n;

	while (length) {
		n = write ? pwrite(fd, data, length, offset) : pread(fd, data, length, offset);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (!n)
			return EIO;
		data += n;
		length -= n;
		offset += n;
	}
	return 0;
}

int gate_io_request(struct gate_io *io, struct g_gate_ctl_io *bio)
{
	off_t offset = bio->gctl_offset, length = bio->gctl_length, bytes;
	bool write = bio->gctl_cmd == BIO_WRITE;
	struct stat st;
	uint64_t sector;
	int error;

	switch (bio->gctl_cmd) {
	case BIO_FLUSH:
		return gate_io_sync(io);
	case BIO_SPEEDUP:
		/* There is no queue of deferred operations in the worker. */
		return 0;
	case BIO_READ:
	case BIO_WRITE:
		break;
	default:
		/* Do not disclose the filesystem's allocation pattern via TRIM. */
		return EOPNOTSUPP;
	}
	if (write && io->readonly)
		return EROFS;
	if (offset < 0 || length <= 0 || MISALIGNED_512(offset) || MISALIGNED_512(length) ||
	    (uint64_t)length > io->capacity)
		return EINVAL;
	if (length > io->length || offset > io->length - length) {
		/* After a GATE resize, independently check the disk boundary
		 * on the first request beyond the original payload. */
		if (ioctl(io->fd, DIOCGMEDIASIZE, &bytes) || bytes <= io->start ||
		    length > bytes - io->start || offset > bytes - io->start - length)
			return EINVAL;
		io->length = bytes - io->start;
	}

	/* The IV is relative to the decrypted device. Only the physical file
	 * position includes the LUKS header and keyslots. */
	sector = offset >> SECTOR_SHIFT;
	offset += io->start;
	if (io->file_fd >= 0) {
		if (fstat(io->file_fd, &st))
			return errno;
		if (st.st_size < offset + length)
			return EIO; /* Never silently regrow a truncated container. */
	}
	if (write && crypt_storage_encrypt(io->storage, sector, length, bio->gctl_data))
		return EIO;

	error = transfer(io->fd, bio->gctl_data, length, offset, write);
	if (error)
		return error;
	if (!write && crypt_storage_decrypt(io->storage, sector, length, bio->gctl_data))
		return EIO;
	return 0;
}
