// SPDX-License-Identifier: GPL-2.0-or-later
/* A vnd exposes whole sectors. IV numbering begins at the payload, while
 * backing file offsets include the LUKS1 header and keyslot areas. */

#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>
#include "libcryptsetup_macros.h"
#include "payload.h"

static int record_error(struct payload *p, int error)
{
	if (!p->io_error)
		p->io_error = error;
	return -error;
}

int payload_init(struct payload *p, int fd, off_t start, bool readonly,
		 const char *cipher, const char *mode, const char *key, size_t key_size)
{
	struct stat st;
	int flags;

	*p = (struct payload){ .fd = fd, .start = start, .readonly = readonly };
	if (fstat(fd, &st) < 0 || (flags = fcntl(fd, F_GETFL)) < 0)
		return -errno;
	if (!S_ISREG(st.st_mode) || start <= 0 || MISALIGNED_512(start) || st.st_size <= start)
		return -EINVAL;
	p->size = (st.st_size - start) / SECTOR_SIZE * SECTOR_SIZE;
	if (!p->size)
		return -ENOSPC;

	/* vnd does not forward every filesystem flush to FUSE. Never acknowledge
	 * data from a writable mapping on an asynchronous backing descriptor. */
	if (readonly ? (flags & O_ACCMODE) != O_RDONLY :
	    (flags & (O_ACCMODE | O_SYNC | O_APPEND)) != (O_RDWR | O_SYNC))
		return -EACCES;
	return crypt_storage_init(&p->crypto, SECTOR_SIZE, cipher, mode, key, key_size, false);
}

/* Even if the host file is grown back, the old ciphertext is gone. Keep
 * this mapping offline until the caller has detached and inspected it. */
static int check_size(struct payload *p)
{
	struct stat st;

	if (p->truncated)
		return -EIO;
	if (fstat(p->fd, &st) < 0)
		return record_error(p, errno);
	if (st.st_size < p->start + p->size) {
		p->truncated = true;
		return record_error(p, EIO);
	}
	return 0;
}

static int check_range(struct payload *p, size_t len, off_t off)
{
	if (off < 0 || MISALIGNED_512(off) || MISALIGNED_512(len) || len > INT_MAX)
		return -EINVAL;
	if (off > p->size || len > (uint64_t)(p->size - off))
		return -ENOSPC;
	return check_size(p);
}

int payload_read(struct payload *p, char *buf, size_t len, off_t off)
{
	ssize_t n;
	int r;

	if (off >= p->size)
		return 0;
	if (off >= 0 && len > (uint64_t)(p->size - off))
		len = p->size - off;
	r = check_range(p, len, off);
	if (r < 0 || !len)
		return r;
	do {
		n = pread(p->fd, buf, len, p->start + off);
	} while (n < 0 && errno == EINTR);
	if (n != (ssize_t)len)
		return record_error(p, n < 0 ? errno : EIO);
	r = crypt_storage_decrypt(p->crypto, off / SECTOR_SIZE, len, buf);
	if (r < 0) {
		explicit_bzero(buf, len);
		return record_error(p, EIO);
	}
	return (int)len;
}

int payload_write(struct payload *p, const char *buf, size_t len, off_t off)
{
	char *encrypted;
	ssize_t n;
	int r;

	if (p->readonly)
		return -EROFS;
	r = check_range(p, len, off);
	if (r < 0 || !len)
		return r;
	encrypted = malloc(len);
	if (!encrypted)
		return record_error(p, ENOMEM);
	crypt_backend_memcpy(encrypted, buf, len);
	r = crypt_storage_encrypt(p->crypto, off / SECTOR_SIZE, len, encrypted);
	if (r < 0)
		r = record_error(p, EIO);
	else {
		do {
			n = pwrite(p->fd, encrypted, len, p->start + off);
		} while (n < 0 && errno == EINTR);
		r = n == (ssize_t)len ? (int)len : record_error(p, n < 0 ? errno : EIO);
	}
	freezero(encrypted, len);
	return r;
}

int payload_sync(struct payload *p)
{
	/* Report size loss as an I/O error, including on idle mappings.
	 * Reserve sync errors for a failed barrier, which blocks detach. */
	(void)check_size(p);
	if (!p->readonly && fsync(p->fd) < 0)
		return record_error(p, errno);
	return 0;
}

void payload_destroy(struct payload *p)
{
	crypt_storage_destroy(p->crypto);
	p->crypto = NULL;
}
