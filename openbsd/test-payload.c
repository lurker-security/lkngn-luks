// SPDX-License-Identifier: GPL-2.0-or-later
#include <sys/stat.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "payload.h"

static void round_trip(const char *cipher)
{
	char tmp[] = "/tmp/cryptsetup-payload.XXXXXXXX";
	char key[64], data[1536], raw[1536], result[1536];
	const off_t start = 2 * 1024 * 1024;
	struct payload p;
	int fd = mkstemp(tmp), ro, rw;

	assert(fd >= 0 && !ftruncate(fd, start + sizeof(data)));
	ro = open(tmp, O_RDONLY);
	rw = open(tmp, O_RDWR | O_SYNC);
	assert(ro >= 0 && rw >= 0 && !unlink(tmp));
	arc4random_buf(key, sizeof(key));
	arc4random_buf(data, 512);
	memcpy(data + 512, data, 512);
	memcpy(data + 1024, data, 512);

	assert(payload_init(&p, fd, start, false, cipher, "xts-plain64", key, 64) == -EACCES);
	assert(!payload_init(&p, rw, start, false, cipher, "xts-plain64", key, 64));
	assert(p.size == sizeof(data));
	assert(payload_write(&p, data, 512, -512) == -EINVAL);
	assert(payload_write(&p, data, 512, 1) == -EINVAL);
	assert(payload_write(&p, data, 513, 0) == -EINVAL);
	assert(payload_write(&p, data, 1024, 1024) == -ENOSPC);
	assert(payload_write(&p, data, sizeof(data), 0) == sizeof(data));
	assert(!payload_sync(&p));
	assert(pread(fd, raw, sizeof(raw), start) == sizeof(raw));
	assert(memcmp(raw, data, 512) && memcmp(raw, raw + 512, 512));
	assert(payload_read(&p, result, 512, 512) == 512 && !memcmp(result, data, 512));
	assert(payload_read(&p, result, 512, p.size) == 0);
	payload_destroy(&p);

	assert(!payload_init(&p, ro, start, true, cipher, "xts-plain64", key, 64));
	assert(payload_write(&p, data, 512, 0) == -EROFS);
	assert(payload_read(&p, result, sizeof(result), 0) == sizeof(data));
	assert(!memcmp(result, data, sizeof(data)));
	assert(!ftruncate(fd, start + 512));
	assert(!payload_sync(&p) && p.io_error == EIO);
	assert(!ftruncate(fd, start + sizeof(data)));
	assert(payload_read(&p, result, 512, 0) == -EIO && p.io_error == EIO);
	payload_destroy(&p);
	explicit_bzero(key, sizeof(key));
	close(fd);
	close(ro);
	close(rw);
}

int main(void)
{
	assert(!crypt_backend_init());
	round_trip("aes");
	round_trip("serpent");
	round_trip("twofish");
	crypt_backend_destroy();
	puts("Sector I/O and range checks passed");
	return 0;
}
