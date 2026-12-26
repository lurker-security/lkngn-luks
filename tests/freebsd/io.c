// SPDX-License-Identifier: GPL-2.0-or-later
#include <sys/types.h>
#include <sys/bio.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "freebsd/io.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s failed\n", #x); return 1; } } while (0)

int main(void)
{
	char key[64], data[1024], plain[sizeof(data)], raw[sizeof(data)];
	struct gate_io io = { .start = 4096, .length = 4096, .capacity = sizeof(data) };
	struct g_gate_ctl_io bio = {
		.gctl_cmd = BIO_WRITE,
		.gctl_offset = 512,
		.gctl_length = sizeof(data),
		.gctl_data = data
	};
	FILE *f = tmpfile();

	CHECK(f);
	io.fd = io.file_fd = fileno(f);
	CHECK(!ftruncate(io.fd, io.start + io.length));
	arc4random_buf(plain, sizeof(plain));
	arc4random_buf(key, sizeof(key));
	CHECK(!crypt_backend_init());
	CHECK(!crypt_storage_init(&io.storage, 512, "aes", "xts-plain64", key, sizeof(key), false));

	memcpy(data, plain, sizeof(data));
	CHECK(!gate_io_request(&io, &bio));
	bio.gctl_cmd = BIO_FLUSH;
	/* Only an actual provider can complete DIOCGFLUSH. */
	CHECK(gate_io_request(&io, &bio) == ENOTTY);
	CHECK(pread(io.fd, raw, sizeof(raw), io.start + 512) == sizeof(raw));
	CHECK(memcmp(raw, plain, sizeof(raw)));
	CHECK(!crypt_storage_decrypt(io.storage, 1, sizeof(raw), raw));
	CHECK(!memcmp(raw, plain, sizeof(raw)));

	io.readonly = true;
	bio.gctl_cmd = BIO_WRITE;
	CHECK(gate_io_request(&io, &bio) == EROFS);
	bio.gctl_cmd = BIO_READ;
	memset(data, 0, sizeof(data));
	CHECK(!gate_io_request(&io, &bio));
	CHECK(!memcmp(data, plain, sizeof(plain)));

	bio.gctl_offset = -512;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_offset = INT64_MAX - 511;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_offset = 1;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_offset = io.length - 512;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_offset = 0;
	bio.gctl_length = 2048;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_length = 511;
	CHECK(gate_io_request(&io, &bio) == EINVAL);
	bio.gctl_length = 512;
	CHECK(!ftruncate(io.fd, io.start));
	CHECK(gate_io_request(&io, &bio) == EIO);
	io.readonly = false;
	bio.gctl_cmd = BIO_WRITE;
	CHECK(gate_io_request(&io, &bio) == EIO);
	bio.gctl_cmd = BIO_DELETE;
	CHECK(gate_io_request(&io, &bio) == EOPNOTSUPP);
	fclose(f);
	bio.gctl_cmd = BIO_FLUSH;
	CHECK(gate_io_request(&io, &bio) == EBADF);
	crypt_storage_destroy(io.storage);
	crypt_backend_destroy();
	return 0;
}
