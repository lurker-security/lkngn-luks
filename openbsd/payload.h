/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OPENBSD_PAYLOAD_H
#define OPENBSD_PAYLOAD_H

#include <sys/types.h>
#include <stdbool.h>
#include "crypto_backend/crypto_backend.h"

struct payload {
	struct crypt_storage *crypto;
	int fd;
	off_t start;
	off_t size;
	bool readonly;
	bool truncated;
	int io_error;
};

int payload_init(struct payload *p, int fd, off_t start, bool readonly,
		 const char *cipher, const char *mode, const char *key, size_t key_size);
int payload_read(struct payload *p, char *buf, size_t len, off_t off);
int payload_write(struct payload *p, const char *buf, size_t len, off_t off);
int payload_sync(struct payload *p);
void payload_destroy(struct payload *p);

#endif
