// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef CRYPTSETUP_FREEBSD_IO_H
#define CRYPTSETUP_FREEBSD_IO_H

#include "gate.h"
#include "crypto_backend/crypto_backend.h"

struct gate_io {
	int fd;        /* Native disk, including a temporary MD_VNODE. */
	int file_fd;   /* Locked original file, or -1 for a supplied disk. */
	bool readonly;
	off_t start, length; /* bytes */
	size_t capacity;
	struct crypt_storage *storage;
};

/* GEOM consumes positive errno values in gctl_error. */
int gate_io_sync(const struct gate_io *io);
int gate_io_request(const struct gate_io *io, struct g_gate_ctl_io *bio);

#endif
