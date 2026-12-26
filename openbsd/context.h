/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OPENBSD_CONTEXT_H
#define OPENBSD_CONTEXT_H

#include "device.h"
#include "luks1/luks.h"

struct crypt_device {
	struct device *dev;
	struct luks_phdr hdr;
	struct crypt_pbkdf_type pbkdf;
	struct volume_key *volume_key;
	char cipher_spec[LUKS_CIPHERNAME_L + LUKS_CIPHERMODE_L];
	uint64_t data_offset;
	bool loaded;

	void (*log)(int level, const char *msg, void *usrptr);
	void *log_usrptr;
	int (*confirm)(const char *msg, void *usrptr);
	void *confirm_usrptr;
};

int accept_header(struct crypt_device *cd, const struct luks_phdr *hdr);
int lock_header(struct crypt_device *cd, int mode, int lock);
int unlock_slot(struct crypt_device *cd, int slot, const char *pass, size_t len,
		struct volume_key **vk);

#endif
