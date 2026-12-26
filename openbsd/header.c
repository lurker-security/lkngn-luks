// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 header access through the public libcryptsetup API. */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "context.h"

static int accept_header(struct crypt_device *cd, const struct luks_phdr *hdr)
{
	struct crypt_pbkdf_type pbkdf = cd->pbkdf;
	int i, r;

	/* No detached data device. Bound allocations before processing slots. */
	if (!hdr->payloadOffset || !hdr->mkDigestIterations ||
	    hdr->keyBytes > LUKS_MAX_KEYSLOT_SIZE / LUKS_STRIPES)
		return -EINVAL;
	for (i = 0; i < LUKS_NUMKEYS; i++) {
		if (hdr->keyblock[i].active == LUKS_KEY_ENABLED &&
		    !hdr->keyblock[i].passwordIterations)
			return -EINVAL;
	}

	if (strcmp(pbkdf.type, CRYPT_KDF_PBKDF2))
		pbkdf = *crypt_get_pbkdf_default(CRYPT_LUKS1);
	pbkdf.hash = hdr->hashSpec;
	r = init_pbkdf_type(cd, &pbkdf, CRYPT_LUKS1);
	if (r < 0)
		return r;
	r = snprintf(cd->cipher_spec, sizeof(cd->cipher_spec), "%s-%s",
		     hdr->cipherName, hdr->cipherMode);
	if (r < 0 || (size_t)r >= sizeof(cd->cipher_spec))
		return -EINVAL;
	cd->hdr = *hdr;
	cd->loaded = true;
	return 0;
}

int crypt_load(struct crypt_device *cd, const char *type, void *params)
{
	struct luks_phdr hdr;
	int r;

	if (!cd || !cd->dev)
		return -EINVAL;
	if (params || (type && strcmp(type, CRYPT_LUKS1)))
		return -ENOTSUP;

	r = container_lock(cd->dev, O_RDONLY, LOCK_SH);
	if (r < 0)
		return r;
	cd->loaded = false;
	crypt_free_volume_key(cd->volume_key);
	cd->volume_key = NULL;
	r = LUKS_read_phdr(&hdr, type != NULL, 0, cd);
	if (!r)
		r = accept_header(cd, &hdr);
	crypt_safe_memzero(&hdr, sizeof(hdr));
	return container_release(cd->dev, r);
}

int crypt_dump(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? LUKS_dump(cd, &cd->hdr) : -EINVAL;
}

const char *crypt_get_cipher(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->hdr.cipherName : NULL;
}

const char *crypt_get_cipher_mode(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->hdr.cipherMode : NULL;
}

const char *crypt_get_uuid(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->hdr.uuid : NULL;
}

uint64_t crypt_get_data_offset(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->hdr.payloadOffset : 0;
}

uint64_t crypt_get_iv_offset(struct crypt_device *cd)
{
	return 0;
}

int crypt_get_volume_key_size(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->hdr.keyBytes : 0;
}

int crypt_get_sector_size(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? SECTOR_SIZE : -EINVAL;
}

int crypt_keyslot_max(const char *type)
{
	return type && !strcmp(type, CRYPT_LUKS1) ? LUKS_NUMKEYS : -EINVAL;
}

crypt_keyslot_info crypt_keyslot_status(struct crypt_device *cd, int slot)
{
	return crypt_get_type(cd) ? LUKS_keyslot_info(&cd->hdr, slot) : CRYPT_SLOT_INVALID;
}

int crypt_keyslot_get_pbkdf(struct crypt_device *cd, int slot, struct crypt_pbkdf_type *pbkdf)
{
	if (!crypt_get_type(cd) || !pbkdf)
		return -EINVAL;
	return LUKS_keyslot_pbkdf(&cd->hdr, slot, pbkdf);
}

int crypt_keyslot_area(struct crypt_device *cd, int slot, uint64_t *offset, uint64_t *length)
{
	if (!crypt_get_type(cd) || !offset || !length)
		return -EINVAL;
	return LUKS_keyslot_area(&cd->hdr, slot, offset, length);
}

int crypt_keyslot_get_key_size(struct crypt_device *cd, int slot)
{
	if (!crypt_get_type(cd) || slot < 0 || slot >= LUKS_NUMKEYS)
		return -EINVAL;
	return cd->hdr.keyBytes;
}

const char *crypt_keyslot_get_encryption(struct crypt_device *cd, int slot, size_t *size)
{
	if (!crypt_get_type(cd) || !size ||
	    (slot != CRYPT_ANY_SLOT && crypt_keyslot_status(cd, slot) < CRYPT_SLOT_ACTIVE))
		return NULL;
	*size = cd->hdr.keyBytes;
	return cd->cipher_spec;
}
