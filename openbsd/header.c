// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 header access through the public libcryptsetup API. */

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <uuid/uuid.h>
#include "context.h"

int accept_header(struct crypt_device *cd, const struct luks_phdr *hdr)
{
	struct crypt_pbkdf_type pbkdf = cd->pbkdf;
	uuid_t id;
	int i, r;

	/* No detached data device. Bound allocations before processing slots. */
	if (!hdr->cipherName[0] || !hdr->cipherMode[0] ||
	    crypt_is_cipher_null(hdr->cipherName) || uuid_parse(hdr->uuid, id))
		return -EINVAL;
	if (!hdr->payloadOffset || !hdr->mkDigestIterations ||
	    hdr->keyBytes > LUKS_MAX_KEYSLOT_SIZE / LUKS_STRIPES)
		return -EINVAL;
	for (i = 0; i < LUKS_NUMKEYS; i++) {
		if (hdr->keyblock[i].active != LUKS_KEY_ENABLED &&
		    hdr->keyblock[i].active != LUKS_KEY_DISABLED)
			return -EINVAL;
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

int crypt_set_uuid(struct crypt_device *cd, const char *uuid)
{
	struct luks_phdr hdr;
	int r;

	if (!crypt_get_type(cd))
		return -EINVAL;
	if (uuid && !strcmp(uuid, cd->hdr.uuid))
		return 0;
	if (!crypt_confirm(cd, "Change the UUID of this LUKS1 container?"))
		return -EPERM;
	r = lock_header(cd, O_RDWR, LOCK_EX);
	if (r < 0)
		return r;
	hdr = cd->hdr;
	r = LUKS_hdr_uuid_set(&hdr, uuid, cd);
	r = container_release(cd->dev, r);
	if (!r)
		cd->hdr = hdr;
	crypt_safe_memzero(&hdr, sizeof(hdr));
	return r;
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

int crypt_get_type_defaults(const char *type, struct crypt_type_defaults *defaults)
{
	if (!defaults || !type || strcmp(type, CRYPT_LUKS1))
		return -EINVAL;
	*defaults = (struct crypt_type_defaults) {
		.cipher = DEFAULT_LUKS1_CIPHER,
		.cipher_mode = DEFAULT_LUKS1_MODE,
		.hash = DEFAULT_LUKS1_HASH,
		.key_size = DEFAULT_LUKS1_KEYBITS
	};
	return 0;
}

int crypt_set_data_offset(struct crypt_device *cd, uint64_t offset)
{
	if (!cd || cd->loaded || offset > UINT32_MAX ||
	    offset % (LUKS_ALIGN_KEYSLOTS / SECTOR_SIZE))
		return -EINVAL;
	cd->data_offset = offset;
	return 0;
}

int crypt_format(struct crypt_device *cd, const char *type, const char *cipher,
	const char *mode, const char *uuid, const char *key, size_t key_size, void *params)
{
	const struct crypt_params_luks1 *p = params;
	struct crypt_pbkdf_type pbkdf;
	struct luks_phdr hdr;
	struct volume_key *vk;
	char name[LUKS_CIPHERNAME_L];
	size_t i;
	uint64_t size, alignment = DEFAULT_DISK_ALIGNMENT;
	int r;

	if (!cd || !cd->dev || cd->loaded || !type || !cipher || !mode)
		return -EINVAL;
	if (strcmp(type, CRYPT_LUKS1) || (p && p->data_device) ||
	    strcmp(cd->pbkdf.type, CRYPT_KDF_PBKDF2))
		return -ENOTSUP;
	if (strlen(cipher) >= LUKS_CIPHERNAME_L || strlen(mode) >= LUKS_CIPHERMODE_L ||
	    !crypt_is_cipher_valid(cipher))
		return -EINVAL;
	/* libgcrypt accepts mixed case. Write canonical kernel cipher names
	 * to new headers, even when the caller supplied an upper-case name. */
	for (i = 0; cipher[i]; i++)
		name[i] = tolower((unsigned char)cipher[i]);
	name[i] = '\0';
	cipher = name;
	if (crypt_is_cipher_null(cipher))
		return -EINVAL;
	if (strcmp(mode, "xts-plain64") || (key_size != 32 && key_size != 64))
		return -ENOTSUP;
	if (key && !timingsafe_bcmp(key, key + key_size / 2, key_size / 2))
		return -EINVAL;
	if (p && p->data_alignment) {
		if (p->data_alignment > UINT32_MAX || cd->data_offset % p->data_alignment)
			return -EINVAL;
		alignment = p->data_alignment * (uint64_t)SECTOR_SIZE;
	}

	pbkdf = cd->pbkdf;
	if (p && p->hash)
		pbkdf.hash = p->hash;
	if (!pbkdf.hash || strlen(pbkdf.hash) >= LUKS_HASHSPEC_L)
		return -EINVAL;
	r = init_pbkdf_type(cd, &pbkdf, CRYPT_LUKS1);
	if (r < 0)
		return r;
	r = crypt_check_cipher(cd, key_size, cipher, mode);
	if (r < 0)
		return r;
	vk = key ? crypt_alloc_volume_key(key_size, key) :
		   crypt_generate_volume_key(cd, key_size, KEY_QUALITY_KEY);
	if (!vk)
		return -ENOMEM;

	r = container_lock(cd->dev, O_RDWR, LOCK_EX);
	if (r < 0)
		goto out;
	r = LUKS_generate_phdr(&hdr, vk, cipher, mode, cd->pbkdf.hash, uuid,
			       cd->data_offset * SECTOR_SIZE, 0, alignment, cd);
	if (!r)
		r = device_size(cd->dev, &size);
	if (!r && size / SECTOR_SIZE <= hdr.payloadOffset)
		r = -ENOSPC;
	if (!r)
		r = accept_header(cd, &hdr);
	if (!r)
		r = LUKS_wipe_header_areas(&hdr, cd);
	if (!r)
		r = LUKS_write_phdr(&hdr, cd);
	r = container_release(cd->dev, r);
	if (!r) {
		cd->hdr = hdr;
		cd->volume_key = vk;
		vk = NULL;
	} else
		cd->loaded = false;
out:
	crypt_safe_memzero(&hdr, sizeof(hdr));
	crypt_free_volume_key(vk);
	return r;
}

/* Passphrase prompts and benchmarking can outlive a competing operation.
 * Revalidate under the same lock used for keyslot I/O and activation. */
int lock_header(struct crypt_device *cd, int mode, int lock)
{
	struct luks_phdr current;
	int r;

	if (!crypt_get_type(cd))
		return -EINVAL;
	r = container_lock(cd->dev, mode, lock);
	if (r < 0)
		return r;
	r = LUKS_read_phdr(&current, 1, 0, cd);
	if (!r && memcmp(&cd->hdr, &current, sizeof(current)))
		r = -ESTALE;
	crypt_safe_memzero(&current, sizeof(current));
	return r ? container_release(cd->dev, r) : 0;
}
