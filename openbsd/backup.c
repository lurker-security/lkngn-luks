// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 backups contain all keyslots, including disabled areas. */

#include <errno.h>
#include <string.h>
#include "context.h"

/* Bound the upstream single-buffer operations even for sparse files with
 * very large gaps between keyslots. Allow the full LUKS1 keyslot sizes. */
#define MAX_HEADER_BYTES (LUKS_ALIGN_KEYSLOTS + \
	LUKS_NUMKEYS * (LUKS_MAX_KEYSLOT_SIZE + LUKS_ALIGN_KEYSLOTS))

int crypt_header_backup(struct crypt_device *cd, const char *type, const char *path)
{
	int r;

	if (!cd || !cd->dev || !path || !*path)
		return -EINVAL;
	if (type && strcmp(type, CRYPT_LUKS1))
		return -ENOTSUP;
	if (!crypt_get_type(cd)) {
		r = crypt_load(cd, CRYPT_LUKS1, NULL);
		if (r < 0)
			return r;
	}
	r = lock_header(cd, O_RDONLY, LOCK_SH);
	if (r < 0)
		return r;
	if (LUKS_device_sectors(&cd->hdr) > MAX_HEADER_BYTES / SECTOR_SIZE)
		r = -EFBIG;
	else
		r = LUKS_hdr_backup(path, cd);
	return container_release(cd->dev, r);
}

/* The backup may come from a platform with a different page size. A full
 * data image is not a backup. Never let a restore extend the target file. */
static int check_backup(struct crypt_device *source)
{
	struct luks_phdr *hdr = &source->hdr;
	uint64_t bytes = LUKS_device_sectors(hdr) * SECTOR_SIZE, size;
	int r;

	if (bytes > MAX_HEADER_BYTES)
		return -EFBIG;
	r = device_size(source->dev, &size);
	if (r < 0)
		return r;
	if (size < bytes || size > size_round_up(bytes, 65536) ||
	    !LUKS_keyslot_active_count(hdr) || crypt_is_cipher_null(hdr->cipherName))
		return -EINVAL;
	return crypt_check_cipher(source, hdr->keyBytes, hdr->cipherName, hdr->cipherMode);
}

static int check_target(struct crypt_device *cd, const struct luks_phdr *backup)
{
	const char magic[] = LUKS_MAGIC;
	struct luks_phdr current = { 0 };
	uint64_t size;
	int r;

	r = device_size(cd->dev, &size);
	if (r < 0)
		return r;
	if (size / SECTOR_SIZE <= backup->payloadOffset)
		return -ENOSPC;
	r = LUKS_read_phdr(&current, 0, 0, cd);
	if (!r) {
		/* A keyslot rollback must preserve the payload identity. */
		if (current.payloadOffset != backup->payloadOffset ||
		    current.keyBytes != backup->keyBytes ||
		    strcmp(current.uuid, backup->uuid) ||
		    strcmp(current.cipherName, backup->cipherName) ||
		    strcmp(current.cipherMode, backup->cipherMode) ||
		    strcmp(current.hashSpec, backup->hashSpec) ||
		    current.mkDigestIterations != backup->mkDigestIterations ||
		    memcmp(current.mkDigest, backup->mkDigest, LUKS_DIGESTSIZE) ||
		    memcmp(current.mkDigestSalt, backup->mkDigestSalt, LUKS_SALTSIZE)) {
			log_err(cd, "Header backup belongs to a different LUKS1 container.");
			r = -EINVAL;
		}
	} else if (r == -EINVAL && (memcmp(current.magic, magic, LUKS_MAGIC_L) ||
		   current.version == 1)) {
		/* A destroyed header cannot identify its payload. The upstream
		 * restore routine requests confirmation before writing. */
		r = 0;
	}
	crypt_safe_memzero(&current, sizeof(current));
	return r;
}

int crypt_header_restore(struct crypt_device *cd, const char *type, const char *path)
{
	struct crypt_device *source;
	struct luks_phdr restored;
	int r;

	if (!cd || !cd->dev || !path || !*path)
		return -EINVAL;
	if (type && strcmp(type, CRYPT_LUKS1))
		return -ENOTSUP;
	r = crypt_init(&source, path);
	if (r < 0)
		return r;
	r = crypt_load(source, CRYPT_LUKS1, NULL);
	if (!r)
		r = lock_header(source, O_RDONLY, LOCK_SH);
	if (r < 0)
		goto out;
	r = check_backup(source);
	if (!r)
		r = cd->loaded ? lock_header(cd, O_RDWR, LOCK_EX) :
				 container_lock(cd->dev, O_RDWR, LOCK_EX);
	if (r < 0)
		goto release;
	r = check_target(cd, &source->hdr);
	if (!r) {
		r = LUKS_hdr_restore(source->dev, &restored, cd);
		cd->loaded = false;
		crypt_free_volume_key(cd->volume_key);
		cd->volume_key = NULL;
		if (!r)
			r = accept_header(cd, &restored);
		crypt_safe_memzero(&restored, sizeof(restored));
	}
	r = container_release(cd->dev, r);
release:
	r = container_release(source->dev, r);
out:
	crypt_free(source);
	return r;
}
