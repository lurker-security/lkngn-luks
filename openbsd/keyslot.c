// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 passphrase and volume key operations. */

#include <errno.h>
#include <limits.h>
#include <strings.h>
#include "context.h"

int unlock_slot(struct crypt_device *cd, int slot, const char *pass, size_t len,
		struct volume_key **vk)
{
	int r;

	if (!pass || slot < CRYPT_ANY_SLOT || slot >= LUKS_NUMKEYS)
		return -EINVAL;
	/* Keep ENOENT for inactive slots. The crypto backend also returns
	 * ENOENT when it cannot find a requested algorithm. */
	if (slot == CRYPT_ANY_SLOT ? !LUKS_keyslot_active_count(&cd->hdr) :
	    crypt_keyslot_status(cd, slot) < CRYPT_SLOT_ACTIVE)
		return -ENOENT;

	r = LUKS_open_key_with_hdr(slot, pass, len, &cd->hdr, vk, cd);
	if (r == -ENOTSUP || r == -ENOENT) {
		log_err(cd, "Unsupported LUKS1 keyslot cipher %s.", cd->cipher_spec);
		return -ENOTSUP;
	}
	return r;
}

int crypt_volume_key_get(struct crypt_device *cd, int slot, char *key, size_t *size,
			 const char *pass, size_t len)
{
	struct volume_key *vk = NULL;
	int r;

	if (!crypt_get_type(cd) || !key || !size || (!pass && len))
		return -EINVAL;
	if (*size < cd->hdr.keyBytes)
		return -ENOMEM;
	r = lock_header(cd, O_RDONLY, LOCK_SH);
	if (r < 0)
		return r;
	if (pass)
		r = unlock_slot(cd, slot, pass, len, &vk);
	else if (!cd->volume_key)
		r = -ENOENT;

	r = container_release(cd->dev, r);
	if (r >= 0) {
		*size = cd->hdr.keyBytes;
		crypt_safe_memcpy(key, crypt_volume_key_get_key(pass ? vk : cd->volume_key), *size);
	}
	crypt_free_volume_key(vk);
	return r;
}

int crypt_volume_key_verify(struct crypt_device *cd, const char *key, size_t size)
{
	struct volume_key *vk;
	int r;

	if (!crypt_get_type(cd) || !key || size != cd->hdr.keyBytes)
		return -EINVAL;
	vk = crypt_alloc_volume_key(size, key);
	if (!vk)
		return -ENOMEM;
	r = LUKS_verify_volume_key(&cd->hdr, vk);
	crypt_free_volume_key(vk);
	return r;
}

/* LUKS_set_key writes and syncs AF material before publishing the slot.
 * Keep changes local until both writes succeed and the header is re-read. */
static int set_slot(struct crypt_device *cd, int slot, struct volume_key *vk,
		    const char *pass, size_t len)
{
	struct luks_phdr hdr = cd->hdr;
	int r;

	if (!pass || !len || !vk || !cd->pbkdf.hash ||
	    strcmp(cd->pbkdf.type, CRYPT_KDF_PBKDF2) ||
	    strcasecmp(cd->pbkdf.hash, hdr.hashSpec))
		return -EINVAL;
	if (slot == CRYPT_ANY_SLOT) {
		slot = LUKS_keyslot_find_empty(&hdr);
		if (slot < 0)
			return -ENOSPC;
	}
	if (slot < 0 || slot >= LUKS_NUMKEYS)
		return -EINVAL;
	if (LUKS_keyslot_info(&hdr, slot) != CRYPT_SLOT_INACTIVE)
		return -EEXIST;

	r = LUKS_set_key(slot, pass, len, &hdr, vk, cd);
	if (!r)
		cd->hdr = hdr;
	crypt_safe_memzero(&hdr, sizeof(hdr));
	return r < 0 ? r : slot;
}

int crypt_keyslot_add_by_volume_key(struct crypt_device *cd, int slot,
	const char *key, size_t size, const char *pass, size_t len)
{
	struct volume_key *vk = NULL;
	int r;

	if (!crypt_get_type(cd) || (!key && !cd->volume_key) ||
	    (key && size != cd->hdr.keyBytes))
		return -EINVAL;
	r = lock_header(cd, O_RDWR, LOCK_EX);
	if (r < 0)
		return r;
	if (key) {
		vk = crypt_alloc_volume_key(size, key);
		r = vk ? LUKS_verify_volume_key(&cd->hdr, vk) : -ENOMEM;
	}
	if (!r)
		r = set_slot(cd, slot, key ? vk : cd->volume_key, pass, len);
	crypt_free_volume_key(vk);
	return container_release(cd->dev, r);
}

int crypt_keyslot_add_by_passphrase(struct crypt_device *cd, int slot,
	const char *pass, size_t len, const char *new_pass, size_t new_len)
{
	struct volume_key *vk = NULL;
	int r;

	r = lock_header(cd, O_RDWR, LOCK_EX);
	if (r < 0)
		return r;
	if (LUKS_keyslot_active_count(&cd->hdr))
		r = unlock_slot(cd, CRYPT_ANY_SLOT, pass, len, &vk);
	if (r >= 0)
		r = set_slot(cd, slot, vk ? vk : cd->volume_key, new_pass, new_len);
	crypt_free_volume_key(vk);
	return container_release(cd->dev, r);
}

int crypt_keyslot_add_by_keyfile_device_offset(struct crypt_device *cd, int slot,
	const char *file, size_t size, uint64_t offset,
	const char *new_file, size_t new_size, uint64_t new_offset)
{
	char *pass = NULL, *new_pass = NULL;
	size_t len, new_len;
	int r;

	if (!crypt_get_type(cd) || !file || !new_file ||
	    size > INT_MAX || new_size > INT_MAX ||
	    offset > INT64_MAX || new_offset > INT64_MAX)
		return -EINVAL;
	r = crypt_keyfile_device_read(cd, file, &pass, &len, offset, size, 0);
	if (!r)
		r = crypt_keyfile_device_read(cd, new_file, &new_pass, &new_len, new_offset, new_size, 0);
	if (!r)
		r = crypt_keyslot_add_by_passphrase(cd, slot, pass, len, new_pass, new_len);
	crypt_safe_free(new_pass);
	crypt_safe_free(pass);
	return r;
}

int crypt_keyslot_add_by_keyfile_offset(struct crypt_device *cd, int slot,
	const char *file, size_t size, size_t offset,
	const char *new_file, size_t new_size, size_t new_offset)
{
	return crypt_keyslot_add_by_keyfile_device_offset(cd, slot, file, size, offset,
							 new_file, new_size, new_offset);
}

int crypt_keyslot_add_by_keyfile(struct crypt_device *cd, int slot,
	const char *file, size_t size, const char *new_file, size_t new_size)
{
	return crypt_keyslot_add_by_keyfile_device_offset(cd, slot, file, size, 0,
							 new_file, new_size, 0);
}

/* Caller holds the exclusive metadata lock. Keep at least one slot active. */
static int destroy_slot(struct crypt_device *cd, int slot)
{
	struct luks_phdr hdr = cd->hdr;
	crypt_keyslot_info state = LUKS_keyslot_info(&hdr, slot);
	int r;

	if (state == CRYPT_SLOT_ACTIVE_LAST)
		return -EPERM;
	if (state != CRYPT_SLOT_ACTIVE)
		return -EINVAL;
	r = LUKS_del_key(slot, &hdr, cd);
	if (!r)
		cd->hdr = hdr;
	crypt_safe_memzero(&hdr, sizeof(hdr));
	return r;
}

int crypt_keyslot_destroy(struct crypt_device *cd, int slot)
{
	int r = lock_header(cd, O_RDWR, LOCK_EX);

	if (r < 0)
		return r;
	r = destroy_slot(cd, slot);
	return container_release(cd->dev, r);
}

static int install_verified(struct crypt_device *cd, int slot, struct volume_key *vk,
			    const char *pass, size_t len)
{
	struct volume_key *check = NULL;
	int r = set_slot(cd, slot, vk, pass, len);

	if (r < 0)
		return r;
	slot = r;
	r = unlock_slot(cd, slot, pass, len, &check);
	if (r >= 0 && (crypt_volume_key_length(check) != crypt_volume_key_length(vk) ||
	    timingsafe_bcmp(crypt_volume_key_get_key(check), crypt_volume_key_get_key(vk),
			    crypt_volume_key_length(vk))))
		r = -EIO;
	crypt_free_volume_key(check);
	return r;
}

int crypt_keyslot_change_by_passphrase(struct crypt_device *cd, int old_slot, int new_slot,
	const char *pass, size_t len, const char *new_pass, size_t new_len)
{
	struct volume_key *vk = NULL;
	int r, spare;

	r = lock_header(cd, O_RDWR, LOCK_EX);
	if (r < 0)
		return r;
	r = unlock_slot(cd, old_slot, pass, len, &vk);
	if (r < 0)
		goto out;
	old_slot = r;
	/* Refuse an in-place overwrite without a verified replacement. If
	 * interrupted after this point the replacement may occupy a spare slot. */
	r = install_verified(cd, new_slot == old_slot ? CRYPT_ANY_SLOT : new_slot,
			     vk, new_pass, new_len);
	if (r < 0)
		goto out;
	spare = r;
	r = destroy_slot(cd, old_slot);
	if (r < 0)
		goto out;
	if (new_slot == old_slot) {
		/* Preserve an explicitly requested slot number without exchanging
		 * key material offsets or overwriting the only usable credential. */
		r = install_verified(cd, old_slot, vk, new_pass, new_len);
		if (r < 0)
			goto out;
		r = destroy_slot(cd, spare);
		if (r < 0)
			goto out;
		r = old_slot;
	} else
		r = spare;
out:
	crypt_free_volume_key(vk);
	return container_release(cd->dev, r);
}
