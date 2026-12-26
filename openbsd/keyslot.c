// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 passphrase and volume key operations. */

#include <errno.h>
#include "context.h"

int unlock_slot(struct crypt_device *cd, int slot, const char *pass, size_t len,
		struct volume_key **vk)
{
	if (!pass || slot < CRYPT_ANY_SLOT || slot >= LUKS_NUMKEYS)
		return -EINVAL;
	return LUKS_open_key_with_hdr(slot, pass, len, &cd->hdr, vk, cd);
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
