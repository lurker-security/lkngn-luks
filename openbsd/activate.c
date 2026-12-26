// SPDX-License-Identifier: GPL-2.0-or-later
/* LUKS1 credential checks and activation for regular-file containers. */

#include <errno.h>
#include <limits.h>
#include <unistd.h>

#include "context.h"
#include "mapping.h"

static int activation_lock(struct crypt_device *cd, const char *name, uint32_t flags)
{
	struct mapping_paths paths;
	int r;

	if (flags & ~CRYPT_ACTIVATE_READONLY)
		return -ENOTSUP;
	if (!name)
		return lock_header(cd, O_RDONLY, LOCK_SH);
	r = mapping_paths(&paths, name);
	if (r < 0)
		return r;
	if (geteuid())
		return -EACCES;
	/* The helper serializes duplicate checks. Block metadata writes for the full mapping lifetime. */
	return lock_header(cd, flags & CRYPT_ACTIVATE_READONLY ? O_RDONLY : O_RDWR, LOCK_SH);
}

int crypt_activate_by_passphrase(struct crypt_device *cd, const char *name,
	int slot, const char *pass, size_t len, uint32_t flags)
{
	struct volume_key *vk = NULL;
	int r, unlocked;

	r = activation_lock(cd, name, flags);
	if (r < 0)
		return r;
	unlocked = unlock_slot(cd, slot, pass, len, &vk);
	if (unlocked >= 0 && name)
		r = mapping_launch(cd, name, vk, flags);
	crypt_free_volume_key(vk);
	return container_release(cd->dev, r < 0 ? r : unlocked);
}

int crypt_activate_by_volume_key(struct crypt_device *cd, const char *name,
	const char *key, size_t size, uint32_t flags)
{
	struct volume_key *vk = NULL;
	int r;

	if (!crypt_get_type(cd) || (!key && !cd->volume_key) ||
	    (key && size != cd->hdr.keyBytes))
		return -EINVAL;
	r = activation_lock(cd, name, flags);
	if (r < 0)
		return r;
	if (key) {
		vk = crypt_alloc_volume_key(size, key);
		r = vk ? LUKS_verify_volume_key(&cd->hdr, vk) : -ENOMEM;
	}
	if (!r && name)
		r = mapping_launch(cd, name, key ? vk : cd->volume_key, flags);
	crypt_free_volume_key(vk);
	return container_release(cd->dev, r);
}

int crypt_activate_by_keyfile_device_offset(struct crypt_device *cd, const char *name,
	int slot, const char *file, size_t size, uint64_t offset, uint32_t flags)
{
	char *pass = NULL;
	size_t len;
	int r;

	if (!crypt_get_type(cd) || !file || offset > INT64_MAX || size > INT_MAX)
		return -EINVAL;
	r = crypt_keyfile_device_read(cd, file, &pass, &len, offset, size, 0);
	if (!r)
		r = crypt_activate_by_passphrase(cd, name, slot, pass, len, flags);
	crypt_safe_free(pass);
	return r;
}

int crypt_activate_by_keyfile_offset(struct crypt_device *cd, const char *name,
	int slot, const char *file, size_t size, size_t offset, uint32_t flags)
{
	return crypt_activate_by_keyfile_device_offset(cd, name, slot, file, size, offset, flags);
}

int crypt_activate_by_keyfile(struct crypt_device *cd, const char *name,
	int slot, const char *file, size_t size, uint32_t flags)
{
	return crypt_activate_by_keyfile_device_offset(cd, name, slot, file, size, 0, flags);
}
