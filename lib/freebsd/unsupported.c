// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The common library still exports its full ABI. These internal mapping
 * operations need Linux-specific targets or control messages. Fail closed.
 */
#include <errno.h>
#include "internal.h"

int dm_reload_device(struct crypt_device *cd, const char *name,
		     struct crypt_dm_active_device *dmd, uint64_t flags, unsigned resume)
{
	return -ENOTSUP;
}

int dm_suspend_device(struct crypt_device *cd, const char *name, uint64_t flags)
{
	return -ENOTSUP;
}

int dm_resume_device(struct crypt_device *cd, const char *name, uint64_t flags)
{
	return -ENOTSUP;
}

int dm_resume_and_reinstate_key(struct crypt_device *cd, const char *name,
				const struct volume_key *vk)
{
	return -ENOTSUP;
}

int dm_cancel_deferred_removal(struct crypt_device *cd, const char *name)
{
	return -ENOTSUP;
}

int dm_error_device(struct crypt_device *cd, const char *name)
{
	return -ENOTSUP;
}

int dm_clear_device(struct crypt_device *cd, const char *name)
{
	return -ENOTSUP;
}

int dm_status_verity_ok(struct crypt_device *cd, const char *name)
{
	return -ENOTSUP;
}

int dm_status_verity_repaired(struct crypt_device *cd, const char *name, uint64_t *repaired)
{
	return -ENOTSUP;
}

int dm_status_integrity_failures(struct crypt_device *cd, const char *name, uint64_t *count)
{
	return -ENOTSUP;
}

int dm_get_iname(const char *name, char **iname, bool with_path)
{
	return -ENOTSUP;
}

char *dm_get_active_iname(struct crypt_device *cd, const char *name)
{
	return NULL;
}

int dm_verity_target_set(struct dm_target *tgt, uint64_t start, uint64_t size,
	struct device *data, struct device *hash, struct device *fec,
	const char *root_hash, uint32_t hash_size, const char *sig,
	uint64_t offset, uint64_t blocks, struct crypt_params_verity *vp)
{
	return -ENOTSUP;
}

int dm_integrity_target_set(struct crypt_device *cd,
	struct dm_target *tgt, uint64_t start, uint64_t size,
	struct device *meta, struct device *data, uint64_t tag_size,
	uint64_t offset, uint32_t sector_size, struct volume_key *vk,
	struct volume_key *journal_key, struct volume_key *mac_key,
	const struct crypt_params_integrity *ip)
{
	return -ENOTSUP;
}

int dm_linear_target_set(struct dm_target *tgt, uint64_t start, uint64_t size,
			 struct device *data, uint64_t offset)
{
	return -ENOTSUP;
}

int dm_zero_target_set(struct dm_target *tgt, uint64_t start, uint64_t size)
{
	return -ENOTSUP;
}

int lookup_dm_dev_by_uuid(struct crypt_device *cd, const char *uuid, const char *type)
{
	return -ENOTSUP;
}
