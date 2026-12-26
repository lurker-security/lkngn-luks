// SPDX-License-Identifier: GPL-2.0-or-later
/* Translate the common mapping interface to a single LUKS1 data segment. */
#include <errno.h>
#include "internal.h"

const char *dm_get_dir(void)
{
	return "/dev/mapper";
}

int dm_flags(struct crypt_device *cd, dm_target_type target, uint64_t *flags)
{
	*flags = 0;
	if (target != DM_CRYPT)
		return -ENOTSUP;
	*flags = DM_PLAIN64_SUPPORTED;
	return 0;
}

void dm_backend_exit(void)
{
	/* Mapping lifetime is independent of the calling process. */
}

int dm_device_deps(struct crypt_device *cd, const char *name, const char *prefix,
		   char **names, size_t count)
{
	/* No stacked targets or hidden subdevices. */
	if (count)
		names[0] = NULL;
	return 0;
}

int dm_targets_allocate(struct dm_target *first, unsigned count)
{
	return count == 1 ? 0 : -ENOTSUP;
}

void dm_targets_free(struct crypt_device *cd, struct crypt_dm_active_device *dmd)
{
	struct dm_target *t = &dmd->segment;

	/* During activation these pointers are borrowed from the caller. */
	if (t->direction == TARGET_QUERY) {
		device_free(cd, t->data_device);
		crypt_free_volume_key(t->u.crypt.vk);
		free(CONST_CAST(void *)t->u.crypt.cipher);
	}
	memset(t, 0, sizeof(*t));
}

int dm_crypt_target_set(struct dm_target *t, uint64_t start, uint64_t size,
	struct device *data, struct volume_key *vk, const char *cipher,
	uint64_t iv_offset, uint64_t offset, const char *integrity,
	uint32_t integrity_key_size, uint32_t tag_size, uint32_t sector_size)
{
	if (start || iv_offset || integrity || integrity_key_size || tag_size ||
	    sector_size != SECTOR_SIZE)
		return -ENOTSUP;

	*t = (struct dm_target) {
		.type = DM_CRYPT,
		.direction = TARGET_SET,
		.size = size,
		.data_device = data,
		.u.crypt = {
			.cipher = cipher,
			.vk = vk,
			.offset = offset,
			.sector_size = sector_size
		}
	};
	return 0;
}

/* There is no DM UUID on FreeBSD. For the common activation code return
 * the type prefix followed by the original, hyphenated LUKS UUID. */
int dm_uuid_type_cmp(const char *id, const char *type)
{
	size_t n = strlen(type);

	return id && !strncmp(id, type, n) && id[n] == '-' ? 0 : -ENODEV;
}

int dm_uuid_cmp(const char *id, const char *uuid)
{
	if (!uuid || dm_uuid_type_cmp(id, CRYPT_LUKS1))
		return -EINVAL;
	return strcmp(id + sizeof(CRYPT_LUKS1), uuid) ? -EINVAL : 0;
}
