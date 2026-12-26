// SPDX-License-Identifier: GPL-2.0-or-later
/* Query the live worker and kernel disk, independent of the backing path. */

#include <errno.h>
#include "libcryptsetup_macros.h"
#include "context.h"
#include "mapping.h"

crypt_status_info crypt_status(struct crypt_device *cd, const char *name)
{
	struct mapping_info info;
	bool busy;
	int unit, r;

	r = mapping_query(name, &info, &unit, &busy);
	if (r == -ENODEV)
		return CRYPT_INACTIVE;
	if (r < 0)
		return CRYPT_INVALID;
	return busy ? CRYPT_BUSY : CRYPT_ACTIVE;
}

int crypt_get_active_device(struct crypt_device *cd, const char *name,
			    struct crypt_active_device *cad)
{
	struct mapping_info info;
	int unit, r;

	if (!cad)
		return -EINVAL;
	r = mapping_query(name, &info, &unit, NULL);
	if (r < 0)
		return r;
	*cad = (struct crypt_active_device) {
		.offset = info.start / SECTOR_SIZE,
		.iv_offset = 0,
		.size = info.size / SECTOR_SIZE,
		.flags = info.flags
	};
	return 0;
}

int crypt_init_by_name_and_header(struct crypt_device **out, const char *name,
				  const char *header)
{
	struct crypt_device *cd = NULL;
	struct mapping_info info;
	int unit, r;

	if (!out)
		return -EINVAL;
	*out = NULL;
	if (header)
		return -ENOTSUP;
	r = mapping_query(name, &info, &unit, NULL);
	if (r < 0)
		return r;
	r = crypt_init(&cd, info.path);
	if (!r && container_matches(cd->dev, info.image_dev, info.image_ino) &&
	    !crypt_load(cd, CRYPT_LUKS1, NULL) && !strcmp(info.uuid, crypt_get_uuid(cd))) {
		*out = cd;
		return 0;
	}

	/* The file may have moved while active. The public API still permits
	 * a context without a type for status and deactivation in that case. */
	crypt_free(cd);
	return r == -ENOMEM ? r : crypt_init(out, NULL);
}

int crypt_init_by_name(struct crypt_device **out, const char *name)
{
	return crypt_init_by_name_and_header(out, name, NULL);
}
