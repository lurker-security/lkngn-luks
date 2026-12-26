// SPDX-License-Identifier: GPL-2.0-or-later
/* Query the live worker and kernel disk, independent of the backing path. */

#include <errno.h>
#include "libcryptsetup_macros.h"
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
