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
