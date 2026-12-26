// SPDX-License-Identifier: GPL-2.0-or-later
/* Partition traversal is only needed by the TCRYPT and OPAL code paths.
 * The LUKS1 backend addresses its backing provider from sector zero. */
#include <errno.h>
#include "internal.h"

int crypt_dev_is_partition(const char *path)
{
	return 0;
}

int crypt_dev_get_partition_number(const char *path)
{
	return -ENOTSUP;
}

uint64_t crypt_dev_partition_offset(const char *path)
{
	return 0;
}

char *crypt_get_partition_device(const char *path, uint64_t offset, uint64_t size)
{
	return NULL;
}

char *crypt_get_base_device(const char *path)
{
	return NULL;
}
