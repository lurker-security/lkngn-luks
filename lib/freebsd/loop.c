// SPDX-License-Identifier: GPL-2.0-or-later
/* Temporary vnode disks are private to the worker. Report the original
 * backing path, without Linux loop-device discovery. */
#include <errno.h>
#include <stddef.h>
#include "utils_loop.h"

char *crypt_loop_backing_file(const char *path)
{
	return NULL;
}

int crypt_loop_device(const char *path)
{
	return 0;
}

int crypt_loop_resize(const char *path)
{
	return -ENOTSUP;
}
