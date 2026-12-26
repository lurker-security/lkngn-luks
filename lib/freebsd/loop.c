// SPDX-License-Identifier: GPL-2.0-or-later
/* GEOM Gate works directly on the file, including for CLI path reporting. */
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
