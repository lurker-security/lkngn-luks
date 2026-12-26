/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OPENBSD_VND_H
#define OPENBSD_VND_H

#include <sys/types.h>
#include <stdbool.h>

#define VND_BLOCK "/dev/vnd%dc"
#define VND_RAW "/dev/rvnd%dc"

int vnd_check(const char *disk, int unit);
int vnd_available(int first);
int vnd_attach(const char *disk, off_t size, int unit);
int vnd_busy(int unit, int control);
int vnd_detach(const char *disk, int unit, bool disconnected);

#endif
