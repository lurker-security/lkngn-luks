// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef CRYPTSETUP_FREEBSD_DEVICE_H
#define CRYPTSETUP_FREEBSD_DEVICE_H

#include <stdbool.h>

struct crypt_device;
struct device;

/* The caller owns this descriptor, including its exclusive flock. */
int freebsd_open_payload(struct crypt_device *cd, struct device *dev, bool readonly);

#endif
