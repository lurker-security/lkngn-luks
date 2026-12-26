/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OPENBSD_DEVICE_H
#define OPENBSD_DEVICE_H

#include "internal.h"

/* Open a fresh file description for each transaction. A mapping inherits
 * its own lock through the descriptor, independent of the caller's lifetime. */
int container_lock(struct device *dev, int mode, int lock);
int container_payload_fd(struct device *dev, int mode);
int container_release(struct device *dev, int result);

#endif
