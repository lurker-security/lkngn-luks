/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OPENBSD_MAPPING_H
#define OPENBSD_MAPPING_H

#include <sys/types.h>
#include <limits.h>
#include <stdbool.h>
#include "luks1/luks.h"
#include "vnd.h"

#define MAPPING_ROOT "/var/run/cryptsetup"
#define MAPPING_VERSION 3
#define MAPPING_NAME_LEN 65
#define MAPPING_CONTROL_FD 3
#define MAPPING_IMAGE_FD 4

/* Local process communication only. The in-memory /info file contains no
 * key material. Nothing here is part of the LUKS1 on-disk format. */
struct mapping_info {
	uint32_t version;
	uint32_t flags;
	uint32_t key_bytes;
	int io_error;
	int sync_error;
	pid_t worker;
	dev_t image_dev;
	ino_t image_ino;
	off_t start;
	off_t size;
	char name[MAPPING_NAME_LEN];
	char path[PATH_MAX];
	char cipher[LUKS_CIPHERNAME_L];
	char mode[LUKS_CIPHERMODE_L];
	char uuid[UUID_STRING_L];
};

struct mapping_paths {
	char base[sizeof(MAPPING_ROOT) + MAPPING_NAME_LEN];
	char dir[sizeof(MAPPING_ROOT) + MAPPING_NAME_LEN + 5];
	char disk[sizeof(MAPPING_ROOT) + MAPPING_NAME_LEN + 10];
	char info[sizeof(MAPPING_ROOT) + MAPPING_NAME_LEN + 10];
};

int bridge_serve(const char *dir, const struct mapping_info *info, int ready);
int mapping_launch(struct crypt_device *cd, const char *name, const struct volume_key *vk,
		   uint32_t flags);
int mapping_paths(struct mapping_paths *paths, const char *name);
int mapping_set_unit(struct mapping_paths *paths, int unit);
int mapping_lookup(struct mapping_paths *paths);
int mapping_lock(void);
int mapping_check_fuse(bool recovering);
int mapping_unit_count(int unit);
int mapping_mounted(const struct mapping_paths *paths);
int mapping_read(const struct mapping_paths *paths, struct mapping_info *info);
int mapping_check_image(struct mapping_info *info, int fd);
int mapping_query(const char *name, struct mapping_info *info, int *unit, bool *busy);

#endif
