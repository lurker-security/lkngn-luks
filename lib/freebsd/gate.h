// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef CRYPTSETUP_FREEBSD_GATE_H
#define CRYPTSETUP_FREEBSD_GATE_H

#include <sys/param.h>
#include <sys/ioctl.h>
#include <geom/gate/g_gate.h>
#include <stdbool.h>
#include <stdint.h>
#include "utils_crypt.h"
#include "libcryptsetup_macros.h"

/* Only public mapping properties. The key never enters GEOM configuration. */
struct gate_mapping {
	char name[NAME_MAX];
	char path[PATH_MAX];
	char uuid[37];
	char cipher[MAX_CIPHER_LEN];
	char mode[MAX_CIPHER_LEN];
	uint64_t offset; /* payload start in 512-byte sectors */
	uint64_t sectors;
	uint32_t key_bytes;
	bool readonly;
};

#define GATE_PREFIX "mapper/"
#define GATE_KEY_MAX 4096

/* Private socketpair protocol between libcryptsetup and its installed worker. */
#define GATE_CONTROL_FD 3
#define GATE_BACKING_FD 4
#define GATE_PROTOCOL 2
struct gate_start {
	uint32_t version;
	struct gate_mapping map;
	char key[GATE_KEY_MAX];
};

/* An id of zero means that no temporary vnode disk belongs to the mapping. */
struct gate_md {
	unsigned int unit;
	uint64_t id;
};

struct gate_state {
	struct gate_mapping map;
	struct gate_md md;
	int unit; /* GEOM Gate unit, distinct from md.unit. */
	pid_t worker;
	dev_t device;
	ino_t inode;
	bool busy;
	bool can_resize;
};

struct crypt_device;
int gate_launch(int fd, const struct gate_start *start);
int gate_control(struct crypt_device *cd);
int gate_lookup(const char *name, struct gate_state *state);
int gate_name(const char *name, char provider[NAME_MAX]);
int gate_encode(const struct gate_mapping *map, int fd, const struct gate_md *md,
		char info[G_GATE_INFOSIZE]);
int gate_decode(struct gate_state *state, const char *info);
/* Always call gate_md_detach after an attach attempt, even on error. */
int gate_md_attach(int ctl, struct gate_md *md, char *path, int backing, bool readonly);
int gate_md_grow(int ctl, const struct gate_md *md, off_t bytes);
int gate_md_detach(int ctl, const struct gate_md *md);

#endif
