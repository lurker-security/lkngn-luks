// SPDX-License-Identifier: GPL-2.0-or-later
/* Public, transient GEOM information for status and close. */
#include <sys/stat.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "gate.h"
#include "crypto_backend/crypto_backend.h"

#define INFO_TAG "cryptsetup-LUKS1-v3"
#define LETTERS "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

int gate_name(const char *name, char provider[NAME_MAX])
{
	size_t len;

	if (!name)
		return -EINVAL;
	if (!strncmp(name, "/dev/" GATE_PREFIX, strlen("/dev/" GATE_PREFIX)))
		name += strlen("/dev/" GATE_PREFIX);

	len = strlen(name);
	if (!len || len >= DM_NAME_LEN || !strcmp(name, ".") || !strcmp(name, "..") ||
	    strspn(name, LETTERS "_+.-") != len)
		return -EINVAL;

	strlcpy(provider, GATE_PREFIX, NAME_MAX);
	strlcat(provider, name, NAME_MAX);
	return 0;
}

static bool valid_algorithm(const char *s)
{
	return *s && !s[strspn(s, LETTERS "_+.:,()-")];
}

int gate_encode(const struct gate_mapping *map, int fd, const struct gate_md *md,
		char info[G_GATE_INFOSIZE])
{
	struct stat st;
	uuid_t uuid;
	char *path;
	int r;

	/* GEOM inserts this field into XML verbatim. Encode arbitrary paths. */
	if (uuid_parse(map->uuid, uuid) || !valid_algorithm(map->cipher) ||
	    !valid_algorithm(map->mode) || map->path[0] != '/')
		return -EINVAL;
	if (fstat(fd, &st))
		return -errno;
	r = crypt_base64_encode(&path, NULL, map->path, strlen(map->path));
	if (r)
		return r;
	r = snprintf(info, G_GATE_INFOSIZE, INFO_TAG " %u %" PRIu64 " %d %ju %ju %" PRIu64 " %u %s %s %s %s",
		     md->unit, md->id, getpid(), (uintmax_t)st.st_dev, (uintmax_t)st.st_ino, map->offset,
		     map->key_bytes, map->uuid, map->cipher, map->mode, path);
	free(path);
	return r < 0 || r >= G_GATE_INFOSIZE ? -EOVERFLOW : 0;
}

static int number(char **fields, uintmax_t max, uintmax_t *value)
{
	char *p = strsep(fields, " "), *end;

	if (!p || !*p || *p < '0' || *p > '9')
		return -EINVAL;
	errno = 0;
	*value = strtoumax(p, &end, 10);
	return errno || *end || *value > max ? -EINVAL : 0;
}

int gate_decode(struct gate_state *state, const char *info)
{
	struct gate_mapping *map = &state->map;
	char copy[G_GATE_INFOSIZE], *fields = copy, *tag, *uuid, *cipher, *mode, *path;
	uintmax_t unit = 0, id = 0, pid, dev, ino, offset, key_bytes;
	size_t len;
	uuid_t parsed;
	int r;

	if (!info || strlcpy(copy, info, sizeof(copy)) >= sizeof(copy))
		return -ENODEV;
	tag = strsep(&fields, " ");
	state->can_resize = !strcmp(tag, INFO_TAG);
	if (state->can_resize || !strcmp(tag, "cryptsetup-LUKS1-v2")) {
		if (number(&fields, INT_MAX, &unit) || number(&fields, UINT64_MAX, &id) ||
		    (unit && !id))
			return -EINVAL;
	} else if (strcmp(tag, "cryptsetup-LUKS1-v1"))
		return -ENODEV;

	if (number(&fields, INT_MAX, &pid) || pid <= 1 ||
	    number(&fields, UINT64_MAX, &dev) || number(&fields, UINT64_MAX, &ino) ||
	    number(&fields, UINT32_MAX, &offset) ||
	    number(&fields, GATE_KEY_MAX, &key_bytes) || !key_bytes)
		return -EINVAL;

	uuid = strsep(&fields, " ");
	cipher = strsep(&fields, " ");
	mode = strsep(&fields, " ");
	if (!fields || uuid_parse(uuid, parsed) ||
	    !valid_algorithm(cipher) || !valid_algorithm(mode) ||
	    strlcpy(map->cipher, cipher, sizeof(map->cipher)) >= sizeof(map->cipher) ||
	    strlcpy(map->mode, mode, sizeof(map->mode)) >= sizeof(map->mode))
		return -EINVAL;

	r = crypt_base64_decode(&path, &len, fields, strlen(fields));
	if (r)
		return r;
	if (len >= sizeof(map->path) || path[0] != '/' || strlen(path) != len) {
		free(path);
		return -EINVAL;
	}
	memcpy(map->path, path, len + 1);
	free(path);
	strlcpy(map->uuid, uuid, sizeof(map->uuid));
	map->offset = offset;
	map->key_bytes = key_bytes;
	state->md.unit = unit;
	state->md.id = id;
	state->worker = pid;
	state->device = dev;
	state->inode = ino;
	return 0;
}
