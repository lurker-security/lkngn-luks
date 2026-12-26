// SPDX-License-Identifier: GPL-2.0-or-later
/* Activate an unlocked LUKS1 context as /dev/mapper/<name>. */
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>

#include "internal.h"
#include "device.h"
#include "gate.h"

static int start_mapping(struct crypt_device *cd, const char *name, int ctl,
			 struct crypt_dm_active_device *dmd, struct gate_start *start)
{
	struct dm_target *t = &dmd->segment;
	struct gate_mapping *map = &start->map;
	struct g_gate_ctl_destroy destroy = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = G_GATE_NAME_GIVEN
	};
	char path[PATH_MAX];
	struct stat st;
	int fd, i, r;

	r = gate_name(name, map->name);
	if (r)
		return r;
	snprintf(path, sizeof(path), "/dev/%s", map->name);
	if (!lstat(path, &st))
		return -EEXIST;
	if (errno != ENOENT)
		return -errno;

	start->version = GATE_PROTOCOL;
	map->sectors = dmd->size;
	map->offset = t->u.crypt.offset;
	map->key_bytes = crypt_volume_key_length(t->u.crypt.vk);
	map->readonly = (dmd->flags & CRYPT_ACTIVATE_READONLY) != 0;
	if (strlcpy(map->uuid, dmd->uuid, sizeof(map->uuid)) >= sizeof(map->uuid) ||
	    strlcpy(map->cipher, crypt_get_cipher(cd), sizeof(map->cipher)) >= sizeof(map->cipher) ||
	    strlcpy(map->mode, crypt_get_cipher_mode(cd), sizeof(map->mode)) >= sizeof(map->mode))
		return -EINVAL;
	if (!realpath(device_path(t->data_device), map->path))
		return -errno;

	fd = freebsd_open_payload(cd, t->data_device, map->readonly);
	if (fd < 0)
		return fd;
	crypt_safe_memcpy(start->key, crypt_volume_key_get_key(t->u.crypt.vk), map->key_bytes);
	r = gate_launch(fd, start);
	crypt_safe_memzero(start->key, sizeof(start->key));
	close(fd);
	if (r)
		return r;

	/* GEOM creates the devfs node asynchronously. Do not return success
	 * until the next command can actually use the device. */
	for (i = 0; i < 200; i++) {
		if (!lstat(path, &st) && S_ISCHR(st.st_mode))
			return 0;
		usleep(10000);
	}
	strlcpy(destroy.gctl_name, map->name, sizeof(destroy.gctl_name));
	if (ioctl(ctl, G_GATE_CMD_DESTROY, &destroy))
		log_err(cd, _("Failed to remove unavailable provider %s."), path);
	return -ETIMEDOUT;
}

int dm_create_device(struct crypt_device *cd, const char *name, const char *type,
		     struct crypt_dm_active_device *dmd)
{
	struct gate_start *start;
	struct dm_target *t = &dmd->segment;
	int ctl, r;

	if (strcmp(type, CRYPT_LUKS1) || !single_segment(dmd) || t->type != DM_CRYPT ||
	    !t->data_device || !dmd->uuid || !crypt_volume_key_is_set(t->u.crypt.vk) ||
	    crypt_volume_key_length(t->u.crypt.vk) > GATE_KEY_MAX)
		return -ENOTSUP;
	if (dmd->flags & ~(CRYPT_ACTIVATE_READONLY | CRYPT_ACTIVATE_PRIVATE)) {
		log_err(cd, _("Unsupported GEOM Gate activation flags."));
		return -ENOTSUP;
	}

	ctl = gate_control(cd);
	if (ctl < 0)
		return ctl;
	start = crypt_safe_alloc(sizeof(*start));
	r = start ? start_mapping(cd, name, ctl, dmd, start) : -ENOMEM;
	crypt_safe_free(start);
	close(ctl);
	if (r < 0)
		log_err(cd, _("Cannot create GEOM mapping %s: %s."), name, strerror(-r));
	return r;
}
