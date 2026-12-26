// SPDX-License-Identifier: GPL-2.0-or-later
/* Grow the backing disk before extending the exposed payload. GEOM keeps the
 * worker in place, so resizing never requires extracting a live volume key. */
#include <sys/types.h>
#include <sys/mdioctl.h>
#include <sys/stat.h>
#include <errno.h>

#include "internal.h"
#include "gate.h"

static int grow_mapping(struct crypt_device *cd, int ctl, const struct gate_state *state,
			uint64_t sectors)
{
	struct g_gate_ctl_modify modify = {
		.gctl_version = G_GATE_VERSION,
		.gctl_unit = state->unit,
		.gctl_modify = GG_MODIFY_MEDIASIZE
	};
	struct device *dev = crypt_data_device(cd);
	const char *uuid = crypt_get_uuid(cd);
	struct stat st;
	uint64_t bytes, available;
	int fd, r;

	if (!state->can_resize)
		return -ENOTSUP;
	if (!dev || !uuid || strcmp(uuid, state->map.uuid))
		return -ESTALE;
	fd = device_open(cd, dev, O_RDONLY);
	if (fd < 0 || fstat(fd, &st))
		return -errno;
	if (st.st_dev != state->device || st.st_ino != state->inode)
		return -ESTALE;
	r = device_size(dev, &bytes);
	if (r)
		return r;
	available = bytes >> SECTOR_SHIFT;
	if (available <= state->map.offset)
		return -EINVAL;
	available -= state->map.offset;
	if (!sectors)
		sectors = available;
	if (sectors > available)
		return -EINVAL;
	if (sectors < state->map.sectors)
		return -ENOTSUP;
	if (sectors == state->map.sectors)
		return 0;

	if (state->md.id) {
		fd = open("/dev/" MDCTL_NAME, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			return -errno;
		r = gate_md_grow(fd, &state->md, bytes - bytes % SECTOR_SIZE);
		close(fd);
		if (r)
			return r;
	}
	modify.gctl_mediasize = sectors << SECTOR_SHIFT;
	return ioctl(ctl, G_GATE_CMD_MODIFY, &modify) ? -errno : 0;
}

int crypt_resize(struct crypt_device *cd, const char *name, uint64_t new_size)
{
	struct gate_state state;
	int ctl, r;

	if (!cd || !name || !crypt_get_type(cd) || strcmp(crypt_get_type(cd), CRYPT_LUKS1))
		return -EINVAL;
	ctl = gate_control(cd);
	if (ctl < 0)
		return ctl;
	r = gate_lookup(name, &state);
	if (!r)
		r = grow_mapping(cd, ctl, &state, new_size);
	close(ctl);
	if (r)
		log_err(cd, _("Cannot grow GEOM mapping %s: %s."), name, strerror(-r));
	return r;
}
