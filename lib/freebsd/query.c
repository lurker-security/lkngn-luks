// SPDX-License-Identifier: GPL-2.0-or-later
/* Resolve the active provider using the native GEOM configuration. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <libgeom.h>

#include "internal.h"
#include "gate.h"

static const char *property(struct ggeom *geom, const char *name)
{
	struct gconfig *c;

	LIST_FOREACH(c, &geom->lg_config, lg_config)
		if (!strcmp(c->lg_name, name))
			return c->lg_val;
	return NULL;
}

static int read_provider(struct ggeom *geom, struct gprovider *p, struct gate_state *state)
{
	const char *access_mode = property(geom, "access");
	const char *unit = property(geom, "unit"), *error;
	int r;

	if (!access_mode || !p->lg_mode || p->lg_sectorsize != SECTOR_SIZE ||
	    p->lg_mediasize <= 0 || MISALIGNED_512(p->lg_mediasize))
		return -EINVAL;
	r = gate_decode(state, property(geom, "info"));
	if (r)
		return r;
	state->unit = strtonum(unit ?: "", 0, INT_MAX, &error);
	if (error)
		state->can_resize = false;
	state->busy = strcmp(p->lg_mode, "r0w0e0") != 0;
	state->map.readonly = !strcmp(access_mode, "read-only");
	state->map.sectors = p->lg_mediasize >> SECTOR_SHIFT;
	return 0;
}

int gate_lookup(const char *name, struct gate_state *state)
{
	struct gmesh mesh;
	struct gclass *c;
	struct ggeom *g;
	struct gprovider *p;
	int r;

	memset(state, 0, sizeof(*state));
	r = gate_name(name, state->map.name);
	if (r)
		return r;
	if (geom_gettree_geom(&mesh, G_GATE_CLASS_NAME, state->map.name, 0))
		return -EIO;

	r = -ENODEV;
	LIST_FOREACH(c, &mesh.lg_class, lg_class) {
		if (strcmp(c->lg_name, G_GATE_CLASS_NAME))
			continue;
		LIST_FOREACH(g, &c->lg_geom, lg_geom) {
			LIST_FOREACH(p, &g->lg_provider, lg_provider) {
				if (strcmp(p->lg_name, state->map.name))
					continue;
				r = read_provider(g, p, state);
				goto out;
			}
		}
	}
out:
	geom_deletetree(&mesh);
	return r;
}

int dm_status_device(struct crypt_device *cd, const char *name)
{
	struct gate_state state;
	int r = gate_lookup(name, &state);

	return r ?: (int)state.busy;
}

int dm_status_suspended(struct crypt_device *cd, const char *name)
{
	struct gate_state state;

	return gate_lookup(name, &state);
}

int dm_query_device(struct crypt_device *cd, const char *name, uint64_t flags,
		    struct crypt_dm_active_device *dmd)
{
	struct gate_state state;
	struct gate_mapping *map = &state.map;
	struct dm_target *t = &dmd->segment;
	struct stat st;
	char *value;
	int r;

	memset(dmd, 0, sizeof(*dmd));
	if (flags & DM_ACTIVE_CRYPT_KEY)
		return -ENOTSUP;
	r = gate_lookup(name, &state);
	if (r)
		return r;

	dmd->size = map->sectors;
	dmd->flags = map->readonly ? CRYPT_ACTIVATE_READONLY : 0;
	dmd->holders = state.busy && (flags & DM_ACTIVE_HOLDERS);
	t->type = DM_CRYPT;
	t->direction = TARGET_QUERY;
	t->size = map->sectors;
	t->u.crypt.offset = map->offset;
	t->u.crypt.sector_size = SECTOR_SIZE;

	/* A rename or unlink does not invalidate the worker's open descriptor.
	 * Never use a replacement at the old path to identify this mapping. */
	if ((flags & DM_ACTIVE_DEVICE) && !stat(map->path, &st) &&
	    st.st_dev == state.device && st.st_ino == state.inode) {
		r = device_alloc_no_check(&t->data_device, map->path);
		if (r)
			goto fail;
	}
	r = -ENOMEM;
	if (flags & DM_ACTIVE_CRYPT_CIPHER) {
		if (asprintf(&value, "%s-%s", map->cipher, map->mode) < 0)
			goto fail;
		t->u.crypt.cipher = value;
	}
	if (flags & DM_ACTIVE_CRYPT_KEYSIZE) {
		t->u.crypt.vk = crypt_alloc_volume_key(map->key_bytes, NULL);
		if (!t->u.crypt.vk)
			goto fail;
	}
	if (flags & DM_ACTIVE_UUID) {
		if (asprintf(&value, CRYPT_LUKS1 "-%s", map->uuid) < 0)
			goto fail;
		dmd->uuid = value;
	}
	return state.busy;
fail:
	dm_targets_free(cd, dmd);
	return r;
}
