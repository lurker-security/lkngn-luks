// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise the shared library using only the upstream public header. */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <libcryptsetup.h>

static void check_header(const char *image)
{
	struct crypt_device *cd;
	struct crypt_pbkdf_type pbkdf;
	uint64_t offset, length;

	assert(!crypt_init(&cd, image));
	assert(!crypt_get_type(cd));
	assert(crypt_get_pbkdf_type(cd)->time_ms == 5000);
	assert(!strcmp(crypt_get_pbkdf_type(cd)->hash, "sha512"));
	assert(crypt_load(cd, CRYPT_LUKS2, NULL) == -ENOTSUP);
	assert(!crypt_load(cd, CRYPT_LUKS1, NULL));
	assert(!strcmp(crypt_get_type(cd), CRYPT_LUKS1));
	assert(crypt_get_sector_size(cd) == 512);
	assert(crypt_get_data_offset(cd) == 4096);
	assert(crypt_get_iv_offset(cd) == 0);
	assert(crypt_keyslot_max(crypt_get_type(cd)) == 8);
	assert(crypt_keyslot_status(cd, 0) >= CRYPT_SLOT_ACTIVE);
	assert(crypt_keyslot_status(cd, 8) == CRYPT_SLOT_INVALID);
	assert(!crypt_keyslot_get_pbkdf(cd, 0, &pbkdf));
	assert(!strcmp(pbkdf.type, CRYPT_KDF_PBKDF2));
	assert(pbkdf.iterations > 0);
	assert(!crypt_keyslot_area(cd, 0, &offset, &length));
	assert(offset >= 1024 && offset + length <= 4096 * 512);
	assert(!crypt_load(cd, NULL, NULL));
	crypt_free(cd);
}

int main(int argc, char **argv)
{
	assert(argc > 1);
	for (int i = 1; i < argc; i++)
		check_header(argv[i]);
	printf("Read %d upstream LUKS1 headers\n", argc - 1);
	return 0;
}
