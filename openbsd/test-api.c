// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise the shared library using only the upstream public header. */

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <libcryptsetup.h>

static void check_unlock(struct crypt_device *cd, const char *keyfile)
{
	char key[64], *password = NULL;
	size_t size = sizeof(key), length;

	assert(!crypt_keyfile_device_read(cd, keyfile, &password, &length, 0, 0, 0));
	assert(!crypt_volume_key_get(cd, CRYPT_ANY_SLOT, key, &size, password, length));
	assert(size == (size_t)crypt_get_volume_key_size(cd));
	assert(!crypt_volume_key_verify(cd, key, size));
	assert(!crypt_activate_by_volume_key(cd, NULL, key, size, 0));
	assert(!crypt_activate_by_keyfile(cd, NULL, CRYPT_ANY_SLOT, keyfile, 0, 0));
	key[0] ^= 1;
	assert(crypt_activate_by_volume_key(cd, NULL, key, size, 0) == -EPERM);
	assert(crypt_volume_key_verify(cd, key, size) == -EPERM);
	crypt_safe_memzero(key, sizeof(key));
	password[0] ^= 1;
	assert(crypt_volume_key_get(cd, 0, key, &size, password, length) == -EPERM);
	crypt_safe_free(password);
}

static void check_header(const char *image, const char *keyfile)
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
	if (strstr(image, "-xts-plain64-") || strstr(image, "-cbc-essiv-sha256-") ||
	    strstr(image, "-xts-essiv-wp256-"))
		check_unlock(cd, keyfile);
	else if (strstr(image, "-lrw-plain64-"))
		assert(crypt_activate_by_keyfile(cd, NULL, CRYPT_ANY_SLOT, keyfile, 0, 0) == -ENOTSUP);
	crypt_free(cd);
}

static void check_keyfiles(struct crypt_device *cd)
{
	char path[] = "/tmp/cryptsetup-keyfile.XXXXXXXX";
	const char bytes[] = { 'X', 'a', 0, 'b', '\n', 'Y', 0, 'z', (char)0xff, 0, 'Z' };
	int fd = mkstemp(path);

	assert(fd >= 0 && write(fd, bytes, sizeof(bytes)) == sizeof(bytes) && !close(fd));
	assert(crypt_keyslot_add_by_keyfile(cd, 4, path, 4, path, 4) == -EPERM);
	assert(crypt_keyslot_add_by_keyfile_offset(cd, 4, path, 4, 1, path, 4, 6) == 4);
	assert(crypt_activate_by_keyfile_offset(cd, NULL, 4, path, 4, 6, 0) == 4);
	assert(crypt_activate_by_keyfile_device_offset(cd, NULL, 4, path, 4, 7, 0) == -EPERM);
	assert(!unlink(path));
}

static void check_slots(struct crypt_device *cd, const char *image)
{
	const char first[] = { 'a', 0, 'b', '\n' };
	const char second[] = { 0, 'c', (char)0xf1 };
	struct crypt_device *stale;
	char key[64];
	size_t n = sizeof(key);

	assert(!crypt_init(&stale, image));
	assert(!crypt_load(stale, NULL, NULL));
	assert(crypt_keyslot_add_by_volume_key(cd, 8, NULL, 0, first, sizeof(first)) == -EINVAL);
	assert(crypt_keyslot_add_by_volume_key(cd, 0, NULL, 0, "", 0) == -EINVAL);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_INACTIVE);
	assert(crypt_activate_by_passphrase(cd, NULL, 0, first, sizeof(first), 0) == -ENOENT);
	assert(crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, first, sizeof(first), 0) == -ENOENT);
	assert(crypt_keyslot_add_by_volume_key(cd, CRYPT_ANY_SLOT, NULL, 0,
					       first, sizeof(first)) == 0);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_ACTIVE_LAST);
	assert(crypt_keyslot_add_by_volume_key(cd, 0, NULL, 0, first, sizeof(first)) == -EEXIST);
	assert(crypt_volume_key_get(stale, 0, key, &n, first, sizeof(first)) == -ESTALE);
	crypt_free(stale);
	assert(crypt_keyslot_add_by_passphrase(cd, 7, first, 1, second, sizeof(second)) == -EPERM);
	assert(crypt_keyslot_add_by_passphrase(cd, 7, first, sizeof(first),
					       second, sizeof(second)) == 7);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_ACTIVE);
	assert(!crypt_load(cd, NULL, NULL));
	assert(crypt_volume_key_get(cd, 0, key, &n, first, sizeof(first)) == 0);
	assert(crypt_volume_key_get(cd, CRYPT_ANY_SLOT, key, &n, second, sizeof(second)) == 7);
	assert(crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, second, sizeof(second), 0) == 7);
	assert(crypt_activate_by_passphrase(cd, NULL, 0, second, sizeof(second), 0) == -EPERM);
	assert(crypt_activate_by_passphrase(cd, "../bad", 7, second, sizeof(second), 0) == -EINVAL);
	assert(crypt_activate_by_passphrase(cd, NULL, 7, second, sizeof(second),
					    CRYPT_ACTIVATE_ALLOW_DISCARDS) == -ENOTSUP);
	assert(crypt_volume_key_get(cd, 0, key, &n, second, sizeof(second)) == -EPERM);
	crypt_safe_memzero(key, sizeof(key));
	puts("Binary passphrases and independent keyslots passed");
}

static void test_iterations(struct crypt_device *cd)
{
	struct crypt_pbkdf_type kdf = *crypt_get_pbkdf_type(cd);

	kdf.flags = CRYPT_PBKDF_NO_BENCHMARK;
	kdf.iterations = 10000;
	kdf.time_ms = 0;
	assert(!crypt_set_pbkdf_type(cd, &kdf));
}

static void check_rotation(struct crypt_device *cd)
{
	const char old[] = { 'a', 0, 'b', '\n' };
	const char key[] = { 1, 0, 2, 0, 3 };

	assert(crypt_keyslot_change_by_passphrase(cd, 0, 5, old, 1, key, sizeof(key)) == -EPERM);
	assert(crypt_keyslot_change_by_passphrase(cd, 0, 5, old, sizeof(old), "", 0) == -EINVAL);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_ACTIVE_LAST);
	assert(crypt_keyslot_change_by_passphrase(cd, 0, 5, old, sizeof(old), key, sizeof(key)) == 5);
	assert(crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, old, sizeof(old), 0) == -EPERM);
	assert(crypt_keyslot_change_by_passphrase(cd, 5, 5, key, sizeof(key), old, sizeof(old)) == 5);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_INACTIVE);
	assert(crypt_keyslot_status(cd, 5) == CRYPT_SLOT_ACTIVE_LAST);
	assert(crypt_activate_by_passphrase(cd, NULL, 5, old, sizeof(old), 0) == 5);
	assert(crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, key, sizeof(key), 0) == -EPERM);
}

static void check_format(void)
{
	char image[] = "/tmp/cryptsetup-format.XXXXXXXX";
	struct crypt_device *cd;
	struct crypt_type_defaults defaults;
	int fd = mkstemp(image);

	assert(fd >= 0 && !ftruncate(fd, 1024 * 1024));
	assert(!crypt_init(&cd, image));
	assert(!crypt_get_type_defaults(CRYPT_LUKS1, &defaults));
	assert(defaults.key_size == 512 && !strcmp(defaults.cipher, "aes"));
	test_iterations(cd);
	assert(crypt_format(cd, CRYPT_LUKS1, defaults.cipher, defaults.cipher_mode,
			    NULL, NULL, 64, NULL) == -ENOSPC);
	assert(lseek(fd, 0, SEEK_END) == 1024 * 1024);
	assert(!ftruncate(fd, 8 * 1024 * 1024) && !close(fd));
	assert(crypt_format(cd, CRYPT_LUKS1, defaults.cipher, defaults.cipher_mode,
			    NULL, (char[64]){0}, 64, NULL) == -EINVAL);
	assert(!crypt_format(cd, CRYPT_LUKS1, defaults.cipher, defaults.cipher_mode,
			     NULL, NULL, 64, NULL));
	assert(crypt_get_data_offset(cd) == 4096);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_INACTIVE);
	check_slots(cd, image);
	check_keyfiles(cd);
	assert(crypt_keyslot_destroy(cd, 8) == -EINVAL);
	assert(crypt_keyslot_destroy(cd, 5) == -EINVAL);
	assert(!crypt_keyslot_destroy(cd, 4));
	assert(!crypt_keyslot_destroy(cd, 7));
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_ACTIVE_LAST);
	assert(crypt_keyslot_destroy(cd, 0) == -EPERM);
	crypt_free(cd);
	assert(!crypt_init(&cd, image));
	assert(!crypt_load(cd, NULL, NULL));
	assert(crypt_keyslot_status(cd, 4) == CRYPT_SLOT_INACTIVE);
	assert(crypt_keyslot_status(cd, 7) == CRYPT_SLOT_INACTIVE);
	assert(crypt_keyslot_status(cd, 0) == CRYPT_SLOT_ACTIVE_LAST);
	assert(!strcmp(crypt_get_cipher_mode(cd), "xts-plain64"));
	assert(!strcmp(crypt_get_pbkdf_type(cd)->hash, "sha512"));
	assert(crypt_get_volume_key_size(cd) == 64);
	test_iterations(cd);
	check_rotation(cd);
	crypt_free(cd);
	assert(!unlink(image));
	puts("LUKS1 format passed");
}

int main(int argc, char **argv)
{
	check_format();
	assert(argc > 2);
	for (int i = 2; i < argc; i++)
		check_header(argv[i], argv[1]);
	printf("Read %d upstream LUKS1 headers\n", argc - 2);
	return 0;
}
