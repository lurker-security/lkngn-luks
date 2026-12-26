// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise active mappings exclusively through the public shared library. */

#include <sys/resource.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libcryptsetup.h>

int main(int argc, char **argv)
{
	struct crypt_active_device active;
	struct crypt_device *cd, *live;
	struct crypt_pbkdf_type kdf;
	struct rlimit limit = { 0, 0 };
	char key[64], pass[75];
	const char *path, *name;
	int fd;

	assert(!setrlimit(RLIMIT_CORE, &limit));
	assert(argc == 3);
	path = argv[1];
	name = argv[2];
	assert(crypt_status(NULL, name) == CRYPT_INACTIVE);
	fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
	assert(fd >= 0 && !ftruncate(fd, 18 * 1024 * 1024) && !close(fd));
	assert(!crypt_init(&cd, path));
	kdf = *crypt_get_pbkdf_type(cd);
	kdf.flags = CRYPT_PBKDF_NO_BENCHMARK;
	kdf.iterations = 10000;
	kdf.time_ms = 0;
	assert(!crypt_set_pbkdf_type(cd, &kdf));
	arc4random_buf(key, sizeof(key));
	arc4random_buf(pass, sizeof(pass));
	assert(!crypt_format(cd, CRYPT_LUKS1, "aes", "xts-plain64", NULL, key, sizeof(key), NULL));
	assert(crypt_keyslot_add_by_volume_key(cd, 2, NULL, 0, pass, sizeof(pass)) == 2);
	key[0] ^= 1;
	assert(crypt_activate_by_volume_key(cd, name, key, sizeof(key), 0) == -EPERM);
	key[0] ^= 1;
	assert(!crypt_activate_by_volume_key(cd, name, key, sizeof(key), 0));
	crypt_safe_memzero(key, sizeof(key));
	assert(crypt_status(NULL, name) == CRYPT_ACTIVE);
	assert(!crypt_get_active_device(cd, name, &active));
	assert(active.offset == 4096 && !active.iv_offset && active.size == 32768 && !active.flags);
	assert(!crypt_init_by_name(&live, name));
	assert(!strcmp(crypt_get_type(live), CRYPT_LUKS1));
	assert(!strcmp(crypt_get_uuid(cd), crypt_get_uuid(live)));
	assert(!strcmp(crypt_get_device_name(cd), crypt_get_device_name(live)));
	assert(crypt_deactivate_by_name(live, name, CRYPT_DEACTIVATE_FORCE) == -ENOTSUP);
	assert(!crypt_deactivate(live, name));
	crypt_free(live);
	assert(crypt_activate_by_passphrase(cd, name, 2, pass, sizeof(pass), CRYPT_ACTIVATE_READONLY) == 2);
	crypt_safe_memzero(pass, sizeof(pass));
	crypt_free(cd);
	assert(!crypt_get_active_device(NULL, name, &active));
	assert(active.flags == CRYPT_ACTIVATE_READONLY);
	assert(!unlink(path));
	fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
	assert(fd >= 0 && !close(fd));
	assert(!crypt_init_by_name(&live, name));
	assert(!crypt_get_type(live) && !crypt_get_device_name(live));
	assert(!crypt_deactivate(live, name));
	crypt_free(live);
	assert(crypt_status(NULL, name) == CRYPT_INACTIVE);
	puts("Shared-library activation, device identity and named deactivation passed");
	return 0;
}
