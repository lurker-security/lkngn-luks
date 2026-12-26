// SPDX-License-Identifier: GPL-2.0-or-later
/* Inject an error on the key material flush, before the slot is enabled. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <libcryptsetup.h>

static int inject;

int fsync(int fd)
{
	if (!inject)
		return fdatasync(fd);
	errno = inject;
	inject = 0;
	return -1;
}

int main(void)
{
	struct crypt_device *cd = NULL;
	const struct crypt_pbkdf_type kdf = {
		.type = CRYPT_KDF_PBKDF2, .hash = "sha512",
		.iterations = 1000, .flags = CRYPT_PBKDF_NO_BENCHMARK
	};
	struct crypt_params_luks1 params = { .hash = "sha512" };
	char file[] = "/var/tmp/cryptsetup-sync.XXXXXXXX";
	int fd = mkstemp(file), result = 1;

	if (fd < 0)
		return 1;
	if (ftruncate(fd, 16 << 20) || crypt_init(&cd, file) ||
	    crypt_set_pbkdf_type(cd, &kdf) ||
	    crypt_format(cd, CRYPT_LUKS1, "aes", "xts-plain64", NULL, NULL, 64, &params))
		goto out;
	inject = EINTR;
	if (crypt_keyslot_add_by_volume_key(cd, 0, NULL, 0, "first", 5) != 0 || inject)
		goto out;
	inject = EIO;
	if (crypt_keyslot_add_by_volume_key(cd, 1, NULL, 0, "second", 6) != -EIO || inject)
		goto out;
	crypt_free(cd);
	cd = NULL;
	if (crypt_init(&cd, file) || crypt_load(cd, CRYPT_LUKS1, NULL))
		goto out;
	if (crypt_keyslot_status(cd, 1) == CRYPT_SLOT_INACTIVE &&
	    crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, "first", 5, 0) == 0)
		result = 0;
out:
	crypt_free(cd);
	close(fd);
	unlink(file);
	return result;
}
