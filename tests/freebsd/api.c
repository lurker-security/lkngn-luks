// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise the installed public interface without invoking the CLI. */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <libcryptsetup.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s failed at line %d\n", #x, __LINE__); goto out; } } while (0)

static enum { NORMAL, DENY, ABORT_OPEN } publish;

/* Fail after GEOM creates the provider, before open can acknowledge it. */
int lchmod(const char *path, mode_t mode)
{
	if (publish == ABORT_OPEN)
		_exit(42);
	if (publish == DENY) {
		errno = EACCES;
		return -1;
	}
	return fchmodat(AT_FDCWD, path, mode, AT_SYMLINK_NOFOLLOW);
}

int main(int argc, char **argv)
{
	const struct crypt_pbkdf_type pbkdf = {
		.type = CRYPT_KDF_PBKDF2, .hash = "sha512",
		.iterations = 1000, .flags = CRYPT_PBKDF_NO_BENCHMARK
	};
	struct crypt_params_luks1 params = { .hash = "sha512" };
	struct crypt_active_device info;
	struct crypt_device *cd = NULL, *query = NULL;
	const char pass[] = "binary\0password\n";
	char file[] = "/var/tmp/cryptsetup-api.XXXXXXXX", node[128];
	char data[512], check[sizeof(data)];
	double enc, dec;
	const char *name = strrchr(file, '/') + 1;
	bool activate = argc == 2 && !strcmp(argv[1], "--activate"), active = false;
	int fd = -1, rc = 1, status, i;
	pid_t child;

	if (activate && geteuid())
		return 1;
	fd = mkstemp(file);
	if (fd < 0)
		return 1;
	CHECK(!ftruncate(fd, 32 << 20));
	close(fd);
	fd = -1;
	snprintf(node, sizeof(node), "%s/%s", crypt_get_dir(), name);

	CHECK(crypt_benchmark(NULL, "aes", "xts", 64, 0, 511, &enc, &dec) == -EINVAL);
	CHECK(!crypt_benchmark(NULL, "aes", "xts-plain64", 64, 0, 1 << 20, &enc, &dec));
	CHECK(enc > 0 && dec > 0);
	CHECK(!crypt_init(&cd, file));
	CHECK(crypt_format(cd, CRYPT_LUKS2, "aes", "xts-plain64", NULL, NULL, 64, NULL) == -ENOTSUP);
	CHECK(!crypt_set_pbkdf_type(cd, &pbkdf));
	CHECK(!crypt_format(cd, CRYPT_LUKS1, "aes", "xts-plain64", NULL, NULL, 64, &params));
	CHECK(crypt_keyslot_add_by_volume_key(cd, 2, NULL, 0, pass, sizeof(pass)) == 2);
	CHECK(crypt_keyslot_status(cd, 2) == CRYPT_SLOT_ACTIVE_LAST);
	CHECK(crypt_activate_by_passphrase(cd, NULL, 2, pass, strlen(pass), 0) == -EPERM);
	CHECK(crypt_activate_by_passphrase(cd, NULL, CRYPT_ANY_SLOT, pass, sizeof(pass), 0) == 2);
	if (activate) {
		/* Activate in the same context that held the format lock. */
		CHECK(crypt_activate_by_passphrase(cd, name, 2, pass, sizeof(pass), 0) == 2);
		active = true;
	}
	crypt_free(cd);
	cd = NULL;
	CHECK(!crypt_init(&cd, file));
	CHECK(!crypt_load(cd, NULL, NULL));
	CHECK(!strcmp(crypt_get_type(cd), CRYPT_LUKS1));
	CHECK(!strcmp(crypt_get_cipher(cd), "aes"));
	CHECK(!strcmp(crypt_get_cipher_mode(cd), "xts-plain64"));
	CHECK(crypt_get_volume_key_size(cd) == 64 && crypt_get_sector_size(cd) == 512);
	if (!activate) {
		rc = 0;
		goto out;
	}

	CHECK(!crypt_init_by_name(&query, name));
	CHECK(!strcmp(crypt_get_uuid(cd), crypt_get_uuid(query)));
	CHECK(!crypt_get_active_device(query, name, &info));
	CHECK(info.offset == crypt_get_data_offset(cd) && !info.iv_offset);
	CHECK(info.size + info.offset == (32 << 11));
	CHECK(!(info.flags & CRYPT_ACTIVATE_READONLY));
	CHECK(crypt_resize(query, name, info.size - 1) == -ENOTSUP);
	CHECK(crypt_resize(query, name, UINT64_MAX) == -EINVAL);
	CHECK(!truncate(file, 64 << 20));
	CHECK(!crypt_resize(query, name, 0));
	CHECK(!crypt_get_active_device(query, name, &info));
	CHECK(info.size + info.offset == (64 << 11));
	fd = open(node, O_RDWR);
	CHECK(fd >= 0 && crypt_status(NULL, name) == CRYPT_BUSY);
	CHECK(crypt_deactivate(query, name) == -EBUSY);
	arc4random_buf(data, sizeof(data));
	CHECK(pwrite(fd, data, sizeof(data), 512) == sizeof(data));
	CHECK(pwrite(fd, data, sizeof(data), 48 << 20) == sizeof(data));
	CHECK(!ioctl(fd, DIOCGFLUSH));
	close(fd);
	fd = -1;
	CHECK(!crypt_deactivate(query, name));
	active = false;
	CHECK(crypt_status(NULL, name) == CRYPT_INACTIVE);
	publish = DENY;
	CHECK(crypt_activate_by_passphrase(cd, name, 2, pass, sizeof(pass), 0) == -EACCES);
	publish = NORMAL;
	CHECK(crypt_status(NULL, name) == CRYPT_INACTIVE);
	CHECK(access(node, F_OK) && errno == ENOENT);

	/* The opener can also exit without executing any cleanup code. Wait
	 * for its worker to release the image, then reuse the same name. */
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		publish = ABORT_OPEN;
		crypt_activate_by_passphrase(cd, name, 2, pass, sizeof(pass), 0);
		_exit(1);
	}
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 42);
	fd = open(file, O_RDONLY);
	CHECK(fd >= 0);
	for (i = 0; i < 100 && flock(fd, LOCK_EX | LOCK_NB); i++) {
		CHECK(errno == EWOULDBLOCK);
		usleep(50000);
	}
	CHECK(i < 100);
	close(fd);
	fd = -1;
	CHECK(crypt_status(NULL, name) == CRYPT_INACTIVE);
	CHECK(access(node, F_OK) && errno == ENOENT);
	CHECK(crypt_activate_by_passphrase(cd, name, CRYPT_ANY_SLOT, pass, sizeof(pass),
					  CRYPT_ACTIVATE_READONLY) == 2);
	active = true;
	CHECK(!crypt_get_active_device(cd, name, &info));
	CHECK(info.flags & CRYPT_ACTIVATE_READONLY);
	fd = open(node, O_RDONLY);
	CHECK(fd >= 0 && pread(fd, check, sizeof(check), 512) == sizeof(check));
	CHECK(!memcmp(data, check, sizeof(data)));
	memset(check, 0, sizeof(check));
	CHECK(pread(fd, check, sizeof(check), 48 << 20) == sizeof(check));
	CHECK(!memcmp(data, check, sizeof(data)));
	rc = 0;
out:
	if (fd >= 0)
		close(fd);
	if (active && crypt_deactivate(NULL, name))
		rc = 1;
	crypt_free(query);
	crypt_free(cd);
	unlink(file);
	return rc;
}
