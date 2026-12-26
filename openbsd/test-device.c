// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <stdio.h>
#include "device.h"

int main(void)
{
	char dir[] = "/tmp/cryptsetup-device.XXXXXXXX";
	struct device *a, *b;
	int fd, retained;

	if (!mkdtemp(dir) || chdir(dir))
		return 1;
	fd = open("image", O_CREAT | O_EXCL | O_RDWR, 0600);
	assert(fd >= 0 && !close(fd));
	assert(!link("image", "alias"));
	assert(!symlink("image", "link"));
	assert(device_alloc(NULL, &a, "link") == -ENOTSUP);
	assert(!device_alloc(NULL, &a, "image"));
	assert(!device_alloc(NULL, &b, "alias"));
	assert(!container_lock(a, O_RDONLY, LOCK_SH));
	assert(device_open(NULL, a, O_RDWR) < 0);
	assert(!container_lock(b, O_RDONLY, LOCK_SH));
	assert(!container_release(b, 0));
	assert(container_lock(b, O_RDWR, LOCK_EX) == -EBUSY);
	assert(!container_release(a, 0));

	assert(!container_lock(a, O_RDWR, LOCK_SH));
	assert(container_payload_fd(a, O_RDWR) >= 0);
	assert(device_open(NULL, a, O_RDWR) < 0);
	assert(!container_lock(b, O_RDONLY, LOCK_SH));
	assert(!container_release(b, 0));
	assert(container_lock(b, O_RDWR, LOCK_EX) == -EBUSY);
	assert(!container_release(a, 0));

	assert(!container_lock(a, O_RDWR, LOCK_EX));
	retained = dup(device_open(NULL, a, O_RDWR));
	assert(retained >= 0 && !container_release(a, 0));
	assert(container_lock(b, O_RDONLY, LOCK_EX) == -EBUSY);
	assert(!close(retained));
	assert(!container_lock(b, O_RDONLY, LOCK_EX));
	assert(!container_release(b, 0));

	assert(!unlink("image"));
	fd = open("image", O_CREAT | O_EXCL | O_RDWR, 0600);
	assert(fd >= 0 && !close(fd));
	assert(container_lock(a, O_RDWR, LOCK_EX) == -ESTALE);
	device_free(NULL, a);
	device_free(NULL, b);
	assert(!unlink("image") && !unlink("alias") && !unlink("link"));
	assert(!chdir("/") && !rmdir(dir));
	puts("Container identity and locks passed");
	return 0;
}
