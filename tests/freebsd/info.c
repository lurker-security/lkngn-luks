// SPDX-License-Identifier: GPL-2.0-or-later
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "freebsd/gate.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s failed\n", #x); return 1; } } while (0)

int main(void)
{
	struct gate_mapping orig = {
		.path = "/tmp/space & <special>\ncontainer",
		.uuid = "b641da5c-e4cd-48d0-a091-734eaa652c8a",
		.cipher = "aes",
		.mode = "xts-plain64",
		.offset = 4096,
		.key_bytes = 64,
	}, parsed = {};
	char info[G_GATE_INFOSIZE], name[NAME_MAX];
	struct stat st;
	dev_t dev;
	ino_t ino;
	pid_t pid;
	FILE *f = tmpfile();

	CHECK(f != NULL && !fstat(fileno(f), &st));
	CHECK(!gate_name("test-1", name) && !strcmp(name, "mapper/test-1"));
	CHECK(!gate_name("/dev/mapper/test-1", name) && !strcmp(name, "mapper/test-1"));
	CHECK(gate_name("", name) < 0);
	CHECK(gate_name("/dev/mapper/../bad", name) < 0);
	CHECK(gate_name("..", name) < 0);
	CHECK(gate_name("bad&name", name) < 0);

	CHECK(!gate_encode(&orig, fileno(f), info));
	CHECK(!strpbrk(info, "<>&\n"));
	CHECK(!gate_decode(&parsed, info, &pid, &dev, &ino));
	CHECK(pid == getpid() && dev == st.st_dev && ino == st.st_ino);
	CHECK(!strcmp(parsed.path, orig.path) && !strcmp(parsed.uuid, orig.uuid));
	CHECK(!strcmp(parsed.cipher, orig.cipher) && !strcmp(parsed.mode, orig.mode));
	CHECK(parsed.offset == orig.offset && parsed.key_bytes == orig.key_bytes);
	CHECK(gate_decode(&parsed, "foreign", &pid, &dev, &ino) < 0);
	*strrchr(info, ' ') = '\0';
	CHECK(gate_decode(&parsed, info, &pid, &dev, &ino) < 0);
	strlcpy(orig.mode, "<xml>", sizeof(orig.mode));
	CHECK(gate_encode(&orig, fileno(f), info) < 0);
	fclose(f);
	return 0;
}
