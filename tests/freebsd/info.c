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
	};
	struct gate_md md = {};
	struct gate_state state = {};
	char info[G_GATE_INFOSIZE], name[NAME_MAX];
	struct stat st;
	FILE *f = tmpfile();

	CHECK(f != NULL && !fstat(fileno(f), &st));
	CHECK(!gate_name("test-1", name) && !strcmp(name, "mapper/test-1"));
	CHECK(!gate_name("/dev/mapper/test-1", name) && !strcmp(name, "mapper/test-1"));
	CHECK(gate_name("", name) < 0);
	CHECK(gate_name("/dev/mapper/../bad", name) < 0);
	CHECK(gate_name("..", name) < 0);
	CHECK(gate_name("bad&name", name) < 0);

	CHECK(!gate_encode(&orig, fileno(f), &md, info));
	CHECK(!strpbrk(info, "<>&\n"));
	CHECK(!gate_decode(&state, info));
	CHECK(state.worker == getpid() && state.device == st.st_dev && state.inode == st.st_ino);
	CHECK(!strcmp(state.map.path, orig.path) && !strcmp(state.map.uuid, orig.uuid));
	CHECK(!strcmp(state.map.cipher, orig.cipher) && !strcmp(state.map.mode, orig.mode));
	CHECK(state.map.offset == orig.offset && state.map.key_bytes == orig.key_bytes);
	CHECK(!state.md.id && state.can_resize);
	/* An older worker with a fixed I/O boundary. */
	info[strlen("cryptsetup-LUKS1-v")] = '2';
	CHECK(!gate_decode(&state, info) && !state.can_resize);
	md.unit = 37;
	md.id = UINT64_MAX;
	CHECK(!gate_encode(&orig, fileno(f), &md, info));
	CHECK(!gate_decode(&state, info));
	CHECK(state.md.id == md.id && state.md.unit == md.unit);
	CHECK(gate_decode(&state, "foreign") < 0);
	CHECK(gate_decode(&state, "cryptsetup-LUKS1-v2 37 0") < 0);
	*strrchr(info, ' ') = '\0';
	CHECK(gate_decode(&state, info) < 0);
	strlcpy(orig.mode, "<xml>", sizeof(orig.mode));
	CHECK(gate_encode(&orig, fileno(f), &md, info) < 0);
	fclose(f);
	return 0;
}
