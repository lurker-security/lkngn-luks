#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run separately on a dedicated build host. Temporarily uses all free units.
. ./test-root-common.sh
vnconfig -l > "$tmp/initial"
available=$(grep -c 'not in use' "$tmp/initial" || :)
test "$available" -gt 0 && test "$available" -le 32 || exit 77
initial=$(sysctl -n vfs.fuse.fusefs_open_devices)
dd if=/dev/urandom of="$tmp/key" bs=64 count=1 2>/dev/null
dd if=/dev/zero of="$tmp/image" bs=1m seek=7 count=1 2>/dev/null
"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$tmp/image"
i=0
while [ "$i" -lt "$available" ]; do
	map=$name-$i
	test ! -e "/var/run/cryptsetup/$map"
	extra_names="$map $extra_names"
	cp "$tmp/image" "$tmp/file-$i"
	"$crypt" open -r -d "$tmp/key" "$tmp/file-$i" "$map" > "$tmp/disk-$i"
	i=$((i+1))
done
test "$(sort -u "$tmp"/disk-* | wc -l)" -eq "$available"
expect_error 1 "$crypt" open -d "$tmp/key" "$tmp/image" "$name"
grep -q 'No space left' "$tmp/out"
test ! -e "/var/run/cryptsetup/$name"
test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq $((initial + available))
for map in $extra_names; do
	"$crypt" status "$map" >/dev/null
	"$crypt" close "$map"
done
open_image -d "$tmp/key" "$tmp/image"
close_image
vnconfig -l > "$tmp/final"
cmp "$tmp/initial" "$tmp/final"
test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq "$initial"
echo "All $available free vnds allocated, exhaustion reported and resources reclaimed"
