#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh

for tool in mkfs.exfat fsck.exfat mount.exfat-fuse; do
	if ! command -v "$tool" >/dev/null; then
		echo "Skipping optional exFAT checks ($tool unavailable)"
		exit 0
	fi
done

unmount_exfat()
{
	umount "$mnt"
	# Wait for the external filesystem daemon to release its block handle.
	for i in 1 2 3 4 5; do
		if ! "$crypt" status "$name" | grep -q 'in use'; then
			break
		fi
		sleep 0.1
	done
	close_image
}

image=$tmp/container
dd if=/dev/urandom of="$tmp/key" bs=64 count=1 2>/dev/null
dd if=/dev/zero of="$image" bs=1m seek=65 count=1 2>/dev/null
"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$image"
open_image -d "$tmp/key" "$image"
# exfat-fuse can warn about the partition type on a whole-device filesystem.
mkfs.exfat -n BSDEXFAT "$dev" > "$tmp/mkfs"
mount.exfat-fuse -o umask=077 "$dev" "$mnt"
expect_error 5 "$crypt" close "$name"
dd if=/dev/urandom of="$tmp/data" bs=1m count=2 2>/dev/null
cp "$tmp/data" "$mnt/sample"
unmount_exfat

open_image -d "$tmp/key" "$image"
fsck.exfat "$dev" > "$tmp/check"
mount.exfat-fuse -o umask=077 "$dev" "$mnt"
cmp "$mnt/sample" "$tmp/data"
unmount_exfat

before=$(sha256 -q "$image")
open_image -r -d "$tmp/key" "$image"
mount.exfat-fuse -o ro,umask=077 "$dev" "$mnt"
cmp "$mnt/sample" "$tmp/data"
expect_error 1 touch "$mnt/denied"
expect_error 5 "$crypt" close "$name"
unmount_exfat
test "$(sha256 -q "$image")" = "$before"
echo "exFAT write, fsck, read-only reopen and data checks passed"
