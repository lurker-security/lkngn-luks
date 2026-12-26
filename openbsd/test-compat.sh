#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Native equivalent of the FAT serial check in tests/luks1-compat-test.
. ./test-root-common.sh

xz -dc ../tests/luks1-images.tar.xz > "$tmp/images.tar"
(cd "$tmp" && tar -xf images.tar)
images=$tmp/luks1-images
count=0
for image in "$images"/*-xts-plain64-*.img "$images"/*-cbc-essiv-sha256-*.img \
    "$images"/*-xts-essiv-wp256-*.img; do
	open_image --readonly -d "$images/keyfile1" "$image"
	dd if="$raw" of="$tmp/boot" bs=512 count=1 2>/dev/null
	# The FAT12 serial DEAD-BABE is little-endian at byte 39.
	test "$(hexdump -s 39 -n 4 -e '4/1 "%02x"' "$tmp/boot")" = bebaadde
	close_image
	count=$((count+1))
done
test "$count" -eq 11
echo "Verified decrypted FAT serials in $count upstream LUKS1 images"
