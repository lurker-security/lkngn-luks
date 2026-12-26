#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh

image=$tmp/image
dd if=/dev/urandom of="$tmp/key" bs=57 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/first" bs=512 count=3 2>/dev/null
dd if=/dev/urandom of="$tmp/last" bs=512 count=1 2>/dev/null

# Include a sparse payload crossing the 32-bit byte boundary. Leave an
# incomplete sector at EOF that must stay outside the mapped disk.
for cipher in aes serpent twofish; do
	sectors=25599
	option=--offset
	case $cipher in
	aes) sectors=8388621 ;;
	serpent) option=--align-payload ;;
	esac
	last=$((sectors - 1))
	dd if=/dev/zero of="$image" bs=512 seek=$((8192 + last)) count=1 2>/dev/null
	printf 'end-of-file' >> "$image"
	"$crypt" -q luksFormat --cipher "$cipher-xts-plain64" -s 256 -h sha256 \
		"$option" 8192 --pbkdf-force-iterations 10000 -d "$tmp/key" "$image"
	dd if="$image" of="$tmp/header" bs=1m count=4 2>/dev/null
	size=$(stat -f %z "$image")
	open_image -d "$tmp/key" "$image"
	"$crypt" status "$name" > "$tmp/status"
	grep -q "offset:.*8192 sectors" "$tmp/status"
	grep -q "size:.*$sectors sectors" "$tmp/status"
	dd if="$tmp/first" of="$raw" bs=512 2>/dev/null
	dd if="$tmp/last" of="$raw" bs=512 seek="$last" 2>/dev/null
	expect_error 1 dd if=/dev/zero of="$raw" bs=512 seek="$sectors" count=1
	close_image

	test "$(stat -f %z "$image")" = "$size"
	test "$(tail -c 11 "$image")" = end-of-file
	dd if="$image" of="$tmp/check" bs=1m count=4 2>/dev/null
	cmp "$tmp/header" "$tmp/check"
	open_image -r -d "$tmp/key" "$image"
	dd if="$raw" of="$tmp/check" bs=512 count=3 2>/dev/null
	cmp "$tmp/first" "$tmp/check"
	dd if="$raw" of="$tmp/check" bs=512 skip="$last" count=2 2>/dev/null
	cmp "$tmp/last" "$tmp/check"
	close_image
	echo "$cipher 256-bit XTS, custom offset and $sectors-sector bounds passed"
done
