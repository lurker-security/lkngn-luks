#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh

# Fast fixtures by default. The optional full run benchmarks both slots.
case ${1:-fast} in
fast|extra) kdf=--pbkdf-force-iterations=10000 ;;
full) kdf=--iter-time=5000 ;;
*) exit 1 ;;
esac

key=$tmp/binary
image=$tmp/image
printf 'skip\000bin\nary\377' > "$key"
dd if=/dev/urandom of="$tmp/data" bs=1m count=3 2>/dev/null
dd if=/dev/urandom of="$tmp/second" bs=73 count=1 2>/dev/null
digest=$(sha256 -q "$tmp/data")
marker="LUKS1-plaintext-test-$digest"

check_files()
{
	test "$(sha256 -q "$mnt/data")" = "$digest"
	cmp "$mnt/data" "$tmp/data"
	test "$(cat "$mnt/marker")" = "$marker"
}

check_ffs()
{
	cipher=$1
	version=$2
	bits=${3:-512}
	dd if=/dev/zero of="$image" bs=1m seek=33 count=1 2>/dev/null
	"$crypt" luksFormat -q -c "$cipher-xts-plain64" -s "$bits" -h sha512 \
		"$kdf" -d "$key" --keyfile-offset 4 "$image"
	"$crypt" luksAddKey -q "$kdf" -S 7 \
		-d "$key" --keyfile-offset 4 "$image" "$tmp/second"
	before=$(sha256 -q "$image")
	expect_error 2 "$crypt" open -d "$key" "$image" "$name"
	test ! -e "/var/run/cryptsetup/$name"
	test "$(sha256 -q "$image")" = "$before"

	open_image -d "$key" --keyfile-offset 4 "$image"
	"$crypt" status "$name" > "$tmp/state"
	grep -q "cipher:.*$cipher-xts-plain64" "$tmp/state"
	grep -q 'size:.*65536 sectors' "$tmp/state"
	grep -q 'mode:.*read/write' "$tmp/state"
	exec 8< "$raw"
	expect_error 5 "$crypt" close "$name"
	exec 8<&-
	check_device
	newfs -O "$version" "$raw" > "$tmp/newfs"
	mount -t ffs -o nodev,nosuid "$dev" "$mnt"
	"$crypt" status "$name" | grep -q 'is in use'
	expect_error 5 "$crypt" close "$name"
	cp "$tmp/data" "$mnt/staging"
	mv "$mnt/staging" "$mnt/data"
	echo "$marker" > "$mnt/marker"
	check_files
	umount "$mnt"
	fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
	close_image
	if grep -aqF "$marker" "$image"; then
		echo "Plaintext leaked into $image" >&2
		exit 1
	fi

	before=$(sha256 -q "$image")
	open_image -r -S 7 -d "$tmp/second" "$image"
	"$crypt" status "$name" | grep -q 'mode:.*read-only'
	expect_error 1 dd if=/dev/zero of="$raw" bs=512 count=1
	mount -t ffs -o ro,nodev,nosuid "$dev" "$mnt"
	check_files
	expect_error 1 touch "$mnt/denied"
	umount "$mnt"
	close_image
	test "$(sha256 -q "$image")" = "$before"

	open_image -d "$key" --keyfile-offset 4 "$image"
	mount -t ffs -o nodev,nosuid "$dev" "$mnt"
	check_files
	rm "$mnt/marker"
	umount "$mnt"
	fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
	close_image
	echo "$cipher $bits-bit XTS-plain64, FFSv$version persistence, busy and read-only checks passed"
}

# Additional algorithms depend on the installed libgcrypt version.
if [ "${1:-fast}" = extra ]; then
	for algorithm in aria camellia; do
		check_ffs "$algorithm" 2 256
		check_ffs "$algorithm" 2 512
	done
	check_ffs sm4 2 256
	exit 0
fi

for version in 2 1; do
	for cipher in aes serpent twofish; do
		check_ffs "$cipher" "$version"
	done
done
