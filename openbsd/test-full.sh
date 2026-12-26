#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh

format_image()
{
	dd if=/dev/zero of="$image" bs=1m count=1 seek="$1" 2>/dev/null
	"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$image"
	open_image -d "$tmp/key" "$image"
}

dd if=/dev/urandom of="$tmp/key" bs=64 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/data" bs=32k count=1 2>/dev/null

# Fill the inner FFS. The mapping itself should remain healthy.
image=$tmp/inner
format_image 17
newfs -O 2 "$raw" > "$tmp/newfs"
mount -t ffs -o nodev,nosuid "$dev" "$mnt"
cp "$tmp/data" "$mnt/data"
expect_error 1 dd if=/dev/zero of="$mnt/fill" bs=32k count=768
grep -q 'No space left' "$tmp/out"
cmp "$tmp/data" "$mnt/data"
rm "$mnt/fill"
umount "$mnt"
fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
close_image

# Fill only a 12 MiB temporary backing filesystem. Use raw I/O to observe
# the actual error without risking any mounted filesystem's metadata.
mkdir "$tmp/outer"
mount_mfs -s 24576 -o nodev,nosuid swap "$tmp/outer"
mount | grep -Fq " on $tmp/outer type mfs "
image=$tmp/outer/sparse
format_image 33
dd if="$tmp/data" of="$raw" bs=32k 2>/dev/null
expect_error 1 dd if=/dev/zero of="$raw" bs=32k seek=1 count=768
grep -q 'No space left' "$tmp/out"
"$crypt" status "$name" | grep -q 'I/O error: No space left'
expect_error 1 "$crypt" close "$name"
grep -q 'detached after an earlier I/O error' "$tmp/out"
test ! -e "/var/run/cryptsetup/$name"
open_image -r -d "$tmp/key" "$image"
dd if="$raw" of="$tmp/readback" bs=32k count=1 2>/dev/null
cmp "$tmp/data" "$tmp/readback"
close_image

# Keep the header and slot 0 of the first image, with sparse unused slots.
# Failed writes to new key material must not publish a slot or erase slot 0.
rm "$image"
image=$tmp/outer/metadata
dd if="$tmp/inner" of="$image" bs=256k count=1 2>/dev/null
perl -e 'truncate($ARGV[0], 18 * 1024 * 1024) or die $!' "$image"
dd if=/dev/urandom of="$tmp/new" bs=63 count=1 2>/dev/null
"$crypt" open --test-passphrase -S 0 -d "$tmp/key" "$image"
dd if="$image" of="$tmp/original" bs=256k count=1 2>/dev/null
expect_error 1 dd if=/dev/zero of="$tmp/outer/fill" bs=32k count=768
grep -q 'No space left' "$tmp/out"
for action in luksAddKey luksChangeKey; do
	expect_error 1 "$crypt" "$action" -q --pbkdf-force-iterations 10000 \
	    -d "$tmp/key" "$image" "$tmp/new"
	grep -q 'IO error while encrypting keyslot' "$tmp/out"
	dd if="$image" of="$tmp/after" bs=256k count=1 2>/dev/null
	cmp "$tmp/original" "$tmp/after"
	"$crypt" open --test-passphrase -S 0 -d "$tmp/key" "$image"
	expect_error 2 "$crypt" open --test-passphrase -d "$tmp/new" "$image"
done
rm "$tmp/outer/fill"
"$crypt" luksAddKey -q --pbkdf-force-iterations 10000 -d "$tmp/key" "$image" "$tmp/new"
"$crypt" open --test-passphrase -S 1 -d "$tmp/new" "$image"
echo "Failed keyslot writes on a full filesystem preserved the original header and credential, then recovered"
umount "$tmp/outer"
echo "Inner FFS and sparse backing store exhaustion checks passed"

# Deliberately bypass the advisory lock on a disposable image without a
# mounted filesystem. Detect the change even without data requests.
image=$tmp/truncated
format_image 17
perl -e 'truncate($ARGV[0], 8 * 1024 * 1024) or die $!' "$image"
"$crypt" status "$name" | grep -q 'I/O error: Input/output error'
before=$(sha256 -q "$image")
expect_error 1 dd if="$raw" of=/dev/null bs=512 skip=20000 count=1
expect_error 1 dd if=/dev/zero of="$raw" bs=512 seek=20000 count=1
test "$(sha256 -q "$image")" = "$before"
perl -e 'truncate($ARGV[0], 18 * 1024 * 1024) or die $!' "$image"
expect_error 1 dd if=/dev/zero of="$raw" bs=512 seek=2048 count=1
expect_error 1 "$crypt" close "$name"
grep -q 'detached after an earlier I/O error' "$tmp/out"
test ! -e "/var/run/cryptsetup/$name"
echo "Truncated backing file refused further I/O, including after regrowth"
