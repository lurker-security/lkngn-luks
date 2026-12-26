#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Extended FFSv2 test. Use a local TMPDIR with at least 512 MiB free.
. ./test-root-common.sh

source=$tmp/source
image=$tmp/image
mkdir "$source"
dd if=/dev/urandom of="$tmp/first" bs=67 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/next" bs=78 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/fragment" bs=79 count=1 2>/dev/null
dd if=/dev/zero of="$image" bs=1m count=258 2>/dev/null
"$crypt" -q luksFormat -d "$tmp/first" "$image"
open_image -d "$tmp/first" "$image"
newfs -O 2 "$raw" > "$tmp/newfs"
mount -t ffs -o nodev,nosuid "$dev" "$mnt"

# Span sector, fragment and filesystem block boundaries.
perl -e '
	chdir $ARGV[0] or die $!;
	open my $in, "<", "/dev/urandom" or die $!;
	my @sizes = (0, 1, 511, 512, 513, 1023, 4095, 4096, 4097, 8191,
	    16383, 16384, 16385, 32767, 32768, 32769);
	for my $dir (0..31) {
		mkdir "tree-$dir" or die $!;
		for my $i (0..63) {
			my $size = $sizes[$i % @sizes];
			read($in, my $data, $size) == $size or die $!;
			open my $file, ">", "tree-$dir/data-$i" or die $!;
			print $file $data or die $!;
			close $file or die $!;
		}
	}
' "$source"
dd if=/dev/urandom of="$source/large" bs=1m count=128 2>/dev/null
cp -Rp "$source" "$mnt/tree"
for dir in "$source" "$mnt/tree"; do
	ln "$dir/tree-1/data-2" "$dir/hard"
	ln -s tree-2/data-3 "$dir/soft"
	dd if="$tmp/fragment" of="$dir/sparse" bs=1m seek=17 2>/dev/null
done

verify_tree()
{
	mtree -c -k sha256digest,size,mode,nlink,link -p "$source" > "$tmp/manifest"
	mtree -f "$tmp/manifest" -p "$mnt/tree" > "$tmp/diff" && test ! -s "$tmp/diff" ||
	    { cat "$tmp/diff" >&2; exit 1; }
	test "$(stat -f %i "$mnt/tree/hard")" = "$(stat -f %i "$mnt/tree/tree-1/data-2")"
}

verify_tree
sync
umount "$mnt"
close_image
echo 'Initial FFSv2 tree and SHA-256 manifest passed'

# A credential rotation must leave every encrypted payload sector unchanged.
payload_digest()
(
	set -o pipefail
	dd if="$image" bs=1m skip=2 2>/dev/null | sha256 -q
)
payload=$(payload_digest)
"$crypt" -q luksChangeKey -S 0 -d "$tmp/first" "$image" "$tmp/next"
test "$(payload_digest)" = "$payload"
expect_error 2 "$crypt" open -d "$tmp/first" "$image" "$name"
open_image -d "$tmp/next" "$image"
fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
mount -t ffs -o nodev,nosuid "$dev" "$mnt"
verify_tree
for dir in "$source" "$mnt/tree"; do
	rm -r "$dir/tree-0" "$dir/tree-3"
	mv "$dir/tree-4" "$dir/renamed"
	cat "$tmp/fragment" >> "$dir/hard"
	dd if="$tmp/fragment" of="$dir/sparse" bs=1m seek=7 conv=notrunc 2>/dev/null
	dd if="$tmp/fragment" of="$dir/large" bs=1 seek=65535 conv=notrunc 2>/dev/null
done
umount "$mnt"
close_image
before=$(sha256 -q "$image")

# Exercise actual file recovery after losing the inline header and all slots.
"$crypt" luksHeaderBackup "$image" --header-backup-file "$tmp/saved"
"$crypt" open --test-passphrase -S 0 -d "$tmp/next" "$tmp/saved"
dd if=/dev/zero of="$image" bs=1m count=2 conv=notrunc 2>/dev/null
expect_error 1 "$crypt" isLuks "$image"
"$crypt" -q luksHeaderRestore "$image" --header-backup-file "$tmp/saved"
test "$(sha256 -q "$image")" = "$before"
echo 'Restoration of the rotated header reproduced the original image checksum'

open_image -r -d "$tmp/next" "$image"
fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
mount -t ffs -o ro,nodev,nosuid "$dev" "$mnt"
verify_tree
umount "$mnt"
close_image
test "$(sha256 -q "$image")" = "$before"
echo 'FFSv2 tree, links, sparse files, updates and credential rotation passed'
