#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Full production PBKDF settings. Run separately from the fast regression set.
. ./test-root-common.sh
crypt=$1
image=$tmp/image
key=$tmp/key
dd if=/dev/urandom of="$key" bs=71 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/sample" bs=1m count=8 2>/dev/null
dd if=/dev/zero of="$image" bs=1m count=66 2>/dev/null
"$crypt" --debug luksFormat -q -d "$key" "$image" > "$tmp/format"
grep -q 'PBKDF pbkdf2-sha512, time_ms 5000' "$tmp/format"
"$crypt" isLuks "$image"
"$crypt" luksDump "$image" > "$tmp/header"
grep -q '^Key Slot 0: ENABLED' "$tmp/header"

# Read the standard big-endian fields without using the library decoder.
perl -e '
	open my $f, "<", $ARGV[0] or die $!;
	read($f, my $buf, 592) == 592 or die "Short header";
	my ($magic,$version,$cipher,$mode,$hash,$offset,$bytes,$active,$rounds) =
	    unpack("a6 n Z32 Z32 Z32 N N x96 N N", $buf);
	die "Unexpected LUKS1 defaults" unless $magic eq "LUKS\xba\xbe" &&
	    $version == 1 && $cipher eq "aes" && $mode eq "xts-plain64" &&
	    $hash eq "sha512" && $offset == 4096 && $bytes == 64 &&
	    $active == 0xac71f3 && $rounds >= 1000;
	print "Default keyslot used $rounds PBKDF2 iterations\n";
' "$image"

open_image -d "$key" "$image"
"$crypt" status "$name" > "$tmp/status"
grep -q 'sector size: 512' "$tmp/status"
newfs -O 2 "$raw" > "$tmp/newfs"
mount -t ffs -o nodev,nosuid "$dev" "$mnt"
cp "$tmp/sample" "$mnt/written"
sync
umount "$mnt"
close_image
before=$(sha256 -q "$image")

open_image -r -d "$key" "$image"
fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
mount -t ffs -o ro,nodev,nosuid "$dev" "$mnt"
cmp "$tmp/sample" "$mnt/written"
test "$(sha256 -q "$tmp/sample")" = "$(sha256 -q "$mnt/written")"
umount "$mnt"
close_image
test "$(sha256 -q "$image")" = "$before"
echo "Installed CLI defaults and FFSv2 read-only reopen passed"
