#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh

image=$tmp/image
key=$tmp/key
dd if=/dev/urandom of="$key" bs=47 count=1 2>/dev/null
dd if=/dev/zero of="$image" bs=1m seek=17 count=1 2>/dev/null
"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$key" "$image"
ln "$image" "$tmp/alias"
cp "$image" "$tmp/copy"
before=$(sha256 -q "$image")
alias_name=$name-alias
test ! -e "/var/run/cryptsetup/$alias_name"
extra_names=$alias_name

# Race both file ownership and name ownership, then two independent closes.
for second in alias copy; do
	"$crypt" open -d "$key" "$image" "$name" > "$tmp/first" 2>&1 &
	pid=$!
	other=0
	"$crypt" open -d "$key" "$tmp/$second" "$name" > "$tmp/second" 2>&1 || other=$?
	first=0
	wait "$pid" || first=$?
	case "$first,$other" in
	0,5) dev=$(cat "$tmp/first") ;;
	5,0) dev=$(cat "$tmp/second") ;;
	*) cat "$tmp/first" "$tmp/second" >&2; exit 1 ;;
	esac
	check_device
	"$crypt" status "$name" > "$tmp/status"
	if grep -Fq "$tmp/copy" "$tmp/status"; then
		active=$tmp/copy
	else
		active=$tmp/alias
	fi
	"$crypt" isLuks "$active"
	"$crypt" luksDump "$active" | grep -q 'Key Slot 0: ENABLED'
	"$crypt" open --test-passphrase -d "$key" "$active"
	expect_error 5 "$crypt" open -r -d "$key" "$active" "$alias_name"
	expect_error 5 "$crypt" luksFormat -q --pbkdf-force-iterations 10000 -d "$key" "$active"
	expect_error 5 "$crypt" luksUUID -q "$active" --uuid 61993680-cf54-4261-9342-fe05f0440dc0
	"$crypt" luksHeaderBackup "$active" --header-backup-file "$tmp/$second.hdr"
	expect_error 5 "$crypt" -q luksHeaderRestore "$active" --header-backup-file "$tmp/$second.hdr"
	expect_error 5 "$crypt" luksAddKey -q --pbkdf-force-iterations 10000 -d "$key" "$active" "$key"
	"$crypt" close "$name" > "$tmp/first" 2>&1 &
	pid=$!
	other=0
	"$crypt" close "$name" > "$tmp/second" 2>&1 || other=$?
	first=0
	wait "$pid" || first=$?
	case "$first,$other" in
	0,4|4,0) ;;
	*) cat "$tmp/first" "$tmp/second" >&2; exit 1 ;;
	esac
	test ! -e "/var/run/cryptsetup/$name"
	test ! -e "/var/run/cryptsetup/$alias_name"
	test "$(sha256 -q "$image")" = "$before"
	test "$(sha256 -q "$tmp/copy")" = "$before"
done

# Different names must not hide the fact that two opens target one inode.
"$crypt" open -d "$key" "$image" "$name" > "$tmp/first" 2>&1 &
pid=$!
other=0
"$crypt" open -r -d "$key" "$tmp/alias" "$alias_name" > "$tmp/second" 2>&1 || other=$?
first=0
wait "$pid" || first=$?
(
	case "$first,$other" in
	0,5) dev=$(cat "$tmp/first") ;;
	5,0) name=$alias_name; dev=$(cat "$tmp/second") ;;
	*) cat "$tmp/first" "$tmp/second" >&2; exit 1 ;;
	esac
	check_device
	close_image
)
test ! -e "/var/run/cryptsetup/$name"
test ! -e "/var/run/cryptsetup/$alias_name"
test "$(sha256 -q "$image")" = "$before"
echo "Concurrent opens, hard links, competing metadata edits and concurrent closes passed"

dd if=/dev/urandom of="$tmp/source" bs=1m count=4 2>/dev/null
open_image -d "$key" "$image"
newfs -O 2 "$raw" > "$tmp/newfs"
mount -t ffs -o nodev,nosuid "$dev" "$mnt"
./test-sync "$tmp/source" "$mnt/output" &
pid=$!
for i in 1 2 3 4; do
	"$crypt" status "$name" | grep -q 'in use'
done
wait "$pid"
cmp "$tmp/source" "$mnt/output"
umount "$mnt"
close_image
open_image -r -d "$key" "$image"
fsck_ffs -fn "$raw" > "$tmp/fsck" 2>&1
mount -t ffs -o ro,nodev,nosuid "$dev" "$mnt"
cmp "$tmp/source" "$mnt/output"
umount "$mnt"
close_image
echo "Four interleaved 4 KiB writers, concurrent fsync and readback passed"
