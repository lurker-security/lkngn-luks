#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
umask 077
tmp=$(mktemp -d /tmp/cryptsetup-backup.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
image=$tmp/image
key=$tmp/key
header=$tmp/header
reject()
{
	if ./cryptsetup "$@" </dev/null >/dev/null 2>&1; then
		echo "Unexpected success for $*" >&2
		exit 1
	fi
}
dd if=/dev/urandom of="$key" bs=71 count=1 2>/dev/null
dd if=/dev/zero of="$image" bs=1m seek=7 count=1 2>/dev/null
reject luksHeaderBackup "$image" --header-backup-file "$header"
test ! -e "$header"
./cryptsetup -q luksFormat --pbkdf-force-iterations 10000 -d "$key" "$image"
before=$(sha256 -q "$image")
reject luksHeaderBackup "$image"
reject luksHeaderBackup "$image" --header-backup-file "$image"
./cryptsetup luksHeaderBackup "$image" --header-backup-file "$header"
test "$(stat -f %Sp "$header")" = '-r--------'
test "$(stat -f %z "$header")" -le 2097152
test "$(./cryptsetup luksUUID "$image")" = "$(./cryptsetup luksUUID "$header")"
./cryptsetup open --test-passphrase -d "$key" "$header"
saved=$(sha256 -q "$header")
reject luksHeaderBackup "$image" --header-backup-file "$header"
test "$(sha256 -q "$header")" = "$saved"
test "$(sha256 -q "$image")" = "$before"
echo "Exclusive, read-only LUKS1 header and keyslot backup passed"

new=$tmp/new
printf 'new\000credential' > "$new"
dd if=/dev/urandom of="$image" bs=1m seek=2 count=6 conv=notrunc 2>/dev/null
before=$(sha256 -q "$image")
./cryptsetup -q luksChangeKey --pbkdf-force-iterations 10000 -d "$key" "$image" "$new"
reject open --test-passphrase -d "$key" "$image"
./cryptsetup open --test-passphrase -d "$new" "$image"
changed=$(sha256 -q "$image")
reject luksHeaderRestore "$image" --header-backup-file "$header"
reject -q luksHeaderRestore "$image"
reject -q luksHeaderRestore "$image" --header-backup-file "$image"
dd if="$header" of="$tmp/short" bs=1024 count=5 2>/dev/null
ln -s "$header" "$tmp/link"
for invalid in short key link; do
	reject -q luksHeaderRestore "$image" --header-backup-file "$tmp/$invalid"
done
# Even a matching UUID is insufficient if the volume key digest differs.
dd if=/dev/zero of="$tmp/other" bs=1m seek=7 count=1 2>/dev/null
./cryptsetup -q luksFormat --uuid "$(./cryptsetup luksUUID "$image")" \
	--pbkdf-force-iterations 10000 -d "$key" "$tmp/other"
./cryptsetup luksHeaderBackup "$tmp/other" --header-backup-file "$tmp/wrong"
reject -q luksHeaderRestore "$image" --header-backup-file "$tmp/wrong"
test "$(sha256 -q "$image")" = "$changed"
test "$(sha256 -q "$header")" = "$saved"
./cryptsetup -q luksHeaderRestore "$image" --header-backup-file "$header"
./cryptsetup open --test-passphrase -d "$key" "$image"
reject open --test-passphrase -d "$new" "$image"
test "$(sha256 -q "$image")" = "$before"
echo "Header restore reinstated the saved keyslots without touching payload data"

dd if=/dev/zero of="$image" bs=1m count=2 conv=notrunc 2>/dev/null
reject isLuks "$image"
reject -q luksHeaderRestore "$tmp/short" --header-backup-file "$header"
test "$(stat -f %z "$tmp/short")" = 5120
./cryptsetup -q luksHeaderRestore "$image" --header-backup-file "$header"
./cryptsetup open --test-passphrase -d "$key" "$image"
test "$(sha256 -q "$image")" = "$before"
echo "Recovery after loss of the entire header and keyslot area passed"
