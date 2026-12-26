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
