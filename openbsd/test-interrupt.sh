#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
umask 077
tmp=$(mktemp -d /tmp/cryptsetup-signal.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
image=$tmp/image
dd if=/dev/zero of="$image" bs=1m count=1 seek=7 2>/dev/null
before=$(sha256 -q "$image")
mkfifo "$tmp/input"
./cryptsetup luksFormat -q --pbkdf-force-iterations 10000 -d - "$image" \
	< "$tmp/input" > "$tmp/log" 2>&1 &
pid=$!
exec 7> "$tmp/input"
printf 'partial' >&7
sleep 0.1
kill -TERM "$pid"
# A cancelled read must exit while the writer is still holding its end.
for i in 1 2 3 4 5 6 7 8 9 10; do
	kill -0 "$pid" 2>/dev/null || break
	sleep 0.1
done
if kill -0 "$pid" 2>/dev/null; then
	kill -KILL "$pid"
	exit 1
fi
exec 7>&-
r=0
wait "$pid" 2>/dev/null || r=$?
test "$r" -eq 143
test "$(sha256 -q "$image")" = "$before"
echo "Interrupted binary key input left the image unchanged"

# Interrupt rotation after the new slot is published but while its
# independent verification is still running. Both slots must be usable.
dd if=/dev/urandom of="$tmp/old" bs=64 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/new" bs=64 count=1 2>/dev/null
./cryptsetup -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/old" "$image"
./cryptsetup -q luksChangeKey --pbkdf-force-iterations 2000000 \
	-d "$tmp/old" "$image" "$tmp/new" > "$tmp/log" 2>&1 &
pid=$!
# Slot 1's big-endian active marker is at LUKS1 byte 208 + 48.
while [ "$(hexdump -s 256 -n 4 -e '4/1 "%02x"' "$image")" != 00ac71f3 ]; do
	kill -0 "$pid" 2>/dev/null || { cat "$tmp/log" >&2; exit 1; }
	sleep 0.05
done
kill -KILL "$pid"
r=0
wait "$pid" 2>/dev/null || r=$?
test "$r" -eq 137
./cryptsetup open --test-passphrase -S 0 -d "$tmp/old" "$image"
./cryptsetup open --test-passphrase -S 1 -d "$tmp/new" "$image"
echo "Interrupted rotation preserved both old and new credentials"
