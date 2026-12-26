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
