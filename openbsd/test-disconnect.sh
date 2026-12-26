#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Interrupt only our own unmounted, disposable mapping.
. ./test-root-common.sh

if [ "$(sysctl -n vfs.fuse.fusefs_open_devices)" -ne 0 ] ||
    [ -n "$(mount -t fuse)" ] || [ "$(vnconfig -l | grep -c 'not in use')" -lt 2 ]; then
	echo "Skipping disconnected worker checks (need no FUSE sessions and two free vnds)"
	exit 0
fi

other=$name-live
late=$name-late
test ! -e "/var/run/cryptsetup/$other"
test ! -e "/var/run/cryptsetup/$late"
extra_names="$late $other"
dd if=/dev/zero of="$tmp/image" bs=1m seek=9 count=1 2>/dev/null
dd if=/dev/urandom of="$tmp/key" bs=64 count=1 2>/dev/null
"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$tmp/image"
cp "$tmp/image" "$tmp/copy"
cp "$tmp/image" "$tmp/third"
open_image -d "$tmp/key" "$tmp/image"
survivor=$("$crypt" open -d "$tmp/key" "$tmp/copy" "$other")
test "$dev" != "$survivor"
dd if=/dev/urandom of="$tmp/block" bs=512 count=1 2>/dev/null
(
	name=$other
	dev=$survivor
	check_device
	dd if="$tmp/block" of="$raw" bs=512 seek=17 2>/dev/null
)
"$crypt" status "$other" > "$tmp/live"
pid=$(ps -axww -o pid,user,command | awk -v n="$name" '
	$2=="nobody" && $3=="cryptsetup-vnd:" && $4==n && $5=="(cryptsetup-vnd)" {print $1}')
test "$pid" -gt 1
test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq 2
check_device
kill -KILL "$pid"
for i in 1 2 3 4 5; do
	test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq 1 && break
	sleep 0.1
done
test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq 1
expect_error 1 "$crypt" status "$name"
grep -q 'disconnected FUSE worker' "$tmp/out"
expect_error 5 "$crypt" open -d "$tmp/key" "$tmp/third" "$late"
test ! -e "/var/run/cryptsetup/$late"
expect_error 5 "$crypt" close "$name"
"$crypt" status "$other" > "$tmp/still-live"
cmp "$tmp/live" "$tmp/still-live"
(
	name=$other
	dev=$survivor
	check_device
	dd if="$raw" of="$tmp/readback" bs=512 skip=17 count=1 2>/dev/null
	cmp "$tmp/block" "$tmp/readback"
)
"$crypt" close "$other"
test "$(sysctl -n vfs.fuse.fusefs_open_devices)" -eq 0

# A dead worker doesn't make a held raw handle safe to detach.
exec 9< "$raw"
expect_error 5 "$crypt" close "$name"
exec 9<&-
# The stale disk is released, but final synchronization could not be verified.
expect_error 1 "$crypt" close "$name"
grep -q 'Final synchronization could not be verified' "$tmp/out"
test ! -e "/var/run/cryptsetup/$name"
expect_error 4 "$crypt" status "$name"
open_image -d "$tmp/key" "$tmp/image"
close_image
echo "Isolated worker loss, busy recovery and clean reopen passed"
