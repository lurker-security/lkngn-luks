#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh
dd if=/dev/urandom of="$tmp/key" bs=64 count=1 2>/dev/null
dd if=/dev/zero of="$tmp/image" bs=1m count=1 seek=9 2>/dev/null
"$crypt" -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$tmp/image"
before=$(sha256 -q "$tmp/image")
expect_error 4 "$crypt" status "$name"

# Hold the namespace lock until the launcher has forked its helper. Closing
# the caller's anonymous channel at this point must trigger rollback.
perl -MFcntl=:flock -e '
	open(my $dir, "<", "/var/run/cryptsetup") or die $!;
	flock($dir, LOCK_EX) or die $!;
	my $pid = fork();
	defined $pid or die $!;
	if (!$pid) {
		close $dir;
		exec @ARGV or die $!;
	}
	my $helper;
	for (1..200) {
		for (qx(ps -axww -o pid,ppid,comm)) {
			$helper = $1 if /^\s*(\d+)\s+$pid\s+cryptsetup-vnd\s*$/;
		}
		last if $helper;
		select undef, undef, undef, 0.01;
	}
	kill "KILL", $pid or die $!;
	waitpid($pid, 0) == $pid or die $!;
	close $dir;
	die "helper not observed" unless $helper;
	for (1..200) {
		exit 0 unless kill 0, $helper;
		select undef, undef, undef, 0.01;
	}
	die "helper did not finish";
' "$crypt" open -d "$tmp/key" "$tmp/image" "$name"
expect_error 4 "$crypt" status "$name"
test ! -e "/var/run/cryptsetup/$name"
test "$(sha256 -q "$tmp/image")" = "$before"

# Keep the private mount busy after kernel detach, then finish the close.
open_image -d "$tmp/key" "$tmp/image"
exec 8< "/var/run/cryptsetup/$name/${unit#vnd}/info"
expect_error 5 "$crypt" close "$name"
exec 8<&-
expect_error 1 "$crypt" status "$name"
close_image
open_image -d "$tmp/key" "$tmp/image"
close_image
echo "Caller death during activation and interrupted close recovery passed"

# A signal after unmount but before rmdir can leave a private directory.
# Limit recovery to a single empty numeric child owned by root.
base=/var/run/cryptsetup/$name
mkdir -m 700 "$base" "$base/3"
touch "$base/3/keep"
expect_error 5 "$crypt" open -d "$tmp/key" "$tmp/image" "$name"
test -f "$base/3/keep"
rm "$base/3/keep"
open_image -d "$tmp/key" "$tmp/image"
close_image
mkdir -m 700 "$base"
open_image -d "$tmp/key" "$tmp/image"
close_image
echo "Reclaimed empty mount directories and refused unrelated contents"
