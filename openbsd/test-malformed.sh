#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
umask 077
tmp=$(mktemp -d /tmp/cryptsetup-invalid.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
good=$tmp/good
bad=$tmp/bad
printf 'test credential' > "$tmp/key"
dd if=/dev/zero of="$good" bs=1m seek=7 count=1 2>/dev/null
./cryptsetup -q luksFormat --pbkdf-force-iterations 10000 -d "$tmp/key" "$good"

reject_header()
{
	sum=$(sha256 -q "$bad")
	for action in isLuks luksDump luksUUID; do
		if ./cryptsetup "$action" "$bad" > "$tmp/out" 2>&1; then
			echo "Accepted invalid header in $action for $1" >&2
			exit 1
		fi
	done
	if ./cryptsetup open --test-passphrase -d "$tmp/key" "$bad" > "$tmp/out" 2>&1; then
		echo "Accepted a credential on an invalid header for $1" >&2
		exit 1
	fi
	test "$(sha256 -q "$bad")" = "$sum"
}

# Change one big-endian LUKS1 field per test. Cover both the upstream
# geometry checks and the fields exposed by the OpenBSD mapping.
modify()
{
	cp "$good" "$bad"
	perl -e '
		open my $file, "+<", $ARGV[0] or die $!;
		seek $file, $ARGV[1], 0 or die $!;
		print $file pack("N", $ARGV[2]) or die $!;
		close $file or die $!;
	' "$bad" "$2" "$3"
	reject_header "$1"
}
modify magic 0 0
modify version 4 3133014018
modify cipher 8 0
modify mode 40 0
modify hash 72 0
modify detached 104 0
modify overlap 104 8
modify key-size 108 0
modify digest-iterations 164 0
modify uuid 168 0
modify slot-state 208 123
modify slot-iterations 212 0
modify slot-offset 248 1
modify stripes 252 3999
modify duplicate-slot 296 8
modify last-slot 584 4294967295
for sectors in 1 8 4000; do
	dd if="$good" of="$bad" bs=512 count="$sectors" 2>/dev/null
	reject_header "short file ($sectors sectors)"
done
./cryptsetup open --test-passphrase -d "$tmp/key" "$good"
echo "Malformed and truncated LUKS1 metadata rejected without modifications"
