#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Use a fixed iteration count only for short-lived regression images.
set -eu
umask 077
tmp=$(mktemp -d /tmp/cryptsetup-cli.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
image=$tmp/container
key=$tmp/key
printf 'prefix\000secret\nkey\377' > "$key"
dd if=/dev/zero of="$image" bs=1m seek=7 count=1 2>/dev/null
before=$(sha256 -q "$image")
reject()
{
	if ./cryptsetup "$@" </dev/null >/dev/null 2>&1; then
		echo "Unexpected success for $*" >&2
		exit 1
	fi
}
reject luksFormat -d "$key" "$image"
: > "$tmp/empty"
reject luksFormat -q -d "$tmp/empty" "$image"
ln "$image" "$tmp/alias"
reject luksFormat -q -d "$tmp/alias" -l 32 --pbkdf-force-iterations 10000 "$image"
if ./cryptsetup luksFormat -q --pbkdf-force-iterations 10000 -d - -l 32 "$image" \
    < "$image" > /dev/null 2>&1; then
	exit 1
fi
for invalid in '--type luks2' '--sector-size 4096' '--key-size 257' '--key-slot 8' \
    '--pbkdf argon2id' '--iter-time 0' '--cipher cipher_null-ecb' '--hash nonexistent'; do
	reject -q luksFormat $invalid -d "$key" "$image"
done
test "$(sha256 -q "$image")" = "$before"
./cryptsetup -q luksFormat --type luks1 --pbkdf pbkdf2 --pbkdf-force-iterations 10000 \
	--cipher AeS-xts-plain64 --sector-size 512 -S 3 --keyfile-offset 6 "$image" "$key"
./cryptsetup isLuks "$image"
./cryptsetup luksDump "$image" > "$tmp/dump"
grep -q '^Cipher name:.*aes' "$tmp/dump"
grep -q '^Cipher mode:.*xts-plain64' "$tmp/dump"
grep -q '^Hash spec:.*sha512' "$tmp/dump"
grep -q '^MK bits:.*512' "$tmp/dump"
grep -q '^Key Slot 3: ENABLED' "$tmp/dump"
echo "CLI format and non-destructive validation passed"
uuid=0fc65a89-5300-417a-b5fa-56a933443620
before=$(sha256 -q "$image")
reject luksUUID "$image" --uuid "$uuid"
reject luksUUID -q "$image" --uuid invalid
test "$(sha256 -q "$image")" = "$before"
./cryptsetup luksUUID -q "$image" --uuid "$uuid"
test "$(./cryptsetup luksUUID "$image")" = "$uuid"
./cryptsetup open --test-passphrase -S 3 --keyfile-offset 6 -d "$key" "$image"
./cryptsetup luksOpen --test-passphrase -d - --keyfile-offset 6 "$image" < "$key"
reject open --test-passphrase -d "$key" "$image"
reject open --test-passphrase --keyfile-offset 6 --keyfile-size 2 -d "$key" "$image"
if ./cryptsetup open --test-passphrase -S 2 -d "$tmp/missing" "$image" > "$tmp/log" 2>&1; then
	exit 1
fi
grep -q 'Key slot 2 is inactive' "$tmp/log"
if grep -q 'No such file' "$tmp/log"; then
	exit 1
fi
reject open --test-passphrase "$image" accidental-name
reject open "$image"
reject open "$image" ../invalid
if [ "$(id -u)" -ne 0 ]; then
	# An unprivileged named open must fail before requesting a secret.
	name=cs-${tmp##*.}
	for action in open status close; do
		set -- "$name"
		if [ "$action" = open ]; then
			set -- -r -d "$tmp/missing" "$image" "$name"
		fi
		if ./cryptsetup "$action" "$@" > "$tmp/log" 2>&1; then
			exit 1
		fi
		grep -q 'Permission denied' "$tmp/log"
	done
fi
echo "Credential checks and mapping argument validation passed"

new=$tmp/new
printf 'prefix2\000x\377\nyz' > "$new"
before=$(sha256 -q "$image")
reject luksAddKey -q -d "$key" --keyfile-offset 6 "$image" "$tmp/empty"
reject luksChangeKey -q -d "$key" --keyfile-offset 6 "$image" "$tmp/empty"
reject luksAddKey -q -d "$key" --keyfile-offset 6 --new-keyfile-size 32 \
	--pbkdf-force-iterations 10000 "$image" "$tmp/alias"
reject luksAddKey -q --pbkdf-force-iterations 10000 -d "$key" "$image" "$new"
reject luksAddKey -q --new-key-slot 8 --keyfile-offset 6 -d "$key" "$image" "$new"
reject luksAddKey -q --new-key-slot 4 -S 0 --keyfile-offset 6 -d "$key" "$image" "$new"
reject luksAddKey -q -S 3 --keyfile-offset 6 -d "$key" "$image" "$new"
test "$(sha256 -q "$image")" = "$before"
./cryptsetup luksAddKey -q --pbkdf-force-iterations 10000 -d "$key" --keyfile-offset 6 \
	-S 3 --new-key-slot 7 --new-keyfile "$new" --new-keyfile-offset 7 --new-keyfile-size 5 "$image"
./cryptsetup open --test-passphrase -S 7 -d "$new" --keyfile-offset 7 -l 5 "$image"
./cryptsetup open --test-passphrase -S 3 -d "$key" --keyfile-offset 6 "$image"
./cryptsetup luksAddKey -q --pbkdf-force-iterations 10000 -S 0 -d "$new" \
	--keyfile-offset 7 -l 5 "$image" "$key"
./cryptsetup open --test-passphrase -S 0 -d "$key" "$image"
echo "Independent CLI keyslots and keyfile ranges passed"
for slot in 1 2 4 5 6; do
	printf 'slot %s\n' "$slot" | ./cryptsetup luksAddKey -q --pbkdf-force-iterations 10000 \
		-d "$key" -S "$slot" "$image"
	printf 'slot %s\n' "$slot" | ./cryptsetup open --test-passphrase -S "$slot" "$image"
done
test "$(./cryptsetup luksDump "$image" | grep -c ': ENABLED')" = 8
before=$(sha256 -q "$image")
reject luksAddKey -q --pbkdf-force-iterations 10000 -d "$key" "$image" "$new"
test "$(sha256 -q "$image")" = "$before"
echo "All eight LUKS1 slots and non-destructive capacity checks passed"
reject luksChangeKey -q --pbkdf-force-iterations 10000 -d "$key" "$image" "$new"
reject luksKillSlot -d "$key" "$image" 0
reject luksKillSlot -d "$key" "$image" 8
reject luksKillSlot -d "$key" "$image" 1x
reject luksRemoveKey "$image" "$new"
test "$(sha256 -q "$image")" = "$before"
./cryptsetup luksRemoveKey -d "$new" --keyfile-offset 7 -l 5 "$image"
reject open --test-passphrase -S 7 -d "$new" --keyfile-offset 7 -l 5 "$image"
for slot in 1 2 3 4 5 6; do
	./cryptsetup luksKillSlot -d "$key" "$image" "$slot"
done
before=$(sha256 -q "$image")
reject luksKillSlot -q -d "$key" "$image" 0
reject luksRemoveKey -q "$image" "$key"
test "$(sha256 -q "$image")" = "$before"
./cryptsetup open --test-passphrase -S 0 -d "$key" "$image"
echo "Credential removal, remaining-key verification and last-slot protection passed"
./cryptsetup luksChangeKey -q --pbkdf-force-iterations 10000 -S 0 -d "$key" "$image" "$new"
./cryptsetup open --test-passphrase -S 0 -d "$new" "$image"
reject open --test-passphrase -d "$key" "$image"
test "$(./cryptsetup luksDump "$image" | grep -c ': ENABLED')" = 1
./cryptsetup luksChangeKey -q --pbkdf-force-iterations 10000 -d "$new" "$image" "$key"
./cryptsetup open --test-passphrase -d "$key" "$image"
reject open --test-passphrase -d "$new" "$image"
echo "CLI rotation with automatic and explicit slots passed"

# An implicit keyfile size stops at 8 MiB. Never silently select a prefix.
dd if=/dev/urandom of="$tmp/large" bs=1m count=8 2>/dev/null
printf A >> "$tmp/large"
before=$(sha256 -q "$image")
reject luksFormat -q --pbkdf-force-iterations 10000 -d "$tmp/large" "$image"
test "$(sha256 -q "$image")" = "$before"
./cryptsetup luksFormat -q --pbkdf-force-iterations 10000 -d "$tmp/large" \
    --keyfile-size 8388608 "$image"
perl -e 'truncate($ARGV[0], 8388608) or die $!' "$tmp/large"
./cryptsetup open --test-passphrase -d "$tmp/large" "$image"

# A regular file uses lseek, while a pipe must consume its prefix.
dd if="$new" of="$tmp/sparse" bs=1m seek=4096 2>/dev/null
./cryptsetup -q luksAddKey --pbkdf-force-iterations 10000 -S 6 -d "$tmp/large" \
    --new-keyfile-offset 4294967296 "$image" "$tmp/sparse"
./cryptsetup open --test-passphrase -S 6 -d "$new" "$image"
./cryptsetup open --test-passphrase -S 6 -d "$tmp/sparse" --keyfile-offset 4294967296 "$image"
(dd if=/dev/zero bs=1k count=9 2>/dev/null && cat "$new") |
    ./cryptsetup open --test-passphrase -S 6 --keyfile-offset 9216 -d - "$image"
echo "Binary keyfile limits, 64-bit offsets and non-seekable input passed"
