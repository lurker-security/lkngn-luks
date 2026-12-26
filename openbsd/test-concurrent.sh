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
	expect_error 5 "$crypt" open -r -d "$key" "$active" "$alias_name"
	expect_error 5 "$crypt" luksFormat -q --pbkdf-force-iterations 10000 -d "$key" "$active"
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
echo "Concurrent opens, hard links, competing metadata edits and concurrent closes passed"
