#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Sent to a native host by interop. Keep stdout for transfer checksums.
set -eu
umask 077
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin
exec 3>&1 >&2
cipher=$1
cost=$2
os=$3
action=$4
[ "$(id -u)" -eq 0 ] && [ "$(uname -s)" = "$os" ] || exit 1
case "$os" in
	Linux) base=/dev/shm ;;
	FreeBSD) base=/var/tmp ;;
	*) exit 1 ;;
esac

if [ "$action" = init ]; then
	cryptsetup --version
	for tool in mkfs.exfat fsck.exfat sha256sum; do command -v "$tool" >/dev/null; done
	if [ "$os" = FreeBSD ]; then
		command -v mount.exfat >/dev/null
		[ -c /dev/ggctl ]
	fi
	dir=$(mktemp -d "$base/luks1-interop.XXXXXXXX")
	: >"$dir/image"
	printf '%s\n' "$dir" >&3
	exit 0
fi

dir=$5
name=${dir##*/}
dev=/dev/mapper/$name
case "$name" in luks1-interop.????????) ;; *) exit 1 ;; esac
[ "$dir" = "$base/$name" ] && [ ! -L "$dir" ] && [ ! -e "$dev" ] || exit 1
cd "$dir"
if [ "$action" = clean ]; then
	[ ! -d mnt ] || rmdir mnt
	rm -f image passphrase key dump
	cd "$base"
	rmdir "$dir"
	exit 0
fi
case "$action" in create|update|verify) ;; *) exit 1 ;; esac

mounted=no
opened=no
cleanup()
{
	if [ "$mounted" = yes ]; then umount "$dir/mnt" || exit 1; fi
	rmdir mnt || exit 1
	if [ "$opened" = yes ]; then cryptsetup close "$name" || exit 1; fi
}

digest()
{
	result=$(sha256sum <"$1") || return 1
	printf '%s\n' "${result%% *}"
}

check()
{
	if [ -z "$1" ] || [ -z "$2" ] || [ "$1" != "$2" ]; then
		echo "$os $action failed to verify $3" >&2
		exit 1
	fi
}

mkdir mnt
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
printf 'Disposable LUKS1 test passphrase' >passphrase
printf 'slot7\000binary\n\377key' >key
expected=${6:-}
case "$cost" in
	full) set -- --iter-time 5000 ;;
	quick) set -- --pbkdf-force-iterations 1000 ;;
	*) exit 1 ;;
esac
if [ "$action" = create ]; then
	[ ! -s image ]
	truncate -s 64M image
	cryptsetup -q luksFormat --type luks1 --cipher "$cipher-xts-plain64" \
		--key-size 512 --sector-size 512 --hash sha512 --pbkdf pbkdf2 "$@" image passphrase
else
	check "$(digest image)" "${expected%%:*}" ciphertext
	check "$(cryptsetup luksUUID image)" "${expected##*:}" UUID
fi
cryptsetup isLuks --type luks1 image
cryptsetup luksDump image >dump
grep -Eq "^Cipher name:[[:space:]]+$cipher$" dump
grep -Eq '^Cipher mode:[[:space:]]+xts-plain64$' dump
grep -Eq '^Hash spec:[[:space:]]+sha512$' dump
grep -Eq '^MK bits:[[:space:]]+512$' dump
uuid=$(cryptsetup luksUUID image)
if [ "$action" = verify ]; then
	cryptsetup open --readonly --key-slot 7 --key-file key image "$name"
	mode=ro
else
	cryptsetup open --key-slot 0 --key-file passphrase image "$name"
	mode=rw
fi
opened=yes
case "$os" in
	Linux)
		[ -b "$dev" ]
		dmsetup status "$name" | grep -Eq ' crypt( |$)' ;;
	FreeBSD)
		[ -c "$dev" ]
		geom gate list "mapper/$name" | grep -q 'cryptsetup-LUKS1-' ;;
esac
if [ "$action" = create ]; then
	mkfs.exfat "$dev"
else
	plain=${expected#*:}
	check "$(digest "$dev")" "${plain%%:*}" 'decrypted payload'
	fsck.exfat -n "$dev"
fi
case "$os" in
	Linux) mount -t exfat -o "$mode,nodev,nosuid,noexec" "$dev" "$dir/mnt" ;;
	FreeBSD) mount_exfat "$mode" "$dev" "$dir/mnt" ;;
esac
mounted=yes
for file in origin peer; do
	case "$action/$file" in
		create/peer) continue ;;
		create/origin|update/peer)
			dd if=/dev/urandom of="mnt/$file" bs=65536 count=32 status=none
			digest "mnt/$file" >"mnt/$file.sha256" ;;
		*)
			actual=$(digest "mnt/$file")
			saved=$(cat "mnt/$file.sha256")
			check "$actual" "$saved" "$file file" ;;
	esac
done
umount "$dir/mnt"
mounted=no
payload=$(digest "$dev")
cryptsetup close "$name"
opened=no
[ ! -e "$dev" ]
if [ "$action" = update ]; then
	cryptsetup -q luksAddKey --key-file passphrase --new-key-slot 7 "$@" image key
fi
if [ "$action" = verify ]; then
	check "$(digest image)" "${expected%%:*}" 'read-only image'
else
	echo "$os $action payload SHA-256 $payload"
	printf '%s:%s:%s\n' "$(digest image)" "$payload" "$uuid" >&3
fi
