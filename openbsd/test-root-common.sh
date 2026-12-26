# SPDX-License-Identifier: GPL-2.0-or-later
# Sourced by the privileged native device tests from the build directory.
set -eu
umask 077
export LC_ALL=C PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
test "$(id -u)" -eq 0 || { echo 'Native vnd tests require root.' >&2; exit 1; }
crypt=$(pwd -P)/cryptsetup
tmp=$(mktemp -d "${TMPDIR:-/tmp}/cryptsetup-root.XXXXXXXX")
tmp=$(cd "$tmp" && pwd -P)
name=cs-${tmp##*.}
mnt=$tmp/mnt
extra_names=
mkdir "$mnt"

cleanup()
{
	# Do not traverse a filesystem if unmount or detach failed.
	set +e
	if mount | grep -Fq " on $mnt type "; then
		umount "$mnt" || return 1
	fi
	for other in $extra_names "$name"; do
		if [ -d "/var/run/cryptsetup/$other" ]; then
			"$crypt" close "$other" || test ! -e "/var/run/cryptsetup/$other" || return 1
		fi
	done
	if [ -d "$tmp/outer" ]; then
		if mount | grep -Fq " on $tmp/outer type mfs "; then
			umount "$tmp/outer" || return 1
		fi
		rmdir "$tmp/outer" || return 1
	fi
	rmdir "$mnt" || return 1
	rm -rf "$tmp"
}
test ! -e "/var/run/cryptsetup/$name"
trap 'cleanup || { echo "Inspect $tmp and $name" >&2; exit 1; }' EXIT
trap 'exit 1' HUP INT TERM

expect_error()
{
	expected=$1
	shift
	result=0
	"$@" > "$tmp/out" 2>&1 || result=$?
	if [ "$result" -ne "$expected" ]; then
		cat "$tmp/out" >&2
		echo "Expected $expected, got $result from $*" >&2
		exit 1
	fi
}

check_device()
{
	case "$dev" in
	/dev/vnd[0-9]c|/dev/vnd[0-9][0-9]c) ;;
	*) echo "Unexpected block device $dev" >&2; return 1 ;;
	esac
	unit=${dev#/dev/}
	raw=/dev/r$unit
	unit=${unit%c}
	test -b "$dev" && test -c "$raw" || return 1
	vnconfig -l "$unit" | grep -Fq "$unit: covering /var/run/cryptsetup/$name/${unit#vnd}/disk "
}

open_image()
{
	dev=$("$crypt" open "$@" "$name")
	check_device
}

close_image()
{
	"$crypt" close "$name"
	expect_error 4 "$crypt" status "$name"
	test ! -e "/var/run/cryptsetup/$name"
	if vnconfig -l | grep -Fq "/var/run/cryptsetup/$name/"; then
		echo "Leaked vnode disk for $name" >&2
		exit 1
	fi
}
