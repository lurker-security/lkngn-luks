# SPDX-License-Identifier: GPL-2.0-or-later
# Shared by the opt-in root tests. Only operate on scratch paths and names.
set -eu
umask 077
export LC_ALL=C
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin

fail()
{
	echo "$*" >&2
	exit 1
}

expect_exit()
{
	expected=$1
	shift
	rc=0
	"$@" >"$tmp/output" 2>&1 || rc=$?
	if [ "$rc" -ne "$expected" ]; then
		cat "$tmp/output" >&2
		fail "Expected exit $expected, got $rc from $*"
	fi
}

gate_open()
{
	"$cryptsetup" open "$@" "$image" "$name"
	active=yes
	[ -c "$dev" ] || fail "Missing provider $dev"
	[ "$(stat -f '%u:%Lp' "$dev")" = 0:600 ] || fail "Unexpected permissions on $dev"
}

gate_close()
{
	"$cryptsetup" close "$name"
	active=no
	[ ! -e "$dev" ] || fail "Provider still exists at $dev"
}

unmount_test()
{
	umount "$mnt" || return 1
	mounted=no
}

cleanup()
{
	if [ "$mounted" = yes ]; then
		unmount_test || fail "Cannot unmount $mnt, preserving $tmp"
	fi
	# Never remove a tree containing a mount if interrupted during mount(8).
	rmdir "$mnt" || fail "Check $mnt, preserving $tmp"
	if [ "$active" = yes ]; then
		gate_close
	fi
	[ ! -e "$dev" ] || fail "Check $dev, preserving $tmp"
	rm -rf "$tmp"
}

[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" -eq 0 ] || fail "Run as root on FreeBSD"
cryptsetup=$(realpath "${1:?supply the path to cryptsetup}")
[ -x "$cryptsetup" ] || fail "Cannot run $cryptsetup"
[ -c /dev/ggctl ] || fail "Load geom_gate before testing"
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/cryptsetup.XXXXXXXX")
name=${tmp##*/}
dev=/dev/mapper/$name
image=$tmp/image
mnt=$tmp/mnt
mounted=no
active=no
mkdir "$mnt"
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
[ ! -e "$dev" ] || fail "Name in use at $dev"
