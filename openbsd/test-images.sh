#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
set -eu
umask 077
tmp=$(mktemp -d /tmp/cryptsetup-images.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
xz -dc ../tests/luks1-images.tar.xz > "$tmp/images.tar"
(cd "$tmp" && tar -xf images.tar)
LD_LIBRARY_PATH="$PWD" ./test-api "$tmp"/luks1-images/keyfile1 "$tmp"/luks1-images/*.img
