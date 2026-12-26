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

img="$tmp/luks1-images/luks1_aes-xts-plain64-sha256.img"
./cryptsetup isLuks --type luks1 "$img"
./cryptsetup luksDump "$img" | grep -q '^Cipher mode:.*xts-plain64'
test "$(./cryptsetup luksUUID "$img")" = 5317c60b-3d22-4fd0-9344-171320782606
if ./cryptsetup isLuks "$tmp/images.tar" || ./cryptsetup isLuks --type luks2 "$img" 2>/dev/null; then
	exit 1
fi
