#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
. ./test-root-common.sh
LD_LIBRARY_PATH="$PWD" ./test-active "$tmp/image" "$name"
