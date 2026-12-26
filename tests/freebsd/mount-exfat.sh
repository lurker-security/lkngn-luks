# SPDX-License-Identifier: GPL-2.0-or-later
# FUSE may return from mount.exfat before the mount covers its directory.
# Check the filesystem identity before reading or creating any test files.
mount_exfat()
{
	underlying=$(stat -f %d "$3")
	mount.exfat -o "$1" "$2" "$3"
	for _ in $(jot 100); do
		if current=$(stat -f %d "$3") && [ "$current" != "$underlying" ]; then
			return 0
		fi
		sleep 0.02
	done
	echo "Timed out waiting for exFAT at $3" >&2
	umount "$3" || true
	return 1
}
