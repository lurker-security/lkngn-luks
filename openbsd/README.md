# Native LUKS1 on OpenBSD

This port opens regular LUKS1 files as local OpenBSD vnode disks. Use
`newfs` and `mount` on the returned disk. The container holds the standard
LUKS1 header, keyslots and encrypted payload. There is no sidecar file.

Development and testing used OpenBSD 8.0 amd64. Treat the port as experimental.
Keep independent backups. Linux interoperability testing is still pending.

## Build and install

Use the system compiler and make. The commands below start at the repository
root and use `sudo` for privileged steps. Equivalent root commands work too.
The base system supplies FUSE and LibreSSL. The `e2fsprogs` package supplies
`libuuid`. Tests use `xz` and optionally `exfat-fuse`.

```sh
sudo pkg_add libgcrypt e2fsprogs popt xz
cd openbsd
make -j4
make check
make -j4 test-sync test-active
sudo make install
sudo make check-root
sudo make check-installed
```

Run the privileged tests on a dedicated host with free `vnd` units.
`check-root` includes a controlled worker interruption on an unmounted
disposable disk. `check-installed` uses the full PBKDF benchmark.

The default prefix is `/usr/local`. Installation provides `sbin/cryptsetup`,
the non-setuid `libexec/cryptsetup-vnd` helper, `lib/libcryptsetup.a`,
`lib/libcryptsetup.so.1.0`, `include/libcryptsetup.h` and the `libcryptsetup`
pkg-config file. Use `DESTDIR` to stage an install. Run `make clean` before
changing `PREFIX` or `LIBEXECDIR` because the helper path is compiled in.

## Create, write and reopen an FFSv2 volume

Use a fresh directory on a local filesystem with at least 130 MiB free.
Both `luksFormat` and `newfs` destroy existing data. Run these steps in the
same shell and stop if any step fails. Choose a passphrase at the terminal
and enter `YES` when asked to confirm formatting.

```sh
set -eu
umask 077
work=$(mktemp -d "$HOME/luks-demo.XXXXXXXX")
image=$work/volume.luks
mnt=$work/mnt
name=demo-${work##*.}
echo "$work $name"
mkdir "$mnt"
dd if=/dev/zero of="$image" bs=1m count=130
cryptsetup luksFormat --type luks1 "$image"
cryptsetup isLuks "$image"
cryptsetup luksDump "$image"
```

The default cipher is AES-XTS-plain64 with a 512-bit total key, PBKDF2
with SHA-512, a 5000 ms target for the passphrase and 512-byte sectors.
The benchmark determines the iteration count on the formatting host.

Opening a named mapping requires root. Without verbose or debug output,
`open` prints the assigned block path, for example `/dev/vnd0c`. Verify
the association before using its raw counterpart for `newfs`.

```sh
disk=$(sudo cryptsetup open "$image" "$name")
sudo cryptsetup status "$name"
unit=${disk#/dev/vnd}
unit=${unit%c}
test "$disk" = "/dev/vnd${unit}c"
sudo vnconfig -l "vnd$unit" | grep -F "covering /var/run/cryptsetup/$name/$unit/disk "
raw=/dev/rvnd${unit}c
sudo newfs -O 2 "$raw"
sudo mount -t ffs -o nodev,nosuid "$disk" "$mnt"
dd if=/dev/urandom of="$work/original" bs=1m count=4
sudo cp "$work/original" "$mnt/saved"
sudo umount "$mnt"
sudo cryptsetup close "$name"
```

A later open may allocate a different unit. Reuse the mapping name and
read the new path. Run `newfs` only once, when creating the filesystem.

```sh
disk=$(sudo cryptsetup open --readonly "$image" "$name")
sudo fsck_ffs -fn "/dev/r${disk#/dev/}"
sudo mount -t ffs -o ro,nodev,nosuid "$disk" "$mnt"
sudo cmp "$work/original" "$mnt/saved"
sudo umount "$mnt"
sudo cryptsetup close "$name"
```

For FFSv1 use `newfs -O 1` in the creation step. For exFAT, install
`exfat-fuse` and use `mkfs.exfat "$disk"`, `mount.exfat-fuse -o umask=077
"$disk" "$mnt"` and `fsck.exfat "$disk"` as root. The exFAT tools can
warn about the partition type when the filesystem occupies the whole disk.
Unmount the filesystem before closing the mapping, including before shutdown.
