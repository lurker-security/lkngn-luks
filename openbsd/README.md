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

## Commands and credentials

Use `cryptsetup --help` for syntax. Only `open` with a mapping name, `status`
and `close` require root inside cryptsetup. Metadata operations need the
appropriate access to the image file. Device nodes, symlinks as the final
image component, detached headers and LUKS2 are unsupported.

| Operation | OpenBSD behavior |
| --- | --- |
| `luksFormat` | Creates an inline LUKS1 header and an initial keyslot on an existing file. Select `aes-xts-plain64`, `serpent-xts-plain64` or `twofish-xts-plain64` with `-c`. Use `-s 256` or `-s 512` for total key bits. |
| `isLuks`, `luksDump`, `luksUUID` | Read the header, including on an active image. `luksUUID --uuid` changes an inactive image after confirmation. |
| `open --test-passphrase` | Checks credentials without creating a disk. Omit the mapping name. `-S` restricts the check to one slot. |
| `open`, `luksOpen` | Expose the payload. `-r` enforces read-only mode. Use 1–64 letters, digits or `_+.-` in a name. A name cannot start with a dot. |
| `status` | Reports the image, block and raw paths, UUID, cipher, size, offset, access mode, use and recorded I/O errors. |
| `close`, `luksClose` | Unmount the inner filesystem and close open disk handles first. A busy disk remains attached. |
| `luksAddKey` | Unlock an existing slot and create another. `--new-key-slot` selects the destination. `-S` alone selects the destination as well. |
| `luksChangeKey` | Requires a spare slot. Writes and verifies the replacement before removing the old credential. `-S` preserves an explicit slot number. |
| `luksRemoveKey`, `luksKillSlot` | Supply the credential to remove, or a slot number and a working remaining credential, respectively. Both protect the final active slot. |
| `luksHeaderBackup`, `luksHeaderRestore` | Use `--header-backup-file` with a separate, trusted header backup. |

The terminal reader hides input, accepts up to 512 bytes and rejects
incomplete lines and embedded NULs. With redirected stdin the default is one
line. Use `-d -` for binary stdin, or `-d path` for a binary keyfile. Binary
input includes NULs and trailing newlines. `--keyfile-offset` skips bytes and
`--keyfile-size` requires the specified byte count. The corresponding
`--new-keyfile`, `--new-keyfile-offset` and `--new-keyfile-size` options
select a new credential. Keep keyfiles separate from the container and
restrict their permissions. Empty new credentials are refused.

Slots are numbered 0–7. For example, with the image **closed**, add a
binary keyfile in slot 7 and check it before relying on it. Keep a safe
copy of the credential independent of the encrypted volume.

```sh
umask 077
keyfile=$(mktemp "$work/key.XXXXXXXX")
dd if=/dev/urandom of="$keyfile" bs=64 count=1
cryptsetup luksAddKey --new-key-slot 7 "$image" "$keyfile"
cryptsetup open --test-passphrase -S 7 -d "$keyfile" "$image"
```

After an interrupted rotation, inspect `luksDump` and check both credentials
with `open --test-passphrase`. A replacement can remain in a spare slot.
Confirm which slot works before removing any credential. A full set of
eight slots leaves no space for a verified rotation.

### Header recovery

Backups hold all keyslot material. A saved header and an old credential
can still unlock the payload after that credential has been removed.
Store backups securely. Never rely on a backup if its creation failed.
A backup can be checked with `open --test-passphrase` before restoration.

Restore overwrites the header and all slots. It requires an inactive
container with room for the payload. A valid current header must match the
backup's UUID, volume key digest, cipher and layout. With a destroyed
header, the tool cannot identify the payload. Independently verify the
target and backup and keep a copy of the damaged image first. Interactive
formatting, UUID changes and restoration require `YES`. Using `--batch-mode` removes that
confirmation. LUKS1 has no authenticated header or authenticated payload.
