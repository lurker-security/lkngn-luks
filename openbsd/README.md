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
See `openbsd/TESTING.md` for the full cipher and filesystem matrix, the
extended checks and expected results for the upstream LUKS1 images.

The default prefix is `/usr/local`. Installation provides `sbin/cryptsetup`,
the non-setuid `libexec/cryptsetup-vnd` helper, `lib/libcryptsetup.a`,
`lib/libcryptsetup.so.1.0`, `include/libcryptsetup.h` and the `libcryptsetup`
pkg-config file. Use `DESTDIR` to stage an install. Run `make clean` before
changing `PREFIX` or `LIBEXECDIR` because the helper path is compiled in.

## Create, write and reopen an FFSv2 volume

Use a fresh directory on a local filesystem with at least 150 MiB free.
Both `luksFormat` and `newfs` are destructive. Start with a new file.
`luksFormat` writes the header and keyslots. Existing bytes in the payload
area remain unchanged. To encrypt existing data, copy it into the mounted
filesystem. Run these steps in the same shell and stop if any step fails.
Choose a passphrase at the terminal and enter `YES` to confirm formatting.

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
input includes NULs and trailing newlines. Without a length, the default
limit is 8 MiB. Larger inputs fail. Use `--keyfile-offset` to skip bytes
and `--keyfile-size` to require an exact byte count. The corresponding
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

## Storage and privilege model

OpenBSD `vnd(4)` turns a file into a disk. The encryption options of
`vnconfig(8)` use Blowfish and the `softraid(4)` CRYPTO discipline manages
its own volumes. Neither interface consumes an existing LUKS1 header and
keyslots. This port uses `VNDIOCSET` without a kernel encryption key. The
backing vnode is a private `fuse(4)` file that presents the decrypted sectors.

1. The library locks and validates the regular file. Upstream LUKS1 code
   handles header encoding, key derivation, anti-forensic splitting,
   keyslot encryption and volume key verification.
2. A short-lived root controller reserves a mapping name and a free `vnd`
   unit. It starts a worker with the open image descriptor. An anonymous
   local socket pair carries the activation request and key. The key stays
   out of process arguments, environment variables and mapping metadata.
3. The worker uses the upstream storage cipher with libgcrypt. Sector zero
   starts at the LUKS payload offset. Only complete 512-byte sectors are
   exposed. A private FUSE mount at `/var/run/cryptsetup/NAME/UNIT` serves
   `disk` and a read-only `info` record. Neither file persists on disk.
4. The worker runs in `/var/empty` under `chroot` as `nobody` with
   `pledge("stdio")`. The CLI and helper disable core dumps. The credential
   reader and worker require locked memory. The kernel handles FFS on the
   resulting `vnd`. Each open mapping uses one worker and one unit.
5. Close checks mounts, open partition descriptors and the kernel backing
   identity before detaching. It checks synchronization before and after
   detach, unmounts the private filesystem and waits for the worker to exit.

Treat root and members of `operator` as trusted disk readers. OpenBSD's
standard `vnd` nodes are readable by that group, even if the image file
itself has mode 0600. Activation checks the standard block and raw nodes
for overly broad permissions. Restrict group membership and protect the
helper, its parent directories and the image directory.

Keep the file on local storage. Allow sufficient space for the entire
container, especially with sparse files. Never truncate, replace or modify
the backing image externally while open. File locks are advisory. Metadata
queries and backups can share the image lock. Exclusive metadata changes
and duplicate mappings are refused, including through hard links.

### Errors and cleanup

- Use `status` and `vnconfig -l` for inspection. Leave the private FUSE mount
  and `vnd` configuration to cryptsetup. Unmount the inner filesystem and
  close disk descriptors before calling `close`. Avoid opening new handles
  during shutdown. Raw handle checks are a snapshot of kernel state.
- Writes to the image use `O_SYNC`. The worker retains the first I/O error
  and exposes it through `status`. A current `fsync` failure blocks normal
  teardown. After an earlier I/O error, `close` can report failure even
  when the disk was detached. Check `status` before retrying. Resolve the
  storage problem and check the filesystem before further writes.
- An interrupted close may have released the disk but left its FUSE mount.
  Release remaining handles and retry `close`. No force-close option is
  provided.
- A worker crash can leave a disconnected mount. OpenBSD can reuse its
  FUSE device number while the old mount still exists. **Do not start new
  FUSE sessions during recovery.** First unmount inner filesystems and
  finish other live FUSE sessions, including other cryptsetup mappings.
  Retry `close` on the disconnected name. The recovery path requires an
  idle disk and no open FUSE devices. It returns an error even on successful
  cleanup because final synchronization could not be verified. Check for
  an inactive mapping, then reopen read-only and check the filesystem.
  If an operation remains blocked in the kernel, stop issuing disk commands
  and use the system console for recovery.

## Using libcryptsetup

The installed header is the upstream header. The OpenBSD shared library
exports the implemented LUKS1 subset of the upstream symbol list. It covers
device contexts, logging, confirmation, formatting, loading, UUIDs, header
backups, keyfile input, PBKDF settings, keyslot operations, volume key
verification, activation, status and deactivation. See `test-api.c` and
`test-active.c` for complete examples. The following commands work from
the build directory after installation.

```sh
nm -D -g /usr/local/lib/libcryptsetup.so.1.0 | awk '$2 == "T" {print $3}'
example=$(mktemp -d "$HOME/cryptsetup-api.XXXXXXXX")
cc -o "$example/test-api" test-api.c $(pkg-config --cflags --libs libcryptsetup)
xz -dc ../tests/luks1-images.tar.xz > "$example/images.tar"
(cd "$example" && tar -xf images.tar)
"$example/test-api" "$example/luks1-images/keyfile1" "$example"/luks1-images/*.img
```

Use `crypt_init` with the container path and `crypt_load` with
`CRYPT_LUKS1`. A null mapping name in `crypt_activate_by_passphrase`
checks a credential. A nonnegative return value identifies the unlocked
slot, which can be greater than zero. Pass `CRYPT_ACTIVATE_READONLY` to
activate read-only. Use `crypt_status`, `crypt_get_active_device` and
`crypt_deactivate` with the mapping name. `crypt_init_by_name` can return
an untyped context if the backing path has disappeared or changed.
Always release contexts with `crypt_free`.

Library callers supply their own confirmation policy, protect process
memory and handle errors. Install a confirmation callback before destructive
operations. Use `crypt_safe_free` for keys allocated by the library and
wipe application buffers when finished. Keep credentials out of command
lines and environment variables.
