# Native LUKS1 on FreeBSD

This port builds the `cryptsetup` CLI, `libcryptsetup` and a private local
GEOM Gate worker. It has been tested on FreeBSD 15.2-RELEASE amd64. The
encrypted file contains a standard LUKS1 header, keyslots and payload.
The default layout needs only that file.

The FreeBSD build defaults to AES-XTS-plain64 with a 512-bit combined XTS
key, 512-byte sectors and PBKDF2-SHA512 with a target time of 5000 ms.
Serpent-XTS-plain64 and Twofish-XTS-plain64 also work with 512-bit keys.
An existing header selects its own cipher, hash and iteration count.

## Build and install

Run these commands from the source root. Use a trusted, root-owned install
prefix. The library starts the worker by its configured absolute path.
Install the CLI, library and worker from the same build before opening a
mapping. Close active mappings before upgrading.

```sh
sudo pkg install meson ninja pkgconf libgcrypt libuuid json-c popt
meson setup build --native-file freebsd/meson.ini --buildtype=release
meson compile -C build
meson test -C build --print-errorlogs
sudo meson install -C build --no-rebuild
sudo kldload -n geom_gate
test -c /dev/mdctl || sudo kldload -n geom_md
/usr/local/sbin/cryptsetup --version
pkg-config --modversion libcryptsetup
```

Install `bash` before configuring to include the versioned library symbol
test. The default prefix is `/usr/local`. The worker is installed in
`libexec/cryptsetup-ggate`. No service needs to be started. The kernel
modules must be available again after a reboot.

## Create and reopen a UFS2 container

Run the following in a fresh `sh` session. It creates a new private directory,
a sparse 1 GiB file and a unique mapping name. **Both `luksFormat` and
`newfs` overwrite data.** Use them only when creating a new volume. Ensure
the backing filesystem has enough space for the data you plan to write.

```sh
set -e
umask 077
cs=/usr/local/sbin/cryptsetup
work=$(mktemp -d /var/tmp/luks-demo.XXXXXXXX)
image=$work/container.luks
name=${work##*/}
dev=/dev/mapper/$name
mnt=$work/mnt
test ! -e "$dev"
mkdir "$mnt"
truncate -s 1G "$image"
echo "Container saved at $image"

"$cs" luksFormat --type luks1 --cipher aes-xts-plain64 --key-size 512 \
    --sector-size 512 --pbkdf pbkdf2 --hash sha512 --iter-time 5000 "$image"
"$cs" isLuks --type luks1 "$image"
"$cs" luksDump "$image"
sudo "$cs" open "$image" "$name"
sudo "$cs" status "$name"
sudo newfs -O 2 "$dev"
sudo mount -t ufs "$dev" "$mnt"
printf 'Hello from FreeBSD\n' | sudo tee "$mnt/message"
sudo fsync "$mnt/message"
before=$(sudo sha256 -q "$mnt/message")
sudo umount "$mnt"
sudo "$cs" close "$name"

sudo "$cs" open --readonly "$image" "$name"
sudo mount -t ufs -o ro "$dev" "$mnt"
sudo cat "$mnt/message"
test "$(sudo sha256 -q "$mnt/message")" = "$before"
sudo umount "$mnt"
sudo "$cs" close "$name"
rmdir "$mnt"
```

The file remains at `$image`. For an existing container, start with
`isLuks`, `luksDump` and `open`, then mount its existing filesystem.
Only mount filesystems you trust. To open with a different keyslot or
without an interactive prompt, use `--key-slot` or `--key-file`.

For UFS1 use `newfs -O 1` at creation time. For exFAT install
`exfat-utils` and `fusefs-exfat`, then load `fusefs` with
`sudo kldload -n fusefs`. Use `sudo mkfs.exfat "$dev"` once on a new
mapping. Mount with `sudo mount.exfat "$dev" "$mnt"` or add `-o ro` for
read-only access. The local FUSE driver handles the exFAT filesystem.
The encrypted block device is provided by GEOM in all three cases.

In scripts, wait for the exFAT mount to become visible before creating files.
`mount.exfat` can return while the underlying directory is still visible.
The [test helper](../tests/freebsd/mount-exfat.sh) waits for the filesystem
ID from `stat -f %d` to change.

## Commands and limits

| Operation | Commands and options |
| --- | --- |
| Identify a volume | `isLuks`, `luksDump`, `luksUUID` |
| Check a passphrase without activating | `open --test-passphrase` |
| Activate or close | `open`, `luksOpen`, `status`, `close`, `luksClose` |
| Select a binary keyfile | `--key-file`, `--keyfile-offset`, `--keyfile-size`, `--key-slot` |
| Manage the eight LUKS1 keyslots | `luksAddKey`, `luksChangeKey`, `luksRemoveKey`, `luksKillSlot` |
| Manage headers | `luksHeaderBackup`, `luksHeaderRestore`, `repair`, `--header` for an explicitly detached header |
| Measure in-memory speed | `benchmark --cipher aes-xts-plain64 --key-size 512`, `benchmark --pbkdf pbkdf2 --hash sha512` |

Close the mapping before making header changes. Keep a protected header
backup and verify new credentials before removing old ones. A backup
contains the old keyslots and may still unlock the data with an old password.
`erase` and `luksErase` destroy all keyslots in the current header.

For example, with `$key` pointing to an existing protected binary keyfile,
add it to a free slot and check that it works. The first command prompts
for an existing passphrase. Every byte of a keyfile, including embedded
zeros and newlines, matters.

```sh
"$cs" luksAddKey "$image" "$key"
"$cs" open --test-passphrase --key-file "$key" "$image"
sudo "$cs" open --key-file "$key" "$image" "$name"
sudo "$cs" close "$name"
```

To grow a file-backed volume, unmount the filesystem, extend the encrypted
file and run `sudo "$cs" resize "$name"` while the mapping is active.
This exposes all remaining space after the header. To set a smaller limit
on the extension, supply `--size` in sectors or `--device-size` in bytes.
Grow UFS separately with `sudo growfs "$dev"`. Shrinking a mapping is
unsupported. Never truncate a container to a smaller size.

The FreeBSD build supports LUKS1 only. The standard Linux build continues
to use device-mapper. The portable crypto backend determines which older
LUKS1 profiles work. The supplied AES-CBC-ESSIV-SHA256 image works.
AES-LRW and AES-XTS-ESSIV with WP256 are unsupported by this build.
There is no support for discard, suspend/resume, deferred close, kernel
keyrings or reencryption. Use `cryptsetup --help` for the available options.
Filesystem support on each operating system is independent of the LUKS
format.

## How the mapping works

The common CLI and `lib/luks1` implement header parsing, PBKDF2, keyslot
handling and anti-forensic splitting. `lib/freebsd` supplies file and
disk access, activation, I/O and teardown. Each open mapping has a local
worker that serves ordered GEOM Gate requests at `/dev/mapper/<name>`.
It calls the existing `crypt_storage` backend with sector numbers relative
to the payload. Only the physical disk offset includes the LUKS header.

For regular files, the worker creates a temporary `MD_VNODE` disk for
ciphertext using the same native interface as `mdconfig`. This delegates
backing writes to the kernel's md thread so UFS writeback can make progress
while the worker completes a filesystem request. The worker verifies the
disk's vnode identity against the locked file. A per-attachment label
guards against detaching a reused unit. An explicitly supplied GEOM disk
with 512-byte sectors stays attached when the mapping closes.

The library passes the backing descriptor and volume key privately to
the worker. GEOM contains public mapping properties, including the backing
path and UUID. The worker locks its memory, disables core dumps and tracing,
and enters Capsicum capability mode. The library sets the mapped node to
root-only access before `open` succeeds. Treat users with raw disk access
as trusted. GEOM tasting and devfs node creation occur before that permission
change. Apply restrictive devfs rules if the system's default group access
is too broad.

Unmount first. A busy provider causes `close` to fail with exit status 5.
The worker forwards flushes to the backing disk and normal close waits for
teardown. If the worker was terminated unexpectedly, stop all users of the
device. An idle orphan can be removed with `cryptsetup close`. Reopen and
check the filesystem before mounting it again. There is no guarantee that
an interrupted write reached storage. Do not remove or resize the private
md device by hand.

## Run the tests

`meson test -C build --print-errorlogs` runs without root. It covers crypto
vectors, metadata and CLI handling, keyfiles, all eight keyslots, damaged
headers, metadata flush errors and existing LUKS1 images.

After installation, run the following from a trusted checkout on a FreeBSD
test host. The privileged tests create scratch providers and files under
`/var/tmp` or `/tmp`. They exercise the public library, injected activation
failures, concurrent opens, busy closes, read-only media, disk growth,
interrupted writes and recovery. Full-disk tests use bounded scratch
filesystems. Expected errors from these cases appear in the output.

```sh
sudo build/tests/freebsd/gate-md-test
sudo build/tests/freebsd/luks1-api-test --activate
sudo tests/freebsd/integration /usr/local/sbin/cryptsetup
```

The integration suite tests AES, Serpent and Twofish on both UFS versions
with a 5000 ms PBKDF2 target. Add `--exfat` for the same checks on exFAT.
`--large` exercises a sparse 3 TiB container and checks the SHA-256 of a
4097 MiB file after reopening. It requires sparse files and at least 7 GiB
free. Use `--quick` to reduce the filesystem tests to 1000 PBKDF2 iterations
on disposable images only.

`tests/freebsd/luks1-images` also runs in the integration suite. It opens
copies of ten upstream images, checks the filesystem signature, writes and
rereads sample data and restores the original plaintext. The complete
encrypted images must then match their starting SHA-256 checksums.

## Test interoperability with Linux

Run the following from a trusted checkout on an SSH client. Replace the
two SSH destinations with the test hosts. Both must support batch SSH
and `sudo -n`. The Linux host needs stock cryptsetup, dmsetup, loop devices,
dm-crypt and exFAT support including `mkfs.exfat` and `fsck.exfat`. The
FreeBSD host needs the installed port and exFAT tools described above.

```sh
for cipher in aes serpent twofish; do
    tests/freebsd/interop user@linux-host user@freebsd-host "$cipher" || exit 1
done
```

Each host creates a fresh 64 MiB LUKS1 image and an exFAT filesystem.
The peer opens it with the original passphrase, checks the filesystem,
writes a second file and adds a binary keyfile to slot 7. The creator
then reopens the returned image read-only with the new key. Both transfers
check the LUKS UUID, encrypted image SHA-256, full decrypted payload
SHA-256 and file checksums. Only closed images are copied over SSH.
Each host serves its own local block device.

The default test uses 512-bit XTS keys and PBKDF2-SHA512 with a 5000 ms
target. Append `--quick` after the cipher to shorten the test. Scratch
directories are private to root in `/dev/shm` on Linux and `/var/tmp` on
FreeBSD. The test creates its own credentials and removes the temporary
files and mappings when it finishes.

### Verified combinations

FreeBSD 15.2-RELEASE amd64 passed both directions with each of these
stock Linux builds on x86-64. All 36 round trips used the 5000 ms target
and covered AES, Serpent and Twofish in XTS-plain64 mode.

| Stock cryptsetup | Linux distributions |
| --- | --- |
| 2.7.5 | Debian 13 |
| 2.8.4 | Ubuntu 26.04.1 LTS, openSUSE Leap 16.1 |
| 2.8.8 | Gentoo |
| 2.8.9 | Arch Linux, Fedora 45 |

For a new volume on Linux, specify `luksFormat --type luks1`. Unmount
and close the volume before copying it to the other system. These tests
use exFAT for shared filesystem access. The UFS1 and UFS2 mount tests run
on FreeBSD.
