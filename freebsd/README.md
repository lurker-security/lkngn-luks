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
