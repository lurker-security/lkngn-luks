# Testing LUKS1 on OpenBSD

The native tests create disposable files and use the host's own FUSE and
vnode disk drivers. Run the privileged tests serially on a dedicated host.
Leave at least two `vnd` units free and finish other FUSE sessions first.
The worker interruption test needs exclusive use of FUSE for recovery.

## Reproduce the checks

Start at the repository root. See `openbsd/README.md` for build dependencies.
Install `exfat-fuse` to include exFAT. Use a private directory on local
storage with at least 512 MiB available for the root tests. The geometry
test and the binary keyfile test use sparse files over 4 GiB. Unprivileged
tests also use `/tmp`.

```sh
set -eu
cd openbsd
make clean
make -j4 all test-sync test-active
make check
sudo make install
work=$(mktemp -d "$HOME/cryptsetup-check.XXXXXXXX")
sudo env TMPDIR="$work" make check-root
sudo env TMPDIR="$work" make check-extended
rmdir "$work"
```

The short tests use fixed iteration counts only on disposable images.
`check-extended` runs `check-installed` with the default settings, then
benchmarks PBKDF2 at the 5000 ms target for each filesystem and cipher.
It also runs `test-tree.sh`. Allow several minutes.

On a build with libgcrypt 1.12.4, `sudo sh test-ffs.sh extra` also checks
FFSv2 with ARIA and Camellia using 256- and 512-bit total XTS keys, and
SM4 using a 256-bit total key. This optional run uses short test iterations.
Other versions of the backend may lack some of these algorithms.

The separate capacity test temporarily occupies **every free vnode disk**.
Run it only when other users and services will not need a disk.

```sh
sudo sh test-vnd-limit.sh
```

## What the tests verify

| Test | Checks |
| --- | --- |
| `make check` | Public library calls, CLI validation, all eight keyslots, binary input, terminal echo and cancellation, malformed headers, backups, restoration and interrupted rotation. |
| `test-payload` | Sector bounds and read-only enforcement. OpenBSD LibreSSL independently checks AES-XTS ciphertext at sector numbers 0, 1 and 2³² + 37 with both key lengths. |
| `test-compat.sh` | Native read-only activation and the expected FAT serial in the upstream images using their supplied keyfile. |
| `test-active.sh` | Public shared-library activation, status and close, including replacement of a live container's pathname. |
| `test-ffs.sh` | FFSv2 and FFSv1 on AES, Serpent and Twofish XTS-plain64. Two independent binary credentials, incorrect key rejection, mounted and raw busy handles, SHA-256, `fsck_ffs` and read-only reopen. |
| `test-geometry.sh` | 256-bit XTS keys, SHA-256, custom offsets, first and last sectors and a partial final sector outside the disk. |
| `test-concurrent.sh` | Competing names, hard links, metadata changes, simultaneous closes and four interleaved writers calling `fsync`. |
| `test-transition.sh` | Caller death during activation, interrupted detach and safe reuse of empty private directories. |
| `test-full.sh` | Inner FFS and backing store exhaustion, failed keyslot writes, recovery after freeing space and refusal of I/O after truncation. |
| `test-exfat.sh` | Optional exFAT creation, writing, filesystem check, busy close and unchanged ciphertext after read-only use with all three ciphers. |
| `test-disconnect.sh` | Loss of a worker on an unmounted disk, protection of a second live disk and cleanup with an explicit synchronization warning. |
| `test-defaults.sh` | Installed CLI, independently decoded LUKS1 defaults, an 8 MiB file and a read-only FFSv2 reopen. |
| `test-tree.sh` | A 258 MiB container, 2,048 small files, one 128 MiB file, links and sparse data. Check an `mtree` SHA-256 manifest, an unchanged payload after rotation and full recovery from the saved header. |

## Interpreting results

On OpenBSD 8.0 amd64 with libgcrypt 1.12.4, the library reads all 12
headers from `tests/luks1-images.tar.xz`. Eleven images unlock and expose
the expected FAT serial `DEAD-BABE`. This includes AES-CBC-ESSIV with
SHA-256 and AES-XTS-ESSIV with wp256. The AES-LRW-plain64 image supports
header inspection only. An explicit unsupported-cipher error for that image
is expected. Verification on Linux remains separate.

Look for skip messages if exFAT tools or idle devices are unavailable.
Check `vnconfig -l`, `mount -t fuse` and `sysctl vfs.fuse` against the initial
state. No test mapping, worker or pending FUSE request should remain.
If cleanup reports a name or directory, inspect it with `cryptsetup status`
and follow the recovery instructions in `openbsd/README.md` before removing
any files.
