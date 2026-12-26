/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CRYPTSETUP_OPENBSD_CONFIG_H
#define CRYPTSETUP_OPENBSD_CONFIG_H

#ifndef __OpenBSD__
#error "Use the upstream build on other systems."
#endif

#define CRYPTSETUP_USERSPACE_ONLY 1

#define HAVE_SYS_ENDIAN_H 1
#define HAVE_EXPLICIT_BZERO 1
#define HAVE_ATTRIBUTE_ZEROCALLUSEDREGS 1

#define GCRYPT_REQ_VERSION "1.11.0"
#define HAVE_DECL_GCRY_CIPHER_MODE_XTS 1
#define HAVE_DECL_GCRY_KDF_ARGON2 1

#define DEFAULT_LUKS1_HASH "sha512"
#define DEFAULT_LUKS1_ITER_TIME 5000

/* Defaults required by the upstream crypto vector tests. */
#define DEFAULT_PLAIN_HASH "sha256"
#define DEFAULT_VERITY_HASH "sha256"

#endif
