// SPDX-License-Identifier: GPL-2.0-or-later
/* Measure the worker's in-memory sector encryption without a GEOM provider. */
#include <errno.h>
#include <stdlib.h>
#include <time.h>

#include "internal.h"
#include "gate.h"

static int measure(struct crypt_storage *storage, char *buffer, size_t size,
		   bool encrypt, double *speed)
{
	struct timespec start, now;
	double seconds, bytes = 0;
	int r;

	if (clock_gettime(CLOCK_MONOTONIC, &start))
		return -errno;
	do {
		r = encrypt ? crypt_storage_encrypt(storage, 0, size, buffer) :
			      crypt_storage_decrypt(storage, 0, size, buffer);
		if (r)
			return r;
		bytes += size;
		if (clock_gettime(CLOCK_MONOTONIC, &now))
			return -errno;
		seconds = (now.tv_sec - start.tv_sec) + (now.tv_nsec - start.tv_nsec) / 1e9;
	} while (seconds < 1);
	*speed = bytes / (1024 * 1024) / seconds;
	return 0;
}

int crypt_benchmark(struct crypt_device *cd, const char *cipher, const char *cipher_mode,
		    size_t volume_key_size, size_t iv_size, size_t buffer_size,
		    double *encryption_mbs, double *decryption_mbs)
{
	struct crypt_storage *storage = NULL;
	char *buffer, key[GATE_KEY_MAX], mode[MAX_CIPHER_LEN];
	size_t len;
	int r;

	if (!cipher || !cipher_mode || !volume_key_size || volume_key_size > sizeof(key) ||
	    !encryption_mbs || !decryption_mbs || !buffer_size || MISALIGNED_512(buffer_size))
		return -EINVAL;
	/* The public benchmark ignores the caller's IV generator. Use the
	 * same plain64 sector numbering as the default LUKS1 mapping. */
	len = strcspn(cipher_mode, "-");
	if (!len || len >= sizeof(mode))
		return -EINVAL;
	memcpy(mode, cipher_mode, len);
	mode[len] = '\0';
	if (strcmp(mode, "ecb") && strlcat(mode, "-plain64", sizeof(mode)) >= sizeof(mode))
		return -EINVAL;
	r = init_crypto(cd);
	if (r)
		return r;
	buffer = calloc(1, buffer_size);
	if (!buffer)
		return -ENOMEM;
	arc4random_buf(key, volume_key_size);
	r = crypt_storage_init(&storage, SECTOR_SIZE, cipher, mode, key, volume_key_size, false);
	crypt_safe_memzero(key, volume_key_size);
	if (!r)
		r = measure(storage, buffer, buffer_size, true, encryption_mbs);
	if (!r)
		r = measure(storage, buffer, buffer_size, false, decryption_mbs);
	crypt_storage_destroy(storage);
	free(buffer);
	return r;
}
