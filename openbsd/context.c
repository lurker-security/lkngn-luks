// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * OpenBSD LUKS1 context. Callbacks adapted from lib/setup.c.
 * Copyright (C) 2004 Jana Saout <jana@saout.de>
 * Copyright (C) 2004-2007 Clemens Fruhwirth <clemens@endorphin.org>
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <errno.h>
#include <pthread.h>
#include <stdio.h>

#include "context.h"

static void (*default_log)(int, const char *, void *);
static void *default_log_arg;
static int debug_level;
static int backend_result;

static void init_backend(void)
{
	backend_result = crypt_backend_init();
}

int init_crypto(struct crypt_device *cd)
{
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	int r = pthread_once(&once, init_backend);

	return r ? -r : backend_result;
}

int crypt_random_get(struct crypt_device *cd, char *buf, size_t len, int quality)
{
	arc4random_buf(buf, len);
	return 0;
}

int crypt_init(struct crypt_device **out, const char *path)
{
	struct crypt_device *cd;
	int r;

	if (!out)
		return -EINVAL;
	*out = NULL;
	r = init_crypto(NULL);
	if (r < 0)
		return r;

	cd = calloc(1, sizeof(*cd));
	if (!cd)
		return -ENOMEM;
	if (path && (r = device_alloc(cd, &cd->dev, path)) < 0)
		goto fail;
	r = init_pbkdf_type(cd, NULL, CRYPT_LUKS1);
	if (r < 0)
		goto fail;
	*out = cd;
	return 0;
fail:
	crypt_free(cd);
	return r;
}

void crypt_free(struct crypt_device *cd)
{
	if (!cd)
		return;
	device_free(cd, cd->dev);
	crypt_free_volume_key(cd->volume_key);
	free((void *)cd->pbkdf.type);
	free((void *)cd->pbkdf.hash);
	freezero(cd, sizeof(*cd));
}

struct crypt_pbkdf_type *crypt_get_pbkdf(struct crypt_device *cd)
{
	return cd ? &cd->pbkdf : NULL;
}

struct device *crypt_metadata_device(struct crypt_device *cd)
{
	return cd ? cd->dev : NULL;
}

struct device *crypt_data_device(struct crypt_device *cd)
{
	return crypt_metadata_device(cd);
}

const char *crypt_get_device_name(struct crypt_device *cd)
{
	return device_path(crypt_data_device(cd));
}

const char *crypt_get_default_type(void)
{
	return CRYPT_LUKS1;
}

const char *crypt_get_type(struct crypt_device *cd)
{
	return cd && cd->loaded ? CRYPT_LUKS1 : NULL;
}

const char *crypt_get_cipher_spec(struct crypt_device *cd)
{
	return crypt_get_type(cd) ? cd->cipher_spec : NULL;
}

void crypt_set_debug_level(int level)
{
	debug_level = level;
}

int crypt_get_debug_level(void)
{
	return debug_level;
}

void crypt_set_log_callback(struct crypt_device *cd,
	void (*log)(int, const char *, void *), void *arg)
{
	if (cd) {
		cd->log = log;
		cd->log_usrptr = arg;
	} else {
		default_log = log;
		default_log_arg = arg;
	}
}

void crypt_log(struct crypt_device *cd, int level, const char *msg)
{
	if (!msg || level < debug_level)
		return;
	if (cd && cd->log)
		cd->log(level, msg, cd->log_usrptr);
	else if (default_log)
		default_log(level, msg, default_log_arg);
	else
		fputs(msg, level == CRYPT_LOG_ERROR ? stderr : stdout);
}

__attribute__((format(printf, 3, 4)))
void crypt_logf(struct crypt_device *cd, int level, const char *format, ...)
{
	char buf[LOG_MAX_LEN + 1];
	va_list ap;
	int n;

	if (level < debug_level)
		return;
	va_start(ap, format);
	n = vsnprintf(buf, LOG_MAX_LEN, format, ap);
	va_end(ap);
	if (n <= 0 || n >= LOG_MAX_LEN)
		return;
	if (level != CRYPT_LOG_NORMAL) {
		buf[n] = '\n';
		buf[n + 1] = '\0';
	}
	crypt_log(cd, level, buf);
}

void crypt_set_confirm_callback(struct crypt_device *cd,
	int (*confirm)(const char *, void *), void *arg)
{
	if (cd) {
		cd->confirm = confirm;
		cd->confirm_usrptr = arg;
	}
}

int crypt_confirm(struct crypt_device *cd, const char *msg)
{
	return !cd || !cd->confirm || cd->confirm(msg, cd->confirm_usrptr);
}
