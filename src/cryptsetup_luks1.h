// SPDX-License-Identifier: GPL-2.0-or-later
/* Restrict the common CLI to features available in a LUKS1-only build. */
#ifndef CRYPTSETUP_LUKS1_H
#define CRYPTSETUP_LUKS1_H

static bool action_supported(const char *name)
{
	static const char *const actions[] = {
		OPEN_ACTION, CLOSE_ACTION, STATUS_ACTION, FORMAT_ACTION, RESIZE_ACTION,
		ISLUKS_ACTION, LUKSDUMP_ACTION, UUID_ACTION, REPAIR_ACTION, BENCHMARK_ACTION,
		ADDKEY_ACTION, REMOVEKEY_ACTION, CHANGEKEY_ACTION, KILLKEY_ACTION,
		ERASE_ACTION, HEADERBACKUP_ACTION, HEADERRESTORE_ACTION,
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(actions); i++)
		if (!strcmp(actions[i], name))
			return true;
	return false;
}

/* Keep popt's parser, --usage and --help in agreement. Preserve the original
 * option IDs so that aliases and per-action validation work as usual. */
static void luks1_filter_options(struct poptOption *options)
{
	struct poptOption *dst = options;

	for (; options->longName; options++) {
		switch (options->val) {
		case OPT_CIPHER_ID:
			options->descrip = N_("Cipher, mode and IV generator");
			break;
		case OPT_TYPE_ID:
			options->descrip = N_("Device metadata type (luks or luks1)");
			break;
		case OPT_PBKDF_ID:
			options->descrip = N_("Passphrase derivation algorithm (pbkdf2)");
			break;
		case OPT_ALIGN_PAYLOAD_ID:
		case OPT_BATCH_MODE_ID:
		case OPT_DEBUG_ID:
		case OPT_DEVICE_SIZE_ID:
		case OPT_DISABLE_BLKID_ID:
		case OPT_DISABLE_KEYRING_ID:
		case OPT_DUMP_MASTER_KEY_ID:
		case OPT_DUMP_VOLUME_KEY_ID:
		case OPT_FORCE_PASSWORD_ID:
		case OPT_HASH_ID:
		case OPT_HEADER_ID:
		case OPT_HEADER_BACKUP_FILE_ID:
		case OPT_ITER_TIME_ID:
		case OPT_KEY_FILE_ID:
		case OPT_KEY_SIZE_ID:
		case OPT_KEY_SLOT_ID:
		case OPT_KEYFILE_OFFSET_ID:
		case OPT_KEYFILE_SIZE_ID:
		case OPT_MASTER_KEY_FILE_ID:
		case OPT_NEW_KEYFILE_ID:
		case OPT_NEW_KEYFILE_OFFSET_ID:
		case OPT_NEW_KEYFILE_SIZE_ID:
		case OPT_NEW_KEY_SLOT_ID:
		case OPT_OFFSET_ID:
		case OPT_PBKDF_FORCE_ITERATIONS_ID:
		case OPT_READONLY_ID:
		case OPT_SECTOR_SIZE_ID:
		case OPT_SIZE_ID:
		case OPT_TEST_ARGS_ID:
		case OPT_TEST_PASSPHRASE_ID:
		case OPT_TIMEOUT_ID:
		case OPT_TRIES_ID:
		case OPT_USE_RANDOM_ID:
		case OPT_USE_URANDOM_ID:
		case OPT_UUID_ID:
		case OPT_VERBOSE_ID:
		case OPT_VERIFY_PASSPHRASE_ID:
		case OPT_VOLUME_KEY_FILE_ID:
			break;
		default:
			continue;
		}
		*dst++ = *options;
	}
	*dst = *options;
}

static bool luks1_type_supported(const char *type)
{
	return type && (!strcmp(type, "luks") || !strcmp(type, "luks1"));
}

static void luks1_check_options(poptContext ctx, const char *action, const char *type)
{
	if (!action_supported(action) || !luks1_type_supported(type) ||
	    (ARG_SET(OPT_TYPE_ID) && !luks1_type_supported(ARG_STR(OPT_TYPE_ID))))
		usage(ctx, EXIT_FAILURE, _("This build supports only LUKS1 operations."), action);
	if (ARG_SET(OPT_SECTOR_SIZE_ID) && ARG_UINT32(OPT_SECTOR_SIZE_ID) != SECTOR_SIZE)
		usage(ctx, EXIT_FAILURE, _("LUKS1 requires 512-byte sectors."), action);
	if (ARG_SET(OPT_PBKDF_ID) && strcasecmp(ARG_STR(OPT_PBKDF_ID), CRYPT_KDF_PBKDF2))
		usage(ctx, EXIT_FAILURE, _("LUKS1 requires PBKDF2."), action);
	if ((ARG_SET(OPT_SIZE_ID) || ARG_SET(OPT_DEVICE_SIZE_ID)) && strcmp(action, RESIZE_ACTION))
		usage(ctx, EXIT_FAILURE, _("LUKS1 device size options require resize."), action);
}

static void luks1_print_defaults(void)
{
	const struct crypt_pbkdf_type *pbkdf = crypt_get_pbkdf_default(CRYPT_LUKS1);
	struct crypt_type_defaults defaults = {};

	crypt_get_type_defaults(CRYPT_LUKS1, &defaults);
	log_std(_("\nLUKS1 defaults:\n"
		  "\tCipher: %s-%s, key: %d bits, sectors: 512 bytes\n"
		  "\tPBKDF: %s, hash: %s, iteration time: %d ms\n"
		  "\tMaximum keyfile size: %d kB, maximum interactive passphrase length: %d\n"),
		defaults.cipher, defaults.cipher_mode, defaults.key_size,
		pbkdf->type, defaults.hash, pbkdf->time_ms,
		DEFAULT_KEYFILE_SIZE_MAXKB, DEFAULT_PASSPHRASE_SIZE_MAX);
}
#endif
