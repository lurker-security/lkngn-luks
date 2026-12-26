// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * OpenBSD LUKS1 command line. Option tables adapted from src/cryptsetup.c.
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <sys/resource.h>
#include <sys/mman.h>
#include <err.h>
#include <signal.h>
#include "cryptsetup.h"
#include "cryptsetup_args.h"
#include "mapping.h"

struct tools_arg tool_core_args[] = {
	{ 0 },
#define ARG(A, B, C, D, E, F, G, H) { A, false, F, G, H },
#include "cryptsetup_arg_list.h"
#undef ARG
};

static const struct poptOption upstream[] = {
	{ 0 },
#define ARG(A, B, C, D, E, F, G, H) { A, B, C, NULL, A ## _ID, D, E },
#include "cryptsetup_arg_list.h"
#undef ARG
};

enum action {
	IS_LUKS = 1, DUMP = 2, UUID = 4, FORMAT = 8, STATUS = 16, CLOSE = 32, OPEN = 64,
	ADD = 128, REMOVE = 256, KILL = 512, CHANGE = 1024, BACKUP = 2048, RESTORE = 4096
};

#define KEY_INPUT (FORMAT | OPEN | ADD | REMOVE | KILL | CHANGE)

static const struct {
	const char *name;
	enum action action;
} commands[] = {
	{ HEADERBACKUP_ACTION, BACKUP },
	{ HEADERRESTORE_ACTION, RESTORE },
	{ REMOVEKEY_ACTION, REMOVE },
	{ KILLKEY_ACTION, KILL },
	{ ADDKEY_ACTION, ADD },
	{ CHANGEKEY_ACTION, CHANGE },
	{ OPEN_ACTION, OPEN },
	{ "luksOpen", OPEN },
	{ STATUS_ACTION, STATUS },
	{ CLOSE_ACTION, CLOSE },
	{ "luksClose", CLOSE },
	{ FORMAT_ACTION, FORMAT },
	{ ISLUKS_ACTION, IS_LUKS },
	{ LUKSDUMP_ACTION, DUMP },
	{ UUID_ACTION, UUID }
};

/* Only advertise switches implemented by this backend. */
static const unsigned allowed[ARRAY_SIZE(upstream)] = {
	[OPT_HEADER_BACKUP_FILE_ID] = BACKUP | RESTORE,
	[OPT_NEW_KEY_SLOT_ID] = ADD,
	[OPT_NEW_KEYFILE_ID] = ADD | CHANGE,
	[OPT_NEW_KEYFILE_OFFSET_ID] = ADD | CHANGE,
	[OPT_NEW_KEYFILE_SIZE_ID] = ADD | CHANGE,
	[OPT_READONLY_ID] = OPEN,
	[OPT_TEST_PASSPHRASE_ID] = OPEN,
	[OPT_TRIES_ID] = OPEN,
	[OPT_BATCH_MODE_ID] = KEY_INPUT | UUID | RESTORE,
	[OPT_CIPHER_ID] = FORMAT,
	[OPT_HASH_ID] = FORMAT,
	[OPT_KEY_SIZE_ID] = FORMAT,
	[OPT_KEY_SLOT_ID] = FORMAT | OPEN | ADD | CHANGE,
	[OPT_ITER_TIME_ID] = FORMAT | ADD | CHANGE,
	[OPT_PBKDF_ID] = FORMAT | ADD | CHANGE,
	[OPT_PBKDF_FORCE_ITERATIONS_ID] = FORMAT | ADD | CHANGE,
	[OPT_SECTOR_SIZE_ID] = FORMAT,
	[OPT_ALIGN_PAYLOAD_ID] = FORMAT,
	[OPT_OFFSET_ID] = FORMAT,
	[OPT_UUID_ID] = FORMAT | UUID,
	[OPT_KEY_FILE_ID] = KEY_INPUT,
	[OPT_KEYFILE_OFFSET_ID] = KEY_INPUT,
	[OPT_KEYFILE_SIZE_ID] = KEY_INPUT,
	[OPT_TIMEOUT_ID] = KEY_INPUT,
	[OPT_VERIFY_PASSPHRASE_ID] = KEY_INPUT,
	[OPT_DEBUG_ID] = UINT_MAX,
	[OPT_VERBOSE_ID] = UINT_MAX,
	[OPT_TYPE_ID] = UINT_MAX
};

static struct tools_log_params log_params;

void tools_cleanup(void)
{
	tools_args_free(tool_core_args, ARRAY_SIZE(tool_core_args));
}

static int parse(poptContext ctx)
{
	int id;

	while ((id = poptGetNextOpt(ctx)) >= 0) {
		struct tools_arg *arg;
		char *value = NULL;

		if (id == (int)ARRAY_SIZE(upstream)) {
			poptPrintHelp(ctx, stdout, 0);
			puts("\nActions\n  luksFormat <file> [keyfile]\n  isLuks <file>"
			     "\n  luksDump <file>\n  luksUUID <file> [--uuid <uuid>]"
			     "\n  luksHeaderBackup <file> --header-backup-file <backup>"
			     "\n  luksHeaderRestore <file> --header-backup-file <backup>"
			     "\n  open <file> <name>\n  open --test-passphrase <file>"
			     "\n  luksAddKey <file> [new-keyfile]"
			     "\n  luksChangeKey <file> [new-keyfile]"
			     "\n  luksRemoveKey <file> [keyfile]\n  luksKillSlot <file> <slot>"
			     "\n  status <name>\n  close <name>");
			return 0;
		}
		if (id == (int)ARRAY_SIZE(upstream) + 1) {
			printf("cryptsetup %s (OpenBSD LUKS1)\n", PACKAGE_VERSION);
			return 0;
		}
		if (id < 1 || (size_t)id >= ARRAY_SIZE(upstream))
			return -EINVAL;
		arg = &tool_core_args[id];
		if (arg->type != CRYPT_ARG_BOOL && arg->type != CRYPT_ARG_STRING) {
			value = poptGetOptArg(ctx);
			if (!value || !isdigit((unsigned char)*value)) {
				free(value);
				return -EINVAL;
			}
		}
		tools_parse_arg_value(ctx, arg->type, arg, value, id, NULL);
		free(value);
	}
	if (id != -1) {
		warnx("%s: %s", poptBadOption(ctx, 0), poptStrerror(id));
		return -EINVAL;
	}
	return 1;
}

static int configure_pbkdf(struct crypt_device *cd)
{
	struct crypt_pbkdf_type kdf = *crypt_get_pbkdf_type(cd);

	if (ARG_SET(OPT_PBKDF_ID) && strcmp(ARG_STR(OPT_PBKDF_ID), CRYPT_KDF_PBKDF2))
		return -ENOTSUP;
	if (ARG_SET(OPT_ITER_TIME_ID))
		kdf.time_ms = ARG_UINT32(OPT_ITER_TIME_ID);
	if (ARG_SET(OPT_PBKDF_FORCE_ITERATIONS_ID)) {
		if (ARG_SET(OPT_ITER_TIME_ID))
			return -EINVAL;
		kdf.time_ms = 0;
		kdf.iterations = ARG_UINT32(OPT_PBKDF_FORCE_ITERATIONS_ID);
		kdf.flags = CRYPT_PBKDF_NO_BENCHMARK;
	}
	return crypt_set_pbkdf_type(cd, &kdf);
}

static int read_secret(struct crypt_device *cd, const char *file, const char *prompt,
		       bool creating, uint64_t offset, uint32_t limit, char **key, size_t *len)
{
	int r;
	bool verify = ARG_SET(OPT_VERIFY_PASSPHRASE_ID) ||
		      (creating && !ARG_SET(OPT_BATCH_MODE_ID));

	if (offset > INT64_MAX || limit > INT_MAX || ARG_UINT32(OPT_TIMEOUT_ID) > INT_MAX / 1000)
		return -EINVAL;
	/* Only defer signals for terminal echo restoration. The keyfile
	 * reader deliberately retries EINTR and may be waiting on a pipe. */
	if (tools_is_stdin(file) && isatty(STDIN_FILENO))
		set_int_handler(0);
	r = tools_get_key(prompt, key, len, offset, limit, file, ARG_UINT32(OPT_TIMEOUT_ID),
			  verify, 0, cd);
	signal(SIGINT, SIG_DFL);
	signal(SIGTERM, SIG_DFL);
	if (quit)
		return -EINTR;
	if (!r && creating && !*len) {
		log_err("Refusing an empty new passphrase.");
		return -EINVAL;
	}
	return r;
}

static int format_file(struct crypt_device *cd, const char *file)
{
	struct crypt_params_luks1 p = {
		.hash = ARG_STR(OPT_HASH_ID),
		.data_alignment = ARG_UINT32(OPT_ALIGN_PAYLOAD_ID)
	};
	const char *spec = ARG_STR(OPT_CIPHER_ID) ?: DEFAULT_CIPHER(LUKS1);
	char cipher[MAX_CIPHER_LEN], mode[MAX_CIPHER_LEN], *pass = NULL;
	char message[PATH_MAX + 128];
	uint32_t bits = ARG_SET(OPT_KEY_SIZE_ID) ? ARG_UINT32(OPT_KEY_SIZE_ID) : DEFAULT_LUKS1_KEYBITS;
	int r, slot = ARG_INT32(OPT_KEY_SLOT_ID);
	size_t len = 0;

	if ((file && ARG_SET(OPT_KEY_FILE_ID)) || (bits != 256 && bits != 512) ||
	    (ARG_SET(OPT_SECTOR_SIZE_ID) && ARG_UINT32(OPT_SECTOR_SIZE_ID) != SECTOR_SIZE) ||
	    crypt_parse_name_and_mode(spec, cipher, NULL, mode) ||
	    strlen(spec) != strlen(cipher) + strlen(mode) + 1)
		return -EINVAL;
	r = crypt_set_data_offset(cd, ARG_UINT64(OPT_OFFSET_ID));
	if (r < 0)
		return r;
	r = configure_pbkdf(cd);
	if (r < 0)
		return r;
	if (!ARG_SET(OPT_BATCH_MODE_ID)) {
		snprintf(message, sizeof(message), "Formatting %s will overwrite existing data.",
			 crypt_get_device_name(cd));
		if (!noDialog(message, NULL)) {
			log_err("Format cancelled. Use --batch-mode for non-interactive formatting.");
			return -ECANCELED;
		}
	}
	r = read_secret(cd, file ?: ARG_STR(OPT_KEY_FILE_ID), "Enter new passphrase: ", true,
			ARG_UINT64(OPT_KEYFILE_OFFSET_ID), ARG_UINT32(OPT_KEYFILE_SIZE_ID), &pass, &len);
	if (r < 0)
		goto out;
	/* Defer normal interrupts through publication of the first keyslot. */
	set_int_block(1);
	r = crypt_format(cd, CRYPT_LUKS1, cipher, mode, ARG_STR(OPT_UUID_ID),
			 NULL, bits / 8, &p);
	if (!r)
		r = crypt_keyslot_add_by_volume_key(cd, slot, NULL, 0, pass, len);
	if (r >= 0) {
		tools_keyslot_msg(r, CREATED);
		r = 0;
	}
out:
	crypt_safe_free(pass);
	return r;
}

static int update_key(struct crypt_device *cd, enum action action, const char *new_file)
{
	int old_slot = ARG_INT32(OPT_KEY_SLOT_ID);
	int new_slot = ARG_INT32(OPT_NEW_KEY_SLOT_ID);
	size_t key_len = crypt_get_volume_key_size(cd), len = 0, new_len = 0;
	char *key = NULL, *pass = NULL, *new_pass = NULL;
	int r;

	if (new_file && ARG_SET(OPT_NEW_KEYFILE_ID))
		return -EINVAL;
	/* Preserve the upstream -S shorthand for selecting a new slot. */
	if (action == ADD && !ARG_SET(OPT_NEW_KEY_SLOT_ID)) {
		new_slot = old_slot;
		old_slot = CRYPT_ANY_SLOT;
	}
	if (new_slot != CRYPT_ANY_SLOT && crypt_keyslot_status(cd, new_slot) != CRYPT_SLOT_INACTIVE)
		return -EEXIST;
	r = configure_pbkdf(cd);
	if (r < 0)
		return r;
	if (action == ADD) {
		key = crypt_safe_alloc(key_len);
		if (!key)
			return -ENOMEM;
	}

	r = read_secret(cd, ARG_STR(OPT_KEY_FILE_ID), "Enter existing passphrase: ", false,
			ARG_UINT64(OPT_KEYFILE_OFFSET_ID), ARG_UINT32(OPT_KEYFILE_SIZE_ID), &pass, &len);
	if (!r && action == ADD) {
		r = crypt_volume_key_get(cd, old_slot, key, &key_len, pass, len);
		crypt_safe_free(pass);
		pass = NULL;
	} else if (!r)
		r = crypt_activate_by_passphrase(cd, NULL, old_slot, pass, len, 0);
	if (r < 0) {
		tools_passphrase_msg(r);
		goto out;
	}
	tools_keyslot_msg(r, UNLOCKED);
	r = read_secret(cd, new_file ?: ARG_STR(OPT_NEW_KEYFILE_ID), "Enter new passphrase: ", true,
			ARG_UINT64(OPT_NEW_KEYFILE_OFFSET_ID), ARG_UINT32(OPT_NEW_KEYFILE_SIZE_ID),
			&new_pass, &new_len);
	if (!r) {
		set_int_block(1);
		if (action == ADD)
			r = crypt_keyslot_add_by_volume_key(cd, new_slot, key, key_len, new_pass, new_len);
		else
			r = crypt_keyslot_change_by_passphrase(cd, old_slot, old_slot,
							       pass, len, new_pass, new_len);
	}
	if (r >= 0) {
		tools_keyslot_msg(r, CREATED);
		r = 0;
	}
out:
	crypt_safe_free(key);
	crypt_safe_free(pass);
	crypt_safe_free(new_pass);
	return r;
}

/* A numbered deletion needs proof that a different slot still works. */
static int verify_remaining(struct crypt_device *cd, int remove, const char *pass, size_t len)
{
	int i, r;

	for (i = 0; i < crypt_keyslot_max(CRYPT_LUKS1); i++) {
		if (i == remove || crypt_keyslot_status(cd, i) != CRYPT_SLOT_ACTIVE)
			continue;
		r = crypt_activate_by_passphrase(cd, NULL, i, pass, len, 0);
		if (r != -EPERM)
			return r;
	}
	return -EPERM;
}

static int remove_key(struct crypt_device *cd, enum action action, const char *arg)
{
	const char *file = ARG_STR(OPT_KEY_FILE_ID), *prompt;
	char *pass = NULL;
	size_t len = 0;
	int r, slot = CRYPT_ANY_SLOT;

	if (action == KILL) {
		if (!arg || strlen(arg) != 1 || *arg < '0' || *arg > '7')
			return -EINVAL;
		slot = *arg - '0';
		if (crypt_keyslot_status(cd, slot) < CRYPT_SLOT_ACTIVE)
			return -EINVAL;
		prompt = "Enter a remaining passphrase: ";
	} else {
		if (arg && file)
			return -EINVAL;
		file = arg ?: file;
		prompt = "Enter passphrase to remove: ";
	}

	if (slot == CRYPT_ANY_SLOT || crypt_keyslot_status(cd, slot) != CRYPT_SLOT_ACTIVE_LAST) {
		r = read_secret(cd, file, prompt, false, ARG_UINT64(OPT_KEYFILE_OFFSET_ID),
				ARG_UINT32(OPT_KEYFILE_SIZE_ID), &pass, &len);
		if (!r && slot == CRYPT_ANY_SLOT)
			r = slot = crypt_activate_by_passphrase(cd, NULL, slot, pass, len, 0);
		else if (!r)
			r = verify_remaining(cd, slot, pass, len);
		crypt_safe_free(pass);
		if (r < 0)
			return r;
		tools_keyslot_msg(r, UNLOCKED);
	}
	if (crypt_keyslot_status(cd, slot) == CRYPT_SLOT_ACTIVE_LAST) {
		log_err("Refusing to erase the last active keyslot.");
		return -EPERM;
	}
	set_int_block(1);
	r = crypt_keyslot_destroy(cd, slot);
	if (!r)
		tools_keyslot_msg(slot, REMOVED);
	return r;
}

static int open_file(struct crypt_device *cd, const char *name)
{
	const char *file = ARG_STR(OPT_KEY_FILE_ID);
	uint32_t flags = ARG_SET(OPT_READONLY_ID) ? CRYPT_ACTIVATE_READONLY : 0;
	uint32_t tries = tools_is_stdin(file) && isatty(STDIN_FILENO) ? ARG_UINT32(OPT_TRIES_ID) : 1;
	struct mapping_paths paths;
	struct mapping_info info;
	int r, unit;

	if (name) {
		r = mapping_paths(&paths, name);
		if (r < 0)
			return r;
		if (geteuid())
			return -EACCES;
	}

	do {
		char *pass = NULL;
		size_t len = 0;

		r = read_secret(cd, file, NULL, false, ARG_UINT64(OPT_KEYFILE_OFFSET_ID),
				ARG_UINT32(OPT_KEYFILE_SIZE_ID), &pass, &len);
		if (!r)
			r = crypt_activate_by_passphrase(cd, name, ARG_INT32(OPT_KEY_SLOT_ID),
							 pass, len, flags);
		crypt_safe_free(pass);
		if (r == -EPERM)
			tools_passphrase_msg(r);
	} while (r == -EPERM && (!tries || --tries));
	if (r < 0)
		return r;
	tools_keyslot_msg(r, UNLOCKED);
	if (!name)
		return 0;

	r = mapping_query(name, &info, &unit, NULL);
	if (r < 0)
		return r;
	if (strcmp(info.uuid, crypt_get_uuid(cd)) || strcmp(info.path, crypt_get_device_name(cd)))
		return -ESTALE;
	printf(VND_BLOCK "\n", unit);
	return 0;
}

static int status_mapping(const char *name)
{
	struct mapping_info info;
	bool busy;
	int unit, r;

	r = mapping_query(name, &info, &unit, &busy);
	if (r == -ENODEV)
		printf("%s is inactive.\n", name);
	else if (r == -ENXIO)
		log_err("%s has a disconnected FUSE worker. Unmount its filesystems and retry close.", name);
	else if (r == -ESTALE)
		log_err("%s has an inconsistent vnd attachment. Check the device and retry close.", name);
	if (r < 0)
		return r;
	printf("%s is active%s.\n", info.name, busy ? " and is in use" : "");
	printf("  type:     LUKS1\n  cipher:   %s-%s\n  keysize:  %u bits\n",
	       info.cipher, info.mode, info.key_bytes * 8);
	printf("  device:   " VND_BLOCK "\n  raw:      " VND_RAW "\n", unit, unit);
	printf("  file:     %s\n  uuid:     %s\n", info.path, info.uuid);
	printf("  sector size: %d\n  offset:   %" PRId64 " sectors\n  size:     %" PRId64 " sectors\n",
	       SECTOR_SIZE, (int64_t)info.start / SECTOR_SIZE, (int64_t)info.size / SECTOR_SIZE);
	printf("  mode:     %s\n", info.flags & CRYPT_ACTIVATE_READONLY ? "read-only" : "read/write");
	if (info.io_error)
		printf("  I/O error: %s\n", strerror(info.io_error));
	if (info.sync_error)
		printf("  sync error: %s\n", strerror(info.sync_error));
	return 0;
}

static int run(poptContext ctx)
{
	struct crypt_device *cd = NULL;
	const char **args = poptGetArgs(ctx);
	const char *type = ARG_STR(OPT_TYPE_ID);
	enum action action = 0;
	size_t i;
	int r;

	if (!args || !args[0] || !args[1])
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(commands); i++)
		if (!strcmp(args[0], commands[i].name))
			action = commands[i].action;
	if (!action || (args[2] && (!(action & KEY_INPUT) || args[3])) ||
	    (action == OPEN && (!!args[2] == ARG_SET(OPT_TEST_PASSPHRASE_ID))) ||
	    ARG_INT32(OPT_NEW_KEY_SLOT_ID) >= crypt_keyslot_max(CRYPT_LUKS1) ||
	    ARG_INT32(OPT_KEY_SLOT_ID) >= crypt_keyslot_max(CRYPT_LUKS1))
		return -EINVAL;
	for (i = 1; i < ARRAY_SIZE(allowed); i++)
		if (ARG_SET(i) && !(allowed[i] & action))
			return -EINVAL;
	if (type && strcmp(type, "luks1") && strcmp(type, "luks"))
		return -ENOTSUP;

	log_params.debug = ARG_SET(OPT_DEBUG_ID);
	log_params.verbose = log_params.debug || ARG_SET(OPT_VERBOSE_ID);
	if (log_params.debug)
		crypt_set_debug_level(CRYPT_DEBUG_ALL);
	crypt_set_log_callback(NULL, action == IS_LUKS ? quiet_log : tool_log, &log_params);
	if (action == STATUS) {
		r = status_mapping(args[1]);
		goto out;
	}
	if (action == CLOSE) {
		set_int_block(1);
		r = crypt_deactivate(NULL, args[1]);
		if (r == -ENODEV)
			log_err("%s is inactive.", args[1]);
		goto out;
	}
	r = crypt_init(&cd, args[1]);
	if (!r && (action & KEY_INPUT) &&
	    mlockall(MCL_CURRENT | MCL_FUTURE) < 0)
		r = -errno;
	if (!r && action == RESTORE) {
		if (!ARG_SET(OPT_BATCH_MODE_ID))
			crypt_set_confirm_callback(cd, noDialog, NULL);
		set_int_block(1);
		r = crypt_header_restore(cd, CRYPT_LUKS1, ARG_STR(OPT_HEADER_BACKUP_FILE_ID));
		goto out;
	}
	if (!r && action == BACKUP) {
		r = crypt_header_backup(cd, CRYPT_LUKS1, ARG_STR(OPT_HEADER_BACKUP_FILE_ID));
		goto out;
	}
	if (!r && action == FORMAT)
		r = format_file(cd, args[2]);
	else if (!r)
		r = crypt_load(cd, action == IS_LUKS ? NULL : CRYPT_LUKS1, NULL);
	if (!r && (action == REMOVE || action == KILL))
		r = remove_key(cd, action, args[2]);
	if (!r && (action == ADD || action == CHANGE))
		r = update_key(cd, action, args[2]);
	if (!r && action == OPEN)
		r = open_file(cd, args[2]);
	if (!r && action == DUMP)
		r = crypt_dump(cd);
	if (!r && action == UUID) {
		if (ARG_SET(OPT_UUID_ID)) {
			if (!ARG_SET(OPT_BATCH_MODE_ID))
				crypt_set_confirm_callback(cd, noDialog, NULL);
			set_int_block(1);
			r = crypt_set_uuid(cd, ARG_STR(OPT_UUID_ID));
		} else
			puts(crypt_get_uuid(cd));
	}
out:
	if (r < 0 && !((action == OPEN || action == ADD || action == CHANGE) && r == -EPERM) &&
	    !((action == STATUS || action == CLOSE) && r == -ENODEV))
		log_err("%s: %s", args[0], strerror(-r));
	crypt_free(cd);
	show_status(r);
	return translate_errno(r);
}

int main(int argc, const char **argv)
{
	struct poptOption options[ARRAY_SIZE(upstream) + 3] = {
		{ "help", '?', POPT_ARG_NONE, NULL, ARRAY_SIZE(upstream), "Show this help", NULL },
		{ "version", 'V', POPT_ARG_NONE, NULL, ARRAY_SIZE(upstream) + 1, "Show version", NULL }
	};
	struct rlimit core = { 0, 0 };
	poptContext ctx;
	size_t i, n = 2;
	int r;

	if (setrlimit(RLIMIT_CORE, &core) < 0)
		err(1, "setrlimit");
	for (i = 1; i < ARRAY_SIZE(upstream); i++) {
		if (!allowed[i])
			continue;
		options[n] = upstream[i];
		if (i == OPT_TYPE_ID)
			options[n].descrip = "Metadata type (luks1)";
		if (i == OPT_PBKDF_ID)
			options[n].descrip = "Password derivation algorithm (pbkdf2)";
		if (i == OPT_CIPHER_ID)
			options[n].descrip = "Cipher and mode (default aes-xts-plain64)";
		n++;
	}
	ctx = poptGetContext(PACKAGE_NAME, argc, argv, options, 0);
	if (!ctx)
		errx(1, "Cannot initialize option parser");
	poptSetOtherOptionHelp(ctx, "[options] <action> <file|name>");
	r = parse(ctx);
	if (r > 0)
		r = run(ctx);
	if (r < 0) {
		warnx("%s", strerror(-r));
		poptPrintUsage(ctx, stderr, 0);
		r = translate_errno(r);
	}
	tools_cleanup();
	poptFreeContext(ctx);
	return r;
}
