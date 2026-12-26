// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * OpenBSD LUKS1 command line. Option tables adapted from src/cryptsetup.c.
 * Copyright (C) 2009-2026 Red Hat, Inc. All rights reserved.
 * Copyright (C) 2009-2026 Milan Broz
 */

#include <sys/resource.h>
#include <err.h>
#include "cryptsetup.h"
#include "cryptsetup_args.h"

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
	IS_LUKS = 1, DUMP = 2, UUID = 4
};

static const struct {
	const char *name;
	enum action action;
} commands[] = {
	{ ISLUKS_ACTION, IS_LUKS },
	{ LUKSDUMP_ACTION, DUMP },
	{ UUID_ACTION, UUID }
};

/* Only advertise switches implemented by this backend. */
static const unsigned allowed[ARRAY_SIZE(upstream)] = {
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
			puts("\nActions\n  isLuks <file>\n  luksDump <file>\n  luksUUID <file>");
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

static int run(poptContext ctx)
{
	struct crypt_device *cd = NULL;
	const char **args = poptGetArgs(ctx);
	const char *type = ARG_STR(OPT_TYPE_ID);
	enum action action = 0;
	size_t i;
	int r;

	if (!args || !args[0] || !args[1] || args[2])
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(commands); i++)
		if (!strcmp(args[0], commands[i].name))
			action = commands[i].action;
	if (!action)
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
	r = crypt_init(&cd, args[1]);
	if (!r)
		r = crypt_load(cd, action == IS_LUKS ? NULL : CRYPT_LUKS1, NULL);
	if (!r && action == DUMP)
		r = crypt_dump(cd);
	if (!r && action == UUID)
		puts(crypt_get_uuid(cd));
	if (r < 0)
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
		n++;
	}
	ctx = poptGetContext(PACKAGE_NAME, argc, argv, options, 0);
	if (!ctx)
		errx(1, "Cannot initialize option parser");
	poptSetOtherOptionHelp(ctx, "[options] <action> <file>");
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
