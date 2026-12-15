// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_candidate_edit_config_changes() is all or none: a set of changes that
 * fails leaves the candidate as it was, whole.
 *
 * Each case prints the candidate before, whether the changes failed, and
 * the candidate after them. Some cases make the copy of the undo snapshot
 * fail (lyd_dup_single() below, which takes the place of libyang's for
 * libfrr, by the name of the top-level node it copies): such a set of
 * changes must fail before its first edit.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-undo {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-undo\";\n"
	"  prefix u;\n"
	"  container a {\n"
	"    leaf-list engine {\n"
	"      type enumeration {\n"
	"        enum x;\n"
	"        enum y;\n"
	"      }\n"
	"      ordered-by user;\n"
	"    }\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"  container b {\n"
	"    leaf-list m {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-undo",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_undo_info = {
	.name = "frr-test-undo",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_undo_info,
};

/* The copy that fails: of the top-level node of frr-test-undo of this name. */
static const char *dup_fail_name;

LY_ERR lyd_dup_single(const struct lyd_node *node, struct lyd_node *parent, uint32_t options,
		      struct lyd_node **dup)
{
	static LY_ERR (*real)(const struct lyd_node *, struct lyd_node *, uint32_t,
			      struct lyd_node **);

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_dup_single");
	if (dup_fail_name && !node->parent &&
	    !strcmp(node->schema->module->name, "frr-test-undo") &&
	    !strcmp(node->schema->name, dup_fail_name)) {
		if (dup)
			*dup = NULL;
		return LY_EMEM;
	}
	return real(node, parent, options, dup);
}

static struct nb_config *config_parse(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return nb_config_new(dnode);
}

/* What is configured explicitly, without implicit defaults. */
static char *config_print(const struct nb_config *config)
{
	char *out = NULL;

	lyd_print_mem(&out, config->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	return out ? out : strdup("");
}

#define CH(op, x, v) { .xpath = x, .operation = NB_OP_##op, .value = v }

static void run(const char *name, const char *from, struct nb_cfg_change changes[], size_t num,
		const char *fail_copy)
{
	struct nb_config *candidate = config_parse(from);
	char errmsg[BUFSIZ];
	char *before, *after;
	bool error;

	before = config_print(candidate);
	printf("== %s\n   before %s\n", name, before);

	dup_fail_name = fail_copy;
	nb_candidate_edit_config_changes(candidate, changes, num, NULL, false, errmsg,
					 sizeof(errmsg), &error);
	dup_fail_name = NULL;

	after = config_print(candidate);
	printf("   %s\n", error ? "failed" : "applied");
	if (strcmp(before, after))
		printf("   after  %s\n", after);
	else
		printf("   after  unchanged\n");
	free(before);
	free(after);
	nb_config_free(candidate);
}

#define ENGINE "/frr-test-undo:a/engine"

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	/*
	 * A leaf-list by its unqualified path (the MD-CLI's [x y typo]): the
	 * path matches every value, the undo must cover the container.
	 */
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("unqualified leaf-list creates, the last refused, empty list",
		    "{\"frr-test-undo:b\":{\"s\":\"pending\"}}", c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("unqualified leaf-list creates, the last refused, one value",
		    "{\"frr-test-undo:a\":{\"engine\":[\"y\"]},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(DESTROY, ENGINE "[.='y']", NULL),
			CH(DESTROY, ENGINE "[.='x']", NULL),
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("a populated ordered leaf-list replaced, the last value refused",
		    "{\"frr-test-undo:a\":{\"engine\":[\"y\",\"x\"]},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "x"),
		};

		run("unqualified leaf-list creates that succeed", "{\"frr-test-undo:a\":{}}", c,
		    array_size(c), NULL);
	}

	/*
	 * The snapshot cannot be copied: the changes fail before their first
	 * edit, the pending edit of b stays.
	 */
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:a/n", "typo"),
		};

		run("the copy of the targeted node fails",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "a");
	}
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:b/n", "typo"),
		};

		run("the copy of a later root of the whole tree fails",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "b");
	}
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:b/n", "7"),
		};

		run("the copy of a later root fails, the changes would succeed",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "b");
	}

	/*
	 * One command's changes, enqueued on a vty (nb_cli_enqueue_change()):
	 * more than any fixed number, all of them applied.
	 */
	{
		struct vty *vty = vty_new();
		char values[40][4];

		for (int i = 0; i < 40; i++) {
			snprintfrr(values[i], sizeof(values[i]), "%d", i);
			nb_cli_enqueue_change(vty, "/frr-test-undo:b/m", NB_OP_CREATE, values[i]);
		}
		run("forty changes of one command", "{\"frr-test-undo:b\":{}}", vty->cfg_changes,
		    darr_len(vty->cfg_changes), NULL);
		vty_close(vty);
	}

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
