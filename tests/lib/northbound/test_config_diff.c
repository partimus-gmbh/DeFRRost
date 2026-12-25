// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_config_diff() on lists and leaf-lists the user orders, and on an entry
 * whose nodes go with it one by one (F_NB_CB_DESTROY_RECURSE).
 *
 * Each case prints the changes of the diff between two configurations in
 * the order a transaction processes them, then applies them to a copy of
 * the first configuration the way a daemon applies what mgmtd sends it
 * (a delete for a destroy and for an implicit default, a set for anything
 * else) and compares the result with the second configuration.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "mgmt_be_client.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-ordered {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-ordered\";\n"
	"  prefix o;\n"
	"  leaf-list top {\n"
	"    type string;\n"
	"    ordered-by user;\n"
	"  }\n"
	"  container c {\n"
	"    leaf-list plain {\n"
	"      type string;\n"
	"      ordered-by user;\n"
	"    }\n"
	"    leaf-list defaulted {\n"
	"      type string;\n"
	"      ordered-by user;\n"
	"      default \"first\";\n"
	"      default \"second\";\n"
	"    }\n"
	"    leaf-list sorted {\n"
	"      type string;\n"
	"    }\n"
	"    list entry {\n"
	"      key \"name\";\n"
	"      ordered-by user;\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf value {\n"
	"        type string;\n"
	"      }\n"
	"      leaf-list inner {\n"
	"        type string;\n"
	"        ordered-by user;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  list unit {\n"
	"    key \"name\";\n"
	"    leaf name {\n"
	"      type string;\n"
	"    }\n"
	"    leaf plain {\n"
	"      type string;\n"
	"    }\n"
	"    leaf defaulted {\n"
	"      type string;\n"
	"      default \"d\";\n"
	"    }\n"
	"    container inner {\n"
	"      leaf deep {\n"
	"        type string;\n"
	"        default \"dd\";\n"
	"      }\n"
	"      leaf untouched {\n"
	"        type string;\n"
	"        default \"u\";\n"
	"      }\n"
	"    }\n"
	"    container held {\n"
	"      presence \"its own destroy takes what is in it\";\n"
	"      leaf in-held {\n"
	"        type string;\n"
	"        default \"h\";\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-ordered",
	.data = test_module,
	.format = LYS_IN_YANG,
};

/* No callbacks: the changes of the diff are what the test looks at. */
static const struct frr_yang_module_info frr_test_ordered_info = {
	.name = "frr-test-ordered",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = "/frr-test-ordered:unit",
			.cbs = {
				.flags = F_NB_CB_DESTROY_RECURSE,
			},
		},
		{ .xpath = NULL },
	},
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_ordered_info,
};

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

static void run(const char *name, const char *from, const char *to)
{
	struct nb_config *config1 = config_parse(from);
	struct nb_config *config2 = config_parse(to);
	struct nb_config *daemon = nb_config_dup(config1);
	struct nb_config_cbs changes = {};
	struct nb_config_cb *cb;
	char *want, *got;

	printf("== %s\n   from %s\n   to   %s\n", name, from, to);

	nb_config_diff(config1, config2, &changes);
	RB_FOREACH (cb, nb_config_cbs, &changes) {
		bool is_default = CHECK_FLAG(cb->dnode->flags, LYD_DEFAULT);
		bool destroy = cb->operation == NB_CB_DESTROY || is_default;
		char *xpath = lyd_path(cb->dnode, LYD_PATH_STD, NULL, 0);
		const char *value = lyd_get_value(cb->dnode);

		printf("   %s %s%s\n", nb_cb_operation_name(cb->operation), xpath,
		       is_default ? " (implicit default)" : "");
		if (nb_candidate_edit_config_change(daemon, destroy ? NB_OP_DESTROY : NB_OP_MODIFY,
						    xpath,
						    destroy ? NULL
						    : value ? value
							    : MGMTD_BE_CONTAINER_NODE_VAL,
						    true) != NB_CHANGE_OK)
			printf("   the daemon could not apply that\n");
		free(xpath);
	}
	nb_config_diff_del_changes(&changes);

	want = config_print(config2);
	got = config_print(daemon);
	if (strcmp(want, got))
		printf("   DAEMON DIFFERS: has %s\n", got);
	else
		printf("   daemon has %s\n", got);
	free(want);
	free(got);

	nb_config_free(config1);
	nb_config_free(config2);
	nb_config_free(daemon);
}

#define C(body) "{\"frr-test-ordered:c\":{" body "}}"
#define U(entries) "{\"frr-test-ordered:unit\":[" entries "]}"
#define U1	   "{\"name\":\"u1\""
#define HELD	   ",\"held\":{\"in-held\":\"q\"}}"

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

	run("an entry moves to the front", C("\"plain\":[\"a\",\"b\",\"c\"]"),
	    C("\"plain\":[\"c\",\"a\",\"b\"]"));
	run("a new entry in front of the others", C("\"plain\":[\"a\",\"b\"]"),
	    C("\"plain\":[\"x\",\"a\",\"b\"]"));
	run("a new entry at the end", C("\"plain\":[\"a\",\"b\"]"),
	    C("\"plain\":[\"a\",\"b\",\"x\"]"));
	run("an entry goes, the order of the others stays", C("\"plain\":[\"a\",\"b\",\"c\"]"),
	    C("\"plain\":[\"a\",\"c\"]"));
	run("at the top level", "{\"frr-test-ordered:top\":[\"a\",\"b\"]}",
	    "{\"frr-test-ordered:top\":[\"b\",\"a\"]}");
	run("a list the system orders is not touched", C("\"sorted\":[\"a\",\"b\"]"),
	    C("\"sorted\":[\"a\",\"b\",\"c\"]"));
	run("list entries with children swap, one child changes",
	    C("\"entry\":[{\"name\":\"k1\",\"value\":\"v1\"},{\"name\":\"k2\",\"value\":\"v2\"}]"),
	    C("\"entry\":[{\"name\":\"k2\",\"value\":\"v2\"},{\"name\":\"k1\",\"value\":\"new\"}]"));
	run("only a list inside an entry is reordered",
	    C("\"entry\":[{\"name\":\"k1\",\"inner\":[\"i1\",\"i2\"]}]"),
	    C("\"entry\":[{\"name\":\"k1\",\"inner\":[\"i2\",\"i1\"]}]"));
	run("a new entry in front, and a list inside an old entry is reordered",
	    C("\"entry\":[{\"name\":\"k1\",\"inner\":[\"i1\",\"i2\"]}]"),
	    C("\"entry\":[{\"name\":\"k0\"},{\"name\":\"k1\",\"inner\":[\"i2\",\"i1\"]}]"));
	run("explicit values go, the schema defaults are back", C("\"defaulted\":[\"x\",\"y\"]"),
	    C("\"plain\":[\"a\"]"));
	run("explicit values replace the schema defaults", C("\"plain\":[\"a\"]"),
	    C("\"plain\":[\"a\"],\"defaulted\":[\"x\",\"y\"]"));
	run("a default value set explicitly, in another order", C("\"plain\":[\"a\"]"),
	    C("\"plain\":[\"a\"],\"defaulted\":[\"second\",\"first\"]"));
	run("an entry goes with its nodes: leaves set explicitly get their defaults first",
	    U(U1 ",\"plain\":\"p\",\"defaulted\":\"x\",\"inner\":{\"deep\":\"z\"}" HELD
		 ",{\"name\":\"u2\"}"),
	    U("{\"name\":\"u2\"}"));
	run("a default value set explicitly goes with its entry", U(U1 ",\"defaulted\":\"d\"}"),
	    "{}");

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
