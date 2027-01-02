// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The engines an edit with data can change, told from the data alone
 * (nb_edit_data_engines()), on modules of both engines and one that holds
 * both (tests/helpers/c/root_list_module.h).
 *
 * The table names for each edit the engines and the first root outside the
 * model-driven one. The oracle is the comparison of the whole trees: every
 * edit is made, by each operation, on a candidate without data and on one
 * that holds data of both engines, and no engine but those may differ
 * afterwards (yang_dnode_engines_differ()). Asking changes nothing: the
 * edit that is dropped without being made leaves no trace.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "model_driven.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "root_list_module.h"

#define MD     CLI_ENGINE_BIT(CLI_ENGINE_MD)
#define LEGACY CLI_ENGINE_BIT(CLI_ENGINE_LEGACY)

static struct event_loop *master;
static int failed;

static const struct frr_yang_module_info *const modules[] = {
	ROOT_LIST_MODULE_INFOS,
};

static void check(const char *name, const char *what, bool ok)
{
	printf("%s, %s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define ENTRY_RED "\"frr-test-mixed:entry\":[{\"name\":\"red\",\"label\":\"new\"}]"
#define ITEM_I	  "\"frr-test-mixed:lib\":{\"item\":[{\"name\":\"i\",\"v\":7}]}"
#define CFG	  "\"frr-test-md:cfg\":{\"a\":7}"
#define TOP	  "\"frr-test-classic:top\":{\"b\":7}"

static const struct {
	const char *name;
	const char *xpath, *data;
	unsigned int engines;
	const char *outside; /* the first root that is not model-driven */
} table[] = {
	{ "the root with model-driven data", "/", "{" CFG "," ENTRY_RED "}", MD, "" },
	{ "the root with classic data", "/", "{" TOP "}", LEGACY, "frr-test-classic:top" },
	{ "the root with data of both", "/", "{" CFG "," ITEM_I "}", MD | LEGACY,
	  "frr-test-mixed:lib" },
	{ "the root without data", "/", "{}", 0, "" },
	{ "a model-driven root", RLM_MD_CFG, "{" CFG "}", MD, "" },
	{ "a model-driven root with a classic one beside it", RLM_MD_CFG, "{" CFG "," TOP "}",
	  MD | LEGACY, "frr-test-classic:top" },
	{ "an entry of a root list", RLM_ENTRY("red"), "{" ENTRY_RED "}", MD, "" },
	{ "an entry of a root list with a classic root of its module", RLM_ENTRY("red"),
	  "{" ENTRY_RED "," ITEM_I "}", MD | LEGACY, "frr-test-mixed:lib" },
	{ "a leaf below a root list", RLM_ENTRY("red") "/label",
	  "{\"frr-test-mixed:label\":\"new\"}", MD, "" },
	{ "a container augmented below a root list", RLM_ENTRY("red") "/frr-test-mixed-aug:ext",
	  "{\"frr-test-mixed-aug:ext\":{\"x\":7}}", MD, "" },
	{ "a leaf augmented below a classic root", RLM_ITEM("i") "/frr-test-mixed-aug:y",
	  "{\"frr-test-mixed-aug:y\":7}", LEGACY, "frr-test-mixed:lib" },
};

static const char *const starts[] = {
	NULL,
	"{\"frr-test-mixed:lib\":{\"item\":[{\"name\":\"i\",\"v\":1},{\"name\":\"j\"}]},"
	"\"frr-test-mixed:entry\":[{\"name\":\"blue\"},{\"name\":\"red\",\"label\":\"old\"}],"
	"\"frr-test-md:cfg\":{\"a\":1},\"frr-test-classic:top\":{\"b\":1}}",
};

static const enum nb_operation ops[] = { NB_OP_CREATE, NB_OP_MODIFY, NB_OP_REPLACE };

static struct nb_config *config_of(const char *json)
{
	struct lyd_node *tree = NULL;

	if (json && lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				       LYD_VALIDATE_NO_STATE, &tree)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return nb_config_new(tree);
}

static void one(size_t i, enum nb_operation op, const char *start, bool *told, bool *named,
		bool *kept, bool *made)
{
	struct nb_config *config = config_of(start), *before = nb_config_dup(config);
	char errmsg[BUFSIZ] = "", outside[256] = "", created_at[XPATH_MAXLEN];
	struct nb_edit_data *edit = NULL;
	unsigned int differ;
	bool created = false;

	if (nb_edit_data_parse(op, LYD_JSON, table[i].xpath, table[i].data, &edit, errmsg,
			       sizeof(errmsg))) {
		printf("   %s: %s\n", table[i].name, errmsg);
		*told = false;
	} else {
		*told &= nb_edit_data_engines(edit) == table[i].engines;
		nb_edit_data_outside(edit, MD, outside, sizeof(outside));
		*named &= !strcmp(outside, table[i].outside);
		*kept &= !yang_dnode_engines_differ(before->dnode, config->dnode);
		*made &= nb_candidate_edit_data(config, edit, &created, created_at, errmsg,
						sizeof(errmsg)) == NB_OK;
		differ = yang_dnode_engines_differ(before->dnode, config->dnode);
		/* a replace of the root takes what the data does not hold */
		if (op != NB_OP_REPLACE || !nb_xpath_is_root(table[i].xpath))
			*made &= differ == table[i].engines;
	}
	nb_edit_data_free(&edit);
	nb_config_free(before);
	nb_config_free(config);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	root_list_module_embed();
	nb_init(master, modules, array_size(modules), false);

	for (size_t i = 0; i < array_size(table); i++) {
		bool told = true, named = true, kept = true, made = true;

		for (size_t o = 0; o < array_size(ops); o++)
			for (size_t s = 0; s < array_size(starts); s++)
				one(i, ops[o], starts[s], &told, &named, &kept, &made);
		check(table[i].name, "the engines told", told);
		check(table[i].name, "the root outside named", named);
		check(table[i].name, "asked without a change", kept);
		check(table[i].name, "made, just these engines differ", made);
	}

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
