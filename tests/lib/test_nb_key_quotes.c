// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * A list key with a quote is refused at the validation of a candidate,
 * which every commit of a daemon and of mgmtd passes. The error names the
 * list and the key. A key with a backslash is taken: an XPath literal has
 * no escapes.
 *
 * A value of a leaf-list is a part of its path too, which libyang writes: one
 * with a single or a double quote is taken, one with both is refused. What is
 * taken goes through the comparison with the configuration that is there.
 */
#include <zebra.h>

#include "northbound.h"
#include "yang.h"

static int fail;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

static void validate(const char *name, const char *want)
{
	char errmsg[BUFSIZ] = "";
	struct lyd_node *tree = NULL;
	struct nb_config *candidate;
	struct lyd_node *list;
	int ret;

	/* a list without leaf-lists, its key set by value */
	if (lyd_new_path(NULL, ly_native_ctx, "/frr-interface:lib", NULL, 0, &tree) || /* dflt-ok */
	    lyd_new_list(tree, NULL, "interface", 0, &list, name)) {
		printf("cannot make the interface %s: %s\n", name, ly_errmsg(ly_native_ctx));
		exit(1);
	}
	candidate = nb_config_new(tree);
	ret = nb_candidate_validate_yang(candidate, true, errmsg, sizeof(errmsg));
	if (want && ret == NB_ERR_VALIDATION && strstr(errmsg, want))
		printf("interface %s: refused: OK\n", name);
	else if (!want && ret == NB_OK)
		printf("interface %s: taken: OK\n", name);
	else {
		printf("interface %s: returned %d (%s), want %s: failed\n", name, ret, errmsg,
		       want ? want : "taken");
		fail = 1;
	}
	nb_config_free(candidate);
}

/* The path of each value of a leaf-list finds that value. */
static bool each_value_is_found(const struct nb_config *config)
{
	const struct lyd_node *root, *node;
	unsigned int count = 0;
	bool ok = true;
	char *path;

	LY_LIST_FOR (config->dnode, root) {
		LYD_TREE_DFS_BEGIN (root, node) {
			if (node->schema->nodetype == LYS_LEAFLIST) {
				path = lyd_path(node, LYD_PATH_STD, NULL, 0);
				ok = ok && path && yang_dnode_get(config->dnode, path) == node;
				free(path);
				count++;
			}
			LYD_TREE_DFS_END(root, node);
		}
	}
	return ok && count == 2;
}

/* The candidate has these filter texts of the log, others than before. */
static void validate_values(const char *what, const char *values, const char *want)
{
	static const char *const format =
		"{\"frr-system:system\": {\"logging\": {\"filtered-file\": "
		"{\"path\": \"/tmp/a.log\", \"debug-text\": [%s]}}}}";
	const char *const texts[] = { "\"there\"", values };
	struct nb_config *configs[array_size(texts)];
	struct nb_config_cbs changes = {};
	char errmsg[BUFSIZ] = "";
	int ret;

	for (size_t i = 0; i < array_size(texts); i++) {
		char *json = asprintfrr(MTYPE_TMP, format, texts[i]);
		struct lyd_node *tree = NULL;

		if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
				       LYD_PARSE_STRICT | LYD_PARSE_ONLY, 0, &tree)) {
			printf("cannot read %s: %s\n", json, ly_errmsg(ly_native_ctx));
			exit(1);
		}
		XFREE(MTYPE_TMP, json);
		configs[i] = nb_config_new(tree);
	}
	assert(nb_candidate_validate_yang(configs[0], true, errmsg, sizeof(errmsg)) == NB_OK);
	ret = nb_candidate_validate_yang(configs[1], true, errmsg, sizeof(errmsg));
	if (want) {
		if (ret != NB_ERR_VALIDATION || !strstr(errmsg, want))
			printf("   returned %d (%s), want %s\n", ret, errmsg, want);
		check(what, ret == NB_ERR_VALIDATION && strstr(errmsg, want));
	} else if (ret == NB_OK) {
		nb_config_diff(configs[0], configs[1], &changes);
		nb_config_diff_del_changes(&changes);
		check(what, each_value_is_found(configs[1]));
	} else {
		printf("   returned %d (%s)\n", ret, errmsg);
		check(what, false);
	}
	for (size_t i = 0; i < array_size(configs); i++)
		nb_config_free(configs[i]);
}

int main(int argc, char **argv)
{
	yang_init(true, false, false);
	yang_module_load("frr-interface", NULL);
	yang_module_load("ietf-syslog-types", NULL);
	yang_module_load("frr-system", NULL);

	validate("eth0", NULL);
	validate("west\\", NULL);
	validate("o'neil",
		 "/frr-interface:lib/interface: key name is o'neil, a list key cannot hold a quote");
	validate("say \"hi\"",
		 "/frr-interface:lib/interface: key name is say \"hi\", a list key cannot hold a quote");

#define VALUE_PATH "/frr-system:system/logging/filtered-file/debug-text: "
	validate_values("a value with a single quote is taken", "\"there\", \"o'neil\"", NULL);
	validate_values("a value with a double quote is taken", "\"there\", \"say \\\"hi\\\"\"",
			NULL);
	validate_values("a value with both beside the one that is there is refused",
			"\"there\", \"it's \\\"x\\\"\"",
			VALUE_PATH
			"value it's \"x\", a value of a leaf-list cannot hold both quotes");
	validate_values("a value with both alone is refused", "\"it's \\\"x\\\"\"",
			VALUE_PATH
			"value it's \"x\", a value of a leaf-list cannot hold both quotes");

	yang_terminate();
	return fail;
}