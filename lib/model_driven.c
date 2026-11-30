// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Model-driven modules and the YANG section of the configuration file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>
#include <libyang/plugins_exts.h>

#include "model_driven.h"
#include "northbound.h"
#include "yang.h"

/* mgmtd keeps frr-cli itself, no daemon applies it. */
const struct frr_yang_module_info frr_cli_info = {
	.name = "frr-cli",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

const char *cli_engine_name(enum cli_engine engine)
{
	switch (engine) {
	case CLI_ENGINE_LEGACY:
		return "legacy-cli";
	case CLI_ENGINE_MD:
		return "md-cli";
	}
	return "unknown";
}

bool yang_module_is_model_driven(const struct lys_module *module)
{
	const struct lysc_ext_instance *ext;
	LYA_COUNT_T i;

	if (!module || !module->compiled)
		return false;

	for (i = 0; i < LYA_COUNT(module->compiled->exts); i++) {
		ext = &module->compiled->exts[i];
		if (ext->parent_stmt == LY_STMT_MODULE && !strcmp(ext->def->name, "model-driven") &&
		    !strcmp(ext->def->module->name, "frr-cli"))
			return true;
	}
	return false;
}

enum cli_engine yang_module_engine(const struct lys_module *module)
{
	return yang_module_is_model_driven(module) ? CLI_ENGINE_MD : CLI_ENGINE_LEGACY;
}

enum cli_engine yang_dnode_engine(const struct lyd_node *dnode)
{
	while (lyd_parent(dnode))
		dnode = lyd_parent(dnode);
	return yang_module_engine(lyd_owner_module(dnode));
}

struct lyd_node *yang_dnode_dup_engine(const struct lyd_node *tree, enum cli_engine engine)
{
	struct lyd_node *root = NULL, *dup;
	const struct lyd_node *node;

	if (!tree)
		return NULL;
	LY_LIST_FOR (lyd_first_sibling(tree), node) {
		if (yang_dnode_engine(node) != engine)
			continue;
		if (lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &dup))
			continue;
		lyd_insert_sibling(root, dup, &root);
	}
	return root;
}

void yang_dnode_replace_engine(struct lyd_node **tree, struct lyd_node *src, enum cli_engine engine)
{
	struct lyd_node *first = *tree ? lyd_first_sibling(*tree) : NULL;
	struct lyd_node *node, *next;

	for (node = first; node; node = next) {
		next = node->next;
		if (yang_dnode_engine(node) != engine)
			continue;
		if (node == first)
			first = next;
		lyd_free_tree(node);
	}
	*tree = first;
	if (src)
		yang_config_merge(tree, src, LYD_MERGE_DESTRUCT);
	lyd_new_implicit_all(tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
}

bool yang_config_section_is_divider(const char *line)
{
	size_t len = strlen(YANG_CONFIG_SECTION_DIVIDER);

	if (strncmp(line, YANG_CONFIG_SECTION_DIVIDER, len))
		return false;
	for (line += len; *line; line++)
		if (!isspace((unsigned char)*line))
			return false;
	return true;
}
