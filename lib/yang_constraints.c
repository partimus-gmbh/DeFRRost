// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The final constraints of the YANG modules, see yang_constraints.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "model_driven.h"
#include "yang.h"
#include "yang_constraints.h"

/* The modules that mgmtd answers for, of the context as it was at changes. */
static const struct lys_module **by_mgmtd;
static uint16_t changes;

/* Whether node and everything that its musts read are in trees of the MD-CLI. */
static bool node_is_mgmtds(const struct lysc_node *node)
{
	const struct lysc_must *musts = lysc_node_musts(node);
	const struct lysc_node *top = node;
	struct ly_set *atoms;
	bool ok = true;

	while (top->parent)
		top = top->parent;
	if (yang_snode_engine(top) != CLI_ENGINE_MD)
		return false;
	/* a module of the daemon's lines in it: mgmtd may not have that one */
	if (node->module != top->module && !yang_module_is_model_driven(node->module))
		return false;
	for (LYA_COUNT_T at = 0; ok && at < LYA_COUNT(musts); at++) {
		atoms = NULL;
		/* what it reads is not known: the daemon asks it */
		if (lys_find_expr_atoms(node, node->module, musts[at].cond, musts[at].prefixes,
					LYS_FIND_XP_SCHEMA, &atoms))
			return false;
		for (uint32_t k = 0; ok && k < atoms->count; k++)
			ok = yang_snode_engine(atoms->snodes[k]) == CLI_ENGINE_MD;
		ly_set_free(atoms, NULL);
	}
	return ok;
}

static LY_ERR look_at(struct lysc_node *node, void *arg, ly_bool *skip_children)
{
	bool *ok = arg;

	/* state, and what goes into an action or comes out of it: no commit has any */
	if (!CHECK_FLAG(node->flags, LYS_CONFIG_W)) {
		*skip_children = 1;
		return LY_SUCCESS;
	}
	*ok = node_is_mgmtds(node);
	return *ok ? LY_SUCCESS : LY_EOTHER;
}

/* The answer depends on the schema alone, so it is found once for a context. */
static void look_at_all(void)
{
	const struct lys_module *module;
	uint32_t at = 0;
	bool ok;

	darr_reset(by_mgmtd);
	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &at))) {
		if (!module->implemented || !module->compiled || !module->compiled->data)
			continue;
		ok = true;
		lysc_module_dfs_full(module, look_at, &ok);
		if (ok)
			*darr_append(by_mgmtd) = module;
	}
	changes = ly_ctx_get_change_count(ly_native_ctx);
}

bool yang_constraints_asked_by_mgmtd(const struct lys_module *module)
{
	const struct lys_module **each;

	if (changes != ly_ctx_get_change_count(ly_native_ctx))
		look_at_all();
	darr_foreach_p (by_mgmtd, each)
		if (*each == module)
			return true;
	return false;
}

void yang_constraints_terminate(void)
{
	darr_free(by_mgmtd);
	changes = 0;
}

bool yang_constraints_hold(struct lyd_node *tree, bool asked_by_mgmtd, uint32_t options)
{
	const struct lys_module *module;
	uint32_t at = 0;
	bool ok = true;

	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &at)))
		if (module->implemented &&
		    yang_constraints_asked_by_mgmtd(module) == asked_by_mgmtd &&
		    lyd_validate_module_final(tree, module, options))
			ok = false;
	return ok;
}
