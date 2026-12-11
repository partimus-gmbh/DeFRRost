// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The values of the unset profile leaves where defaults are shown.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>

#include "defaults_nb.h"
#include "defaults_show.h"
#include "defaults_yang.h"
#include "yang.h"

#define PROFILE_XPATH FRR_DEFAULTS_XPATH "/profile"

const char *frr_profile_of_config(const struct lyd_node *config)
{
	const struct lyd_node *leaf = config ? yang_dnode_get(config, PROFILE_XPATH) : NULL;
	const char *value, *name;

	if (!leaf)
		return "traditional";
	value = lyd_get_value(leaf);
	name = strchr(value, ':');
	return name ? name + 1 : value;
}

struct walk {
	const char *profile;
	/* the first node at the top: the copy */
	struct lyd_node **top;
};

static struct lyd_node *children(struct walk *walk, struct lyd_node *parent)
{
	return parent ? lyd_child(parent) : *walk->top;
}

/* The first instance of a schema node among the children of parent. */
static struct lyd_node *instance(struct walk *walk, struct lyd_node *parent,
				 const struct lysc_node *snode)
{
	struct lyd_node *first = children(walk, parent), *match = NULL;

	if (!first || lyd_find_sibling_val(first, snode, NULL, 0, &match))
		return NULL;
	return match;
}

/*
 * A non-presence container whose children are all defaults is a default,
 * as libyang keeps it (an insertion of a node not yet marked unmarked it).
 */
static void defaults_up(struct lyd_node *parent)
{
	const struct lyd_node *child;

	for (; parent; parent = lyd_parent(parent)) {
		if ((parent->flags & LYD_DEFAULT) || !lysc_is_np_cont(parent->schema))
			return;
		LY_LIST_FOR (lyd_child(parent), child)
			if (!(child->flags & LYD_DEFAULT))
				return;
		parent->flags |= LYD_DEFAULT;
	}
}

/*
 * A node made below parent (at the top when NULL), marked as a default. A
 * node the tree refuses at the top (a copy that is no whole tree) is freed:
 * false.
 */
static bool placed(struct walk *walk, struct lyd_node *parent, struct lyd_node *node)
{
	if (!parent && lyd_insert_sibling(*walk->top, node, walk->top)) {
		lyd_free_tree(node);
		return false;
	}
	node->flags |= LYD_DEFAULT;
	defaults_up(parent);
	return true;
}

static void removed(struct walk *walk, struct lyd_node *node)
{
	if (*walk->top == node)
		*walk->top = node->next;
	lyd_free_tree(node);
}

/* One `when` of snode (the node's schema or its choice or case) holds. */
static bool when_holds(const struct lyd_node *node, const struct lysc_node *snode,
		       const struct lysc_when *when)
{
	const struct lyd_node *ctx = NULL, *tree = node;
	ly_bool holds = 0;

	if (when->context) {
		for (ctx = node; ctx && ctx->schema != when->context; ctx = lyd_parent(ctx))
			;
		/* the context is not in the copy: nothing says it holds */
		if (!ctx)
			return false;
	}
	while (lyd_parent(tree))
		tree = lyd_parent(tree);
	if (lyd_eval_xpath4(ctx, lyd_first_sibling(tree), snode->module, lyxp_get_expr(when->cond),
			    LY_VALUE_SCHEMA_RESOLVED, when->prefixes, NULL, NULL, NULL, NULL, NULL,
			    &holds))
		return false;
	return holds;
}

/* Every `when` the existence of a node depends on, as libyang checks them. */
static bool when_true(const struct lyd_node *node)
{
	const struct lysc_node *snode = node->schema;

	do {
		struct lysc_when **whens = lysc_node_when(snode);

		for (LYA_COUNT_T i = 0; i < LYA_COUNT(whens); i++)
			if (!when_holds(node, snode, whens[i]))
				return false;
		snode = snode->parent;
	} while (snode && (snode->nodetype & (LYS_CHOICE | LYS_CASE)));
	return true;
}

static void level(struct walk *walk, struct lyd_node *parent, const struct lysc_node *first);

static void leaf_add(struct walk *walk, struct lyd_node *parent, const struct lysc_node *snode)
{
	const struct frr_profile_leaf *leaf = frr_profile_leaf_of(snode);
	struct lyd_node *node = NULL;

	/* a leaf that is there stays as it is, whatever its value */
	if (!leaf || instance(walk, parent, snode))
		return;
	if (lyd_new_term(parent, snode->module, snode->name,
			 frr_profile_leaf_string_in(leaf, walk->profile), 0, &node))
		return;
	if (!placed(walk, parent, node))
		return;
	if (!when_true(node))
		removed(walk, node);
}

static void container_walk(struct walk *walk, struct lyd_node *parent,
			   const struct lysc_node *snode)
{
	struct lyd_node *node = instance(walk, parent, snode);

	if (node) {
		level(walk, node, lysc_node_child(snode));
		return;
	}
	if (snode->flags & LYS_PRESENCE)
		return;
	if (lyd_new_inner(parent, snode->module, snode->name, 0, &node))
		return;
	if (!placed(walk, parent, node))
		return;
	if (when_true(node))
		level(walk, node, lysc_node_child(snode));
	if (!lyd_child(node))
		removed(walk, node);
}

/* The case of a choice that has data below parent, else the default case. */
static const struct lysc_node *active_case(struct walk *walk, struct lyd_node *parent,
					   const struct lysc_node *choice)
{
	const struct lysc_node_choice *ch = (const struct lysc_node_choice *)choice;
	const struct lyd_node *child;

	LY_LIST_FOR (children(walk, parent), child)
		for (const struct lysc_node *s = child->schema; s; s = s->parent)
			if (s->parent == choice)
				return s;
	return ch->dflt ? &ch->dflt->node : NULL;
}

/* The schema nodes from first on (siblings), below the data node parent. */
static void level(struct walk *walk, struct lyd_node *parent, const struct lysc_node *first)
{
	for (const struct lysc_node *snode = first; snode; snode = snode->next) {
		const struct lysc_node *cs;
		struct lyd_node *node;

		if (!frr_profile_leaves_below(snode))
			continue;
		switch (snode->nodetype) {
		case LYS_LEAF:
			leaf_add(walk, parent, snode);
			break;
		case LYS_CONTAINER:
			container_walk(walk, parent, snode);
			break;
		case LYS_LIST:
			for (node = instance(walk, parent, snode); node && node->schema == snode;
			     node = node->next)
				level(walk, node, lysc_node_child(snode));
			break;
		case LYS_CHOICE:
			cs = active_case(walk, parent, snode);
			if (cs)
				level(walk, parent, lysc_node_child(cs));
			break;
		default:
			break;
		}
	}
}

void frr_profile_defaults_add(struct lyd_node **copy, const char *profile)
{
	struct lyd_node *root = *copy;
	struct walk walk = { .profile = profile, .top = &root };
	const struct ly_ctx *ctx = root ? LYD_CTX(root) : ly_native_ctx;
	const struct lys_module *module;
	uint32_t idx = 0;

	while (root && lyd_parent(root))
		root = lyd_parent(root);
	if (root)
		root = lyd_first_sibling(root);
	while ((module = ly_ctx_get_module_iter(ctx, &idx)))
		if (module->implemented && module->compiled)
			level(&walk, NULL, module->compiled->data);
	/* a node at the top may have come before the first one */
	if (!*copy || !lyd_parent(*copy))
		*copy = root;
}

struct lyd_node *frr_profile_defaults_dup(const struct lyd_node *tree, const char *profile)
{
	struct lyd_node *copy = tree ? yang_dnode_dup(lyd_first_sibling(tree)) : NULL;

	frr_profile_defaults_add(&copy, profile);
	return copy;
}
