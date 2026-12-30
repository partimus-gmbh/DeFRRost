// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a commit changes of the policies (policy_change.h).
 */

#include <zebra.h>

#include "darr.h"
#include "northbound.h"
#include "policy_change.h"
#include "yang.h"

/* The policy of tree with the keys of policy, NULL for none. */
static struct lyd_node *policy_in_tree(const struct lyd_node *tree, const struct lyd_node *policy)
{
	const struct lyd_node *top;
	struct lyd_node *match = NULL;

	if (!tree)
		return NULL;
	LY_LIST_FOR (lyd_first_sibling(tree), top)
		if (top->schema == lyd_parent(policy)->schema)
			break;
	if (!top || lyd_find_sibling_first(lyd_child(top), policy, &match))
		return NULL;
	return match;
}

/* What went, by the operation or below a node that went: cb has the node of the old tree. */
static bool is_deletion(const struct nb_config_cb *cb)
{
	return cb->operation == NB_CB_DESTROY || cb->deleted;
}

/*
 * The policy that cb changes, false for none of module. entry is what cb has
 * directly below it, or above its node on the way there, NULL for none.
 */
static bool policy_of(const struct nb_config_cb *cb, const struct lyd_node *tree,
		      const char *module, struct policy_change *change,
		      const struct lyd_node **entry)
{
	const struct lyd_node *node, *policy = NULL;

	*entry = NULL;
	if (!cb->dnode)
		return false;
	for (node = cb->dnode; lyd_parent(node); node = lyd_parent(node)) {
		*entry = policy;
		policy = node;
	}
	if (!policy || policy->schema->nodetype != LYS_LIST ||
	    strcmp(policy->schema->module->name, module))
		return false;
	*change = (struct policy_change){ .policy = policy, .sequence = -1 };
	if (is_deletion(cb)) {
		change->policy = policy_in_tree(tree, policy);
		change->gone = !change->policy;
		if (change->gone)
			change->policy = policy;
	}
	return true;
}

bool policy_change_get(const struct nb_config_cb *cb, const struct lyd_node *tree,
		       const char *module, struct policy_change *change)
{
	const struct lyd_node *entry;
	struct lyd_node *match = NULL;

	if (!policy_of(cb, tree, module, change, &entry))
		return false;
	if (change->gone || !entry || strcmp(entry->schema->name, "entry"))
		return true;
	change->entry = entry;
	if (is_deletion(cb)) {
		if (lyd_find_sibling_first(lyd_child(change->policy), entry, &match))
			match = NULL;
		change->entry = match;
	}
	change->sequence = strtoul(yang_dnode_get_string(entry, "sequence"), NULL, 10);
	return true;
}

static int policy_change_cmp(const void *a, const void *b)
{
	const struct policy_change *one = a, *two = b;

	if (one->policy != two->policy)
		return numcmp((uintptr_t)one->policy, (uintptr_t)two->policy);
	return numcmp(one->sequence, two->sequence);
}

/* Each change once, in the order of the comparison. NULL for none. */
static struct policy_change *changes_sorted(struct policy_change *all)
{
	size_t from, to = 0;

	if (!all)
		return NULL;
	qsort(all, darr_len(all), sizeof(*all), policy_change_cmp);
	for (from = 1; from < darr_len(all); from++)
		if (policy_change_cmp(&all[to], &all[from]))
			all[++to] = all[from];
	darr_setlen(all, to + 1);
	return all;
}

/* The leaves of an entry follow each other: a change like the last one is left out. */
static void changes_add(struct policy_change **all, const struct policy_change *change)
{
	if (!darr_len(*all) || policy_change_cmp(darr_last(*all), change))
		*darr_append(*all) = *change;
}

struct policy_change *policy_changes_gather(const struct nb_config_cbs *changes,
					    const struct lyd_node *tree, const char *module)
{
	struct policy_change *all = NULL, change;
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes)
		if (!cb->same_value && policy_change_get(cb, tree, module, &change))
			changes_add(&all, &change);
	return changes_sorted(all);
}

struct policy_change *policy_names_gather(const struct nb_config_cbs *changes,
					  const struct lyd_node *tree, const char *module)
{
	struct policy_change *all = NULL, change;
	const struct lyd_node *below;
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes)
		if (!cb->same_value && cb->dnode &&
		    !strmatch(cb->dnode->schema->name, "description") &&
		    policy_of(cb, tree, module, &change, &below))
			changes_add(&all, &change);
	return changes_sorted(all);
}

size_t policy_changes_end(const struct policy_change *changes, size_t from)
{
	size_t to = from + 1;

	while (to < darr_len(changes) && changes[to].policy == changes[from].policy)
		to++;
	return to;
}
