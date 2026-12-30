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

bool policy_change_get(const struct nb_config_cb *cb, const struct lyd_node *tree,
		       const char *module, struct policy_change *change)
{
	const struct lyd_node *node, *policy = NULL, *entry = NULL;
	struct lyd_node *match = NULL;

	if (!cb->dnode)
		return false;
	for (node = cb->dnode; lyd_parent(node); node = lyd_parent(node)) {
		entry = policy;
		policy = node;
	}
	if (!policy || policy->schema->nodetype != LYS_LIST ||
	    strcmp(policy->schema->module->name, module))
		return false;
	if (entry && strcmp(entry->schema->name, "entry"))
		entry = NULL;

	*change = (struct policy_change){ .policy = policy, .sequence = -1, .entry = entry };
	/* a change that deletes a node gives the node of the old tree */
	if (cb->operation == NB_CB_DESTROY || cb->deleted) {
		change->policy = policy_in_tree(tree, policy);
		if (!change->policy) {
			change->policy = policy;
			change->gone = true;
			change->entry = NULL;
			return true;
		}
		if (entry && lyd_find_sibling_first(lyd_child(change->policy), entry, &match))
			match = NULL;
		change->entry = match;
	}
	if (entry)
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

struct policy_change *policy_changes_gather(const struct nb_config_cbs *changes,
					    const struct lyd_node *tree, const char *module)
{
	struct policy_change *all = NULL, change;
	struct nb_config_cb *cb;
	size_t from, to = 0;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		if (cb->same_value || !policy_change_get(cb, tree, module, &change))
			continue;
		/* the leaves of an entry follow each other */
		if (darr_len(all) && !policy_change_cmp(darr_last(all), &change))
			continue;
		*darr_append(all) = change;
	}
	if (!all)
		return NULL;
	qsort(all, darr_len(all), sizeof(*all), policy_change_cmp);
	for (from = 1; from < darr_len(all); from++)
		if (policy_change_cmp(&all[to], &all[from]))
			all[++to] = all[from];
	darr_setlen(all, to + 1);
	return all;
}

struct policy_change *policy_names_gather(const struct nb_config_cbs *changes,
					  const struct lyd_node *tree, const char *module)
{
	return NULL;
}

size_t policy_changes_end(const struct policy_change *changes, size_t from)
{
	size_t to = from + 1;

	while (to < darr_len(changes) && changes[to].policy == changes[from].policy)
		to++;
	return to;
}
