// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a commit changes of the policies: the changes of a module whose
 * container "lib" holds lists of policies by name (a route-map, an access- or
 * prefix-list), each with its entries by "sequence", as one change for each
 * policy and each entry of it.
 */

#ifndef _FRR_POLICY_CHANGE_H
#define _FRR_POLICY_CHANGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;
struct nb_config_cb;
struct nb_config_cbs;

/* One policy, or one entry of it, that a commit changes. */
struct policy_change {
	/* in the new tree, in the old one for a policy that goes */
	const struct lyd_node *policy;
	bool gone;
	/* -1 for the policy itself, which comes before its entries */
	int64_t sequence;
	/* in the new tree, NULL for an entry that goes */
	const struct lyd_node *entry;
};

/*
 * What cb changes, false when it is no change of a policy of module. tree is
 * the new one.
 */
extern bool policy_change_get(const struct nb_config_cb *cb, const struct lyd_node *tree,
			      const char *module, struct policy_change *change);

/*
 * All changes of the policies of module as a dynamic array (darr_free()), NULL
 * for none: those of one policy follow each other in the order of the
 * sequences, each entry once.
 */
extern struct policy_change *policy_changes_gather(const struct nb_config_cbs *changes,
						   const struct lyd_node *tree, const char *module);
/*
 * The policies of a module that builds each of them as a whole: one change for
 * each that a commit changes, with the sequence -1. The text of a `description`
 * is no change. A dynamic array as above, in no order.
 */
extern struct policy_change *policy_names_gather(const struct nb_config_cbs *changes,
						 const struct lyd_node *tree, const char *module);
/* The changes of the policy that begin at from end before the returned place. */
extern size_t policy_changes_end(const struct policy_change *changes, size_t from);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_CHANGE_H */
