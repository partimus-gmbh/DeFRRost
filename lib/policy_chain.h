// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A chain: the policies that a place of the configuration names, in order.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * There is one chain for each ordered list of policies, however many places
 * name it. A place holds its chain, and the chain holds the one object of each
 * name (policy_object.h). So two places name the same policies in the same
 * order exactly when they hold the same chain, and to compare them is to
 * compare two pointers. Only pointers that are held are compared: a chain goes
 * with its last holder.
 *
 * A place that names nothing has no chain, which is NULL.
 *
 * What a policy contains is no part of the chain, which is the same one while
 * its policies come, change and go. This file knows no engine and no daemon.
 */

#ifndef _FRR_POLICY_CHAIN_H
#define _FRR_POLICY_CHAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "policy_object.h"
#include "typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The most names of a chain, as every leaf-list of the configuration that is one has it. */
#define POLICY_CHAIN_MAX 16

PREDECL_RBTREE_UNIQ(policy_chains);

struct policy_chain {
	struct policy_chains_item item;

	unsigned int holds;
	/* those of them that are no use of their own (policy_chain_hold_copy()) */
	unsigned int copies;
	/* the names in order, with a space between them */
	char *text;
	/* in order, each held. At least one */
	unsigned int count;
	struct policy_object *policies[];
};

/*
 * Hold the chain of the configured policies of a kind with these names, which
 * is made when there is none. NULL for no names.
 */
extern struct policy_chain *policy_chain_hold_names(enum policy_kind kind,
						    const char *const *names, size_t count);
/* One more holder of chain, which is returned. NULL stays NULL. */
extern struct policy_chain *policy_chain_hold(struct policy_chain *chain);
/* End one hold of chain (NULL: nothing), which may be gone afterwards. */
extern void policy_chain_release(struct policy_chain *chain);

/*
 * The same for what has the chain beside the place that names it, as an update
 * group has that of its neighbors: it is no use of the policies.
 */
extern struct policy_chain *policy_chain_hold_copy(struct policy_chain *chain);
extern void policy_chain_release_copy(struct policy_chain *chain);

/*
 * How often obj is named: by the holders of its chains, without the copies, and
 * by the contents of others.
 */
extern unsigned int policy_chain_uses(const struct policy_object *obj);

/* ask is true for a policy of the chain. For NULL it is false. */
extern bool policy_chain_any(const struct policy_chain *chain,
			     bool (*ask)(const struct policy_object *obj));

/* A hash over the names in order, which starts from key. NULL gives key back. */
extern uint32_t policy_chain_hash(const struct policy_chain *chain, uint32_t key);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_CHAIN_H */
