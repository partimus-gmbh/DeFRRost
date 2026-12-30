// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions of pimd and pim6d for the statements of
 * lib/policy_statement.h, one row for each word of the schema (frr-policy).
 *
 * The object of each function is a struct pim_policy_object. A join or a report
 * is taken or not, nothing of it changes: there are no actions.
 *
 * A value belongs to the content of the statement and is freed with it. A
 * prefix list is the stable thing of a name and outlives the content.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_POLICY_CLAUSES_H
#define _PIM_POLICY_CLAUSES_H

#include "policy_statement.h"

struct interface;
struct policy_daemon;
struct prefix_sg;

struct pim_policy_object {
	/* the source is the address 0 for a (*,G) */
	const struct prefix_sg *sg;
	/* where it came in, and the one towards the source. NULL for none */
	const struct interface *interface;
	const struct interface *source_interface;
};

/* Room for a value of a row, all octets 0. The row frees it (value_free). */
extern void *pim_policy_value_new(size_t size);

/* The value is a struct ipaddr. */
extern const struct policy_condition_type pim_policy_source_address;
extern const struct policy_condition_type pim_policy_group_address;
/* The value is a struct policy_prefix_list, which is not freed. */
extern const struct policy_condition_type pim_policy_source_prefix_list;
extern const struct policy_condition_type pim_policy_group_prefix_list;
/* The value is a string. */
extern const struct policy_condition_type pim_policy_interface;
extern const struct policy_condition_type pim_policy_source_interface;

/* Every row that the daemon has, for the renderer of the policies (policy_render.h). */
extern const struct policy_daemon pim_policy_daemon;

#endif /* _PIM_POLICY_CLAUSES_H */
