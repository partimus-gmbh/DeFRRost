// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of isisd for the statements of
 * lib/policy_statement.h, one row for each word of the schema (frr-policy).
 *
 * The object of each function is the struct isis_ext_info of the question. A condition reads
 * it, an action writes it, and neither reads the configuration.
 *
 * A value belongs to the content of the statement and is freed with it. A
 * prefix list is the stable thing of a name and outlives the content.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ISIS_POLICY_CLAUSES_H
#define _ISIS_POLICY_CLAUSES_H

#include "policy_statement.h"

/* Room for a value of a row, all octets 0. The row frees it (value_free). */
extern void *isis_policy_value_new(size_t size);

/* The value is an uint32_t. */
extern const struct policy_condition_type isis_policy_tag;
extern const struct policy_action_type isis_policy_set_metric;

/* Every row that the daemon has, NULL behind the last. */
extern const struct policy_condition_type *const isis_policy_condition_types[];
extern const struct policy_action_type *const isis_policy_action_types[];

extern const struct policy_route_ops isis_policy_route_ops;

#endif /* _ISIS_POLICY_CLAUSES_H */
