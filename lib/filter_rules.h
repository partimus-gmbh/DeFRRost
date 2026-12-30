// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of frr-filter that read the tree only, as functions of a data
 * tree, so that mgmtd and every backend can run them on a whole candidate
 * without the lists of the engine:
 * - an access-list entry: no other entry of its list with the same action
 *   and the same values, every value of the one being a value of the other
 *   (an entry with a destination is not a duplicate of one without).
 */

#ifndef _FRR_FILTER_RULES_H
#define _FRR_FILTER_RULES_H

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/* A finding of filter_rules_check(): the entry and the reason. */
typedef void (*filter_rules_report_fn)(const struct lyd_node *entry, const char *finding,
				       void *arg);

/*
 * The rules on every entry of list, an access-list node: the
 * number of findings, each handed to report when it is not NULL. Of
 * access-list entries with the same values, each but the one of the lowest
 * sequence is a finding. One pass over the entries and a sort.
 */
extern unsigned int filter_rules_check_list(const struct lyd_node *list,
					    filter_rules_report_fn report, void *arg);

/* filter_rules_check_list() on every list below the tree of root (any node of it). */
extern unsigned int filter_rules_check(const struct lyd_node *root, filter_rules_report_fn report,
				       void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_FILTER_RULES_H */
