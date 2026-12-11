// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of frr-filter that read the tree only: what lib/filter_nb.c
 * refuses in its VALIDATE callbacks, as functions of a data tree, so that
 * mgmtd and every backend can run them on a whole candidate without the
 * lists of the engine:
 * - a prefix-list entry: mask length <= ge, mask length <= le, ge <= le;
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

/*
 * A prefix-list entry (the "entry" node): its ge and le fit its prefix.
 * False with the reason in errmsg (the text of lib/filter_nb.c) when not;
 * true for an entry without a prefix (any).
 */
extern bool filter_rules_plist_lengths_ok(const struct lyd_node *entry, char *errmsg,
					  size_t errmsg_len);

/*
 * An access-list entry (the "entry" node): another entry of its list has
 * the same action and values. Its sequence in *seq when seq is not NULL.
 */
extern bool filter_rules_acl_dup(const struct lyd_node *entry, int64_t *seq);

/* A finding of filter_rules_check(): the entry and the reason. */
typedef void (*filter_rules_report_fn)(const struct lyd_node *entry, const char *finding,
				       void *arg);

/*
 * Every rule above that the VALIDATE callbacks refuse, on every entry of
 * list (an access-list or a prefix-list node): the number of findings,
 * each handed to report when it is not NULL. Of entries with the same
 * values, each but the one of the lowest sequence is a finding. One pass over the
 * entries and a sort.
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
