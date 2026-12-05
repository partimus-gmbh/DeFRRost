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
 * - an access-list entry: no other entry of the list with the same action
 *   and the same values, cisco style (ipv4, ipv6) or zebra style (any
 *   type), compared on the values the entry has. An ipv6 cisco-style
 *   entry is compared with its own list, not with the ipv4 list of its
 *   name;
 * - a prefix-list entry with the same action, prefix, ge and le as
 *   another is found with the other's sequence, for the CLI, which reuses
 *   or removes that sequence; the tree may hold such duplicates (an
 *   explicit sequence), the callbacks do not refuse them.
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
 * An access-list entry (the "entry" node) with cisco-style values: another
 * entry of its list has the same action and those values. Its sequence in
 * *seq when seq is not NULL.
 */
extern bool filter_rules_acl_cisco_dup(const struct lyd_node *entry, int64_t *seq);
/* The same for an entry with zebra-style values (prefix, exact-match, mac, any). */
extern bool filter_rules_acl_zebra_dup(const struct lyd_node *entry, int64_t *seq);
/* Whether an access-list entry holds cisco-style values. */
extern bool filter_rules_acl_entry_cisco(const struct lyd_node *entry);
/* A prefix-list entry: another entry of its list with the same action and values. */
extern bool filter_rules_plist_dup(const struct lyd_node *entry, int64_t *seq);

/* A finding of filter_rules_check(): the entry and the reason. */
typedef void (*filter_rules_report_fn)(const struct lyd_node *entry, const char *finding,
				       void *arg);

/*
 * Every rule above that the VALIDATE callbacks refuse, on every entry of
 * every access-list and prefix-list below the tree of root (any node of
 * the data tree): the number of findings, each handed to report when it
 * is not NULL. Prefix-list duplicates are not findings.
 */
extern unsigned int filter_rules_check(const struct lyd_node *root, filter_rules_report_fn report,
				       void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_FILTER_RULES_H */
