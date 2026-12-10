// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The values of the unset profile leaves where defaults are shown: in a
 * copy of configuration data made for display, as default nodes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_DEFAULTS_SHOW_H
#define _FRR_DEFAULTS_SHOW_H

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/*
 * The profile a configuration holds: the name of the identity in its leaf
 * /frr-defaults:defaults/profile, traditional when the leaf is not there.
 * The tree may be any node of the configuration. The name lives as long as
 * the tree.
 */
extern const char *frr_profile_of_config(const struct lyd_node *config);

/*
 * Add to a copy of configuration data the unset leaves with profile blocks
 * as default nodes (LYD_DEFAULT), with their value in profile: where
 * libyang would add a YANG default. That is under the nodes of the copy
 * (containers, list entries), below non-presence containers it adds as
 * needed, in the case of a choice that has data (else the default case),
 * not below a presence container that is not there, and not where a `when`
 * of the leaf, of its choice or case, or of an added container is false.
 * A leaf that is there, set to any value, does not change.
 *
 * The copy is the caller's, made for printing: the added nodes print where
 * a printer shows defaults (LYD_PRINT_WD_ALL, LYD_PRINT_WD_IMPL_TAG, the
 * detail of the MD-CLI) and nowhere else. Never a datastore's tree, which
 * must hold only what is configured. The walk starts at the top of the
 * copy's tree (*copy may be any of its nodes), at the top containers of
 * every implemented module. When *copy is at the top, it is set to the
 * first node at the top afterwards.
 */
extern void frr_profile_defaults_add(struct lyd_node **copy, const char *profile);

/*
 * A copy of the tree (with all of its siblings) for printing, with
 * frr_profile_defaults_add() applied. The tree does not change. NULL for a
 * tree NULL that gets no node. Free it with lyd_free_all().
 */
extern struct lyd_node *frr_profile_defaults_dup(const struct lyd_node *tree, const char *profile);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_DEFAULTS_SHOW_H */
