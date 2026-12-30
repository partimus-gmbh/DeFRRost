// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The router wide settings of zebra in the MD-CLI (frr-router): the module
 * as mgmtd loads it, and the readers of a vrf entry's router.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_ROUTER_MODEL_H_
#define _ZEBRA_ROUTER_MODEL_H_

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTER_MODEL_TOP "/frr-router:router"

struct lyd_node;
struct zvs_setting;

/* frr-router in mgmtd: the module without callbacks */
extern const struct frr_yang_module_info frr_router_cli_info;
/* frr-router in zebra, which applies it (zebra_router_nb.c) */
extern const struct frr_yang_module_info frr_router_info;
/* the features of frr-router this build has */
extern const char *const router_model_features[];

/*
 * zebra: every VRF zebra has holds what the routers of the vrf entries want
 * (zebra_router_nb.c). zebra_router_vrf_entry_changed() for a finish of a
 * commit that changes an entry's router or its Linux VRF: the look at all of
 * them follows once, behind the last finish of the commit, with its
 * configuration. zebra_router_vrf_changed() for a VRF zebra gains or loses:
 * the same with the running configuration, from the event loop.
 */
extern void zebra_router_vrf_init(void);
extern void zebra_router_vrf_entry_changed(void);
extern void zebra_router_vrf_changed(void);
extern void zebra_router_vrf_terminate(void);

/*
 * zebra's settings of the VRFs in the tree root, appended to the darr *list:
 * those of the router of every vrf entry, each on the entry's Linux VRF and
 * with its value in the tree.
 */
extern void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list);

/*
 * The same for a tree whose filters name policies. All of a leaf-list are one
 * setting, whose value is the text of a binding (zebra_policy_bind.h). It is in
 * the darr *texts, so zebra_router_policies_free() ends the two together.
 */
extern void zebra_router_policies_wanted(const struct lyd_node *root, struct zvs_setting **list,
					 char ***texts);
extern void zebra_router_policies_free(struct zvs_setting **list, char ***texts);
/*
 * The policies in the leaf-list name of parent as the text of a binding: a darr
 * for the caller to free, NULL for none.
 */
extern char *zebra_router_policies(const struct lyd_node *parent, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTER_MODEL_H_ */
