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
 * zebra's settings of a VRF in a tree, appended to the darr *list, each
 * with its value in the tree: those of the
 * node router of a vrf entry for the entry's Linux VRF vrf, and those of
 * the router of every vrf entry of root.
 */
extern void zebra_router_vrf_settings(const struct lyd_node *router, const char *vrf,
				      struct zvs_setting **list);
extern void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTER_MODEL_H_ */
