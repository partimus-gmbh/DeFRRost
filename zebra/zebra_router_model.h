// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The router wide settings of zebra in the MD-CLI (frr-router): the module
 * as mgmtd loads it, and the readers of an l3vpn's router.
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
 * zebra: make every VRF zebra has hold what the l3vpns' routers of the
 * configuration tree want (zebra_router_nb.c). On a commit that changes an l3vpn's router or the
 * vrf of an l3vpn, with the new configuration. zebra_router_vrf_changed()
 * for a VRF zebra gains or loses: the same with the running configuration,
 * from the event loop.
 */
extern void zebra_router_vrf_reconcile(const struct lyd_node *tree);
extern void zebra_router_vrf_changed(void);
extern void zebra_router_vrf_terminate(void);

/*
 * zebra's settings of a VRF in a tree, appended to the darr *list, each
 * with the node that holds it and its value in the tree: those of the
 * node router of an l3vpn for the l3vpn's VRF vrf, and those of every
 * l3vpn's router of root.
 */
extern void zebra_router_l3vpn_settings(const struct lyd_node *router, const char *vrf,
					struct zvs_setting **list);
extern void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTER_MODEL_H_ */
