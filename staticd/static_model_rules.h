// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Static routes in the MD-CLI (frr-static): the module as mgmtd loads it,
 * and its rules that read the configuration alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_MODEL_RULES_H_
#define _STATIC_MODEL_RULES_H_

#ifdef __cplusplus
extern "C" {
#endif

/* the static routes of an l3vpn */
#define STATIC_MODEL_L3VPN  "/frr-services:services/l3vpn"
#define STATIC_MODEL_ROUTES STATIC_MODEL_L3VPN "/frr-static:static-routes"

#include "staticd/static_model_plan.h"

struct lyd_node;
struct nb_config;
struct nb_config_cbs;

/* frr-static in mgmtd: the module without callbacks, with the rules below. */
extern const struct frr_yang_module_info frr_static_cli_info;

/* The container static-routes of the l3vpn entry l3vpn, NULL if it has none. */
extern const struct lyd_node *static_model_routes(const struct lyd_node *l3vpn);

/*
 * The route entries of routes (a container static-routes) in the order of
 * the tree, the routes of its kernel tables included: the first after
 * prev, the first of all where prev is NULL. NULL after the last.
 */
extern const struct lyd_node *static_model_route_next(const struct lyd_node *routes,
						      const struct lyd_node *prev);

/* The number of next hops of route, a route entry. */
extern size_t static_model_nh_count(const struct lyd_node *route);

/*
 * The next hops of route, a route entry, as staticd plans them, into nhs,
 * which holds static_model_nh_count() entries: their count. A next hop's
 * VRF is the route's l3vpn's (vrf_of_l3vpn()), or that of the l3vpn it leaks
 * into.
 */
extern size_t static_model_read(const struct lyd_node *route, struct static_plan_nh *nhs);

/*
 * The rules of frr-static that read the configuration alone
 * (static_model_rules.c) on the tree root: NB_OK, or NB_ERR_VALIDATION
 * with the text in errmsg.
 */
extern int static_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len);
extern int static_model_validate_candidate(const struct nb_config *candidate,
					   const struct nb_config_cbs *changes, char *errmsg,
					   size_t errmsg_len);
/* the nodes of other modules whose change runs the rules */
extern const char *const static_model_validate_on[];

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_MODEL_RULES_H_ */
