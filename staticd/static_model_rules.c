// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-static that read the configuration alone. mgmtd runs
 * them on every commit that changes frr-static, the VRF of an l3vpn or a
 * route of frr-staticd, before any backend sees it.
 *
 * - The outer source of SRv6 is a unicast address other than ::1.
 * - One model at a time: the static routes of a VRF are frr-static's or
 *   frr-staticd's, never both. Of frr-static, what counts is every route
 *   of an l3vpn (its routes, the routes of its kernel tables, its
 *   source-specific and multicast routes) in the l3vpn's VRF (vrf_of_l3vpn()).
 *   Of frr-staticd, what counts is every route-list entry of the
 *   control-plane-protocol of a VRF. The static SIDs of frr-staticd
 *   (segment-routing) do not count, and neither does an instance of
 *   frr-staticd without routes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/vrf.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/yang.h"

#include "staticd/static_model_rules.h"

/* the instances of frr-staticd, one per VRF (key type name vrf) */
#define STATICD_INSTANCES "/frr-routing:routing/control-plane-protocols"
#define STATICD_ROUTES	  STATICD_INSTANCES "/control-plane-protocol/frr-staticd:staticd/route-list"

static bool schema_is(const struct lyd_node *node, const char *name)
{
	return node->schema && !strcmp(node->schema->name, name);
}

static bool is_route(const struct lyd_node *node)
{
	return schema_is(node, "route") || schema_is(node, "source-specific-route") ||
	       schema_is(node, "multicast-route");
}

/* The first route entry at or after node among its siblings, the routes of tables included. */
static const struct lyd_node *route_from(const struct lyd_node *node)
{
	const struct lyd_node *route;

	for (; node; node = node->next) {
		if (is_route(node))
			return node;
		if (schema_is(node, "table")) {
			route = route_from(lyd_child(node));
			if (route)
				return route;
		}
	}
	return NULL;
}

const struct lyd_node *static_model_route_next(const struct lyd_node *routes,
					       const struct lyd_node *prev)
{
	const struct lyd_node *route, *parent;

	if (!routes)
		return NULL;
	if (!prev)
		return route_from(lyd_child(routes));
	route = route_from(prev->next);
	if (route)
		return route;
	parent = lyd_parent(prev);
	/* the last route of a table: the routes after the table */
	if (parent && parent != routes)
		return route_from(parent->next);
	return NULL;
}

const struct lyd_node *static_model_routes(const struct lyd_node *l3vpn)
{
	return yang_dnode_get(l3vpn, "frr-static:static-routes");
}

/* The outer source of SRv6 of a next hop of route. */
static int encap_source_check(const struct lyd_node *route, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *nh, *src;
	char path[XPATH_MAXLEN];
	struct in6_addr addr;

	LY_LIST_FOR (lyd_child(route), nh) {
		src = yang_dnode_get(nh, "srv6/encap-source");
		if (!src)
			continue;
		yang_dnode_get_ipv6(&addr, src, NULL);
		if (!IN6_IS_ADDR_UNSPECIFIED(&addr) && !IN6_IS_ADDR_LOOPBACK(&addr) &&
		    !IN6_IS_ADDR_MULTICAST(&addr))
			continue;
		yang_dnode_get_path(src, path, sizeof(path));
		snprintfrr(errmsg, errmsg_len,
			   "%s: the outer source of SRv6 is a unicast address other than ::1, not %s",
			   path, yang_dnode_get_string(src, NULL));
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/* The first route of frr-staticd in VRF vrf, NULL if it has none. */
static const struct lyd_node *staticd_first_route(const struct lyd_node *root, const char *vrf)
{
	const struct lyd_node *cpps = yang_dnode_get(root, STATICD_INSTANCES);
	const struct lyd_node *cpp, *staticd, *child;

	LY_LIST_FOR (cpps ? lyd_child(cpps) : NULL, cpp) {
		if (!schema_is(cpp, "control-plane-protocol") ||
		    strcmp(yang_dnode_get_string(cpp, "vrf"), vrf))
			continue;
		staticd = yang_dnode_get(cpp, "frr-staticd:staticd");
		LY_LIST_FOR (staticd ? lyd_child(staticd) : NULL, child)
			if (schema_is(child, "route-list"))
				return child;
	}
	return NULL;
}

/* A VRF whose routes come from both models is refused. */
static int one_model_check(const struct lyd_node *root, const struct lyd_node *l3vpn,
			   const struct lyd_node *first, char *errmsg, size_t errmsg_len)
{
	const char *vrf = vrf_of_l3vpn(l3vpn, NULL);
	const struct lyd_node *classic = staticd_first_route(root, vrf);
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN];

	if (!classic)
		return NB_OK;
	yang_dnode_get_path(first, one, sizeof(one));
	yang_dnode_get_path(classic, two, sizeof(two));
	snprintfrr(errmsg, errmsg_len,
		   "VRF %s has static routes in frr-static and in frr-staticd (%s and %s): configure them in one model",
		   vrf, one, two);
	return NB_ERR_VALIDATION;
}

int static_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *services = yang_dnode_get(root, "/frr-services:services");
	const struct lyd_node *l3vpn, *routes, *route, *first;

	LY_LIST_FOR (services ? lyd_child(services) : NULL, l3vpn) {
		if (!schema_is(l3vpn, "l3vpn"))
			continue;
		routes = static_model_routes(l3vpn);
		first = static_model_route_next(routes, NULL);
		for (route = first; route; route = static_model_route_next(routes, route))
			if (encap_source_check(route, errmsg, errmsg_len) != NB_OK)
				return NB_ERR_VALIDATION;
		if (first && one_model_check(root, l3vpn, first, errmsg, errmsg_len) != NB_OK)
			return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int static_model_validate_candidate(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len)
{
	return static_model_check(candidate->dnode, errmsg, errmsg_len);
}

/*
 * The nodes of other modules whose change runs the rules: a route of
 * frr-staticd, and the VRF of an l3vpn, which moves its routes into
 * another VRF.
 */
const char *const static_model_validate_on[] = {
	STATICD_ROUTES,
	STATIC_MODEL_L3VPN "/vrf",
	NULL,
};

const struct frr_yang_module_info frr_static_cli_info = {
	.name = "frr-static",
	.ignore_cfg_cbs = true,
	.validate_candidate = static_model_validate_candidate,
	.validate_on = static_model_validate_on,
	.nodes = { { .xpath = NULL } },
};
