// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-router as mgmtd loads it, and the readers of an l3vpn's router: the
 * settings of the l3vpn's VRF it holds, which zebra applies
 * (zebra_router_nb.c). Each setting is one of zebra: a router ID or the
 * resolution over the default route of a family, the route-map of a
 * protocol (or of all protocols) for tracked nexthops or for the routes
 * zebra installs, the recursive resolution of labeled routes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/northbound.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "zebra/zebra_router_model.h"
#include "zebra/zebra_vrf_settings.h"

/* A setting of vrf of kind, family and protocol that holder holds, value. */
static void setting_add(struct zvs_setting **list, const char *vrf, enum zvs_kind kind, bool ipv6,
			const char *protocol, const struct lyd_node *holder, const char *value)
{
	struct zvs_setting *s = darr_append(*list);

	memset(s, 0, sizeof(*s));
	strlcpy(s->vrf, vrf, sizeof(s->vrf));
	s->kind = kind;
	s->ipv6 = ipv6;
	strlcpy(s->protocol, protocol ?: "", sizeof(s->protocol));
	s->value = value;
	s->holder = holder;
}

/* The leaf at path below parent as a setting, if it is set. */
static void setting_leaf(struct zvs_setting **list, const char *vrf, enum zvs_kind kind, bool ipv6,
			 const struct lyd_node *parent, const char *path)
{
	const struct lyd_node *leaf = yang_dnode_get(parent, path);

	if (leaf)
		setting_add(list, vrf, kind, ipv6, NULL, leaf, yang_dnode_get_string(leaf, NULL));
}

/* The route-maps of a filter of the l3vpn's router (its container filter). */
static void l3vpn_filter(struct zvs_setting **list, const char *vrf, enum zvs_kind kind, bool ipv6,
			 const struct lyd_node *filter)
{
	const struct lyd_node *child;

	LY_LIST_FOR (filter ? lyd_child(filter) : NULL, child) {
		if (!strcmp(child->schema->name, "all-protocols"))
			setting_add(list, vrf, kind, ipv6, ZVS_ALL_PROTOCOLS, child,
				    yang_dnode_get_string(child, NULL));
		else if (!strcmp(child->schema->name, "protocol"))
			setting_add(list, vrf, kind, ipv6, yang_dnode_get_string(child, "name"),
				    child, yang_dnode_get_string(child, "route-map"));
	}
}

void zebra_router_l3vpn_settings(const struct lyd_node *router, const char *vrf,
				 struct zvs_setting **list)
{
	const struct lyd_node *nht = yang_dnode_get(router, "next-hop-tracking");
	const struct lyd_node *install = yang_dnode_get(router, "install-filter");

	setting_leaf(list, vrf, ZVS_ROUTER_ID, false, router, "router-id");
	setting_leaf(list, vrf, ZVS_ROUTER_ID, true, router, "ipv6-router-id");
	if (nht) {
		setting_leaf(list, vrf, ZVS_RESOLVE_VIA_DEFAULT, false, nht,
			     "ipv4-resolve-via-default");
		setting_leaf(list, vrf, ZVS_RESOLVE_VIA_DEFAULT, true, nht,
			     "ipv6-resolve-via-default");
		l3vpn_filter(list, vrf, ZVS_NHT_FILTER, false, yang_dnode_get(nht, "ipv4-filter"));
		l3vpn_filter(list, vrf, ZVS_NHT_FILTER, true, yang_dnode_get(nht, "ipv6-filter"));
	}
	if (install) {
		l3vpn_filter(list, vrf, ZVS_INSTALL_FILTER, false, yang_dnode_get(install, "ipv4"));
		l3vpn_filter(list, vrf, ZVS_INSTALL_FILTER, true, yang_dnode_get(install, "ipv6"));
	}
	setting_leaf(list, vrf, ZVS_FEC_NEXTHOP_RESOLUTION, false, router,
		     "mpls-fec-nexthop-resolution");
}

void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list)
{
	const struct lyd_node *services = yang_dnode_get(root, "/frr-services:services");
	const struct lyd_node *l3vpn, *router;

	LY_LIST_FOR (services ? lyd_child(services) : NULL, l3vpn) {
		if (strcmp(l3vpn->schema->name, "l3vpn"))
			continue;
		router = yang_dnode_get(l3vpn, "frr-router:router");
		if (router)
			zebra_router_l3vpn_settings(router, vrf_of_l3vpn(l3vpn, NULL), list);
	}
}

const char *const router_model_features[] = {
#ifdef HAVE_SCRIPTING
	"scripting",
#endif
	NULL,
};

const struct frr_yang_module_info frr_router_cli_info = {
	.name = "frr-router",
	.ignore_cfg_cbs = true,
	.features = (const char **)router_model_features,
	.nodes = { { .xpath = NULL } },
};
