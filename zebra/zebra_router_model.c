// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-router that read the configuration alone. mgmtd runs
 * them on every commit that changes frr-router or frr-zebra's router wide
 * settings, before any backend sees it, and so does zebra on what it is
 * sent.
 *
 * One model at a time: zebra's router wide settings are frr-router's or
 * the classic ones of frr-zebra, never both. A tree where both hold a
 * setting is refused. Of frr-zebra, what counts is every node below its
 * container zebra but debugs (the 43 configuration nodes of the classic
 * commands, and frr-zebra-fpm's fpm below it), and the table range of a
 * VRF, which frr-router holds as the router's. The settings of a VRF and
 * of an interface that frr-zebra augments stay classic and do not count.
 * A node holds something when it is set: a leaf at its implicit default
 * holds nothing, one set to its default does.
 *
 * Per VRF and per setting: a setting of a VRF that an l3vpn's router holds
 * (the l3vpn's vrf, else its name) and frr-zebra's settings of the same
 * VRF hold too is refused. Each setting is one of zebra: a router ID or
 * the resolution over the default route of a family, the route-map of a
 * protocol (or of all protocols) for tracked nexthops or for the routes
 * zebra installs, the recursive resolution of labeled routes. The other
 * settings of the VRF and those of other VRFs may be in either model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "zebra/zebra_router_model.h"
#include "zebra/zebra_vrf_settings.h"

/*
 * Whether node is set: not an implicit default, and a node that holds a
 * value by itself (a leaf, a list entry, a presence container). A
 * container without presence holds only what is below it.
 */
static bool node_is_set(const struct lyd_node *node)
{
	if (node->flags & LYD_DEFAULT)
		return false;
	if (node->schema->nodetype == LYS_CONTAINER)
		return !lysc_is_np_cont(node->schema);
	return true;
}

/* The first node at or below top that is set, NULL if none is. */
static const struct lyd_node *first_set(const struct lyd_node *top)
{
	const struct lyd_node *node;

	LYD_TREE_DFS_BEGIN (top, node) {
		if (node_is_set(node))
			return node;
		LYD_TREE_DFS_END(top, node);
	}
	return NULL;
}

/* The first node of frr-zebra's router wide settings in root that is set. */
static const struct lyd_node *zebra_first_set(const struct lyd_node *root)
{
	const struct lyd_node *zebra = yang_dnode_get(root, ROUTER_MODEL_ZEBRA);
	const struct lyd_node *lib = yang_dnode_get(root, "/frr-vrf:lib");
	const struct lyd_node *child, *set;

	if (zebra) {
		LY_LIST_FOR (lyd_child(zebra), child) {
			if (!strcmp(child->schema->name, "debugs"))
				continue;
			set = first_set(child);
			if (set)
				return set;
		}
	}
	LY_LIST_FOR (lib ? lyd_child(lib) : NULL, child) {
		set = yang_dnode_get(child, "frr-zebra:zebra/table-range");
		if (set)
			return set;
	}
	return NULL;
}

/* A tree where frr-router and frr-zebra both hold a setting is refused. */
static int one_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *router = yang_dnode_get(root, ROUTER_MODEL_TOP);
	const struct lyd_node *of_router, *of_zebra;
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN];

	of_router = router ? first_set(router) : NULL;
	if (!of_router)
		return NB_OK;
	of_zebra = zebra_first_set(root);
	if (!of_zebra)
		return NB_OK;
	yang_dnode_get_path(of_router, one, sizeof(one));
	yang_dnode_get_path(of_zebra, two, sizeof(two));
	snprintfrr(errmsg, errmsg_len,
		   "frr-router and frr-zebra both hold router wide settings of zebra (%s and %s): configure them in one model",
		   one, two);
	return NB_ERR_VALIDATION;
}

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

/* The route-maps of frr-zebra's list filter of a VRF (filter-protocol, filter-nht). */
static void classic_filter(struct zvs_setting **list, const char *vrf, enum zvs_kind kind,
			   const struct lyd_node *entry)
{
	const char *afi_safi = yang_dnode_get_string(entry, "afi-safi");
	bool ipv6;

	/* the l3vpn's router has unicast filters only */
	if (strstr(afi_safi, "ipv4-unicast"))
		ipv6 = false;
	else if (strstr(afi_safi, "ipv6-unicast"))
		ipv6 = true;
	else
		return;
	setting_add(list, vrf, kind, ipv6, yang_dnode_get_string(entry, "protocol"), entry,
		    yang_dnode_get_string(entry, "route-map"));
}

void zebra_router_classic(const struct lyd_node *root, struct zvs_setting **list)
{
	const struct lyd_node *lib = yang_dnode_get(root, "/frr-vrf:lib");
	const struct lyd_node *vrf, *zebra, *child;
	const char *name;

	LY_LIST_FOR (lib ? lyd_child(lib) : NULL, vrf) {
		zebra = yang_dnode_get(vrf, "frr-zebra:zebra");
		if (!zebra)
			continue;
		name = yang_dnode_get_string(vrf, "name");
		setting_leaf(list, name, ZVS_ROUTER_ID, false, zebra, "router-id");
		setting_leaf(list, name, ZVS_ROUTER_ID, true, zebra, "ipv6-router-id");
		setting_leaf(list, name, ZVS_RESOLVE_VIA_DEFAULT, false, zebra,
			     "resolve-via-default");
		setting_leaf(list, name, ZVS_RESOLVE_VIA_DEFAULT, true, zebra,
			     "ipv6-resolve-via-default");
		LY_LIST_FOR (lyd_child(zebra), child) {
			if (!strcmp(child->schema->name, "filter-nht"))
				classic_filter(list, name, ZVS_NHT_FILTER, child);
			else if (!strcmp(child->schema->name, "filter-protocol"))
				classic_filter(list, name, ZVS_INSTALL_FILTER, child);
		}
		setting_leaf(list, name, ZVS_FEC_NEXTHOP_RESOLUTION, false, zebra,
			     "mpls/fec-nexthop-resolution");
	}
}

/*
 * A tree where an l3vpn's router and frr-zebra's settings of the same VRF
 * hold the same setting is refused.
 */
static int vrf_one_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	struct zvs_setting *wanted = NULL, *classic = NULL;
	const struct zvs_setting *of_l3vpn, *of_zebra;
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN];
	int ret = NB_OK;

	zebra_router_wanted(root, &wanted);
	if (wanted)
		zebra_router_classic(root, &classic);
	of_l3vpn = zvs_first_shared(wanted, classic, &of_zebra);
	if (of_l3vpn) {
		yang_dnode_get_path(of_l3vpn->holder, one, sizeof(one));
		yang_dnode_get_path(of_zebra->holder, two, sizeof(two));
		snprintfrr(errmsg, errmsg_len,
			   "an l3vpn's router and frr-zebra both hold a setting of VRF %s (%s and %s): configure it in one model",
			   of_l3vpn->vrf, one, two);
		ret = NB_ERR_VALIDATION;
	}
	darr_free(wanted);
	darr_free(classic);
	return ret;
}

int zebra_router_validate_candidate(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len)
{
	int ret = one_model_check(candidate->dnode, errmsg, errmsg_len);

	if (ret == NB_OK)
		ret = vrf_one_model_check(candidate->dnode, errmsg, errmsg_len);
	return ret;
}

/*
 * The nodes of other modules whose change alone runs the rules: frr-zebra's
 * router wide settings, its settings of a VRF (the table range among them),
 * and the vrf of an l3vpn, which names the VRF its router's settings are of.
 */
const char *const zebra_router_validate_on[] = {
	ROUTER_MODEL_ZEBRA,
	"/frr-vrf:lib/vrf/frr-zebra:zebra",
	"/frr-services:services/l3vpn/vrf",
	NULL,
};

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
	.validate_candidate = zebra_router_validate_candidate,
	.validate_on = zebra_router_validate_on,
	.nodes = { { .xpath = NULL } },
};
