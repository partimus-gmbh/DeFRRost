// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-router as mgmtd loads it, and the readers of a vrf entry's router: the
 * settings of the entry's VRF it holds, which zebra applies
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

/*
 * The child of parent named name, NULL if there is none. Not an XPath: on a
 * list entry at the top of the tree each XPath walks over all entries before
 * it, which makes one reading of all entries cost their square.
 */
static const struct lyd_node *child_named(const struct lyd_node *parent, const char *name)
{
	const struct lyd_node *child;

	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, child)
		if (!strcmp(child->schema->name, name))
			return child;
	return NULL;
}

/* A setting of kind, family and protocol, value. Its VRF is the caller's to name. */
static void setting_add(struct zvs_setting **list, enum zvs_kind kind, bool ipv6,
			const char *protocol, const struct lyd_node *value)
{
	struct zvs_setting *s;

	if (!value)
		return;
	s = darr_append(*list);
	memset(s, 0, sizeof(*s));
	s->kind = kind;
	s->ipv6 = ipv6;
	strlcpy(s->protocol, protocol ?: "", sizeof(s->protocol));
	s->value = lyd_get_value(value);
}

/* The route-maps of a filter of a vrf entry's router (its container filter). */
static void vrf_entry_filter(struct zvs_setting **list, enum zvs_kind kind, bool ipv6,
			     const struct lyd_node *filter)
{
	const struct lyd_node *child;

	LY_LIST_FOR (filter ? lyd_child(filter) : NULL, child) {
		if (!strcmp(child->schema->name, "all-protocols"))
			setting_add(list, kind, ipv6, ZVS_ALL_PROTOCOLS, child);
		else if (!strcmp(child->schema->name, "protocol"))
			setting_add(list, kind, ipv6, lyd_get_value(child_named(child, "name")),
				    child_named(child, "route-map"));
	}
}

/* The settings of the node router of a vrf entry. */
static void vrf_entry_settings(struct zvs_setting **list, const struct lyd_node *router)
{
	const struct lyd_node *nht = child_named(router, "next-hop-tracking");
	const struct lyd_node *install = child_named(router, "install-filter");

	setting_add(list, ZVS_ROUTER_ID, false, NULL, child_named(router, "router-id"));
	setting_add(list, ZVS_ROUTER_ID, true, NULL, child_named(router, "ipv6-router-id"));
	setting_add(list, ZVS_RESOLVE_VIA_DEFAULT, false, NULL,
		    child_named(nht, "ipv4-resolve-via-default"));
	setting_add(list, ZVS_RESOLVE_VIA_DEFAULT, true, NULL,
		    child_named(nht, "ipv6-resolve-via-default"));
	vrf_entry_filter(list, ZVS_NHT_FILTER, false, child_named(nht, "ipv4-filter"));
	vrf_entry_filter(list, ZVS_NHT_FILTER, true, child_named(nht, "ipv6-filter"));
	vrf_entry_filter(list, ZVS_INSTALL_FILTER, false, child_named(install, "ipv4"));
	vrf_entry_filter(list, ZVS_INSTALL_FILTER, true, child_named(install, "ipv6"));
	setting_add(list, ZVS_FEC_NEXTHOP_RESOLUTION, false, NULL,
		    child_named(router, "mpls-fec-nexthop-resolution"));
}

void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list)
{
	const struct lyd_node *top;

	for (top = root ? lyd_first_sibling(root) : NULL; top; top = top->next) {
		unsigned int first = darr_len(*list);

		if (strcmp(top->schema->name, "vrf") ||
		    strcmp(top->schema->module->name, "frr-vrf") ||
		    top->schema->nodetype != LYS_LIST)
			continue;
		vrf_entry_settings(list, child_named(top, "router"));
		/* the entry's Linux VRF is read only for an entry with settings */
		if (darr_len(*list) == first)
			continue;
		strlcpy((*list)[first].vrf, vrf_model_linux_vrf(top, NULL),
			sizeof((*list)[first].vrf));
		for (unsigned int i = first + 1; i < darr_len(*list); i++)
			strlcpy((*list)[i].vrf, (*list)[first].vrf, sizeof((*list)[i].vrf));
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
