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

/* The child of parent named name, NULL if there is none or no parent */
static const struct lyd_node *child_named(const struct lyd_node *parent, const char *name)
{
	return parent ? yang_dnode_get(parent, name) : NULL;
}

/* A setting of kind, family and protocol, value (NULL: none). Its VRF is the caller's to name. */
static void value_add(struct zvs_setting **list, enum zvs_kind kind, bool ipv6,
		      const char *protocol, const char *value)
{
	struct zvs_setting *s;

	if (!value)
		return;
	s = darr_append(*list);
	memset(s, 0, sizeof(*s));
	s->kind = kind;
	s->ipv6 = ipv6;
	strlcpy(s->protocol, protocol ?: "", sizeof(s->protocol));
	s->value = value;
}

static void setting_add(struct zvs_setting **list, enum zvs_kind kind, bool ipv6,
			const char *protocol, const struct lyd_node *value)
{
	value_add(list, kind, ipv6, protocol, value ? lyd_get_value(value) : NULL);
}

/* The route-maps of a filter of a vrf entry's router (its container filter). */
static void vrf_entry_filter(struct zvs_setting **list, enum zvs_kind kind, bool ipv6,
			     const struct lyd_node *filter)
{
	const struct lyd_node *child;

	LY_LIST_FOR (filter ? lyd_child(filter) : NULL, child) {
		if (child->schema->module != filter->schema->module)
			continue;
		if (!strcmp(child->schema->name, "all-protocols"))
			setting_add(list, kind, ipv6, ZVS_ALL_PROTOCOLS, child);
		else if (!strcmp(child->schema->name, "protocol"))
			setting_add(list, kind, ipv6, lyd_get_value(child_named(child, "name")),
				    child_named(child, "route-map"));
	}
}

char *zebra_router_policies(const struct lyd_node *parent, const char *name)
{
	const struct lyd_node *child;
	char *text = NULL;

	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, child) {
		if (child->schema->module != parent->schema->module ||
		    strcmp(child->schema->name, name))
			continue;
		if (text)
			darr_in_strcat(text, " ");
		darr_in_strcat(text, lyd_get_value(child));
	}
	return text;
}

/* The policies in the leaf-list name of parent, whose text goes into texts. */
static void policies_add(struct zvs_setting **list, char ***texts, enum zvs_kind kind, bool ipv6,
			 const char *protocol, const struct lyd_node *parent, const char *name)
{
	char *text = zebra_router_policies(parent, name);

	if (!text)
		return;
	*darr_append(*texts) = text;
	value_add(list, kind, ipv6, protocol, text);
}

/* The policies of a filter of a vrf entry's router, all those of a leaf-list are one setting. */
static void vrf_entry_policies(struct zvs_setting **list, char ***texts, enum zvs_kind kind,
			       bool ipv6, const struct lyd_node *filter)
{
	const struct lyd_node *child;

	policies_add(list, texts, kind, ipv6, ZVS_ALL_PROTOCOLS, filter, "all-protocols");
	LY_LIST_FOR (filter ? lyd_child(filter) : NULL, child)
		if (child->schema->module == filter->schema->module &&
		    !strcmp(child->schema->name, "protocol"))
			policies_add(list, texts, kind, ipv6,
				     lyd_get_value(child_named(child, "name")), child, "policy");
}

/*
 * The settings of the node router of a vrf entry. With texts it is one whose
 * filters name policies, else they name route-maps.
 */
static void vrf_entry_settings(struct zvs_setting **list, char ***texts,
			       const struct lyd_node *router)
{
	const struct lyd_node *nht = child_named(router, "next-hop-tracking");
	const struct lyd_node *install = child_named(router, "install-filter");

	setting_add(list, ZVS_ROUTER_ID, false, NULL, child_named(router, "router-id"));
	setting_add(list, ZVS_ROUTER_ID, true, NULL, child_named(router, "ipv6-router-id"));
	setting_add(list, ZVS_RESOLVE_VIA_DEFAULT, false, NULL,
		    child_named(nht, "ipv4-resolve-via-default"));
	setting_add(list, ZVS_RESOLVE_VIA_DEFAULT, true, NULL,
		    child_named(nht, "ipv6-resolve-via-default"));
	if (texts) {
		vrf_entry_policies(list, texts, ZVS_NHT_FILTER, false,
				   child_named(nht, "ipv4-filter"));
		vrf_entry_policies(list, texts, ZVS_NHT_FILTER, true,
				   child_named(nht, "ipv6-filter"));
		vrf_entry_policies(list, texts, ZVS_INSTALL_FILTER, false,
				   child_named(install, "ipv4"));
		vrf_entry_policies(list, texts, ZVS_INSTALL_FILTER, true,
				   child_named(install, "ipv6"));
	} else {
		vrf_entry_filter(list, ZVS_NHT_FILTER, false, child_named(nht, "ipv4-filter"));
		vrf_entry_filter(list, ZVS_NHT_FILTER, true, child_named(nht, "ipv6-filter"));
		vrf_entry_filter(list, ZVS_INSTALL_FILTER, false, child_named(install, "ipv4"));
		vrf_entry_filter(list, ZVS_INSTALL_FILTER, true, child_named(install, "ipv6"));
	}
	setting_add(list, ZVS_FEC_NEXTHOP_RESOLUTION, false, NULL,
		    child_named(router, "mpls-fec-nexthop-resolution"));
}

static void entries_wanted(const struct lyd_node *root, struct zvs_setting **list, char ***texts)
{
	const struct lyd_node *top;

	for (top = root ? lyd_first_sibling(root) : NULL; top; top = top->next) {
		unsigned int first = darr_len(*list);

		if (strcmp(top->schema->name, "vrf") ||
		    strcmp(top->schema->module->name, "frr-vrf") ||
		    top->schema->nodetype != LYS_LIST)
			continue;
		vrf_entry_settings(list, texts, child_named(top, "frr-router:router"));
		/* the entry's Linux VRF is read only for an entry with settings */
		if (darr_len(*list) == first)
			continue;
		strlcpy((*list)[first].vrf, vrf_model_linux_vrf(top, NULL),
			sizeof((*list)[first].vrf));
		for (unsigned int i = first + 1; i < darr_len(*list); i++)
			strlcpy((*list)[i].vrf, (*list)[first].vrf, sizeof((*list)[i].vrf));
	}
}

void zebra_router_wanted(const struct lyd_node *root, struct zvs_setting **list)
{
	entries_wanted(root, list, NULL);
}

void zebra_router_policies_wanted(const struct lyd_node *root, struct zvs_setting **list,
				  char ***texts)
{
	entries_wanted(root, list, texts);
}

void zebra_router_policies_free(struct zvs_setting **list, char ***texts)
{
	char **text;

	darr_foreach_p (*texts, text)
		darr_free(*text);
	darr_free(*texts);
	darr_free(*list);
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
