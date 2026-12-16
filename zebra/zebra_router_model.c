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
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/yang.h"

#include "zebra/zebra_router_model.h"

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

int zebra_router_validate_candidate(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len)
{
	return one_model_check(candidate->dnode, errmsg, errmsg_len);
}

/* frr-zebra's nodes: a change of them alone runs the rule of one model at a time */
const char *const zebra_router_validate_on[] = {
	ROUTER_MODEL_ZEBRA,
	"/frr-vrf:lib/vrf/frr-zebra:zebra/table-range",
	NULL,
};

static const char *const router_model_features[] = {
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
