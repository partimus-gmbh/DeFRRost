// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BMP model (frr-bgp-bmp) that read nothing but the
 * candidate tree. mgmtd and bgpd compile this file: mgmtd refuses at the
 * commit what bgpd would refuse, also while bgpd is away.
 *
 * The schema says the rest: monitor-instance names an l3vpn, never the one
 * that holds the station-group (a must of the l3vpn's augment), and a view
 * has BMP of its own.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_bmp.h"

#define BMP_MODULE "frr-bgp-bmp"

/*
 * Every row is applied by bgpd/bgp_bmp_model.c, through the setter of the
 * classic command named beside it (bgpd/bgp_bmp.c).
 */
const char *const bgp_model_bmp_leaves[] = {
	/* bmp mirror buffer-limit */
	"mirror-buffer-limit",
	/* bmp targets NAME */
	"station-group",
	/* ip access-list, ipv6 access-list */
	"station-group/ipv4-access-list",
	"station-group/ipv6-access-list",
	/* bmp initiation sysDescr|sysName */
	"station-group/initiation/system-description",
	"station-group/initiation/system-name",
	/* bmp stats interval, bmp stats send-experimental */
	"station-group/statistics/interval",
	"station-group/statistics/send-experimental",
	/* bmp mirror */
	"station-group/route-mirroring",
	/* bmp monitor AFI SAFI pre-policy|post-policy|loc-rib */
	"station-group/monitor",
	"station-group/monitor/adj-rib-in-pre-policy",
	"station-group/monitor/adj-rib-in-post-policy",
	"station-group/monitor/loc-rib",
	/* bmp import-vrf-view */
	"station-group/monitor-instance",
	/* bmp listener */
	"station-group/listener",
	/* bmp connect */
	"station-group/connect",
	"station-group/connect/min-retry",
	"station-group/connect/max-retry",
	"station-group/connect/source-interface",
};

const size_t bgp_model_bmp_leaves_count = array_size(bgp_model_bmp_leaves);

static bool is_bmp(const struct lysc_node *snode)
{
	return snode && !strcmp(snode->name, "bmp") && !strcmp(snode->module->name, BMP_MODULE);
}

void bgp_model_bmp_leaf_path(const struct lyd_node *node, char *path, size_t size)
{
	const struct lysc_node *snode;
	char below[XPATH_MAXLEN];

	path[0] = '\0';
	for (snode = node->schema; snode && !is_bmp(snode); snode = snode->parent) {
		if (CHECK_FLAG(snode->nodetype, LYS_CHOICE | LYS_CASE))
			continue;
		strlcpy(below, path, sizeof(below));
		snprintfrr(path, size, "%s%s%s", snode->name, below[0] ? "/" : "", below);
	}
}

static bool is_row(const char *path, const char *const *rows, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (!strcmp(rows[i], path))
			return true;
	return false;
}

/* A node the tree writes itself: a list entry, or a leaf that is no key and no default. */
static bool written_node(const struct lyd_node *node)
{
	if (node->schema->nodetype == LYS_LIST)
		return true;
	return CHECK_FLAG(node->schema->nodetype, LYS_LEAF | LYS_LEAFLIST) &&
	       !CHECK_FLAG(node->flags, LYD_DEFAULT) && !lysc_is_key(node->schema);
}

const struct lyd_node *bgp_model_bmp_unbuilt(const struct lyd_node *bmp, const char *const *rows,
					     size_t count)
{
	char path[XPATH_MAXLEN];
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (bmp, at) {
		if (at != bmp && written_node(at)) {
			bgp_model_bmp_leaf_path(at, path, sizeof(path));
			if (!is_row(path, rows, count))
				return at;
		}
		LYD_TREE_DFS_END(bmp, at);
	}
	return NULL;
}

const struct lyd_node *bgp_model_bmp_of(const struct lyd_node *inst)
{
	const struct lyd_node *child;

	if (!inst)
		return NULL;
	LY_LIST_FOR (lyd_child(inst), child)
		if (is_bmp(child->schema))
			return child;
	return NULL;
}

/* The first node below bmp that the tree writes itself, NULL where none. */
static const struct lyd_node *first_written(const struct lyd_node *bmp)
{
	struct lyd_node *at;

	LYD_TREE_DFS_BEGIN (bmp, at) {
		if (at != bmp && written_node(at))
			return at;
		LYD_TREE_DFS_END(bmp, at);
	}
	return NULL;
}

/* A walk over the bmp containers of a tree: of the BGP of each l3vpn, then of each view. */
struct bmp_walk {
	const struct lyd_node *root;
	const struct lyd_node *l3vpn;
	const struct lyd_node *view;
	bool views;
};

static const struct lyd_node *next_bmp(struct bmp_walk *walk)
{
	const struct lyd_node *top = bgp_model_top(walk->root);
	const struct lyd_node *bmp;

	while (!walk->views) {
		walk->l3vpn = bgp_model_tenant_next(walk->root, walk->l3vpn);
		if (!walk->l3vpn) {
			walk->views = true;
			break;
		}
		bmp = bgp_model_bmp_of(yang_dnode_get(walk->l3vpn, "frr-bgp:bgp"));
		if (bmp)
			return bmp;
	}
	for (walk->view = bgp_model_next_view(top, walk->view); walk->view;
	     walk->view = bgp_model_next_view(top, walk->view)) {
		bmp = bgp_model_bmp_of(walk->view);
		if (bmp)
			return bmp;
	}
	return NULL;
}

const struct lyd_node *bgp_model_bmp_first(const struct lyd_node *root)
{
	struct bmp_walk walk = { .root = root };
	const struct lyd_node *bmp, *node;

	while ((bmp = next_bmp(&walk))) {
		node = first_written(bmp);
		if (node)
			return node;
	}
	return NULL;
}

const char *bgp_model_bmp_instance_name(const struct lyd_node *root, const char *name)
{
	const struct lyd_node *l3vpn;

	if (!strcmp(name, BGP_MODEL_L3VPN_DEFAULT))
		return NULL;
	for (l3vpn = bgp_model_tenant_next(root, NULL); l3vpn;
	     l3vpn = bgp_model_tenant_next(root, l3vpn))
		if (!strcmp(yang_dnode_get_string(l3vpn, "name"), name))
			return bgp_model_tenant_vrf(l3vpn);
	/* the leafref holds: a defect of the caller's tree */
	return name;
}

/*
 * A text of the Initiation message: the YANG counts characters, bgpd takes
 * at most BGP_MODEL_BMP_INITIATION_MAX bytes (bmp_targets_initiation_set()).
 */
static int initiation_validate(const struct lyd_node *bmp, char *errmsg, size_t errmsg_len)
{
	char path[XPATH_MAXLEN], xpath[XPATH_MAXLEN];
	struct lyd_node *at;
	size_t len;

	LYD_TREE_DFS_BEGIN (bmp, at) {
		if (at->schema->nodetype == LYS_LEAF) {
			bgp_model_bmp_leaf_path(at, path, sizeof(path));
			len = strlen(lyd_get_value(at));
			if (!strncmp(path, "station-group/initiation/", 25) &&
			    len > BGP_MODEL_BMP_INITIATION_MAX) {
				yang_dnode_get_path(at, xpath, sizeof(xpath));
				snprintfrr(errmsg, errmsg_len, "%s has %zu bytes: %s", xpath, len,
					   BGP_MODEL_BMP_INITIATION_TOO_LONG);
				return NB_ERR_VALIDATION;
			}
		}
		LYD_TREE_DFS_END(bmp, at);
	}
	return NB_OK;
}

/*
 * What is written below a bmp container and has no row is refused as not
 * built, then the texts of the Initiation message.
 */
int bgp_model_bmp_rules(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			char *errmsg, size_t errmsg_len)
{
	struct bmp_walk walk = { .root = candidate->dnode };
	const struct lyd_node *bmp, *node;
	char xpath[XPATH_MAXLEN];

	while ((bmp = next_bmp(&walk))) {
		node = bgp_model_bmp_unbuilt(bmp, bgp_model_bmp_leaves, bgp_model_bmp_leaves_count);
		if (!node) {
			if (initiation_validate(bmp, errmsg, errmsg_len) != NB_OK)
				return NB_ERR_VALIDATION;
			continue;
		}
		yang_dnode_get_path(node, xpath, sizeof(xpath));
		snprintfrr(errmsg, errmsg_len, "%s: %s", xpath, BGP_MODEL_NOT_BUILT);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

const struct frr_yang_module_info frr_bgp_bmp_cli_info = {
	.name = BMP_MODULE,
	.ignore_cfg_cbs = true,
	.validate_candidate = bgp_model_bmp_rules,
	.nodes = { { .xpath = NULL } },
};
