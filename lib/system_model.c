// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system, see system_model.h.
 *
 * One model at a time for the host settings: they are frr-system's (its
 * leaves name, domain-name and allow-reserved-ranges) or frr-host's
 * (every node below /frr-host:host). A tree where both models hold
 * something of them is refused. A node holds something when it is set: a
 * leaf at its implicit default holds nothing, one set to its default
 * does. The rule runs for a change of frr-system and, through
 * validate_on, for a change of frr-host alone, so the side the commit
 * came from does not matter. mgmtd runs it before any daemon sees the change.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "host_nb.h"
#include "log_vty.h"
#include "northbound.h"
#include "system_model.h"
#include "yang.h"

/* The first of frr-system's host settings in root that is set. */
static const struct lyd_node *system_host_first_set(const struct lyd_node *root)
{
	const struct lyd_node *system = yang_dnode_get(root, SYSTEM_MODEL_TOP);
	const struct lyd_node *child, *set;

	LY_LIST_FOR (system ? lyd_child(system) : NULL, child) {
		if (!strcmp(child->schema->name, "logging"))
			continue;
		set = yang_dnode_first_set(child);
		if (set)
			return set;
	}
	return NULL;
}

bool system_model_holds_host(const struct lyd_node *root)
{
	return root && system_host_first_set(root);
}

bool system_allow_reserved_ranges(const struct lyd_node *dnode)
{
	const struct lyd_node *leaf;

	leaf = yang_dnode_get(dnode, SYSTEM_MODEL_TOP "/allow-reserved-ranges");
	if (leaf && !CHECK_FLAG(leaf->flags, LYD_DEFAULT))
		return yang_dnode_get_bool(leaf, NULL);
	/* frr-host's leaf, the older model's */
	leaf = yang_dnode_get(dnode, "/frr-host:host/allow-reserved-ranges");
	return leaf && yang_dnode_get_bool(leaf, NULL);
}

static int system_validate_candidate(const struct nb_config *candidate,
				     const struct nb_config_cbs *changes, char *errmsg,
				     size_t errmsg_len)
{
	const struct lyd_node *root = candidate->dnode;

	return nb_one_model_check(system_host_first_set(root), "frr-system",
				  yang_dnode_first_set(yang_dnode_get(root, "/frr-host:host")),
				  "frr-host", "the host settings", errmsg, errmsg_len);
}

/*
 * XPath: /frr-system:system/logging
 *
 * The logging is one object: the destinations are made from the whole
 * tree (log_settings_apply_tree()).
 */
static void system_logging_apply_finish(struct nb_cb_apply_finish_args *args)
{
	log_settings_apply_tree(args->tree, args->errmsg, args->errmsg_len);
}

/* frr-host's tree: a change of it alone runs the rule */
static const char *const system_validate_on[] = {
	"/frr-host:host",
	NULL,
};

/* End the log destinations of the start options, keep the configuration's. */
static int system_clear_cmdline_targets(struct nb_cb_rpc_args *args)
{
	clear_cmdline_targets();
	return NB_OK;
}

/*
 * The host settings take frr-host's callbacks and apply before the objects
 * of the same commit, which may copy them (a BGP instance its hostname).
 */
const struct frr_yang_module_info frr_system_nb_info = {
	.name = "frr-system",
	.validate_candidate = system_validate_candidate,
	.validate_on = system_validate_on,
	.nodes = {
		{
			.xpath = "/frr-system:system/name",
			.cbs = {
				.modify = host_hostname_modify,
				.destroy = host_hostname_destroy,
			},
			.priority = NB_DFLT_PRIORITY - 3,
		},
		{
			.xpath = "/frr-system:system/domain-name",
			.cbs = {
				.modify = host_domainname_modify,
				.destroy = host_domainname_destroy,
			},
			.priority = NB_DFLT_PRIORITY - 3,
		},
		{
			.xpath = "/frr-system:system/allow-reserved-ranges",
			.cbs.modify = host_allow_reserved_ranges_modify,
			.priority = NB_DFLT_PRIORITY - 3,
		},
		{
			.xpath = "/frr-system:system/logging",
			.cbs = {
				.flags = F_NB_CB_FINISH_OBJECT,
				.apply_finish = system_logging_apply_finish,
			},
		},
		{
			.xpath = "/frr-system:clear-cmdline-targets",
			.cbs.rpc = system_clear_cmdline_targets,
		},
		{
			.xpath = NULL,
		},
	},
};
