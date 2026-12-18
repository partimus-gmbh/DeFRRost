// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-system, see system_model.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "host_nb.h"
#include "log_vty.h"
#include "northbound.h"
#include "system_model.h"
#include "yang.h"

bool system_allow_reserved_ranges(const struct lyd_node *dnode)
{
	const struct lyd_node *leaf;

	leaf = yang_dnode_get(dnode, SYSTEM_MODEL_TOP "/allow-reserved-ranges");
	return leaf && yang_dnode_get_bool(leaf, NULL);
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

/* End the log destinations of the start options, keep the configuration's. */
static int system_clear_cmdline_targets(struct nb_cb_rpc_args *args)
{
	clear_cmdline_targets();
	return NB_OK;
}

/*
 * The host settings apply before the objects of the same commit, which may
 * copy them (a BGP instance its hostname).
 */
const struct frr_yang_module_info frr_system_nb_info = {
	.name = "frr-system",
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
