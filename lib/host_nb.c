// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * June 12 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */
#include <zebra.h>
#include "northbound.h"
#include "command.h"
#include "host_nb.h"

/*
 * XPath: /frr-host:host/allow-reserved-ranges
 */
static int host_allow_reserved_ranges_modify(struct nb_cb_modify_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	host.allow_reserved_ranges = yang_dnode_get_bool(args->dnode, NULL);

	return NB_OK;
}

/*
 * XPath: /frr-host:host/hostname
 */
static int host_hostname_modify(struct nb_cb_modify_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	cmd_hostname_set(yang_dnode_get_string(args->dnode, NULL));

	return NB_OK;
}

static int host_hostname_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	cmd_hostname_reset();

	return NB_OK;
}

/*
 * XPath: /frr-host:host/domainname
 */
static int host_domainname_modify(struct nb_cb_modify_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	cmd_domainname_set(yang_dnode_get_string(args->dnode, NULL));

	return NB_OK;
}

static int host_domainname_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	cmd_domainname_reset();

	return NB_OK;
}

/*
 * The host's leaves apply before the objects of the same commit, which
 * may copy them (a BGP instance its hostname).
 */
/* clang-format off */
struct frr_yang_module_info frr_host_nb_info = {
	.name = "frr-host",
	.nodes = {
		{ .xpath = "/frr-host:host/allow-reserved-ranges",
		  .cbs.modify = host_allow_reserved_ranges_modify,
		  .priority = NB_DFLT_PRIORITY - 3,
		},
		{ .xpath = "/frr-host:host/hostname",
		  .cbs.modify = host_hostname_modify,
		  .cbs.destroy = host_hostname_destroy,
		  .priority = NB_DFLT_PRIORITY - 3,
		},
		{ .xpath = "/frr-host:host/domainname",
		  .cbs.modify = host_domainname_modify,
		  .cbs.destroy = host_domainname_destroy,
		  .priority = NB_DFLT_PRIORITY - 3,
		},
		{ .xpath = NULL },
	}
};
/* clang-format on */
