// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd as a backend of frr-services: the redundancy-mode vrrp sets.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "yang.h"

#include "vrrp_debug.h"
#include "vrrp_services.h"

#define L3VPN VRRP_SERVICES_L3VPN

static void vrrp_services_l3vpn_finish(struct nb_cb_apply_finish_args *args)
{
	DEBUGD(&vrrp_dbg_proto, "[services] l3vpn %s %s",
	       yang_dnode_get_string(args->dnode, "name"), args->deleted ? "deleted" : "applied");
}

/*
 * frr-services is zebra's module: vrrpd implements only the l3vpn
 * entries, as objects. A change below an entry, its bridge domains and
 * their IRBs included, is the entry's.
 */
const struct frr_yang_module_info frr_services_vrrpd_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = L3VPN,
			.cbs.apply_finish = vrrp_services_l3vpn_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	},
};
