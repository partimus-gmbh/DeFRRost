// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra as a process of the northbound and a backend of mgmtd: the YANG
 * modules with the callback tables it loads, and the paths it takes from
 * mgmtd besides the policy roots (lib/mgmt_be_daemon.h). Initializers, for
 * zebra's main() and the unit programs that check them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_BACKEND_H
#define _ZEBRA_BACKEND_H

#include "affinitymap.h"
#include "filter.h"
#include "if.h"
#include "mgmt_be_client.h"
#include "policy_module.h"
#include "routing_nb.h"
#include "vrf.h"

#include "zebra/rib.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_nb.h"
#include "zebra/zebra_router_model.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrrp_serve.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_YANG_MODULES                                                                        \
	&frr_backend_info, &frr_filter_info, &frr_interface_info, &frr_policy_info,               \
		&frr_zebra_info, &frr_router_info, &frr_vrf_zebra_info, &frr_routing_info,        \
		&frr_affinity_map_info, &frr_services_info, &frr_vrrp_info

#define ZEBRA_CONFIG_XPATHS                                                                       \
	"/frr-affinity-map:lib", "/frr-router:router", "/frr-interface:lib", "/frr-vrf:lib",      \
		"/frr-vrf:vrf", "/frr-services:services", "/frr-vrrp:vrrp"

#define ZEBRA_OPER_XPATHS                                                                         \
	"/frr-backend:clients", "/frr-interface:lib/interface", "/frr-vrf:lib/vrf",               \
		"/frr-vrf:vrf", "/frr-router:router", "/frr-services:services", "/frr-vrrp:vrrp"

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_BACKEND_H */
