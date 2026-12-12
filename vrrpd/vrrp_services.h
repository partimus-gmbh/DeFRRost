// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd as a backend of frr-services: the redundancy-mode vrrp sets.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __VRRP_SERVICES_H__
#define __VRRP_SERVICES_H__

#include "northbound.h"

/* frr-services as vrrpd implements it */
extern const struct frr_yang_module_info frr_services_vrrpd_info;

#define VRRP_SERVICES_L3VPN "/frr-services:services/l3vpn"

/*
 * What vrrpd takes from mgmtd's frr-services: the IRBs, which hold the
 * sets, and the vrf leaf of an l3vpn entry, which the entry's rule reads.
 * The rest of the module is zebra's and bgpd's.
 */
#define VRRP_SERVICES_CONFIG_XPATHS VRRP_SERVICES_L3VPN "/vrf", VRRP_SERVICES_L3VPN "/vpls/irb"

#endif /* __VRRP_SERVICES_H__ */
