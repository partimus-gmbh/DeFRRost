// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * frr-services: tenants, bridge domains, IRB and gateways in zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_H
#define _ZEBRA_SERVICES_H

#include "northbound.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Derived values, shared by the candidate validation and zebra's objects.
 *
 * zsvc_l3vpn_vrf(): the VRF name in use, the configured vrf or the l3vpn
 * name. zsvc_gateway_mac(): a gateway's virtual MAC for one address family,
 * the configured mac or the VRRP virtual MAC. Returns true if configured.
 */
extern const char *zsvc_l3vpn_vrf(const struct lyd_node *l3vpn, bool *configured);
extern bool zsvc_gateway_mac(const struct lyd_node *gw, bool ipv6, struct ethaddr *mac);

/* Checks across the whole candidate, shared by mgmtd and zebra. */
extern int zebra_services_validate_candidate(const struct nb_config *candidate,
					     const struct nb_config_cbs *changes, char *errmsg,
					     size_t errmsg_len);

/* mgmtd's module info: no config callbacks, only the candidate check. */
extern const struct frr_yang_module_info frr_services_cli_info;

/* zebra's module info: the backend for /frr-services:services. */
extern const struct frr_yang_module_info frr_services_info;

/* Free all frr-services objects at shutdown. */
extern void zebra_services_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_H */
