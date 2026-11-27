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

/* irb/dataplane/linux/unique-on-interface */
enum zsvc_unique_on {
	ZSVC_UNIQUE_ON_SVI = 0,
	ZSVC_UNIQUE_ON_MACVLAN = 1,
};

/*
 * Derived values, shared by the candidate validation and zebra's objects.
 *
 * zsvc_l3vpn_vrf(): the VRF name in use, the configured vrf or the l3vpn
 * name. zsvc_anycast_mac(): an anycast set's MAC for one address family,
 * the configured mac or the RFC 9135 auto MAC. Returns true if configured.
 * zsvc_anycast_has_af(): whether the set has addresses of the family.
 * zsvc_link_local(): a set's ipv6/link-local (af is the ipv6 node, may be
 * NULL). Returns true and fills ll for an address, sets is_auto for auto.
 * zsvc_irb_svi_anycast(): the anycast set on the SVI itself, NULL with
 * 'unique-on-interface svi' or without anycast sets.
 */
extern const char *zsvc_l3vpn_vrf(const struct lyd_node *l3vpn, bool *configured);
extern bool zsvc_anycast_mac(const struct lyd_node *anycast, bool ipv6, struct ethaddr *mac);
extern bool zsvc_anycast_has_af(const struct lyd_node *anycast, bool ipv6);
extern bool zsvc_link_local(const struct lyd_node *af, struct in6_addr *ll, bool *is_auto);
extern const struct lyd_node *zsvc_irb_svi_anycast(const struct lyd_node *irb);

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
