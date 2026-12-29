// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_vpn_own_as.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am):
 * - if_get_vrf_loopback() answers for the VRFs of the tenants, which do not
 *   exist: with one device that is up.
 * - zclient_send_vrf_label() sends nothing.
 * - The others do nothing, or answer wrong, while the fault that names them is
 *   planted.
 */

#ifndef _TEST_BGP_VPN_OWN_AS_H
#define _TEST_BGP_VPN_OWN_AS_H

#include "if.h"
#include "zclient.h"

#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_own_as.h"

extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);
extern enum zclient_send_status __wrap_zclient_send_vrf_label(struct zclient *zclient,
							      vrf_id_t vrf_id, afi_t afi,
							      mpls_label_t label,
							      enum lsp_types_t ltype);
extern void __wrap_vpn_leak_allowance_changed(struct peer *peer, afi_t afi, safi_t safi);
extern void __real_vpn_leak_allowance_changed(struct peer *peer, afi_t afi, safi_t safi);
extern void __wrap_vpn_leak_allowance_walk(afi_t afi, uint32_t first);
extern void __real_vpn_leak_allowance_walk(afi_t afi, uint32_t first);
extern void __wrap_own_as_setting_changed(struct own_as_setting *setting,
					  struct own_as_versions *versions);
extern void __real_own_as_setting_changed(struct own_as_setting *setting,
					  struct own_as_versions *versions);
extern enum own_as_receipt __wrap_bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
						     struct bgp_dest *dest, struct attr *attr,
						     struct bgp_labels *labels);
extern enum own_as_receipt __real_bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
						     struct bgp_dest *dest, struct attr *attr,
						     struct bgp_labels *labels);
extern bool __wrap_bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
					       const struct attr *attr, uint32_t version);
extern bool __real_bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
					       const struct attr *attr, uint32_t version);
extern enum own_as_ask __wrap_bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
						     struct bgp_dest *dest, struct attr *attr,
						     struct bgp_labels *labels, uint32_t version);
extern enum own_as_ask __real_bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
						     struct bgp_dest *dest, struct attr *attr,
						     struct bgp_labels *labels, uint32_t version);

#endif /* _TEST_BGP_VPN_OWN_AS_H */
