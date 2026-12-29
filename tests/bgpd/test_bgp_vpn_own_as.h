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
 */

#ifndef _TEST_BGP_VPN_OWN_AS_H
#define _TEST_BGP_VPN_OWN_AS_H

#include "if.h"
#include "zclient.h"

extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);
extern enum zclient_send_status __wrap_zclient_send_vrf_label(struct zclient *zclient,
							      vrf_id_t vrf_id, afi_t afi,
							      mpls_label_t label,
							      enum lsp_types_t ltype);

#endif /* _TEST_BGP_VPN_OWN_AS_H */
