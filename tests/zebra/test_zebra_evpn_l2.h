// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How often zebra makes and frees an L2 instance, and the kernel's rows of
 * remote hosts, kept by the program of test_zebra_evpn_l2.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_L2_H
#define _TEST_ZEBRA_EVPN_L2_H

#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"

extern struct zebra_evpn *__real_zebra_evpn_add(vni_t vni);
extern struct zebra_evpn *__wrap_zebra_evpn_add(vni_t vni);
extern int __real_zebra_evpn_del(struct zebra_evpn *zevpn);
extern int __wrap_zebra_evpn_del(struct zebra_evpn *zevpn);

extern enum zebra_dplane_result
__real_dplane_rem_mac_add(const struct interface *ifp, const struct interface *bridge_ifp,
			  vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			  struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id, bool was_static);
extern enum zebra_dplane_result __real_dplane_rem_mac_del(const struct interface *ifp,
							  const struct interface *bridge_ifp,
							  vlanid_t vid, const struct ethaddr *mac,
							  vni_t vni, struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __real_dplane_rem_mac_net_del(const struct interface *ifp,
							      const struct interface *bridge_ifp,
							      const struct ethaddr *mac, vni_t vni,
							      const struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __real_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __real_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);

extern enum zebra_dplane_result
__wrap_dplane_rem_mac_add(const struct interface *ifp, const struct interface *bridge_ifp,
			  vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			  struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_mac_del(const struct interface *ifp,
							  const struct interface *bridge_ifp,
							  vlanid_t vid, const struct ethaddr *mac,
							  vni_t vni, struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_rem_mac_net_del(const struct interface *ifp,
							      const struct interface *bridge_ifp,
							      const struct ethaddr *mac, vni_t vni,
							      const struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);

#endif /* _TEST_ZEBRA_EVPN_L2_H */
