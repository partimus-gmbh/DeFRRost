// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in place of zebra's requests to the dataplane and of
 * its timers (-Wl,--wrap) in test_zebra_evpn_member.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_ZEBRA_EVPN_MEMBER_H
#define _TEST_ZEBRA_EVPN_MEMBER_H

#include "frrevent.h"

#include "zebra/zebra_dplane.h"

/* zebra's writes to the dataplane and its timers (-Wl,--wrap) */
extern enum zebra_dplane_result __real_dplane_vtep_add(const struct interface *ifp,
						       const struct ipaddr *ip, vni_t vni);
extern enum zebra_dplane_result __wrap_dplane_vtep_add(const struct interface *ifp,
						       const struct ipaddr *ip, vni_t vni);
extern enum zebra_dplane_result __real_dplane_vtep_delete(const struct interface *ifp,
							  const struct ipaddr *ip, vni_t vni);
extern enum zebra_dplane_result __wrap_dplane_vtep_delete(const struct interface *ifp,
							  const struct ipaddr *ip, vni_t vni);
extern enum zebra_dplane_result
__real_dplane_rem_mac_add(const struct interface *ifp, const struct interface *bridge_ifp,
			  vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			  struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id, bool was_static);
extern enum zebra_dplane_result
__wrap_dplane_rem_mac_add(const struct interface *ifp, const struct interface *bridge_ifp,
			  vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			  struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id, bool was_static);
extern enum zebra_dplane_result __real_dplane_rem_mac_del(const struct interface *ifp,
							  const struct interface *bridge_ifp,
							  vlanid_t vid, const struct ethaddr *mac,
							  vni_t vni, struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_rem_mac_del(const struct interface *ifp,
							  const struct interface *bridge_ifp,
							  vlanid_t vid, const struct ethaddr *mac,
							  vni_t vni, struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __real_dplane_rem_mac_net_del(const struct interface *ifp,
							      const struct interface *bridge_ifp,
							      const struct ethaddr *mac, vni_t vni,
							      const struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_rem_mac_net_del(const struct interface *ifp,
							      const struct interface *bridge_ifp,
							      const struct ethaddr *mac, vni_t vni,
							      const struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __real_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __real_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);
extern void __real__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
				    void (*fn)(struct event *), void *arg, long t,
				    struct event **tref);
extern void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
				    void (*fn)(struct event *), void *arg, long t,
				    struct event **tref);

#endif /* _TEST_ZEBRA_EVPN_MEMBER_H */
