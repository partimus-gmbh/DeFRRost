// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in place of zebra's requests to the dataplane and of
 * its clock (-Wl,--wrap) in test_zebra_evpn_next_hop.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _TEST_ZEBRA_EVPN_NEXT_HOP_H
#define _TEST_ZEBRA_EVPN_NEXT_HOP_H

#include "zebra/zebra_dplane.h"

extern enum zebra_dplane_result
__wrap_dplane_rem_mac_add(const struct interface *ifp, const struct interface *bridge_ifp,
			  vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			  struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_mac_del(const struct interface *ifp,
							  const struct interface *bridge_ifp,
							  vlanid_t vid, const struct ethaddr *mac,
							  vni_t vni, struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);

/* zebra's clock, and the one behind it */
extern int __wrap_clock_gettime(clockid_t id, struct timespec *ts);
extern int __real_clock_gettime(clockid_t id, struct timespec *ts);

#endif /* _TEST_ZEBRA_EVPN_NEXT_HOP_H */
