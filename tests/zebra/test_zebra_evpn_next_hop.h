// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in place of zebra's requests to the dataplane
 * (-Wl,--wrap) in test_zebra_evpn_next_hop.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _TEST_ZEBRA_EVPN_NEXT_HOP_H
#define _TEST_ZEBRA_EVPN_NEXT_HOP_H

#include "zebra/zebra_dplane.h"

extern enum zebra_dplane_result __wrap_dplane_rem_neigh_add(const struct interface *ifp,
							    const struct ipaddr *ip,
							    const struct ethaddr *mac,
							    uint32_t flags, bool was_static);
extern enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							       const struct ipaddr *ip);

#endif /* _TEST_ZEBRA_EVPN_NEXT_HOP_H */
