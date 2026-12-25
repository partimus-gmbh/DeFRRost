// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in place of zebra's requests to the dataplane and of
 * its reads of an answer (-Wl,--wrap) in test_zebra_evpn_l2_nhg.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _TEST_ZEBRA_EVPN_L2_NHG_H
#define _TEST_ZEBRA_EVPN_L2_NHG_H

#include "zebra/zebra_dplane.h"

extern void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx);
extern enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe);

#endif /* _TEST_ZEBRA_EVPN_L2_NHG_H */
