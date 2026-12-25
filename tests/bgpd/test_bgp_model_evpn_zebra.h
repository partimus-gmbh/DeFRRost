// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of a model bridge domain's binding
 * (test_bgp_model_evpn_zebra.c), linked in place of bgpd's connection to
 * zebra (--wrap, tests/bgpd/subdir.am): whether zebra is connected is a
 * flag of the program, the requests of replays are recorded.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H
#define _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H

#include "vxlan.h"

extern bool __wrap_bgp_zebra_evpn_connected(void);
extern void __wrap_bgp_zebra_evpn_replay_request(uint8_t scope, vni_t vni, const char *vrf_name,
						 uint32_t id);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H */
