// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_vpn_policy.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am). The leak functions record and never run.
 * bgp_zebra_request_label_range() counts its calls and grants the range
 * unless the case has it refuse. bgp_peer_in_replay() records: bgp
 * of the peer, a0 the peer, a1 afi, a2 safi, a3 refill, a4 whether the
 * sessions are held; it answers BGP_IN_REPLAY_NONE and does
 * nothing.
 */

#ifndef _FRR_TEST_BGP_VPN_POLICY_H
#define _FRR_TEST_BGP_VPN_POLICY_H

#include "memory.h"

#include "bgpd/bgpd.h"

extern void __wrap_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi);
extern void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __wrap_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp,
						  afi_t afi);
extern void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi);
extern void __wrap_ensure_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void __wrap_delete_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
						    bool refill);

/*
 * qcalloc() and qfree(): as they are, except that the memory of the
 * instance a case names is kept at its free and given to the next
 * instance made (test_bgp_vpn_policy.c, hold_generation_case()).
 */
extern void *__wrap_qcalloc(struct memtype *mt, size_t size);
extern void *__real_qcalloc(struct memtype *mt, size_t size);
extern void __wrap_qfree(struct memtype *mt, void *ptr);
extern void __real_qfree(struct memtype *mt, void *ptr);

#endif /* _FRR_TEST_BGP_VPN_POLICY_H */
