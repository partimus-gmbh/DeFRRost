// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_neighbor_cli_flags.c (see test_bgp_neighbor_cli.h
 * for the frame and for what --wrap does). A stand-in has its two prototypes
 * here, __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_neighbor_cli_wraps_flags of tests/bgpd/subdir.am.
 *
 * The BFD session calls of bgpd, lib/bfd.c: every function of lib/bfd.c
 * that bgpd calls and that writes a session (the readers are not wrapped).
 * While a command under test runs, each records the call with no instance
 * (NULL) and the arguments named below, then the function itself runs with
 * the recording off, so that what it calls in turn (event_cancel() or
 * _event_add_event() inside lib/bfd.c) is not recorded whether libfrr is
 * linked shared or static. Outside of a command the function itself runs.
 * The case file keeps what the arguments point to at the call.
 * - bfd_sess_new(updatecb, arg): arg (the peer). The case file keeps the
 *   session it returned, by the index of the call.
 * - bfd_sess_free(bsp): the session *bsp.
 * - bfd_sess_install(bsp): bsp. The function itself queues the message to
 *   zebra as an event that nothing runs in this program.
 * - bfd_sess_set_ipv4_addrs(bsp, src, dst): bsp, whether src is given, src
 *   and dst as numbers in host order (0 for no src).
 * - bfd_sess_set_ipv6_addrs(bsp, src, dst): bsp, whether src is given.
 * - bfd_sess_set_interface(bsp, ifname): bsp, the pointer ifname.
 * - bfd_sess_set_vrf(bsp, vrf_id): bsp, vrf_id.
 * - bfd_sess_set_hop_count(bsp, hops): bsp, hops.
 * - bfd_sess_set_timers(bsp, detection_multiplier, min_rx, min_tx): all four.
 * - bfd_sess_set_cbit(bsp, enable): bsp, enable.
 * - bfd_sess_set_profile(bsp, profile): bsp, whether profile is given. The
 *   case file keeps the text, by the index of the call.
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CLI_FLAGS_H
#define _FRR_TEST_BGP_NEIGHBOR_CLI_FLAGS_H

#include "lib/bfd.h"

#include "bgpd/bgpd.h"

extern struct bfd_session_params *__wrap_bfd_sess_new(bsp_status_update updatecb, void *args);
extern struct bfd_session_params *__real_bfd_sess_new(bsp_status_update updatecb, void *args);
extern void __wrap_bfd_sess_free(struct bfd_session_params **bsp);
extern void __real_bfd_sess_free(struct bfd_session_params **bsp);
extern void __wrap_bfd_sess_install(struct bfd_session_params *bsp);
extern void __real_bfd_sess_install(struct bfd_session_params *bsp);
extern void __wrap_bfd_sess_set_ipv4_addrs(struct bfd_session_params *bsp,
					   const struct in_addr *src, const struct in_addr *dst);
extern void __real_bfd_sess_set_ipv4_addrs(struct bfd_session_params *bsp,
					   const struct in_addr *src, const struct in_addr *dst);
extern void __wrap_bfd_sess_set_ipv6_addrs(struct bfd_session_params *bsp,
					   const struct in6_addr *src, const struct in6_addr *dst);
extern void __real_bfd_sess_set_ipv6_addrs(struct bfd_session_params *bsp,
					   const struct in6_addr *src, const struct in6_addr *dst);
extern void __wrap_bfd_sess_set_interface(struct bfd_session_params *bsp, const char *ifname);
extern void __real_bfd_sess_set_interface(struct bfd_session_params *bsp, const char *ifname);
extern void __wrap_bfd_sess_set_vrf(struct bfd_session_params *bsp, vrf_id_t vrf_id);
extern void __real_bfd_sess_set_vrf(struct bfd_session_params *bsp, vrf_id_t vrf_id);
extern void __wrap_bfd_sess_set_hop_count(struct bfd_session_params *bsp, uint8_t hops);
extern void __real_bfd_sess_set_hop_count(struct bfd_session_params *bsp, uint8_t hops);
extern void __wrap_bfd_sess_set_timers(struct bfd_session_params *bsp, uint8_t detection_multiplier,
				       uint32_t min_rx, uint32_t min_tx);
extern void __real_bfd_sess_set_timers(struct bfd_session_params *bsp, uint8_t detection_multiplier,
				       uint32_t min_rx, uint32_t min_tx);
extern void __wrap_bfd_sess_set_cbit(struct bfd_session_params *bsp, bool enable);
extern void __real_bfd_sess_set_cbit(struct bfd_session_params *bsp, bool enable);
extern void __wrap_bfd_sess_set_profile(struct bfd_session_params *bsp, const char *profile);
extern void __real_bfd_sess_set_profile(struct bfd_session_params *bsp, const char *profile);

#endif /* _FRR_TEST_BGP_NEIGHBOR_CLI_FLAGS_H */
