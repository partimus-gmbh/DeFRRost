// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The bgpd of the fuzzing harnesses: a model bgpd as the unit programs
 * start it (test_bgp_model_process.h), without zebra and without a
 * socket. AS 65001 with an internal and an external neighbor, every
 * address family on, and a tenant VRF with a bridge domain and an L3VNI
 * that import the EVPN routes of the neighbors. Both sessions are up as
 * far as the receive path can tell, and nothing is ever sent.
 *
 * bgp_world_reset() puts back what an input changed, and checks that
 * nothing of it stays: no route, no lock, no allocation.
 */

#ifndef _TESTS_FUZZ_BGP_WORLD_H
#define _TESTS_FUZZ_BGP_WORLD_H

#include "frrevent.h"
#include "zapi_evpn.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_route.h"

/* The first octet of every input for bgpd. */
#define BGP_WORLD_EBGP	   0x01 /* from the external neighbor */
#define BGP_WORLD_AS2	   0x02 /* no 4-octet AS numbers */
#define BGP_WORLD_ADDPATH  0x04 /* ADD-PATH received in every address family */
#define BGP_WORLD_EXTENDED 0x08 /* messages up to 65535 octets */
#define BGP_WORLD_ADJ_IN   0x10 /* the received routes are kept (soft reconfiguration) */
#define BGP_WORLD_LABELED  0x20 /* labeled unicast instead of unicast, a neighbor has one of them */
#define BGP_WORLD_DEBUG	   0x40 /* every debug option on: the texts of what came are made */

extern void bgp_world_start(void);

/*
 * The neighbor an input comes from, with its options in place, for one
 * input: up to bgp_world_reset().
 */
extern struct peer *bgp_world_peer(uint8_t options);

/* The neighbor sends one message, body without its header. */
extern void bgp_world_receive(struct peer *peer, uint8_t type, const uint8_t *body, size_t size);

/* What the connection holds as the message in process, body alone. */
extern void bgp_world_current(struct peer *peer, const uint8_t *body, size_t size);

extern void bgp_world_reset(struct peer *peer);

/* The stand-ins of bgp_world.c, by the linker's --wrap (bgpd.am). */
extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern int __wrap_bgp_getsockname(struct peer_connection *connection);
extern int __wrap_bgp_event_update(struct peer_connection *connection, enum bgp_fsm_events event);
extern bool __wrap_bgp_zebra_evpn_connected(void);
extern void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
						 const struct zapi_evpn_name *name, uint32_t id);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, int val,
				    struct event **tref);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, int val,
				    struct event **tref);
extern void __real__event_add_timer(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, long t,
				    struct event **tref);
extern void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*fn)(struct event *), void *arg, long t,
				    struct event **tref);
extern void __real__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
					 void (*fn)(struct event *), void *arg, long t,
					 struct event **tref);
extern void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
					 void (*fn)(struct event *), void *arg, long t,
					 struct event **tref);

#endif /* _TESTS_FUZZ_BGP_WORLD_H */
