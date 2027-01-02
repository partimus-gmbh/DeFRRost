// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which MACs have an address of a bridge domain by an immutable binding, and
 * when two of them are a conflict that the operator hears of.
 *
 * A MAC/IP route with the immutable flag (I) of the ARP/ND extended community
 * (RFC 9047) binds its address to its MAC. The flag is about the pair, not
 * about the route: every path of the address with such a MAC is bound, also one
 * without I, and among those the sequence number says where the MAC is (RFC
 * 9047 section 3.2). Asked of two paths alone, "one has I, the other not and
 * another MAC" would make a circle: two leaves with one MAC, one of them with
 * I, and a third route between their numbers.
 *
 * Nothing here reads a table, writes a log or knows the time: see
 * bgp_evpn_immutable.h for that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_BINDING_H
#define _FRR_BGP_EVPN_BINDING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "prefix.h"

struct bgp_evpn_binding_path {
	struct ethaddr mac;
	/* the selection can take the path, and not as the last choice alone */
	bool usable;
	/* received with I */
	bool immutable;
	/*
	 * This node's IRB address. It binds beside a received I alone, and then
	 * also without I of its own: the peer's route would have the address for
	 * good otherwise, a gateway is not learned again.
	 */
	bool own;
	/* out: the address is bound to the MAC of the path */
	bool bound;
	/* out: the first path that binds the address to its MAC, one for each MAC that is bound */
	bool binds;
};

/*
 * Sets bound and binds in each of the n paths of an address. honor: I is read at all.
 * True: received routes with I bind the address to more than one MAC. The cost
 * is n for each MAC that is bound, and n where none is.
 */
extern bool bgp_evpn_binding_judge(struct bgp_evpn_binding_path *paths, size_t n, bool honor);

enum bgp_evpn_binding_event {
	BGP_EVPN_BINDING_SAME,
	BGP_EVPN_BINDING_CONFLICT_BEGINS,
	BGP_EVPN_BINDING_CONFLICT_OVER,
};

/* was: the operator was told of a conflict and not of its end. is: there is one. */
extern enum bgp_evpn_binding_event bgp_evpn_binding_event(bool was, bool is);

/* The lines a bridge domain writes in a minute */
#define BGP_EVPN_BINDING_LINES	 10
#define BGP_EVPN_BINDING_SECONDS 60

struct bgp_evpn_binding_log {
	/* the first line of the minute, lines written since */
	time_t since;
	uint32_t lines;
	/* lines not written since the last one that was */
	uint32_t left_out;
};

/*
 * Whether a line may be written at now (monotonic, in seconds). True: left_out
 * says how many were not written before it.
 */
extern bool bgp_evpn_binding_may_log(struct bgp_evpn_binding_log *log, time_t now,
				     uint32_t *left_out);

#endif /* _FRR_BGP_EVPN_BINDING_H */
