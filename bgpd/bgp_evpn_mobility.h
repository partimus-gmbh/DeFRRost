// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which of the MAC/IP routes of an address are up to date, by MAC Mobility.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An address that moves is announced by its new leaf with a higher number
 * (RFC 7432 section 7.7), and the route of the old leaf stays until that leaf
 * withdraws it. One that is dead cannot. The other routers take the higher
 * number (RFC 9135 sections 7.1 to 7.3): among the routes of the address the
 * static ones, whose address does not move, all of them and whatever their
 * number is: the anycast address of a gateway is one. Without a static one the
 * highest number, and with it every route of the same Ethernet segment, whose
 * leaves can have different numbers while the address moves between them.
 *
 * That is asked of all routes of the address at once. Asked of two of them it
 * would make a circle: two leaves of one segment with the numbers 1 and 3 are
 * equal, and a third route with the number 2 is between them.
 *
 * The numbers are those of a MAC. An address that gets another MAC goes on
 * above the number of before where the new leaf knew that, and starts at 0
 * where it did not. So 0 says nothing against the number of another MAC. And
 * an address that is bound to its MAC (the immutable flag, RFC 9047) does not
 * go to another MAC for a number.
 *
 * A path that the selection keeps as its last choice alone (LLGR_STALE, or one that
 * says the prefix cannot be reached) says nothing of where the address is, and any
 * other path wins over it. This node's own route is such another one, and it is no
 * path of the destination: so it is told here. While it is up to date a last choice
 * is out, whatever it is of: it would lead away from the host that is here.
 *
 * Nothing here reads a table: see bgp_evpn_outdated.h for that.
 */

#ifndef _FRR_BGP_EVPN_MOBILITY_H
#define _FRR_BGP_EVPN_MOBILITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "prefix.h"

struct bgp_evpn_mobility_path {
	/* it takes part: it is a MAC/IP route the selection can use */
	bool judged;
	struct ethaddr mac;
	/* zero: the address is on no segment */
	esi_t esi;
	uint32_t number;
	bool is_static;
	/* received with the immutable flag */
	bool immutable;
	/* this node's own route */
	bool own;
	/* any path the selection takes for want of another alone. It is not judged */
	bool last_choice;
	/* out: the address has left */
	bool outdated;
};

/*
 * Sets outdated in each of the n paths of an address. True: there is one. Of
 * the paths that are judged at least one is up to date, and a path that is neither
 * judged nor a last choice is never out. The cost is n where
 * all have one number, else n for each path.
 */
extern bool bgp_evpn_mobility_judge(struct bgp_evpn_mobility_path *paths, size_t n);

#endif /* _FRR_BGP_EVPN_MOBILITY_H */
