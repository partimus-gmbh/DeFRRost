// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The Ethernet A-D per EVI routes of what this node gives up at a single-active
 * Ethernet segment: an EVI that leaves the port, and each EVI of a port that is
 * down or of a segment that is disabled.
 *
 * Such a route says goodbye (lib/evpn_handover.h) for a second before it is
 * withdrawn: toward a peer BGP sends withdrawals first, so one that comes at
 * once would take the goodbye's place. For that time the farewell owns the route
 * in the global table: it is the publisher (struct bgp_evpn_publisher), and the
 * table of the VNI has no copy. So whoever withdraws or replays the routes of the
 * bridge domain does not find it, and a farewell withdraws no route but its own.
 *
 * A farewell points at no segment, EVI or fragment. All it has to know of them it
 * looks up when it steps. What takes the key of the route away, or opens the
 * port to everybody, ends it at once: a new RD or the end of the VNI, another
 * address of this node at the segment, the end of the segment.
 *
 * bgp_evpn_es_evi_settle() is the one caller that begins farewells and gives the
 * route back.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_FAREWELL_H
#define _FRR_BGP_EVPN_FAREWELL_H

#include "lib/prefix.h"

struct bgp;
struct bgp_evpn_es;
struct bgp_evpn_es_evi;

/*
 * Whether the EVI is to say goodbye now, if its route is out. at_port: it is an EVI of the
 * port and stays one. closed: nobody can have a frame for it here, and zebra saw that.
 */
extern bool bgp_evpn_farewell_begins(const struct bgp_evpn_es_evi *es_evi, bool at_port,
				     bool closed);
/*
 * The route of the EVI with the key p, that says goodbye by now, is the farewell's from here
 * on. last: the number of the last question of this node, evpn_ho_state.last.
 */
extern void bgp_evpn_farewell_takes(const struct bgp_evpn_es_evi *es_evi,
				    const struct prefix_evpn *p, uint64_t last);
/*
 * A step of the farewell. True: the route is still its own. False: there is none, it has
 * withdrawn the route, or the route is the bridge domain's again and is to say what holds now.
 */
extern bool bgp_evpn_farewell_owns(struct bgp_evpn_es_evi *es_evi, bool at_port);
/* A step would do something. For an EVI that is at the port. */
extern bool bgp_evpn_farewell_due(const struct bgp_evpn_es_evi *es_evi, bool closed);

/* The goodbye is out. The EVI does not ask and does not open before its own word is. */
extern bool bgp_evpn_farewell_is_out(const struct bgp_evpn_es_evi *es_evi);
/* The number that the goodbye has, 0: none is out, or this node never asked. */
extern uint64_t bgp_evpn_farewell_last(const struct bgp_evpn_es_evi *es_evi);
/* How many goodbyes of es are out. */
extern unsigned int bgp_evpn_farewells_count(const struct bgp_evpn_es *es);

/* What holds for es has changed: its farewells step, or end with it. */
extern void bgp_evpn_farewells_follow(const struct bgp_evpn_es *es);
/* Withdrawn at once: that of one EVI, all of a segment, all of a VNI. */
extern void bgp_evpn_farewell_end(const struct bgp_evpn_es_evi *es_evi);
extern void bgp_evpn_farewells_es_end(const struct bgp_evpn_es *es);
extern void bgp_evpn_farewells_vni_end(const struct bgp *bgp, vni_t vni);
/* bgpd ends: nothing is sent. */
extern void bgp_evpn_farewells_finish(void);

#endif /* _FRR_BGP_EVPN_FAREWELL_H */
