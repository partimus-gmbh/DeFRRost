// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes of its own a node has out for a local Ethernet segment.
 *
 * There are three kinds: the ES route (one, under the RD of the base
 * fragment), the EAD per ES routes (one for each fragment, under its RD) and
 * the EAD per EVI routes (one for each EVI of this node on the segment, in the
 * table of its VNI). Whether one is out follows from the facts of the moment
 * and from nothing that was before.
 *
 * The key of a route is in the object it belongs to: the originator address in
 * the segment, the RD and its number in the fragment. So such a value is
 * written only while nothing is out under it. Who changes one, or frees the
 * object, asks first with "stays" false, which withdraws.
 *
 * Nothing here reads a table or sends anything: see bgp_evpn_es_settle() for
 * that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_ES_WANT_H
#define _FRR_BGP_EVPN_ES_WANT_H

#include <stdbool.h>

#include "lib/evpn_df_word.h"

struct bgp_evpn_es_facts {
	/* the segment is one of this node, and does not end */
	bool local;
	/* its routes are to be out: evpn_ho_es.out, by the port and the settings */
	bool out;
	/* the port has its link, and the host takes no frame from it yet */
	bool waits;
	/* the mode they say, or the one of the settings while they are not out */
	bool single_active;
	/* a disabled one has no route at all, its port is closed */
	bool disabled;
	/*
	 * Of an all-active one alone. The routes of a single-active one say who can
	 * serve an EVI, so they are out while this node can.
	 */
	/* EAD per EVI routes are sent at all, and also while the segment is not reachable */
	bool evi_tx;
	bool evi_down_links;
	/* what the ES route would say is not decided yet */
	bool say_waits;
};

/* What the segment gives its routes. A zeroed one wants nothing. */
struct bgp_evpn_es_want {
	/*
	 * The ES route. By it the others know the frames that this node sends them for the
	 * host, and send none of them back to it. So it is out before the first can come.
	 */
	bool es;
	/* the EAD per ES routes: the others send to the hosts by this node */
	bool reach;
	/* the ES route waits for what it says, the others do not */
	bool say_waits;
	/* the EAD per EVI routes */
	bool evis;
};

extern struct bgp_evpn_es_want bgp_evpn_es_want(const struct bgp_evpn_es_facts *facts);

/* rd: the fragment, of the ES route the base one, holds an RD and it stays */
extern bool bgp_evpn_es_may_have_es(const struct bgp_evpn_es_want *want, bool rd);
extern bool bgp_evpn_es_want_es(const struct bgp_evpn_es_want *want, bool rd);
/* evis: those in the fragment. An empty one has no route, the base one neither. */
extern bool bgp_evpn_es_want_ead_es(const struct bgp_evpn_es_want *want, bool rd,
				    unsigned int evis);
/* stays: the EVI is one of this node on the segment and does not leave. live: its VNI is */
extern bool bgp_evpn_es_want_ead_evi(const struct bgp_evpn_es_want *want, bool stays, bool live);

enum bgp_evpn_es_act {
	BGP_EVPN_ES_ACT_NOTHING = 0,
	BGP_EVPN_ES_ACT_WITHDRAW,
	/* made, or compared with what the facts say it holds and replaced in place */
	BGP_EVPN_ES_ACT_ORIGINATE,
};

/* out: the route is in the table under the key its object has */
extern enum bgp_evpn_es_act bgp_evpn_es_act(bool wanted, bool out);

#endif /* _FRR_BGP_EVPN_ES_WANT_H */
