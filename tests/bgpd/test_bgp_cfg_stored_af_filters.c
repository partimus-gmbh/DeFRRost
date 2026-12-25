// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the policies of a neighbor in an address family
 * (bgp_neighbor_cfg.h). The names of the cases are in
 * test_bgp_cfg_stored_af_filters.py.
 *
 * The filters have no setter with a STORED result: every error of their
 * callees comes before their first write. The cases take the raw result of each
 * refusal there is, which the classic CLI maps to the same code as a STORED
 * refusal: BGP_CFG_REFUSED, the text, and the peer unchanged (the whole
 * structure compared). The peer is a zeroed structure with the names set by
 * hand. On these paths the callees return before they read anything but
 * the direction and the names of the filter. The direction that is
 * neither in nor out is no input of the classic CLI (its helpers parse
 * only "in" and "out").
 *
 * allowas-in has no setter with a STORED result either: its one refusal is
 * the number of allowas-in, which peer_allowas_in_set() refuses before it
 * reads peer. The grammar gives no such number (1 to 10, or the default
 * of the handler, or 0 with origin).
 */

#include <zebra.h>

#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

#define FILTERS_CONFLICT "% Prefix/distribute list can not co-exist\n"
#define FILTERS_INVALID	 "% Invalid value\n"

/* A direction that is neither in nor out. */
#define FILTERS_DIRECT_BAD 2

static char filters_dlist_name[] = "D1";
static char filters_plist_name[] = "P1";
static struct peer filters_peer;
static struct peer filters_peer_before;

/* The peer of a case: the distribute-list or the prefix-list of direct. */
static struct peer *filters_peer_with(const char *name, int direct, bool dlist, bool plist)
{
	struct bgp *bgp = stored_begin(name);

	memset(&filters_peer, 0, sizeof(filters_peer));
	filters_peer.bgp = bgp;
	filters_peer.filter[AFI_IP][SAFI_UNICAST].dlist[direct].name = dlist ? filters_dlist_name
									     : NULL;
	filters_peer.filter[AFI_IP][SAFI_UNICAST].plist[direct].name = plist ? filters_plist_name
									     : NULL;
	memcpy(&filters_peer_before, &filters_peer, sizeof(filters_peer));
	return &filters_peer;
}

static void filters_end(enum bgp_cfg_result got, struct bgp_cfg_out *out, const char *text)
{
	stored_due("the result", got, BGP_CFG_REFUSED);
	stored_text_due(out, text);
	stored_due("the peer other than due",
		   memcmp(&filters_peer, &filters_peer_before, sizeof(filters_peer)) != 0, false);
	stored_due("the names other than due",
		   strcmp(filters_dlist_name, "D1") != 0 || strcmp(filters_plist_name, "P1") != 0,
		   false);
	bgp_cfg_out_fini(out);
	stored_end();
}

void cfg_stored_cases_af_filters(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	p = filters_peer_with("af filters, distribute-list beside a prefix-list", FILTER_IN, false,
			      true);
	filters_end(bgp_neighbor_af_distribute_list_set(p, AFI_IP, SAFI_UNICAST, FILTER_IN, "D2",
							&out),
		    &out, FILTERS_CONFLICT);
	p = filters_peer_with("af filters, prefix-list beside a distribute-list", FILTER_OUT, true,
			      false);
	filters_end(bgp_neighbor_af_prefix_list_set(p, AFI_IP, SAFI_UNICAST, FILTER_OUT, "P2",
						    &out),
		    &out, FILTERS_CONFLICT);

	/* the direction is refused before the conflict */
	p = filters_peer_with("af filters, distribute-list of a bad direction", FILTER_IN, false,
			      false);
	filters_end(bgp_neighbor_af_distribute_list_set(p, AFI_IP, SAFI_UNICAST,
							FILTERS_DIRECT_BAD, "D2", &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, distribute-list removal of a bad direction", FILTER_IN,
			      true, false);
	filters_end(bgp_neighbor_af_distribute_list_unset(p, AFI_IP, SAFI_UNICAST,
							  FILTERS_DIRECT_BAD, &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, prefix-list of a bad direction", FILTER_IN, false,
			      false);
	filters_end(bgp_neighbor_af_prefix_list_set(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						    "P2", &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, prefix-list removal of a bad direction", FILTER_IN,
			      false, true);
	filters_end(bgp_neighbor_af_prefix_list_unset(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						      &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, filter-list of a bad direction", FILTER_IN, false,
			      false);
	filters_end(bgp_neighbor_af_filter_list_set(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						    "F2", &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, filter-list removal of a bad direction", FILTER_IN,
			      false, false);
	filters_end(bgp_neighbor_af_filter_list_unset(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						      &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, route-map of a bad direction", FILTER_IN, false, false);
	filters_end(bgp_neighbor_af_route_map_set(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						  "R2", NULL, &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, route-map removal of a bad direction", FILTER_IN, false,
			      false);
	filters_end(bgp_neighbor_af_route_map_unset(p, AFI_IP, SAFI_UNICAST, FILTERS_DIRECT_BAD,
						    &out),
		    &out, FILTERS_INVALID);

	/*
	 * The one refusal, a number of allowas-in outside 1 to 10
	 * without origin, before peer_allowas_in_set() reads peer.
	 */
	p = filters_peer_with("af filters, allowas-in 0 without origin", FILTER_IN, false, false);
	filters_end(bgp_neighbor_af_allowas_in_set(p, AFI_IP, SAFI_UNICAST, 0, false, NULL, &out),
		    &out, FILTERS_INVALID);
	p = filters_peer_with("af filters, allowas-in 11 with a route-map", FILTER_IN, false,
			      false);
	filters_end(bgp_neighbor_af_allowas_in_set(p, AFI_IP, SAFI_UNICAST, 11, false, "R1", &out),
		    &out, FILTERS_INVALID);
}
