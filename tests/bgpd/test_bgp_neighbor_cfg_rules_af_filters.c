// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for the
 * policies of a neighbor in an address family, in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h): every
 * rule with each of its results and its exact text, and the checks of the
 * distribute-list and the prefix-list on a peer that is a zeroed structure
 * with the names set by hand, which the check must leave as it was (the
 * whole structure compared, the bytes of the names too). The names of the
 * cases are in test_bgp_neighbor_cfg_rules_af_filters.py.
 */

#include <zebra.h>

#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define FILTERS_CONFLICT "% Prefix/distribute list can not co-exist\n"

static char filters_dlist_name[] = "D1";
static char filters_plist_name[] = "P1";
static struct peer filters_peer;
static struct peer filters_peer_before;

static void filters_rule_case(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
			      struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void filters_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	filters_rule_case("distribute-list rule: a prefix-list",
			  bgp_neighbor_af_distribute_list_set_rule(true, &out), BGP_CFG_REFUSED,
			  &out, FILTERS_CONFLICT);
	filters_rule_case("distribute-list rule: no prefix-list",
			  bgp_neighbor_af_distribute_list_set_rule(false, &out), BGP_CFG_OK, &out,
			  NULL);
	filters_rule_case("prefix-list rule: a distribute-list",
			  bgp_neighbor_af_prefix_list_set_rule(true, &out), BGP_CFG_REFUSED, &out,
			  FILTERS_CONFLICT);
	filters_rule_case("prefix-list rule: no distribute-list",
			  bgp_neighbor_af_prefix_list_set_rule(false, &out), BGP_CFG_OK, &out,
			  NULL);
}

/*
 * The peer of a check case: in IPv4 unicast the distribute-list and the
 * prefix-list of direction direct given (NULL: none), in IPv6 unicast both
 * in both directions, which no check of IPv4 unicast may read.
 */
static struct peer *filters_peer_with(int direct, bool dlist, bool plist)
{
	memset(&filters_peer, 0, sizeof(filters_peer));
	filters_peer.filter[AFI_IP][SAFI_UNICAST].dlist[direct].name = dlist ? filters_dlist_name
									     : NULL;
	filters_peer.filter[AFI_IP][SAFI_UNICAST].plist[direct].name = plist ? filters_plist_name
									     : NULL;
	filters_peer.filter[AFI_IP6][SAFI_UNICAST].dlist[FILTER_IN].name = filters_dlist_name;
	filters_peer.filter[AFI_IP6][SAFI_UNICAST].dlist[FILTER_OUT].name = filters_dlist_name;
	filters_peer.filter[AFI_IP6][SAFI_UNICAST].plist[FILTER_IN].name = filters_plist_name;
	filters_peer.filter[AFI_IP6][SAFI_UNICAST].plist[FILTER_OUT].name = filters_plist_name;
	memcpy(&filters_peer_before, &filters_peer, sizeof(filters_peer));
	return &filters_peer;
}

static void filters_check_end(enum bgp_cfg_result got, enum bgp_cfg_result want,
			      struct bgp_cfg_out *out, const char *text)
{
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the peer being changed",
		  memcmp(&filters_peer, &filters_peer_before, sizeof(filters_peer)) != 0, false);
	rules_due("the names being changed",
		  strcmp(filters_dlist_name, "D1") != 0 || strcmp(filters_plist_name, "P1") != 0,
		  false);
	rules_end();
}

/*
 * The checks read the other list of the direction given and nothing else:
 * the list of the other direction does not count, the command's own list
 * in place does not either. A direction that is neither in nor out is
 * passed on to the setter (BGP_CFG_OK) without a read.
 */
static void filters_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	rules_begin("distribute-list check: a prefix-list in the direction");
	p = filters_peer_with(FILTER_OUT, false, true);
	filters_check_end(bgp_neighbor_af_distribute_list_set_check(p, AFI_IP, SAFI_UNICAST,
								    FILTER_OUT, &out),
			  BGP_CFG_REFUSED, &out, FILTERS_CONFLICT);

	rules_begin("distribute-list check: a prefix-list in the other direction");
	p = filters_peer_with(FILTER_OUT, false, true);
	filters_check_end(bgp_neighbor_af_distribute_list_set_check(p, AFI_IP, SAFI_UNICAST,
								    FILTER_IN, &out),
			  BGP_CFG_OK, &out, NULL);

	rules_begin("distribute-list check: a distribute-list in place");
	p = filters_peer_with(FILTER_IN, true, false);
	filters_check_end(bgp_neighbor_af_distribute_list_set_check(p, AFI_IP, SAFI_UNICAST,
								    FILTER_IN, &out),
			  BGP_CFG_OK, &out, NULL);

	rules_begin("distribute-list check: another direction value");
	p = filters_peer_with(FILTER_IN, false, true);
	filters_check_end(bgp_neighbor_af_distribute_list_set_check(p, AFI_IP, SAFI_UNICAST,
								    FILTER_OUT + 1, &out),
			  BGP_CFG_OK, &out, NULL);

	rules_begin("prefix-list check: a distribute-list in the direction");
	p = filters_peer_with(FILTER_IN, true, false);
	filters_check_end(bgp_neighbor_af_prefix_list_set_check(p, AFI_IP, SAFI_UNICAST, FILTER_IN,
								&out),
			  BGP_CFG_REFUSED, &out, FILTERS_CONFLICT);

	rules_begin("prefix-list check: a distribute-list in the other direction");
	p = filters_peer_with(FILTER_IN, true, false);
	filters_check_end(bgp_neighbor_af_prefix_list_set_check(p, AFI_IP, SAFI_UNICAST,
								FILTER_OUT, &out),
			  BGP_CFG_OK, &out, NULL);

	rules_begin("prefix-list check: a prefix-list in place");
	p = filters_peer_with(FILTER_OUT, false, true);
	filters_check_end(bgp_neighbor_af_prefix_list_set_check(p, AFI_IP, SAFI_UNICAST,
								FILTER_OUT, &out),
			  BGP_CFG_OK, &out, NULL);

	rules_begin("prefix-list check: another direction value");
	p = filters_peer_with(FILTER_IN, true, false);
	filters_check_end(bgp_neighbor_af_prefix_list_set_check(p, AFI_IP, SAFI_UNICAST, -1, &out),
			  BGP_CFG_OK, &out, NULL);
}

void neighbor_cfg_rules_cases_af_filters(void)
{
	filters_rules();
	filters_checks();
}
