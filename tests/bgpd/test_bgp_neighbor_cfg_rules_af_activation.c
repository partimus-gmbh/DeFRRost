// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for the
 * activation, limits and addpath of a neighbor, in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h). Every rule
 * with each of its results and its exact text, and the check of the
 * activation on a peer that is nothing but a zeroed structure with the
 * activations it reads set by hand: the result, the text, and every byte of
 * the peer as it was before the check. The rules of the removals
 * of addpath-tx-all-paths and addpath-tx-bestpath-per-AS, and their checks
 * on such a peer with one addpath type set by hand.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath_types.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define ACTIVATION_CONFLICT                                                                       \
	"% Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'\n"
#define ACTIVATION_SUPPRESS "Suppress value cannot be less than reuse value\n"

static struct peer peer;
static struct peer peer_before;

static void activation_rule_case(const char *name, enum bgp_cfg_result got,
				 enum bgp_cfg_result want, struct bgp_cfg_out *out,
				 const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void activation_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	activation_rule_case("activate rule: the other family active",
			     bgp_neighbor_af_activate_set_rule(false, true, &out), BGP_CFG_REFUSED,
			     &out, ACTIVATION_CONFLICT);
	/* the early accept of peer_activate() shadows the conflict */
	activation_rule_case("activate rule: active, the other family active",
			     bgp_neighbor_af_activate_set_rule(true, true, &out), BGP_CFG_OK, &out,
			     NULL);
	activation_rule_case("activate rule: active",
			     bgp_neighbor_af_activate_set_rule(true, false, &out), BGP_CFG_OK,
			     &out, NULL);
	activation_rule_case("activate rule: neither",
			     bgp_neighbor_af_activate_set_rule(false, false, &out), BGP_CFG_OK,
			     &out, NULL);
	activation_rule_case("dampening rule: suppress below reuse",
			     bgp_neighbor_af_damp_set_rule(1000, 999, &out), BGP_CFG_REFUSED, &out,
			     ACTIVATION_SUPPRESS);
	activation_rule_case("dampening rule: suppress equal to reuse",
			     bgp_neighbor_af_damp_set_rule(1000, 1000, &out), BGP_CFG_OK, &out,
			     NULL);
	activation_rule_case("dampening rule: suppress above reuse",
			     bgp_neighbor_af_damp_set_rule(750, 2000, &out), BGP_CFG_OK, &out,
			     NULL);
}

/* The peer of a check case, active in the families named. */
static struct peer *activation_peer(afi_t afi, bool unicast, bool labeled, bool multicast)
{
	memset(&peer, 0, sizeof(peer));
	peer.afc[afi][SAFI_UNICAST] = unicast;
	peer.afc[afi][SAFI_LABELED_UNICAST] = labeled;
	peer.afc[afi][SAFI_MULTICAST] = multicast;
	memcpy(&peer_before, &peer, sizeof(peer));
	return &peer;
}

static void activation_check_case(const char *name, enum bgp_cfg_result got,
				  enum bgp_cfg_result want, struct bgp_cfg_out *out,
				  const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the peer being changed", memcmp(&peer, &peer_before, sizeof(peer)) != 0, false);
	rules_end();
}

/*
 * The check of the activation: which family is the other one (unicast and
 * labeled-unicast of the same afi, none for another safi), and that the
 * early accept comes first.
 */
static void activation_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	p = activation_peer(AFI_IP, true, false, false);
	activation_check_case("activate check: labeled-unicast beside unicast",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP, SAFI_LABELED_UNICAST,
								 &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_CONFLICT);
	p = activation_peer(AFI_IP6, false, true, false);
	activation_check_case("activate check: IPv6 unicast beside labeled-unicast",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP6, SAFI_UNICAST, &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_CONFLICT);
	/* the other afi is no conflict */
	p = activation_peer(AFI_IP, true, false, false);
	activation_check_case("activate check: IPv6 labeled-unicast beside IPv4 unicast",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP6, SAFI_LABELED_UNICAST,
								 &out),
			      BGP_CFG_OK, &out, NULL);
	/* multicast has no other family */
	p = activation_peer(AFI_IP, true, true, false);
	activation_check_case("activate check: multicast beside both",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP, SAFI_MULTICAST, &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_peer(AFI_IP, true, true, false);
	activation_check_case("activate check: unicast active, labeled-unicast too",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP, SAFI_UNICAST, &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_peer(AFI_IP, false, false, true);
	activation_check_case("activate check: unicast beside multicast",
			      bgp_neighbor_af_activate_set_check(p, AFI_IP, SAFI_UNICAST, &out),
			      BGP_CFG_OK, &out, NULL);
}

#define ACTIVATION_NOT_ALL    "% Peer not currently configured to transmit all paths."
#define ACTIVATION_NOT_PER_AS "% Peer not currently configured to transmit all best path per as."

static void activation_addpath_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	activation_rule_case("addpath-tx-all-paths removal rule: not configured",
			     bgp_neighbor_af_addpath_tx_all_paths_unset_rule(false, &out),
			     BGP_CFG_REFUSED, &out, ACTIVATION_NOT_ALL);
	activation_rule_case("addpath-tx-all-paths removal rule: configured",
			     bgp_neighbor_af_addpath_tx_all_paths_unset_rule(true, &out),
			     BGP_CFG_OK, &out, NULL);
	activation_rule_case("addpath-tx-bestpath-per-AS removal rule: not configured",
			     bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_rule(false, &out),
			     BGP_CFG_REFUSED, &out, ACTIVATION_NOT_PER_AS);
	activation_rule_case("addpath-tx-bestpath-per-AS removal rule: configured",
			     bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_rule(true, &out),
			     BGP_CFG_OK, &out, NULL);
}

/* The peer of an addpath check case, with type in one family. */
static struct peer *activation_addpath_peer(afi_t afi, safi_t safi, enum bgp_addpath_strat type)
{
	afi_t a;
	safi_t s;

	memset(&peer, 0, sizeof(peer));
	/* the zero of the type is "all paths": every other family holds none */
	FOREACH_AFI_SAFI (a, s)
		peer.addpath_type[a][s] = BGP_ADDPATH_NONE;
	peer.addpath_type[afi][safi] = type;
	memcpy(&peer_before, &peer, sizeof(peer));
	return &peer;
}

/*
 * The checks of the two removals: the type of the family, labeled-unicast
 * read as unicast of the afi (and its own slot not read), another type or
 * none refused, another afi not read.
 */
static void activation_addpath_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *p;

	p = activation_addpath_peer(AFI_IP, SAFI_MULTICAST, BGP_ADDPATH_ALL);
	activation_check_case("addpath-tx-all-paths removal check: configured",
			      bgp_neighbor_af_addpath_tx_all_paths_unset_check(p, AFI_IP,
									       SAFI_MULTICAST,
									       &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_addpath_peer(AFI_IP, SAFI_MULTICAST, BGP_ADDPATH_BEST_PER_AS);
	activation_check_case("addpath-tx-all-paths removal check: another type",
			      bgp_neighbor_af_addpath_tx_all_paths_unset_check(p, AFI_IP,
									       SAFI_MULTICAST,
									       &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_NOT_ALL);
	p = activation_addpath_peer(AFI_IP6, SAFI_UNICAST, BGP_ADDPATH_ALL);
	activation_check_case("addpath-tx-all-paths removal check: labeled-unicast reads unicast",
			      bgp_neighbor_af_addpath_tx_all_paths_unset_check(p, AFI_IP6,
									       SAFI_LABELED_UNICAST,
									       &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_addpath_peer(AFI_IP6, SAFI_LABELED_UNICAST, BGP_ADDPATH_ALL);
	activation_check_case("addpath-tx-all-paths removal check: labeled-unicast's own slot",
			      bgp_neighbor_af_addpath_tx_all_paths_unset_check(p, AFI_IP6,
									       SAFI_LABELED_UNICAST,
									       &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_NOT_ALL);
	p = activation_addpath_peer(AFI_IP, SAFI_UNICAST, BGP_ADDPATH_ALL);
	activation_check_case("addpath-tx-all-paths removal check: another afi",
			      bgp_neighbor_af_addpath_tx_all_paths_unset_check(p, AFI_IP6,
									       SAFI_UNICAST, &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_NOT_ALL);
	p = activation_addpath_peer(AFI_L2VPN, SAFI_EVPN, BGP_ADDPATH_BEST_PER_AS);
	activation_check_case("addpath-tx-bestpath-per-AS removal check: configured",
			      bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(p, AFI_L2VPN,
										     SAFI_EVPN,
										     &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_addpath_peer(AFI_IP, SAFI_UNICAST, BGP_ADDPATH_BEST_SELECTED);
	activation_check_case("addpath-tx-bestpath-per-AS removal check: another type",
			      bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(p, AFI_IP,
										     SAFI_UNICAST,
										     &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_NOT_PER_AS);
	p = activation_addpath_peer(AFI_IP, SAFI_UNICAST, BGP_ADDPATH_BEST_PER_AS);
	activation_check_case("addpath-tx-bestpath-per-AS removal check: labeled-unicast reads unicast",
			      bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(p, AFI_IP,
										     SAFI_LABELED_UNICAST,
										     &out),
			      BGP_CFG_OK, &out, NULL);
	p = activation_addpath_peer(AFI_IP, SAFI_UNICAST, BGP_ADDPATH_NONE);
	activation_check_case("addpath-tx-bestpath-per-AS removal check: none",
			      bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(p, AFI_IP,
										     SAFI_UNICAST,
										     &out),
			      BGP_CFG_REFUSED, &out, ACTIVATION_NOT_PER_AS);
}

void neighbor_cfg_rules_cases_af_activation(void)
{
	activation_rules();
	activation_checks();
	activation_addpath_rules();
	activation_addpath_checks();
}
