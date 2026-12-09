// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the address-family area (bgp_af_cfg.h) for the
 * networks, aggregates and distances of an address family, in the program
 * test_bgp_af_cfg_rules (the frame is test_bgp_cfg_rules.h). Every rule
 * with each of its results and its exact text, the order of two refusals
 * where a rule has several, and an accepted case. The rules of the networks,
 * the rule of the removal of an aggregate and the rule of the removal of a
 * distance of an IP source prefix.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_route.h"

#include "tests/bgpd/test_bgp_af_cfg_rules.h"

#define NETWORKS_NO_NETWORK	"% Can't find static route specified\n"
#define NETWORKS_LABEL_MISMATCH "% label-index doesn't match static route\n"
#define NETWORKS_RMAP_MISMATCH	"% route-map name doesn't match static route\n"
#define NETWORKS_LABEL_CHANGE	"% cannot change label-index\n"
#define NETWORKS_NO_AGGREGATE "% There is no aggregate-address configuration.\n"
#define NETWORKS_NO_SOURCE    "Can't find specified prefix\n"
#define NETWORKS_OTHER_SOURCE	"Distance does not match configured\n"

static void networks_rule_case(const char *name, enum bgp_cfg_result got, enum bgp_cfg_result want,
			       struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void networks_network_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	networks_rule_case("network removal rule: none", bgp_af_network_unset_rule(false, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_NO_NETWORK);
	networks_rule_case("network removal rule: one", bgp_af_network_unset_rule(true, &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network match rule: no index, no map",
			   bgp_af_network_unset_match_rule(BGP_INVALID_LABEL_INDEX, 5, NULL, "RM1",
							   &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network match rule: the index",
			   bgp_af_network_unset_match_rule(5, 5, NULL, NULL, &out), BGP_CFG_OK,
			   &out, NULL);
	networks_rule_case("network match rule: another index",
			   bgp_af_network_unset_match_rule(6, 5, NULL, NULL, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_MISMATCH);
	networks_rule_case("network match rule: an index where none is",
			   bgp_af_network_unset_match_rule(6, BGP_INVALID_LABEL_INDEX, NULL, NULL,
							   &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_MISMATCH);
	networks_rule_case("network match rule: the map",
			   bgp_af_network_unset_match_rule(BGP_INVALID_LABEL_INDEX,
							   BGP_INVALID_LABEL_INDEX, "RM1", "RM1",
							   &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network match rule: another map",
			   bgp_af_network_unset_match_rule(BGP_INVALID_LABEL_INDEX,
							   BGP_INVALID_LABEL_INDEX, "RM2", "RM1",
							   &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_RMAP_MISMATCH);
	networks_rule_case("network match rule: a map where none is",
			   bgp_af_network_unset_match_rule(BGP_INVALID_LABEL_INDEX,
							   BGP_INVALID_LABEL_INDEX, "RM2", NULL,
							   &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network match rule: another index and another map",
			   bgp_af_network_unset_match_rule(6, 5, "RM2", "RM1", &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_MISMATCH);
	networks_rule_case("network set rule: the index", bgp_af_network_set_rule(5, 5, &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network set rule: none and none",
			   bgp_af_network_set_rule(BGP_INVALID_LABEL_INDEX,
						   BGP_INVALID_LABEL_INDEX, &out),
			   BGP_CFG_OK, &out, NULL);
	networks_rule_case("network set rule: another index", bgp_af_network_set_rule(6, 5, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_CHANGE);
	networks_rule_case("network set rule: an index where none is",
			   bgp_af_network_set_rule(6, BGP_INVALID_LABEL_INDEX, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_CHANGE);
	networks_rule_case("network set rule: none where an index is",
			   bgp_af_network_set_rule(BGP_INVALID_LABEL_INDEX, 5, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_LABEL_CHANGE);
}

static void networks_aggregate_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	networks_rule_case("aggregate removal rule: none", bgp_af_aggregate_unset_rule(false, &out),
			   BGP_CFG_REFUSED, &out, NETWORKS_NO_AGGREGATE);
	networks_rule_case("aggregate removal rule: one", bgp_af_aggregate_unset_rule(true, &out),
			   BGP_CFG_OK, &out, NULL);
}

static void networks_distance_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	networks_rule_case("distance source removal rule: none",
			   bgp_af_distance_source_unset_rule(false, 50, 0, &out), BGP_CFG_REFUSED,
			   &out, NETWORKS_NO_SOURCE);
	networks_rule_case("distance source removal rule: none, the distance not looked at",
			   bgp_af_distance_source_unset_rule(false, 50, 50, &out), BGP_CFG_REFUSED,
			   &out, NETWORKS_NO_SOURCE);
	networks_rule_case("distance source removal rule: another distance",
			   bgp_af_distance_source_unset_rule(true, 70, 50, &out), BGP_CFG_REFUSED,
			   &out, NETWORKS_OTHER_SOURCE);
	networks_rule_case("distance source removal rule: the distance",
			   bgp_af_distance_source_unset_rule(true, 50, 50, &out), BGP_CFG_OK, &out,
			   NULL);
}

void af_cfg_rules_cases_networks(void)
{
	networks_network_rules();
	networks_aggregate_rules();
	networks_distance_rules();
}
