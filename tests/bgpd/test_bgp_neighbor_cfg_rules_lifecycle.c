// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for making neighbors
 * and (part 2) for removing them, in the program test_bgp_neighbor_cfg_rules
 * (the frame is test_bgp_cfg_rules.h): every rule with each of its results
 * and its exact text.
 */

#include <zebra.h>

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define DYNAMIC	 "% Operation not allowed on a dynamic neighbor\n"
#define NOT_BOTH "% Create the peer-group or interface first\n"
#define NO_GROUP "% Configure the peer-group first\n"

static void lifecycle_rule_case(const char *name, enum bgp_cfg_result got,
				enum bgp_cfg_result want, struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void lifecycle_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	lifecycle_rule_case("lifecycle, dynamic rule: dynamic",
			    bgp_neighbor_dynamic_rule(true, &out), BGP_CFG_REFUSED, &out, DYNAMIC);
	lifecycle_rule_case("lifecycle, dynamic rule: configured",
			    bgp_neighbor_dynamic_rule(false, &out), BGP_CFG_OK, &out, NULL);
	lifecycle_rule_case("lifecycle, interface or group rule: neither",
			    bgp_neighbor_interface_or_group_rule(false, &out), BGP_CFG_REFUSED,
			    &out, NOT_BOTH);
	lifecycle_rule_case("lifecycle, interface or group rule: found",
			    bgp_neighbor_interface_or_group_rule(true, &out), BGP_CFG_OK, &out,
			    NULL);
	lifecycle_rule_case("lifecycle, group found rule: not there",
			    bgp_neighbor_group_found_rule(false, &out), BGP_CFG_REFUSED, &out,
			    NO_GROUP);
	lifecycle_rule_case("lifecycle, group found rule: there",
			    bgp_neighbor_group_found_rule(true, &out), BGP_CFG_OK, &out, NULL);
}

/* Part 2: removal. */
static void nl2_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	lifecycle_rule_case("lifecycle, interface unset rule: not there",
			    bgp_neighbor_interface_unset_rule(false, &out), BGP_CFG_REFUSED, &out,
			    "% Create the bgp interface first\n");
	lifecycle_rule_case("lifecycle, interface unset rule: there",
			    bgp_neighbor_interface_unset_rule(true, &out), BGP_CFG_OK, &out, NULL);
}

void neighbor_cfg_rules_cases_lifecycle(void)
{
	lifecycle_rules();
	nl2_rules();
}
