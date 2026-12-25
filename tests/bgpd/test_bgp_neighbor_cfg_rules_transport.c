// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rule of local-as of a neighbor (bgp_neighbor_cfg.h), in the program
 * test_bgp_neighbor_cfg_rules (the frame is test_bgp_cfg_rules.h): each of
 * its results and its exact text.
 */

#include <zebra.h>

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define SAME_AS "% Cannot have local-as same as BGP AS number\n"

static void transport_rule_case(const char *name, enum bgp_cfg_result got,
				enum bgp_cfg_result want, struct bgp_cfg_out *out, const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void transport_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	transport_rule_case("local-as rule: the AS of the instance",
			    bgp_neighbor_local_as_set_rule(65001, 65001, &out), BGP_CFG_REFUSED,
			    &out, SAME_AS);
	transport_rule_case("local-as rule: another AS",
			    bgp_neighbor_local_as_set_rule(65010, 65001, &out), BGP_CFG_OK, &out,
			    NULL);
}

void neighbor_cfg_rules_cases_transport(void)
{
	transport_rules();
}
