// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the neighbor area (bgp_neighbor_cfg.h) for graceful restart,
 * graceful shutdown, the path attributes and the BGP-LS link ids of a
 * neighbor, in the program test_bgp_neighbor_cfg_rules (the frame is
 * test_bgp_cfg_rules.h).
 *
 * Graceful restart and graceful shutdown have no rule and no check of their
 * own. The rules of the path-attribute commands, attribute by attribute,
 * with each result and its exact text. The BGP-LS link ids have no rule.
 */

#include <zebra.h>

#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cfg_rules.h"

#define CANT_D(a) "% Can't discard path-attribute " a ", ignoring.\n"
#define EBGP_D(a) "% Can discard path-attribute " a " only for eBGP, ignoring.\n"
#define CANT_W(a) "% Can't treat-as-withdraw path-attribute " a ", ignoring.\n"
#define EBGP_W(a) "% Can treat-as-withdraw path-attribute " a " only for eBGP, ignoring.\n"

/*
 * The two rules of the path-attribute commands, attribute by attribute:
 * the attributes no neighbor ignores (refused also for an external
 * neighbor, with that text also for an internal one: it is tested first),
 * the three that only an external neighbor ignores, and some that any
 * neighbor ignores (the ends of the range of the command included).
 */
static const struct graceful_pa_fixed {
	uint8_t attr;
	const char *discard;
	const char *withdraw;
} graceful_pa_fixed[] = {
	{ 1, CANT_D("ORIGIN"), CANT_W("ORIGIN") },
	{ 2, CANT_D("AS_PATH"), CANT_W("AS_PATH") },
	{ 3, CANT_D("NEXT_HOP"), CANT_W("NEXT_HOP") },
	{ 4, CANT_D("MULTI_EXIT_DISC"), CANT_W("MULTI_EXIT_DISC") },
	{ 14, CANT_D("MP_REACH_NLRI"), CANT_W("MP_REACH_NLRI") },
	{ 15, CANT_D("MP_UNREACH_NLRI"), CANT_W("MP_UNREACH_NLRI") },
	{ 16, CANT_D("EXT_COMMUNITIES"), CANT_W("EXT_COMMUNITIES") },
	{ 35, CANT_D("OTC"), CANT_W("OTC") },
};

static const struct graceful_pa_fixed graceful_pa_ebgp_only[] = {
	{ 5, EBGP_D("LOCAL_PREF"), EBGP_W("LOCAL_PREF") },
	{ 9, EBGP_D("ORIGINATOR_ID"), EBGP_W("ORIGINATOR_ID") },
	{ 10, EBGP_D("CLUSTER_LIST"), EBGP_W("CLUSTER_LIST") },
};

static const uint8_t graceful_pa_free[] = { 6, 7, 8, 26, 32, 255 };

static void graceful_pa_rules(bool withdraw)
{
	enum bgp_cfg_result (*rule)(uint8_t attr, bool external, struct bgp_cfg_out *out) =
		withdraw ? bgp_neighbor_path_attribute_treat_as_withdraw_rule
			 : bgp_neighbor_path_attribute_discard_rule;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct graceful_pa_fixed *f;
	size_t i;

	rules_begin(withdraw ? "treat-as-withdraw rule: an attribute that is never ignored"
			     : "discard rule: an attribute that is never ignored");
	for (i = 0; i < array_size(graceful_pa_fixed); i++) {
		f = &graceful_pa_fixed[i];
		rules_due("the result for an external neighbor", rule(f->attr, true, &out),
			  BGP_CFG_REFUSED);
		rules_text_due(&out, withdraw ? f->withdraw : f->discard);
		rules_due("the result for an internal neighbor", rule(f->attr, false, &out),
			  BGP_CFG_REFUSED);
		rules_text_due(&out, withdraw ? f->withdraw : f->discard);
	}
	rules_end();

	rules_begin(withdraw ? "treat-as-withdraw rule: an attribute only for eBGP"
			     : "discard rule: an attribute only for eBGP");
	for (i = 0; i < array_size(graceful_pa_ebgp_only); i++) {
		f = &graceful_pa_ebgp_only[i];
		rules_due("the result for an external neighbor", rule(f->attr, true, &out),
			  BGP_CFG_OK);
		rules_text_due(&out, NULL);
		rules_due("the result for an internal neighbor", rule(f->attr, false, &out),
			  BGP_CFG_REFUSED);
		rules_text_due(&out, withdraw ? f->withdraw : f->discard);
	}
	rules_end();

	rules_begin(withdraw ? "treat-as-withdraw rule: an attribute any neighbor ignores"
			     : "discard rule: an attribute any neighbor ignores");
	for (i = 0; i < array_size(graceful_pa_free); i++) {
		rules_due("the result for an external neighbor",
			  rule(graceful_pa_free[i], true, &out), BGP_CFG_OK);
		rules_text_due(&out, NULL);
		rules_due("the result for an internal neighbor",
			  rule(graceful_pa_free[i], false, &out), BGP_CFG_OK);
		rules_text_due(&out, NULL);
	}
	rules_end();
}

void neighbor_cfg_rules_cases_graceful(void)
{
	graceful_pa_rules(false);
	graceful_pa_rules(true);
}
