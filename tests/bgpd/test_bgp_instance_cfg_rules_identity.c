// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules and classic adapters of the commands about the identity and
 * the advertisement of an instance (see test_bgp_instance_cfg_rules.c and
 * its header): the removal of the router-id.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define NO_MATCH "% BGP router-id doesn't match\n"

/* An address of a case, NULL: none. */
static const struct in_addr *address(struct in_addr *to, const char *text)
{
	if (!text)
		return NULL;
	assert(inet_pton(AF_INET, text, to) == 1);
	return to;
}

/*
 * The rule: the address of the command (NULL: it gives none) against the
 * configured router-id.
 */
static void rule_case(const char *name, const char *given, const char *configured,
		      enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct in_addr given_addr, configured_addr;

	rules_begin(name);
	rules_due("the result",
		  bgp_router_id_unset_rule(address(&given_addr, given),
					   address(&configured_addr, configured), &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * The adapter on an instance with the configured router-id. Neither the
 * instance nor the address of the command changes.
 */
static void check_case(const char *name, const char *given, const char *configured,
		       enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the structure is large */
	static struct bgp bgp, bgp_before;
	struct in_addr given_addr = {}, given_before;
	const struct in_addr *given_arg = address(&given_addr, given);

	rules_begin(name);
	memset(&bgp, 0, sizeof(bgp));
	address(&bgp.router_id_static, configured);
	/* another router-id of the instance, which the question does not ask for */
	address(&bgp.router_id, "192.0.2.77");
	memcpy(&bgp_before, &bgp, sizeof(bgp));
	given_before = given_addr;

	rules_due("the result", bgp_instance_router_id_unset_check(&bgp, given_arg, &out), want);
	rules_text_due(&out, text);
	rules_due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_due("the address of the command being changed",
		  given_addr.s_addr != given_before.s_addr, false);
	rules_end();
}

void instance_cfg_rules_cases_identity(void)
{
	static const struct {
		const char *name;
		const char *given;
		const char *configured;
		enum bgp_cfg_result want;
		const char *text;
	} cases[] = {
		{ "no address, a router-id is configured", NULL, "10.0.0.1", BGP_CFG_OK, NULL },
		{ "no address, none is configured", NULL, "0.0.0.0", BGP_CFG_OK, NULL },
		{ "the configured address", "10.0.0.1", "10.0.0.1", BGP_CFG_OK, NULL },
		{ "another address", "10.0.0.2", "10.0.0.1", BGP_CFG_REFUSED, NO_MATCH },
		{ "an address, none is configured", "10.0.0.1", "0.0.0.0", BGP_CFG_REFUSED,
		  NO_MATCH },
		{ "0.0.0.0, none is configured", "0.0.0.0", "0.0.0.0", BGP_CFG_OK, NULL },
		{ "0.0.0.0, a router-id is configured", "0.0.0.0", "10.0.0.1", BGP_CFG_REFUSED,
		  NO_MATCH },
	};
	char name[128];
	size_t i;

	for (i = 0; i < array_size(cases); i++) {
		snprintfrr(name, sizeof(name), "router-id removal rule: %s", cases[i].name);
		rule_case(name, cases[i].given, cases[i].configured, cases[i].want, cases[i].text);
	}
	for (i = 0; i < array_size(cases); i++) {
		snprintfrr(name, sizeof(name), "router-id removal check: %s", cases[i].name);
		check_case(name, cases[i].given, cases[i].configured, cases[i].want, cases[i].text);
	}
}
