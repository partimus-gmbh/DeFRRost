// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rule of the default instance and the check of the local MAC, which
 * act on the process (see test_bgp_instance_cfg_rules.c and its header):
 * each with each of its results and its exact text, and the check on what
 * it reads, which it leaves as it was.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_global_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define NOT_THERE "Default BGP instance is not there\n"

/* The rule of the default instance: whether the process has one to use. */
static void default_instance_rule_case(const char *name, bool usable, enum bgp_cfg_result want,
				       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_default_instance_rule(usable, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * The adapter of the two commands of the local MAC on a default instance,
 * hidden or not, which it leaves as it was, and on none.
 */
static void local_mac_check_case(const char *name, bool there, bool hidden,
				 enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the structure is large */
	static struct bgp bgp, bgp_before;

	rules_begin(name);
	memset(&bgp, 0, sizeof(bgp));
	bgp.inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	/* another flag of the instance, which the question does not ask for */
	SET_FLAG(bgp.flags, BGP_FLAG_SHUTDOWN);
	if (hidden)
		SET_FLAG(bgp.flags, BGP_FLAG_INSTANCE_HIDDEN);
	memcpy(&bgp_before, &bgp, sizeof(bgp));

	rules_due("the result", bgp_global_local_mac_check(there ? &bgp : NULL, &out), want);
	rules_text_due(&out, text);
	rules_due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_end();
}

void instance_cfg_rules_cases_process(void)
{
	default_instance_rule_case("default instance rule: one to use", true, BGP_CFG_OK, NULL);
	default_instance_rule_case("default instance rule: none to use", false, BGP_CFG_WARNED,
				   NOT_THERE);
	local_mac_check_case("local MAC check: a default instance", true, false, BGP_CFG_OK, NULL);
	local_mac_check_case("local MAC check: a hidden default instance", true, true,
			     BGP_CFG_WARNED, NOT_THERE);
	local_mac_check_case("local MAC check: no default instance", false, false, BGP_CFG_WARNED,
			     NOT_THERE);
}
