// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the timers of an instance (see
 * test_bgp_instance_cfg_rules.c and its header): the holdtime of
 * `timers bgp`.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define HOLDTIME_REFUSED "% hold time value must be either 0 or greater than 3\n"

/* The rule of `timers bgp`: the holdtime alone. */
static void holdtime_rule_case(const char *says, uint32_t holdtime, enum bgp_cfg_result want,
			       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "timers rule: %s", says);
	rules_begin(name);
	rules_due("the result", bgp_timers_set_rule(holdtime, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

static void timers_cases(void)
{
	holdtime_rule_case("a holdtime of 0", 0, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 1", 1, BGP_CFG_REFUSED, HOLDTIME_REFUSED);
	holdtime_rule_case("a holdtime of 2", 2, BGP_CFG_REFUSED, HOLDTIME_REFUSED);
	/* the text says greater than 3, and 3 is taken */
	holdtime_rule_case("a holdtime of 3", 3, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 4", 4, BGP_CFG_OK, NULL);
	holdtime_rule_case("a holdtime of 65535", 65535, BGP_CFG_OK, NULL);
}

void instance_cfg_rules_cases_timers(void)
{
	timers_cases();
}
