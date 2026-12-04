// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the address-family area (bgp_af_cfg.h) for the
 * redistribution, maximum-paths, prefer-global and upa of an address family,
 * in the program test_bgp_af_cfg_rules (the frame is test_bgp_cfg_rules.h).
 * Every rule with each of its results and its exact text, the order of the
 * two refusals of the IPv6 rule of table-direct, and the two checks of that
 * rule on an instance that is nothing but a zeroed structure with its VRF ID
 * set by hand: the result, the text, and every byte of the instance as it
 * was before the check.
 */

#include <zebra.h>

#ifdef GNU_LINUX
#include <linux/rtnetlink.h> //RT_TABLE_XXX
#endif

#include "printfrr.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"

#include "tests/bgpd/test_bgp_af_cfg_rules.h"

#define VRF_ONLY "% Only default BGP instance can use 'table-direct'\n"

static struct bgp bgp;
static struct bgp bgp_before;

/* The text of the table rule for a table: the bytes of the classic CLI. */
static const char *redistribute_table_text(unsigned int table_id)
{
	static char text[80];

	snprintfrr(text, sizeof(text), "%% 'table-direct', can not use %u routing table\n",
		   table_id);
	return text;
}

static void redistribute_rule_case(const char *name, enum bgp_cfg_result got,
				   enum bgp_cfg_result want, struct bgp_cfg_out *out,
				   const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_end();
}

static void redistribute_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char main_text[80];

	/* the two numbers that the rule refuses are one on a system without netlink */
	strlcpy(main_text, redistribute_table_text(RT_TABLE_MAIN), sizeof(main_text));

	redistribute_rule_case("redistribute table-direct rule: the main table",
			       bgp_af_redistribute_table_direct_rule(RT_TABLE_MAIN, &out),
			       BGP_CFG_REFUSED, &out, main_text);
	redistribute_rule_case("redistribute table-direct rule: the local table",
			       bgp_af_redistribute_table_direct_rule(RT_TABLE_LOCAL, &out),
			       BGP_CFG_REFUSED, &out, redistribute_table_text(RT_TABLE_LOCAL));
	redistribute_rule_case("redistribute table-direct rule: another table",
			       bgp_af_redistribute_table_direct_rule(100, &out), BGP_CFG_OK, &out,
			       NULL);
	redistribute_rule_case("redistribute table-direct rule: the highest table",
			       bgp_af_redistribute_table_direct_rule(65535, &out), BGP_CFG_OK,
			       &out, NULL);

	redistribute_rule_case("ipv6 table-direct rule: another VRF, the main table",
			       bgp_af_redistribute_ipv6_table_direct_rule(false, RT_TABLE_MAIN,
									  &out),
			       BGP_CFG_REFUSED, &out, VRF_ONLY);
	redistribute_rule_case("ipv6 table-direct rule: another VRF, another table",
			       bgp_af_redistribute_ipv6_table_direct_rule(false, 100, &out),
			       BGP_CFG_REFUSED, &out, VRF_ONLY);
	redistribute_rule_case("ipv6 table-direct rule: the default VRF, the main table",
			       bgp_af_redistribute_ipv6_table_direct_rule(true, RT_TABLE_MAIN,
									  &out),
			       BGP_CFG_REFUSED, &out, main_text);
	redistribute_rule_case("ipv6 table-direct rule: the default VRF, the local table",
			       bgp_af_redistribute_ipv6_table_direct_rule(true, RT_TABLE_LOCAL,
									  &out),
			       BGP_CFG_REFUSED, &out, redistribute_table_text(RT_TABLE_LOCAL));
	redistribute_rule_case("ipv6 table-direct rule: the default VRF, another table",
			       bgp_af_redistribute_ipv6_table_direct_rule(true, 100, &out),
			       BGP_CFG_OK, &out, NULL);
}

/* The instance of a check case, in the VRF vrf_id. */
static struct bgp *redistribute_bgp(vrf_id_t vrf_id)
{
	memset(&bgp, 0, sizeof(bgp));
	bgp.vrf_id = vrf_id;
	memcpy(&bgp_before, &bgp, sizeof(bgp));
	return &bgp;
}

static void redistribute_check_case(const char *name, enum bgp_cfg_result got,
				    enum bgp_cfg_result want, struct bgp_cfg_out *out,
				    const char *text)
{
	rules_begin(name);
	rules_due("the result", got, want);
	rules_text_due(out, text);
	rules_due("the instance changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_end();
}

static void redistribute_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char main_text[80];

	strlcpy(main_text, redistribute_table_text(RT_TABLE_MAIN), sizeof(main_text));

	redistribute_check_case("ipv6 table-direct set check: the default VRF",
				bgp_af_redistribute_ipv6_table_direct_set_check(redistribute_bgp(
											VRF_DEFAULT),
										100, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("ipv6 table-direct set check: the default VRF, the main table",
				bgp_af_redistribute_ipv6_table_direct_set_check(redistribute_bgp(
											VRF_DEFAULT),
										RT_TABLE_MAIN,
										&out),
				BGP_CFG_REFUSED, &out, main_text);
	redistribute_check_case("ipv6 table-direct set check: a VRF without an ID",
				bgp_af_redistribute_ipv6_table_direct_set_check(redistribute_bgp(
											VRF_UNKNOWN),
										100, &out),
				BGP_CFG_REFUSED, &out, VRF_ONLY);
	redistribute_check_case("ipv6 table-direct set check: a VRF with an ID",
				bgp_af_redistribute_ipv6_table_direct_set_check(redistribute_bgp(5),
										RT_TABLE_MAIN,
										&out),
				BGP_CFG_REFUSED, &out, VRF_ONLY);
	redistribute_check_case("ipv6 table-direct unset check: the default VRF",
				bgp_af_redistribute_ipv6_table_direct_unset_check(redistribute_bgp(
											  VRF_DEFAULT),
										  100, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("ipv6 table-direct unset check: the default VRF, the main table",
				bgp_af_redistribute_ipv6_table_direct_unset_check(redistribute_bgp(
											  VRF_DEFAULT),
										  RT_TABLE_MAIN,
										  &out),
				BGP_CFG_REFUSED, &out, main_text);
	redistribute_check_case("ipv6 table-direct unset check: a VRF without an ID",
				bgp_af_redistribute_ipv6_table_direct_unset_check(redistribute_bgp(
											  VRF_UNKNOWN),
										  100, &out),
				BGP_CFG_REFUSED, &out, VRF_ONLY);
}

void af_cfg_rules_cases_redistribute(void)
{
	redistribute_rules();
	redistribute_checks();
}
