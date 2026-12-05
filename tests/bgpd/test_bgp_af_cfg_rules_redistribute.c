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

/* Maximum-paths, nexthop prefer-global, upa. */
#define FD2_UNREACH "% maximum-paths is fixed at 1 for unreachability\n"
#define FD2_LIMIT_5_4                                                                             \
	"% Maxpaths Specified: 5 is > than multipath num specified on bgp command line 4"
#define FD2_NOT_UNICAST	   "% Global UPA origination is only supported for unicast SAFI\n"
#define FD2_NOT_CONFIGURED "% Global UPA origination is not configured\n"

static void fd2_rules(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	redistribute_rule_case("maximum-paths set rule: unreachability before the limit",
			       bgp_af_maximum_paths_set_rule(true, 5, 4, &out), BGP_CFG_REFUSED,
			       &out, FD2_UNREACH);
	redistribute_rule_case("maximum-paths set rule: unreachability within the limit",
			       bgp_af_maximum_paths_set_rule(true, 1, 4, &out), BGP_CFG_REFUSED,
			       &out, FD2_UNREACH);
	redistribute_rule_case("maximum-paths set rule: above the limit",
			       bgp_af_maximum_paths_set_rule(false, 5, 4, &out), BGP_CFG_REFUSED,
			       &out, FD2_LIMIT_5_4);
	redistribute_rule_case("maximum-paths set rule: at the limit",
			       bgp_af_maximum_paths_set_rule(false, 4, 4, &out), BGP_CFG_OK, &out,
			       NULL);
	redistribute_rule_case("maximum-paths unset rule: unreachability",
			       bgp_af_maximum_paths_unset_rule(true, &out), BGP_CFG_REFUSED, &out,
			       FD2_UNREACH);
	redistribute_rule_case("maximum-paths unset rule: another family",
			       bgp_af_maximum_paths_unset_rule(false, &out), BGP_CFG_OK, &out,
			       NULL);

	redistribute_rule_case("nexthop prefer-global rule: a family without it",
			       bgp_af_nexthop_prefer_global_rule(false, &out), BGP_CFG_REFUSED,
			       &out, NULL);
	redistribute_rule_case("nexthop prefer-global rule: a family with it",
			       bgp_af_nexthop_prefer_global_rule(true, &out), BGP_CFG_OK, &out,
			       NULL);

	redistribute_rule_case("upa originate-all set rule: another family",
			       bgp_af_upa_originate_all_set_rule(false, &out), BGP_CFG_REFUSED,
			       &out, FD2_NOT_UNICAST);
	redistribute_rule_case("upa originate-all set rule: unicast",
			       bgp_af_upa_originate_all_set_rule(true, &out), BGP_CFG_OK, &out,
			       NULL);
	redistribute_rule_case("upa originate-all unset rule: not configured",
			       bgp_af_upa_originate_all_unset_rule(false, &out), BGP_CFG_REFUSED,
			       &out, FD2_NOT_CONFIGURED);
	redistribute_rule_case("upa originate-all unset rule: configured",
			       bgp_af_upa_originate_all_unset_rule(true, &out), BGP_CFG_OK, &out,
			       NULL);
}

/*
 * The checks of maximum-paths read the process's multipath_num, which the
 * case sets and puts back. They are handed no instance: the case compares
 * the zeroed instance of redistribute_bgp() anyway, which nothing hands them.
 */
static void fd2_maxpaths_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	unsigned int kept = multipath_num;

	multipath_num = 4;
	redistribute_bgp(VRF_DEFAULT);
	redistribute_check_case("maximum-paths set check: unreachability",
				bgp_af_maximum_paths_set_check(SAFI_UNREACH, 2, &out),
				BGP_CFG_REFUSED, &out, FD2_UNREACH);
	redistribute_check_case("maximum-paths set check: above multipath_num",
				bgp_af_maximum_paths_set_check(SAFI_UNICAST, 5, &out),
				BGP_CFG_REFUSED, &out, FD2_LIMIT_5_4);
	redistribute_check_case("maximum-paths set check: labeled-unicast at multipath_num",
				bgp_af_maximum_paths_set_check(SAFI_LABELED_UNICAST, 4, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("maximum-paths unset check: unreachability",
				bgp_af_maximum_paths_unset_check(SAFI_UNREACH, &out),
				BGP_CFG_REFUSED, &out, FD2_UNREACH);
	redistribute_check_case("maximum-paths unset check: unicast",
				bgp_af_maximum_paths_unset_check(SAFI_UNICAST, &out), BGP_CFG_OK,
				&out, NULL);
	rules_begin("maximum-paths checks: multipath_num as it was");
	rules_due("multipath_num", multipath_num, 4);
	rules_end();
	multipath_num = kept;
}

/* The instance of a check case of upa, with upa originate-all in a family. */
static struct bgp *fd2_upa_bgp(afi_t afi, safi_t safi)
{
	memset(&bgp, 0, sizeof(bgp));
	bgp.vrf_id = VRF_DEFAULT;
	bgp.upa_enabled[afi][safi] = true;
	memcpy(&bgp_before, &bgp, sizeof(bgp));
	return &bgp;
}

static void fd2_checks(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	redistribute_check_case("nexthop prefer-global set check: IPv6 unicast",
				bgp_af_nexthop_prefer_global_set_check(redistribute_bgp(VRF_DEFAULT),
								       AFI_IP6, SAFI_UNICAST, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("nexthop prefer-global set check: IPv6 labeled-unicast",
				bgp_af_nexthop_prefer_global_set_check(redistribute_bgp(VRF_DEFAULT),
								       AFI_IP6,
								       SAFI_LABELED_UNICAST, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("nexthop prefer-global set check: IPv4 unicast",
				bgp_af_nexthop_prefer_global_set_check(redistribute_bgp(VRF_DEFAULT),
								       AFI_IP, SAFI_UNICAST, &out),
				BGP_CFG_REFUSED, &out, NULL);
	redistribute_check_case("nexthop prefer-global set check: IPv6 vpn",
				bgp_af_nexthop_prefer_global_set_check(redistribute_bgp(VRF_DEFAULT),
								       AFI_IP6, SAFI_MPLS_VPN,
								       &out),
				BGP_CFG_REFUSED, &out, NULL);
	redistribute_check_case("nexthop prefer-global unset check: IPv6 multicast",
				bgp_af_nexthop_prefer_global_unset_check(redistribute_bgp(
										 VRF_DEFAULT),
									 AFI_IP6, SAFI_MULTICAST,
									 &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("nexthop prefer-global unset check: IPv6 unreachability",
				bgp_af_nexthop_prefer_global_unset_check(redistribute_bgp(
										 VRF_DEFAULT),
									 AFI_IP6, SAFI_UNREACH,
									 &out),
				BGP_CFG_REFUSED, &out, NULL);
	redistribute_check_case("nexthop prefer-global set check: no instance",
				bgp_af_nexthop_prefer_global_set_check(NULL, AFI_IP6, SAFI_UNICAST,
								       &out),
				BGP_CFG_REFUSED, &out, NULL);
	redistribute_check_case("nexthop prefer-global unset check: no instance",
				bgp_af_nexthop_prefer_global_unset_check(NULL, AFI_IP6,
									 SAFI_UNICAST, &out),
				BGP_CFG_REFUSED, &out, NULL);

	redistribute_bgp(VRF_DEFAULT);
	redistribute_check_case("upa originate-all set check: unicast",
				bgp_af_upa_originate_all_set_check(SAFI_UNICAST, &out), BGP_CFG_OK,
				&out, NULL);
	redistribute_check_case("upa originate-all set check: multicast",
				bgp_af_upa_originate_all_set_check(SAFI_MULTICAST, &out),
				BGP_CFG_REFUSED, &out, FD2_NOT_UNICAST);
	redistribute_check_case("upa originate-all unset check: configured",
				bgp_af_upa_originate_all_unset_check(fd2_upa_bgp(AFI_IP6,
										 SAFI_UNICAST),
								     AFI_IP6, SAFI_UNICAST, &out),
				BGP_CFG_OK, &out, NULL);
	redistribute_check_case("upa originate-all unset check: configured in another afi",
				bgp_af_upa_originate_all_unset_check(fd2_upa_bgp(AFI_IP6,
										 SAFI_UNICAST),
								     AFI_IP, SAFI_UNICAST, &out),
				BGP_CFG_REFUSED, &out, FD2_NOT_CONFIGURED);
	redistribute_check_case("upa originate-all unset check: nothing configured",
				bgp_af_upa_originate_all_unset_check(redistribute_bgp(VRF_DEFAULT),
								     AFI_IP, SAFI_UNICAST, &out),
				BGP_CFG_REFUSED, &out, FD2_NOT_CONFIGURED);
}

void af_cfg_rules_cases_redistribute(void)
{
	redistribute_rules();
	redistribute_checks();
	fd2_rules();
	fd2_maxpaths_checks();
	fd2_checks();
}
