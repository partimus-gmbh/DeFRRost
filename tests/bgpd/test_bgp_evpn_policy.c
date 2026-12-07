// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The primitives of the EVPN objects, seen through the calls they
 * make: every case gives one command through the classic CLI (or, where
 * marked, calls a primitive directly) and counts the withdrawals,
 * advertisements, installs and messages per kind. A change of one field
 * makes the calls of that field only; an equal set makes none. The total
 * of all stand-ins is compared too, so an unexpected call fails the case.
 *
 * The stand-ins: test_bgp_evpn_policy.h.
 *
 * The fixture, made by commands: the default instance 65001 with router-id
 * 10.0.0.1 and advertise-all-vni (EVPN on), its VNI 100; the VRF instance
 * RED (its VRF does not exist, EVPN off) with the EVPN address family. A
 * case that needs a live VNI sets VNI_FLAG_LIVE by hand and clears it
 * after.
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_rd.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_evpn_policy.h"

#define INST_DEF "router bgp 65001"
#define INST_RED "router bgp 65001 vrf RED"
#define EVPN	 "address-family l2vpn evpn"
#define VNI_DEF	 "vni 100"
#define MISMATCH "% Value does not match with config\n"

static struct bgp *def, *red;
static struct bgpevpn *vni100;

/* The kinds of calls, counted per command. */
enum callee {
	C_RD_WITHDRAW,
	C_RD_ADVERTISE,
	C_UNINSTALL,
	C_INSTALL,
	C_EXPORT,
	C_FLOOD,
	C_SUBNET,
	C_VRF_RD_WITHDRAW,
	C_VRF_RD_ADVERTISE,
	C_VRF_ROUTES,
	C_VNI_ROUTES,
	C_DAD,
	C_EAD_RX,
	C_EAD_TX,
	C_L3NHG,
	C_FRAG,
	C_ALL_VNI,
	C_CLEANUP,
	C_SOO,
	C_N,
};

static const char *const callee_name[C_N] = {
	[C_RD_WITHDRAW] = "bgp_evpn_handle_rd_change(withdraw)",
	[C_RD_ADVERTISE] = "bgp_evpn_handle_rd_change(advertise)",
	[C_UNINSTALL] = "bgp_evpn_uninstall_routes",
	[C_INSTALL] = "bgp_evpn_install_routes",
	[C_EXPORT] = "bgp_evpn_handle_export_rt_change",
	[C_FLOOD] = "bgp_evpn_flood_control_change",
	[C_SUBNET] = "bgp_zebra_advertise_subnet",
	[C_VRF_RD_WITHDRAW] = "bgp_evpn_handle_vrf_rd_change(withdraw)",
	[C_VRF_RD_ADVERTISE] = "bgp_evpn_handle_vrf_rd_change(advertise)",
	[C_VRF_ROUTES] = "update_advertise_vrf_routes",
	[C_VNI_ROUTES] = "update_routes_for_vni",
	[C_DAD] = "bgp_zebra_dup_addr_detection",
	[C_EAD_RX] = "bgp_evpn_switch_ead_evi_rx",
	[C_EAD_TX] = "bgp_evpn_switch_ead_evi_tx",
	[C_L3NHG] = "bgp_evpn_mh_use_l3nhg_change",
	[C_FRAG] = "bgp_evpn_mh_evi_per_es_frag_change",
	[C_ALL_VNI] = "bgp_zebra_advertise_all_vni",
	[C_CLEANUP] = "bgp_evpn_cleanup_on_disable",
	[C_SOO] = "bgp_evpn_handle_global_macvrf_soo_change",
};

static int counted[C_N];

static void count(enum callee c, struct bgp *bgp)
{
	if (!probe_running())
		return;
	counted[c]++;
	probe_note_call(callee_name[c], bgp);
}

static void counts_reset(void)
{
	memset(counted, 0, sizeof(counted));
}

/* The stand-ins. */

void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct bgpevpn *vpn, int withdraw)
{
	count(withdraw ? C_RD_WITHDRAW : C_RD_ADVERTISE, bgp);
}

int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	count(C_INSTALL, bgp);
	return 0;
}

int __wrap_bgp_evpn_uninstall_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	count(C_UNINSTALL, bgp);
	return 0;
}

int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct bgpevpn *vpn)
{
	count(C_EXPORT, bgp);
	return 0;
}

void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp)
{
	count(C_FLOOD, bgp);
}

int __wrap_bgp_zebra_advertise_subnet(struct bgp *bgp, int advertise, vni_t vni)
{
	count(C_SUBNET, bgp);
	return 0;
}

void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw)
{
	count(withdraw ? C_VRF_RD_WITHDRAW : C_VRF_RD_ADVERTISE, bgp_vrf);
}

void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	count(C_VRF_ROUTES, bgp_vrf);
}

int __wrap_update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	count(C_VNI_ROUTES, bgp);
	return 0;
}

int __wrap_bgp_zebra_dup_addr_detection(struct bgp *bgp)
{
	count(C_DAD, bgp);
	return 0;
}

void __wrap_bgp_evpn_switch_ead_evi_rx(void)
{
	count(C_EAD_RX, NULL);
}

void __wrap_bgp_evpn_switch_ead_evi_tx(void)
{
	count(C_EAD_TX, NULL);
}

int __wrap_bgp_zebra_advertise_all_vni(struct bgp *bgp, int advertise)
{
	count(C_ALL_VNI, bgp);
	return 0;
}

void __wrap_bgp_evpn_cleanup_on_disable(struct bgp *bgp)
{
	count(C_CLEANUP, bgp);
}

void __wrap_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp, struct ecommunity *new_soo)
{
	count(C_SOO, bgp);
	/* the real one takes new_soo: the set is not given in this program */
	if (new_soo)
		ecommunity_free(&new_soo);
}

void __wrap_bgp_evpn_mh_use_l3nhg_change(bool use)
{
	count(C_L3NHG, NULL);
	__real_bgp_evpn_mh_use_l3nhg_change(use);
}

void __wrap_bgp_evpn_mh_evi_per_es_frag_change(uint32_t limit)
{
	count(C_FRAG, NULL);
	__real_bgp_evpn_mh_evi_per_es_frag_change(limit);
}

/* The frame. */

static void on_command(void)
{
	counts_reset();
}

/* The counts of the last command are due's, and no other stand-in ran. */
static void counts_due(const int *due)
{
	int total = 0;
	int c;

	for (c = 0; c < C_N; c++) {
		probe_due("after it", callee_name[c], counted[c], due[c]);
		total += due[c];
	}
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), total);
}

/* The same for a direct call of a primitive: the program's counts only. */
static void direct_counts_due(const int *due)
{
	int c;

	for (c = 0; c < C_N; c++)
		probe_due("after it", callee_name[c], counted[c], due[c]);
}

/* lines one after the other in a session of their own, unrecorded: the last result. */
static int setup_lines(const char *const *lines, int n)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;
	int i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	for (i = 0; i < n && ret == CMD_SUCCESS; i++)
		if (lines[i])
			ret = probe_execute(vty, lines[i]);
	vty_close(vty);
	return ret;
}

/* line in the node of vni_line (NULL: the EVPN node) of instance, unrecorded: it has to succeed. */
static void configure(const char *instance, const char *vni_line, const char *line)
{
	const char *lines[4] = { instance, EVPN, vni_line, line };

	if (setup_lines(lines, 4) == CMD_SUCCESS)
		return;
	printf("%s, %s, %s: no success\n", instance, vni_line ? vni_line : "-", line ? line : "-");
	exit(2);
}

static void live(struct bgpevpn *vpn, bool on)
{
	if (on)
		SET_FLAG(vpn->flags, VNI_FLAG_LIVE);
	else
		UNSET_FLAG(vpn->flags, VNI_FLAG_LIVE);
}

/* The name of the next case where it is not its line (an RD that the run computes). */
static const char *case_name;

/*
 * One case: line in the node of vni_line (NULL: the EVPN node) of
 * instance, recorded. Its result, what it printed and its counts.
 */
static void one_case(const char *instance, const char *vni_line, const char *line,
		     const char *start, int want_ret, const char *text, const int *due)
{
	const char *lines[3] = { EVPN, vni_line ? vni_line : line, line };
	int results[3] = { CMD_SUCCESS, CMD_SUCCESS, CMD_SUCCESS };
	int n = vni_line ? 3 : 2;

	probe_call(line);
	probe_session(instance, lines, n, results);
	probe_due(EVPN, "the result of the entry", results[0], CMD_SUCCESS);
	if (vni_line)
		probe_due(vni_line, "the result of the entry", results[1], CMD_SUCCESS);
	probe_due("after it", "the result", results[n - 1], want_ret);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
	counts_due(due);
	probe_end_case(case_name ? case_name : line, start);
	case_name = NULL;
}

#define DUE(...) ((const int[C_N]){ __VA_ARGS__ })
#define NONE	 DUE([C_RD_WITHDRAW] = 0)

/* The RD of VNI 100: one change per value, a mark alone without routes (B-a). */
static void vni_rd_cases(void)
{
	char auto_rd[64];

	snprintfrr(auto_rd, sizeof(auto_rd), "rd 10.0.0.1:%u", vni100->rd_id);
	live(vni100, true);
	one_case(INST_DEF, VNI_DEF, "rd 65001:5", "another value, live", CMD_SUCCESS, "",
		 DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1));
	one_case(INST_DEF, VNI_DEF, "rd 65001:5", "the same, live", CMD_SUCCESS, "", NONE);
	one_case(INST_DEF, VNI_DEF, "no rd", "back to the auto RD, live", CMD_SUCCESS, "",
		 DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1));
	case_name = "rd <the auto RD>";
	one_case(INST_DEF, VNI_DEF, auto_rd, "the value of the auto RD, live", CMD_SUCCESS, "",
		 NONE);
	probe_due(auto_rd, "the RD not stored as configured", !is_rd_configured(vni100), false);
	probe_end_case("rd <the auto RD>", "stored as configured");
	one_case(INST_DEF, VNI_DEF, "no rd", "configured with the auto value, live", CMD_SUCCESS,
		 "", NONE);
	live(vni100, false);
}

/* Route targets: import alone installs only; a list is one change (B-g). */
static void vni_rt_cases(void)
{
	live(vni100, true);
	one_case(INST_DEF, VNI_DEF, "route-target import 65001:1", "import only, live",
		 CMD_SUCCESS, "", DUE([C_UNINSTALL] = 1, [C_INSTALL] = 1));
	one_case(INST_DEF, VNI_DEF, "route-target export 65001:3 65001:4", "a list of two, live",
		 CMD_SUCCESS, "", DUE([C_EXPORT] = 1));
	one_case(INST_DEF, VNI_DEF, "route-target both 65001:5 65001:5",
		 "both, a list with one twice, live", CMD_WARNING,
		 "% RT specified already configured for this VNI: 65001:5\n",
		 DUE([C_UNINSTALL] = 1, [C_INSTALL] = 1, [C_EXPORT] = 1));
	one_case(INST_DEF, VNI_DEF, "no route-target export 65001:3 65001:4",
		 "no export, a list of two, live", CMD_SUCCESS, "", DUE([C_EXPORT] = 1));
	configure(INST_DEF, VNI_DEF, "no route-target import");
	configure(INST_DEF, VNI_DEF, "no route-target export");
	live(vni100, false);
}

/* Flooding of the VNI: an equal set, and a removal of another mode (B-d). */
static void vni_flooding_cases(void)
{
	one_case(INST_DEF, VNI_DEF, "flooding disable", "inherited", CMD_SUCCESS, "",
		 DUE([C_FLOOD] = 1));
	one_case(INST_DEF, VNI_DEF, "flooding disable", "the same", CMD_SUCCESS, "", NONE);
	one_case(INST_DEF, VNI_DEF, "no flooding head-end-replication", "disable set", CMD_SUCCESS,
		 MISMATCH, NONE);
	probe_due("after it", "the mode", vni100->vxlan_flood_ctrl, VXLAN_FLOOD_DISABLED);
	probe_end_case("no flooding head-end-replication", "the mode kept");
	one_case(INST_DEF, VNI_DEF, "no flooding disable", "disable set", CMD_SUCCESS, "",
		 DUE([C_FLOOD] = 1));
}

/* no vni of a live VNI: the empty want in one change, the subnet too. */
static void no_vni_case(void)
{
	configure(INST_DEF, VNI_DEF, "rd 65001:6");
	configure(INST_DEF, VNI_DEF, "route-target import 65001:1");
	configure(INST_DEF, VNI_DEF, "advertise-subnet");
	configure(INST_DEF, VNI_DEF, "flooding disable");
	live(vni100, true);
	one_case(INST_DEF, NULL, "no vni 100", "configured with every setting, live", CMD_SUCCESS,
		 "",
		 DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1, [C_UNINSTALL] = 1, [C_INSTALL] = 1,
		     [C_FLOOD] = 1, [C_SUBNET] = 1));
	probe_due("after it", "the VNI gone", bgp_evpn_lookup_vni(def, 100) != vni100, false);
	probe_due("after it", "the subnet advertised", vni100->advertise_subnet, 0);
	probe_due("after it", "configured", CHECK_FLAG(vni100->flags, VNI_FLAG_CFGD), 0);
	probe_due("after it", "the RD configured", is_rd_configured(vni100), 0);
	probe_due("after it", "an import route target",
		  bgp_evpn_cfgd_rt_slu_count(&vni100->rt_config->cfgd_import), 0);
	probe_end_case("no vni 100", "the learnt VNI kept");
	live(vni100, false);
	configure(INST_DEF, NULL, VNI_DEF);
}

/* The format of one VNI apart from its instance, and the classic copy. */
static void vni_format_cases(void)
{
	struct bgp_evpn_vni_want want;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct ecommunity_val eval;

	live(vni100, true);
	probe_call("the export format of VNI 100 alone");
	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_export = true;
	counts_reset();
	probe_set_running(true);
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	probe_set_running(false);
	bgp_evpn_vni_want_fini(&want);
	direct_counts_due(DUE([C_EXPORT] = 1));
	probe_due("after it", "the instance's format", def->autort_rfc8365_export, false);
	encode_route_target_as(65001 & 0xFFFF, 100 | EVPN_AUTORT_VXLAN, &eval, true);
	fq_rt = bgp_evpn_effective_fq_rt_slu_first(&vni100->effective_fq_export_rts);
	probe_due("after it", "the auto export RT not of RFC 8365",
		  !fq_rt || memcmp(&fq_rt->ecom_val, &eval, sizeof(eval)) != 0, false);
	probe_end_case("the export format of VNI 100 alone", "the primitive, live");

	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_export = false;
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	bgp_evpn_vni_want_fini(&want);

	/* a manual route target in each direction: no auto route target in effect */
	configure(INST_DEF, VNI_DEF, "route-target both 65001:6");
	probe_call("the formats of VNI 100 under manual route targets");
	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_import = true;
	want.rfc8365_export = true;
	counts_reset();
	probe_set_running(true);
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	probe_set_running(false);
	bgp_evpn_vni_want_fini(&want);
	direct_counts_due(NONE);
	probe_due("after it", "the VNI's export format", vni100->autort_rfc8365_export, true);
	probe_due("after it", "the effective export route targets",
		  bgp_evpn_effective_fq_rt_slu_count(&vni100->effective_fq_export_rts), 1);
	probe_end_case("the formats of VNI 100 under manual route targets",
		       "no auto route target in effect, live");
	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_import = false;
	want.rfc8365_export = false;
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	bgp_evpn_vni_want_fini(&want);
	configure(INST_DEF, VNI_DEF, "no route-target both 65001:6");
	live(vni100, false);

	probe_call("autort rfc8365-compatible of the instance");
	bgp_evpn_autort_rfc8365_set(def, true, true);
	probe_due("after it", "the VNI's import format", vni100->autort_rfc8365_import, true);
	probe_due("after it", "the VNI's export format", vni100->autort_rfc8365_export, true);
	bgp_evpn_autort_rfc8365_unset(def, true, true);
	probe_due("after the removal", "the VNI's import format", vni100->autort_rfc8365_import,
		  false);
	probe_due("after the removal", "the VNI's export format", vni100->autort_rfc8365_export,
		  false);
	probe_end_case("autort rfc8365-compatible of the instance", "copied to the VNI");
}

/* The domain: flooding, DAD, the MH settings. */
static void domain_cases(void)
{
	one_case(INST_DEF, NULL, "flooding disable", "head-end-replication set", CMD_SUCCESS, "",
		 DUE([C_FLOOD] = 1));
	one_case(INST_DEF, NULL, "no flooding head-end-replication", "disable set in the instance",
		 CMD_SUCCESS, MISMATCH, NONE);
	probe_due("after it", "the mode", def->vxlan_flood_ctrl, VXLAN_FLOOD_DISABLED);
	probe_end_case("no flooding head-end-replication", "the instance's mode kept");
	one_case(INST_DEF, NULL, "no flooding disable", "disable set in the instance", CMD_SUCCESS,
		 "", DUE([C_FLOOD] = 1));

	one_case(INST_DEF, NULL, "dup-addr-detection max-moves 7 time 70", "the defaults",
		 CMD_SUCCESS, "", DUE([C_DAD] = 1));
	one_case(INST_DEF, NULL, "no dup-addr-detection max-moves 7 time 71", "the time differs",
		 CMD_SUCCESS, MISMATCH, NONE);
	probe_due("after it", "the maximum of moves", def->evpn_info->dad_max_moves, 7);
	probe_end_case("no dup-addr-detection max-moves 7 time 71", "nothing reset");
	one_case(INST_DEF, NULL, "no dup-addr-detection max-moves 7 time 70", "both match",
		 CMD_SUCCESS, "", DUE([C_DAD] = 1));
	one_case(INST_DEF, NULL, "dup-addr-detection", "on with the defaults", CMD_SUCCESS, "",
		 NONE);

	one_case(INST_DEF, NULL, "no use-es-l3nhg", "on", CMD_SUCCESS, "", DUE([C_L3NHG] = 1));
	one_case(INST_DEF, NULL, "no use-es-l3nhg", "off", CMD_SUCCESS, "", NONE);
	one_case(INST_DEF, NULL, "use-es-l3nhg", "off", CMD_SUCCESS, "", DUE([C_L3NHG] = 1));

	one_case(INST_DEF, NULL, "disable-ead-evi-rx", "enabled", CMD_SUCCESS, "",
		 DUE([C_EAD_RX] = 1));
	one_case(INST_DEF, NULL, "disable-ead-evi-rx", "disabled", CMD_SUCCESS, "", NONE);
	one_case(INST_DEF, NULL, "no disable-ead-evi-rx", "disabled", CMD_SUCCESS, "",
		 DUE([C_EAD_RX] = 1));

	one_case(INST_DEF, NULL, "ead-es-frag evi-limit 10", "the default", CMD_SUCCESS, "",
		 DUE([C_FRAG] = 1));
	one_case(INST_DEF, NULL, "no ead-es-frag evi-limit 20", "10 set", CMD_SUCCESS, MISMATCH,
		 NONE);
	probe_due("after it", "the limit", bgp_mh_info->evi_per_es_frag, 10);
	probe_end_case("no ead-es-frag evi-limit 20", "the limit kept");
	one_case(INST_DEF, NULL, "no ead-es-frag evi-limit 10", "10 set", CMD_SUCCESS, "",
		 DUE([C_FRAG] = 1));
}

/* mac-vrf soo: the removal's unit (B-k) and its value (B-d). */
static void soo_cases(void)
{
	one_case(INST_RED, NULL, "no mac-vrf soo", "in RED", CMD_WARNING_CONFIG_FAILED,
		 "% Please configure MAC-VRF SoO in the EVPN underlay: VRF default\n", NONE);

	def->evpn_info->soo = ecommunity_str2com("65001:9", ECOMMUNITY_SITE_ORIGIN, 0);
	assert(def->evpn_info->soo);
	one_case(INST_DEF, NULL, "no mac-vrf soo 65001:8", "65001:9 set", CMD_SUCCESS, MISMATCH,
		 NONE);
	one_case(INST_DEF, NULL, "no mac-vrf soo 65001:9", "65001:9 set", CMD_SUCCESS, "",
		 DUE([C_SOO] = 1));
	/* the stand-in did not run the change: the program takes the value back */
	ecommunity_free(&def->evpn_info->soo);
}

/* advertise-all-vni: an equal set (B-f), a removal in another instance (B-e). */
static void advertise_all_vni_cases(void)
{
	one_case(INST_DEF, NULL, "advertise-all-vni", "on", CMD_SUCCESS, "", NONE);
	one_case(INST_RED, NULL, "no advertise-all-vni", "off in RED, on in the default",
		 CMD_SUCCESS, "", NONE);
	probe_due("after it", "the EVPN instance being another", bgp_get_evpn() != def, false);
	probe_due("after it", "advertise-all-vni of the default", def->advertise_all_vni, 1);
	probe_end_case("no advertise-all-vni", "the EVPN instance kept");
}

/* The IP-VRF RED: its RD and its primary IP and MAC. */
static void vrf_cases(void)
{
	char auto_rd[64], no_auto_rd[64];

	one_case(INST_RED, NULL, "rd 65001:77", "auto", CMD_SUCCESS, "",
		 DUE([C_VRF_RD_WITHDRAW] = 1, [C_VRF_RD_ADVERTISE] = 1));
	one_case(INST_RED, NULL, "no rd 65001:77", "65001:77", CMD_SUCCESS, "",
		 DUE([C_VRF_RD_WITHDRAW] = 1, [C_VRF_RD_ADVERTISE] = 1));
	snprintfrr(auto_rd, sizeof(auto_rd), "rd 10.0.0.1:%u", red->vrf_rd_id);
	snprintfrr(no_auto_rd, sizeof(no_auto_rd), "no %s", auto_rd);
	case_name = "rd <the auto RD>";
	one_case(INST_RED, NULL, auto_rd, "the value of the auto RD", CMD_SUCCESS, "", NONE);
	probe_due("after it", "the RD not stored as configured",
		  !CHECK_FLAG(red->vrf_flags, BGP_VRF_RD_CFGD), false);
	probe_end_case("rd <the auto RD>", "stored as configured in RED");
	case_name = "no rd <the auto RD>";
	one_case(INST_RED, NULL, no_auto_rd, "configured with the auto value", CMD_SUCCESS, "",
		 NONE);

	one_case(INST_RED, NULL, "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:01", "off",
		 CMD_SUCCESS, "", DUE([C_VRF_ROUTES] = 1));
	one_case(INST_RED, NULL, "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02",
		 "the same IP, another MAC", CMD_SUCCESS, "", DUE([C_VRF_ROUTES] = 1));
	probe_due("after it", "the advertised MAC being another",
		  red->evpn_info->pip_rmac.octet[5] != 2, false);
	probe_end_case("advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02", "the MAC advertised");
	one_case(INST_RED, NULL, "advertise-pip ip 10.1.1.1 mac 00:00:00:00:00:02", "the same",
		 CMD_SUCCESS, "", NONE);
	one_case(INST_RED, NULL, "advertise-pip ip 10.1.1.2 mac 00:00:00:00:00:02",
		 "another IP, the same MAC", CMD_SUCCESS, "", DUE([C_VRF_ROUTES] = 1));
	one_case(INST_RED, NULL, "no advertise-pip", "on", CMD_SUCCESS, "",
		 DUE([C_VRF_ROUTES] = 1));
}

/* An L3VNI delete of another L3VNI than the bound one. */
static void l3vni_delete_case(void)
{
	int ret;

	probe_call("an L3VNI delete of 4002, 4001 bound");
	def->l3vni = 4001;
	ret = bgp_evpn_local_l3vni_del(4002, VRF_DEFAULT);
	probe_due("after it", "the result", ret, 0);
	probe_due("after it", "the bound L3VNI", def->l3vni, 4001);
	def->l3vni = 0;
	probe_end_case("an L3VNI delete of 4002", "4001 bound");
}

/*
 * Sessions and wildcards: a session that stayed in the node of a live VNI another session removed,
 * a wildcard route target handed to the route target setters for export,
 * and the VNI of `no vni` looked up once.
 */

/* The text of bgp_evpn_rt_wildcard_rule() and of the command's parser. */
#define WILDCARD_TEXT "% Wildcard '*' only applicable for import: *:5\n"

static int lookups;

struct bgpevpn *__wrap_bgp_evpn_lookup_vni(struct bgp *bgp, vni_t vni)
{
	if (probe_running())
		lookups++;
	return __real_bgp_evpn_lookup_vni(bgp, vni);
}

/*
 * Session A stays in the node of VNI 100, live; session B gives `no vni
 * 100` (the VNI stays, learnt); A gives line. The change of A marks the
 * VNI configured again, as entering the node does. Each
 * command of the node that reaches the VNI's change, one after the other.
 */
static void saved_session_cases(void)
{
	static const char *const lines[] = {
		"rd 65001:99",
		"route-target import 65001:7",
		"auto-route-target import add-always",
		"flooding disable",
		"advertise-subnet",
	};
	static const char *const a_lines[] = { INST_DEF, EVPN, VNI_DEF };
	static const char *const b_lines[] = { INST_DEF, EVPN, "no vni 100" };
	struct vty *vty_a = vty_new();
	size_t i, j;
	int ret;

	live(vni100, true);
	vty_a->type = VTY_TERM;
	vty_a->node = CONFIG_NODE;
	for (j = 0; j < array_size(a_lines); j++)
		assert(probe_execute(vty_a, a_lines[j]) == CMD_SUCCESS);

	for (i = 0; i < array_size(lines); i++) {
		probe_call(lines[i]);
		ret = setup_lines(b_lines, array_size(b_lines));
		probe_due("no vni 100 in session B", "the result", ret, CMD_SUCCESS);
		probe_due("no vni 100 in session B", "the VNI kept",
			  bgp_evpn_lookup_vni(def, 100) != vni100, false);
		probe_due("no vni 100 in session B", "configured",
			  !!CHECK_FLAG(vni100->flags, VNI_FLAG_CFGD), false);

		ret = probe_execute(vty_a, lines[i]);
		probe_due("after it", "the result", ret, CMD_SUCCESS);
		probe_due("after it", "configured", !!CHECK_FLAG(vni100->flags, VNI_FLAG_CFGD),
			  true);
		probe_end_case(lines[i], "in a session that stayed in the node, after no vni");
	}

	vty_close(vty_a);
	/* back to the fixture: the empty VNI, configured, not live */
	assert(setup_lines(b_lines, array_size(b_lines)) == CMD_SUCCESS);
	live(vni100, false);
	configure(INST_DEF, NULL, VNI_DEF);
}

/* A route target of str, a wildcard when wildcard (str then is 0:NN). */
static struct bgp_evpn_cfgd_rt *rt_of(const char *str, bool wildcard)
{
	struct ecommunity *ecom = ecommunity_str2com(str, ECOMMUNITY_ROUTE_TARGET, 0);
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	assert(ecom);
	cfgd_rt = bgp_evpn_cfgd_rt_from_ecom(ecom, wildcard);
	ecommunity_free(&ecom);
	assert(cfgd_rt);
	return cfgd_rt;
}

/* The route targets of a configuration: the import count, the export count * 256. */
static uint64_t rt_counts(const struct bgp_evpn_rt_config *rt_config)
{
	return bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import) |
	       (bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export) << 8);
}

/*
 * One direct call of a route target list setter with 65001:20 and the
 * wildcard *:5, for vni100 (vrf NULL) or for the IP-VRF vrf: the whole
 * list is refused with the text of the wildcard, nothing changes, every
 * entry is taken.
 */
static void wildcard_case(struct bgp *vrf, enum bgp_evpn_rt_direction direction, bool add,
			  const char *start)
{
	static const char *const names[] = { "65001:20", "*:5" };
	struct bgp_evpn_cfgd_rt *cfgd_rts[2];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct bgp_evpn_rt_config *rt_config = vrf ? vrf->vrf_route_target_config
							 : vni100->rt_config;
	uint64_t before = rt_counts(rt_config);
	enum bgp_cfg_result got;
	const char *text;

	probe_call(add ? "route-target 65001:20 *:5" : "no route-target 65001:20 *:5");
	cfgd_rts[0] = rt_of("65001:20", false);
	cfgd_rts[1] = rt_of("0:5", true);
	counts_reset();
	probe_set_running(true);
	if (vrf && add)
		got = bgp_evpn_vrf_rt_set(vrf, direction, cfgd_rts, names, 2, &out);
	else if (vrf)
		got = bgp_evpn_vrf_rt_unset(vrf, direction, cfgd_rts, names, 2, &out);
	else if (add)
		got = bgp_evpn_vni_rt_list_set(def, vni100, direction, cfgd_rts, names, 2, &out);
	else
		got = bgp_evpn_vni_rt_list_unset(def, vni100, direction, cfgd_rts, names, 2, &out);
	probe_set_running(false);

	text = out.first ? out.first->text : "";
	probe_due("after it", "the result", got, BGP_CFG_WARNED);
	probe_due("after it", "the text being another", strcmp(text, WILDCARD_TEXT) != 0, false);
	probe_due("after it", "a second text", out.first && out.first->next, false);
	probe_due("after it", "the route targets (import, export * 256)", rt_counts(rt_config),
		  before);
	probe_due("after it", "an entry not taken", cfgd_rts[0] || cfgd_rts[1], false);
	direct_counts_due(NONE);
	bgp_cfg_out_fini(&out);
	probe_end_case(add ? "route-target 65001:20 *:5" : "no route-target 65001:20 *:5", start);
}

static void wildcard_cases(void)
{
	live(vni100, true);
	wildcard_case(NULL, RT_TYPE_EXPORT, true, "export, VNI 100, the setter");
	wildcard_case(NULL, RT_TYPE_BOTH, true, "both, VNI 100, the setter");
	wildcard_case(NULL, RT_TYPE_BOTH, false, "no, both, VNI 100, the setter");
	live(vni100, false);
	wildcard_case(red, RT_TYPE_EXPORT, true, "export, RED, the setter");
	wildcard_case(red, RT_TYPE_BOTH, true, "both, RED, the setter");
	wildcard_case(red, RT_TYPE_EXPORT, false, "no, export, RED, the setter");
}

/* `no vni` looks the VNI up once: the check hands it to the setter. */
static void no_vni_lookup_case(void)
{
	configure(INST_DEF, NULL, "vni 300");
	lookups = 0;
	one_case(INST_DEF, NULL, "no vni 300", "configured, not live, one lookup", CMD_SUCCESS, "",
		 NONE);
	probe_due("after it", "the lookups of the VNI", lookups, 1);
	probe_due("after it", "the VNI there", bgp_evpn_lookup_vni(def, 300) != NULL, false);
	probe_end_case("no vni 300", "the lookups");
}

/*
 * The RD and the export route targets of a live VNI in one change, and `no
 * vni` of a live VNI that has both: every changed member acts, the update
 * of the export beside the withdrawal and the advertisement of the RD.
 */
static void rd_and_export_cases(void)
{
	struct bgp_evpn_vni_want want;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct prefix_rd prd;
	int ret;

	live(vni100, true);
	probe_call("the RD and the export route target of VNI 100 in one change");
	ret = str2prefix_rd("65001:8", &prd);
	assert(ret);
	bgp_evpn_vni_want_get(vni100, &want);
	want.rd_cfgd = true;
	want.prd = prd;
	want.rd_pretty = "65001:8";
	bgp_evpn_cfgd_rt_slu_add(&want.rt.cfgd_export, rt_of("65001:9", false));
	counts_reset();
	probe_set_running(true);
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	probe_set_running(false);
	bgp_evpn_vni_want_fini(&want);
	direct_counts_due(DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1, [C_EXPORT] = 1));
	probe_end_case("the RD and the export route target of VNI 100 in one change",
		       "the primitive, live");

	/* back to the auto RD and no export route target */
	bgp_evpn_vni_want_get(vni100, &want);
	want.rd_cfgd = false;
	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&want.rt.cfgd_export)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	bgp_evpn_vni_want_fini(&want);

	configure(INST_DEF, VNI_DEF, "rd 65001:6");
	configure(INST_DEF, VNI_DEF, "route-target export 65001:2");
	one_case(INST_DEF, NULL, "no vni 100",
		 "configured with an RD and an export route target, live", CMD_SUCCESS, "",
		 DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1, [C_EXPORT] = 1));
	live(vni100, false);
	configure(INST_DEF, NULL, VNI_DEF);
}

int main(void)
{
	static const char *const def_lines[] = {
		INST_DEF, "bgp router-id 10.0.0.1", EVPN, "advertise-all-vni", VNI_DEF,
	};
	static const char *const red_lines[] = { INST_RED, EVPN };

	cli_process_startup();

	if (setup_lines(def_lines, array_size(def_lines)) != CMD_SUCCESS ||
	    setup_lines(red_lines, array_size(red_lines)) != CMD_SUCCESS) {
		printf("the fixture: no success\n");
		exit(2);
	}

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	assert(EVPN_ENABLED(def) && !EVPN_ENABLED(red));
	vni100 = bgp_evpn_lookup_vni(def, 100);
	assert(vni100 && vni100->flags == VNI_FLAG_CFGD);
	assert(bgp_lookup_by_vrf_id(vni100->tenant_vrf_id) == def);
	probe_on_command = on_command;

	vni_rd_cases();
	vni_rt_cases();
	vni_flooding_cases();
	no_vni_case();
	vni_format_cases();
	domain_cases();
	soo_cases();
	advertise_all_vni_cases();
	vrf_cases();
	l3vni_delete_case();
	saved_session_cases();
	wildcard_cases();
	no_vni_lookup_case();
	rd_and_export_cases();

	probe_on_command = NULL;
	cli_process_shutdown();
	return probe_failed();
}
