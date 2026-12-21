// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The primitives of the EVPN objects, seen through the calls they
 * make: every case commits a tree to a model bgpd (or, where marked, calls
 * a primitive directly) and counts the withdrawals, advertisements,
 * installs and messages per kind. A change of one field makes the calls of
 * that field only; an equal set makes none. The total of all stand-ins is
 * compared too, so an unexpected call fails the case.
 *
 * The stand-ins: test_bgp_evpn_policy.h.
 *
 * The fixture, made by a commit: the domain dc with VXLAN, vrf default
 * with BGP 65001 and router-id 10.0.0.1, its bridge domain bd100 with VNI
 * 100 in dc; the vrf RED with BGP and the IP-VRF of L3VNI 4000 in dc
 * (its VRF does not exist). Every commit writes the whole tree: the
 * settings of VNI 100, of the domain and of RED's IP-VRF as the case last
 * set them. A case that needs a live VNI sets EVPN_BD_FLAG_LIVE by hand and
 * clears it after.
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
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_evpn_policy.h"

static struct bgp *def, *red;
static struct evpn_bd *vni100;

/* The kinds of calls, counted per command. */
enum callee {
	C_RD_WITHDRAW,
	C_RD_ADVERTISE,
	C_UNINSTALL,
	C_INSTALL,
	C_EXPORT,
	C_FLOOD,
	C_VRF_RD_WITHDRAW,
	C_VRF_RD_ADVERTISE,
	C_VRF_ROUTES,
	C_VNI_ROUTES,
	C_EAD_RX,
	C_EAD_TX,
	C_L3NHG,
	C_FRAG,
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
	[C_VRF_RD_WITHDRAW] = "bgp_evpn_handle_vrf_rd_change(withdraw)",
	[C_VRF_RD_ADVERTISE] = "bgp_evpn_handle_vrf_rd_change(advertise)",
	[C_VRF_ROUTES] = "update_advertise_vrf_routes",
	[C_VNI_ROUTES] = "update_routes_for_vni",
	[C_EAD_RX] = "bgp_evpn_switch_ead_evi_rx",
	[C_EAD_TX] = "bgp_evpn_switch_ead_evi_tx",
	[C_L3NHG] = "bgp_evpn_mh_use_l3nhg_change",
	[C_FRAG] = "bgp_evpn_mh_evi_per_es_frag_change",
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

void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct evpn_bd *vpn, int withdraw)
{
	count(withdraw ? C_RD_WITHDRAW : C_RD_ADVERTISE, bgp);
}

int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	count(C_INSTALL, bgp);
	return 0;
}

int __wrap_bgp_evpn_uninstall_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	count(C_UNINSTALL, bgp);
	return 0;
}

int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct evpn_bd *vpn)
{
	count(C_EXPORT, bgp);
	return 0;
}

void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp)
{
	count(C_FLOOD, bgp);
}

void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw)
{
	count(withdraw ? C_VRF_RD_WITHDRAW : C_VRF_RD_ADVERTISE, bgp_vrf);
}

void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	count(C_VRF_ROUTES, bgp_vrf);
}

int __wrap_update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn)
{
	count(C_VNI_ROUTES, bgp);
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


/* Counted nowhere: the real function. */
struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni)
{
	return __real_evpn_bd_lookup(bgp, vni);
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

static void live(struct evpn_bd *vpn, bool on)
{
	if (on)
		SET_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE);
	else
		UNSET_FLAG(vpn->flags, EVPN_BD_FLAG_LIVE);
}

#define DUE(...) ((const int[C_N]){ __VA_ARGS__ })
#define NONE	 DUE([C_RD_WITHDRAW] = 0)


/*
 * The tree: the members of the evpn container of bd100 after its VNI, of
 * the domain's evpn container and of RED's IP-VRF after its L3VNI (""
 * none), each beginning with a comma.
 */
#define RD_AS2(n)    ",\"rd\":{\"as2\":{\"administrator\":65001,\"assigned-number\":" #n "}}"
#define RD_IP(ip, n) ",\"rd\":{\"ipv4\":{\"administrator\":\"" ip "\",\"assigned-number\":" #n "}}"
#define RT(n)	     "{\"global-admin\":65001,\"local-admin\":" #n "}"
#define RTS(import, export)                                                                       \
	",\"route-target\":{\"import\":{\"as2\":[" import "]},\"export\":{\"as2\":[" export "]}}"
#define RTS_IMPORT(list) ",\"route-target\":{\"import\":{\"as2\":[" list "]}}"
#define AUTORT_ALONE(dir)                                                                         \
	",\"route-target\":{\"" dir "\":{\"auto-route-target\":\"if-no-manual\"}}"
#define AUTORT_RT(dir, list)                                                                      \
	",\"route-target\":{\"" dir "\":{\"auto-route-target\":\"if-no-manual\",\"as2\":[" list   \
	"]}}"
#define RT_ONLY(dir, list) ",\"route-target\":{\"" dir "\":{\"as2\":[" list "]}}"
#define FLOOD_OFF	 ",\"flooding\":\"disable\""
#define PIP(ip, mac)	 ",\"advertise-primary-ip\":{\"address\":\"" ip "\",\"mac\":\"" mac "\"}"

static const char *vni_evpn = "";
static const char *domain_evpn = "";
static const char *red_evpn = "";
/* the RD a case computes (rd_text()) */
static char rd_buf[128];

static bool tree_commit(void)
{
	static char text[4096];

	snprintfrr(text, sizeof(text),
		   "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":"
		   "\"default\",\"transport\":{\"vxlan\":{}},\"evpn\":{%s}}],"
		   "\"vpls\":[{\"name\":\"bd100\",\"domain\":"
		   "[{\"name\":\"dc\",\"evpn\":{\"vni\":100%s}}]}]},"
		   "\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"10.0.0.1\"}},{"
		   "\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001},\"frr-services:l3vpn\":{\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{\"l3vni\":4000%s}}]}}]}",
		   domain_evpn[0] ? domain_evpn + 1 : "", vni_evpn, red_evpn);
	if (model_committed(text))
		return true;
	printf("the commit refused: %s\n", model_refusal());
	return false;
}

/* A commit that sets up a case, not under test: it must be taken. */
static void tree_setup(void)
{
	if (!tree_commit())
		exit(2);
}

/* The commit under test, named call, recorded: its counts. */
static void commit_case(const char *call, const char *start, const int *due)
{
	probe_call(call);
	/* a session without lines starts the counts at zero */
	probe_session(NULL, NULL, 0, NULL);
	probe_set_running(true);
	probe_due("the commit", "being refused", tree_commit(), true);
	probe_set_running(false);
	counts_due(due);
	probe_end_case(call, start);
}

/* The member rd of the configured RD that has the value of prd (an IPv4 RD). */
static const char *rd_text(const struct prefix_rd *prd)
{
	char pretty[RD_ADDRSTRLEN], *colon;

	prefix_rd2str(prd, pretty, sizeof(pretty), ASNOTATION_PLAIN);
	colon = strchr(pretty, ':');
	assert(colon);
	*colon = '\0';
	snprintfrr(rd_buf, sizeof(rd_buf),
		   ",\"rd\":{\"ipv4\":{\"administrator\":\"%s\",\"assigned-number\":%s}}", pretty,
		   colon + 1);
	return rd_buf;
}

/* The RD of VNI 100: one change per value, a mark alone without routes. */
static void vni_rd_cases(void)
{
	live(vni100, true);
	vni_evpn = RD_AS2(5);
	commit_case("rd 65001:5", "another value, live",
		    DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1));
	commit_case("rd 65001:5", "the same, live", NONE);
	vni_evpn = "";
	commit_case("rd removed", "back to the auto RD, live",
		    DUE([C_RD_WITHDRAW] = 1, [C_RD_ADVERTISE] = 1));
	vni_evpn = rd_text(&vni100->evi->prd);
	commit_case("rd <the auto RD>", "the value of the auto RD, live", NONE);
	probe_due("rd <the auto RD>", "the RD not stored as configured",
		  !evpn_bd_is_rd_configured(vni100), false);
	probe_end_case("rd <the auto RD>", "stored as configured");
	vni_evpn = "";
	commit_case("rd removed", "configured with the auto value, live", NONE);
	live(vni100, false);
}

/* Route targets: import alone installs only; a list is one change. */
static void vni_rt_cases(void)
{
	live(vni100, true);
	vni_evpn = RTS_IMPORT(RT(1));
	commit_case("route-target import 65001:1", "import only, live",
		    DUE([C_UNINSTALL] = 1, [C_INSTALL] = 1));
	vni_evpn = RTS(RT(1), RT(3) "," RT(4));
	commit_case("route-target export 65001:3 65001:4", "a list of two, live",
		    DUE([C_EXPORT] = 1));
	vni_evpn = RTS_IMPORT(RT(1));
	commit_case("route-target export 65001:3 65001:4 removed", "a list of two, live",
		    DUE([C_EXPORT] = 1));
	vni_evpn = "";
	tree_setup();
	live(vni100, false);
}

/*
 * What the auto route target of one direction comes from, for VNI 100 or
 * RED's IP-VRF: the mode as stored and the effective set as text.
 */
struct autort_side {
	const char *entry;
	const char *dir;
	const char **body;
	const enum bgp_evpn_autort_cfgd *stored;
	struct bgp_evpn_effective_fq_rt_slu_head *fq;
	/* the import direction only */
	struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard;
};

static void autort_set_text(const struct autort_side *side, char *buf, size_t len)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	char one[ECOMMUNITY_STRLEN];

	buf[0] = '\0';
	frr_each (bgp_evpn_effective_fq_rt_slu, side->fq, fq_rt) {
		bgp_evpn_format_fq_rt_ecom_val(one, sizeof(one), &fq_rt->ecom_val);
		strlcat(buf, one, len);
		strlcat(buf, " ", len);
	}
	if (!side->wildcard)
		return;
	frr_each (bgp_evpn_effective_wildcard_rt_slu, side->wildcard, wildcard_rt) {
		bgp_evpn_format_wildcard_rt_local_admin(one, sizeof(one),
							wildcard_rt->local_admin_nbo);
		strlcat(buf, "*:", len);
		strlcat(buf, one, len);
		strlcat(buf, " ", len);
	}
}

/*
 * One commit that writes or removes if-no-manual: no stand-in runs, the
 * mode is stored, the effective set is the one before it.
 */
static void autort_step(const struct autort_side *side, const char *body, const char *what,
			enum bgp_evpn_autort_cfgd due)
{
	char call[128], before[256], after[256];

	snprintfrr(call, sizeof(call), "auto-route-target %s of %s", side->dir, side->entry);
	autort_set_text(side, before, sizeof(before));
	*side->body = body;
	commit_case(call, what, NONE);
	probe_due("after it", "the mode stored", *side->stored, due);
	autort_set_text(side, after, sizeof(after));
	probe_due("after it", "another effective set", strcmp(before, after) != 0, false);
	snprintfrr(before, sizeof(before), "%s, as stored", what);
	probe_end_case(call, before);
}

/* An explicit if-no-manual is kept apart from unset and has unset's effect. */
static void autort_cases(void)
{
	struct bgp_evpn_rt_config *vni_config = vni100->evi->rt_config;
	struct bgp_evpn_rt_config *red_config = red->vrf_route_target_config;
	const struct autort_side sides[] = {
		{ "VNI 100", "import", &vni_evpn, &vni_config->autort_cfgd_import,
		  &vni100->evi->effective_fq_import_rts,
		  &vni100->evi->effective_wildcard_import_rts },
		{ "VNI 100", "export", &vni_evpn, &vni_config->autort_cfgd_export,
		  &vni100->evi->effective_fq_export_rts, NULL },
		{ "RED", "import", &red_evpn, &red_config->autort_cfgd_import,
		  &red->effective_fq_import_rts, &red->effective_wildcard_import_rts },
		{ "RED", "export", &red_evpn, &red_config->autort_cfgd_export,
		  &red->effective_fq_export_rts, NULL },
	};

	live(vni100, true);
	for (size_t i = 0; i < array_size(sides); i++) {
		const struct autort_side *side = &sides[i];
		bool import = !strcmp(side->dir, "import");

		autort_step(side, import ? AUTORT_ALONE("import") : AUTORT_ALONE("export"),
			    "unset to if-no-manual", BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL);
		autort_step(side, "", "if-no-manual to unset", BGP_EVPN_AUTORT_NOT_CFGD);
		/* a manual route target: the set that unset gives, without an auto one */
		*side->body = import ? RT_ONLY("import", RT(6)) : RT_ONLY("export", RT(6));
		tree_setup();
		autort_step(side, import ? AUTORT_RT("import", RT(6)) : AUTORT_RT("export", RT(6)),
			    "unset to if-no-manual beside a manual one",
			    BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL);
		*side->body = "";
		tree_setup();
	}
	live(vni100, false);
}

/* Flooding of the VNI: an equal set, and the removal. */
static void vni_flooding_cases(void)
{
	vni_evpn = FLOOD_OFF;
	commit_case("flooding disable", "inherited", DUE([C_FLOOD] = 1));
	commit_case("flooding disable", "the same", NONE);
	vni_evpn = "";
	commit_case("flooding disable removed", "disable set", DUE([C_FLOOD] = 1));
}

/* The domain: DAD, the MH settings. */
static void domain_cases(void)
{
	domain_evpn = ",\"duplicate-address-detection\":{\"max-moves\":7,\"detection-time\":70}";
	commit_case("duplicate-address-detection max-moves 7 detection-time 70", "the defaults",
		    NONE);
	probe_due("after it", "max-moves 7 and detection-time 70 not in the EVPN instance",
		  def->evpn_info->dad_max_moves != 7 || def->evpn_info->dad_time != 70, false);
	probe_end_case("duplicate-address-detection max-moves 7 detection-time 70", "stored");
	domain_evpn = "";
	commit_case("duplicate-address-detection removed", "max-moves 7 detection-time 70", NONE);
	probe_due("after it", "the default max-moves and detection-time not back",
		  def->evpn_info->dad_max_moves != EVPN_DAD_DEFAULT_MAX_MOVES ||
			  def->evpn_info->dad_time != EVPN_DAD_DEFAULT_TIME,
		  false);
	probe_end_case("duplicate-address-detection removed", "the defaults stored");

	domain_evpn = ",\"duplicate-address-detection\":{\"detect\":\"enable\"}";
	commit_case("duplicate-address-detection detect enable", "on with the defaults", NONE);

	domain_evpn = ",\"multihoming\":{\"es-host-routes-use-nexthop-group\":\"disable\"}";
	commit_case("es-host-routes-use-nexthop-group disable", "on", DUE([C_L3NHG] = 1));
	commit_case("es-host-routes-use-nexthop-group disable", "off", NONE);
	domain_evpn = "";
	commit_case("es-host-routes-use-nexthop-group removed", "off", DUE([C_L3NHG] = 1));

	domain_evpn = ",\"multihoming\":{\"ead-evi-receive\":\"disable\"}";
	commit_case("ead-evi-receive disable", "enabled", DUE([C_EAD_RX] = 1));
	commit_case("ead-evi-receive disable", "disabled", NONE);
	domain_evpn = "";
	commit_case("ead-evi-receive removed", "disabled", DUE([C_EAD_RX] = 1));

	domain_evpn = ",\"multihoming\":{\"ead-es-route-evi-limit\":10}";
	commit_case("ead-es-route-evi-limit 10", "the default", DUE([C_FRAG] = 1));
	domain_evpn = "";
	commit_case("ead-es-route-evi-limit removed", "10 set", DUE([C_FRAG] = 1));
}

/* mac-vrf-site-of-origin: its removal. */
static void soo_case(void)
{
	def->evpn_info->soo = ecommunity_str2com("65001:9", ECOMMUNITY_SITE_ORIGIN, 0);
	assert(def->evpn_info->soo);
	commit_case("mac-vrf-site-of-origin removed", "65001:9 set", DUE([C_SOO] = 1));
	/* the stand-in did not run the change: the program takes the value back */
	ecommunity_free(&def->evpn_info->soo);
}

/* The IP-VRF of RED: its RD and its primary IP and MAC. */
static void vrf_cases(void)
{
	red_evpn = RD_AS2(77);
	commit_case("rd 65001:77", "auto", DUE([C_VRF_RD_WITHDRAW] = 1, [C_VRF_RD_ADVERTISE] = 1));
	red_evpn = "";
	commit_case("rd removed", "65001:77",
		    DUE([C_VRF_RD_WITHDRAW] = 1, [C_VRF_RD_ADVERTISE] = 1));
	red_evpn = rd_text(&red->vrf_prd);
	commit_case("rd <the auto RD>", "the value of the auto RD", NONE);
	probe_due("rd <the auto RD>", "the RD not stored as configured",
		  !CHECK_FLAG(red->vrf_flags, BGP_VRF_RD_CFGD), false);
	probe_end_case("rd <the auto RD>", "stored as configured in RED");
	red_evpn = "";
	commit_case("rd removed", "configured with the auto value", NONE);

	red_evpn = PIP("10.1.1.1", "00:00:00:00:00:01");
	commit_case("advertise-primary-ip 10.1.1.1 00:00:00:00:00:01", "derived",
		    DUE([C_VRF_ROUTES] = 1));
	red_evpn = PIP("10.1.1.1", "00:00:00:00:00:02");
	commit_case("advertise-primary-ip 10.1.1.1 00:00:00:00:00:02", "the same IP, another MAC",
		    DUE([C_VRF_ROUTES] = 1));
	probe_due("after it", "the advertised MAC being another",
		  red->evpn_info->pip_rmac.octet[5] != 2, false);
	probe_end_case("advertise-primary-ip 10.1.1.1 00:00:00:00:00:02", "the MAC advertised");
	commit_case("advertise-primary-ip 10.1.1.1 00:00:00:00:00:02", "the same", NONE);
	red_evpn = PIP("10.1.1.2", "00:00:00:00:00:02");
	commit_case("advertise-primary-ip 10.1.1.2 00:00:00:00:00:02", "another IP, the same MAC",
		    DUE([C_VRF_ROUTES] = 1));
	red_evpn = "";
	commit_case("advertise-primary-ip removed", "set", DUE([C_VRF_ROUTES] = 1));
}

/* The format of one VNI apart from its instance, and the instance's copy. */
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
	fq_rt = bgp_evpn_effective_fq_rt_slu_first(&vni100->evi->effective_fq_export_rts);
	probe_due("after it", "the auto export RT not of RFC 8365",
		  !fq_rt || memcmp(&fq_rt->ecom_val, &eval, sizeof(eval)) != 0, false);
	probe_end_case("the export format of VNI 100 alone", "the primitive, live");

	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_export = false;
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	bgp_evpn_vni_want_fini(&want);

	/* a manual route target in each direction: no auto route target in effect */
	vni_evpn = RTS(RT(6), RT(6));
	tree_setup();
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
	probe_due("after it", "the VNI's export format", vni100->evi->autort_rfc8365_export, true);
	probe_due("after it", "the effective export route targets",
		  bgp_evpn_effective_fq_rt_slu_count(&vni100->evi->effective_fq_export_rts), 1);
	probe_end_case("the formats of VNI 100 under manual route targets",
		       "no auto route target in effect, live");
	bgp_evpn_vni_want_get(vni100, &want);
	want.rfc8365_import = false;
	want.rfc8365_export = false;
	bgp_evpn_vni_policy_apply(def, vni100, &want);
	bgp_evpn_vni_want_fini(&want);
	vni_evpn = "";
	tree_setup();
	live(vni100, false);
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
 * The RD and the export route targets of a live VNI in one change: every
 * changed member acts, the update of the export beside the withdrawal and
 * the advertisement of the RD.
 */
static void rd_and_export_case(void)
{
	const struct bgp_evpn_cfgd_rt rt_9 = {
		.type = BGP_EVPN_CFGD_RT_TYPE_AS2,
		.payload.as2_rt = { .as = 65001, .local_admin = 9 },
	};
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
	bgp_evpn_cfgd_rt_slu_add(&want.rt.cfgd_export, bgp_evpn_cfgd_rt_dup(&rt_9));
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
	live(vni100, false);
}

int main(void)
{
	model_process_startup();
	tree_setup();
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	assert(EVPN_ENABLED(def));
	vni100 = evpn_bd_lookup(def, 100);
	assert(vni100 && CHECK_FLAG(vni100->flags, EVPN_BD_FLAG_CFGD));
	assert(bgp_lookup_by_vrf_id(vni100->tenant_vrf_id) == def);
	probe_on_command = on_command;

	vni_rd_cases();
	vni_rt_cases();
	autort_cases();
	vni_flooding_cases();
	vni_format_cases();
	domain_cases();
	soo_case();
	vrf_cases();
	l3vni_delete_case();
	rd_and_export_case();

	probe_on_command = NULL;
	model_process_shutdown();
	return probe_failed();
}
