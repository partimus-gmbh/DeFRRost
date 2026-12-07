// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the commands of the VNI node call
 * out to, observed through the classic CLI: every command line is parsed
 * and run by cmd_execute_command() in a session that entered the instance,
 * the EVPN address family and the VNI, as a vty session does it
 * (test_bgp_cli_probe.h). Nothing here names a handler or a function behind
 * one, so the program is the same before and after the code behind the
 * commands moves.
 *
 * The commands: [no] flooding, vni, no vni, rd, no rd (with and without a
 * value), [no] route-target <both|import|export> RTLIST, no route-target
 * <import|export>, [no] auto-route-target, [no] advertise-subnet.
 *
 * The stand-ins and what they record: test_bgp_evpn_cli_vni.h. Each case
 * compares, for the command it gives: the result, every byte the command
 * printed, the number of calls of ALL stand-ins and each call in its order
 * with its instance and arguments, and a value of the VNI AT each call (its
 * RD, a route target in its lists, its marks and modes), read by the
 * program's function of probe_at_call. A refusal is seen as its text, its
 * result and no call. Where a text comes between two calls, what the
 * command had printed at the call behind it is compared too.
 *
 * The fixture, made by commands: the default instance 65001 with router-id
 * 10.0.0.1 and advertise-all-vni (EVPN on), its VNI 100; the VRF instance
 * RED (its VRF does not exist, EVPN off) with the EVPN address family and
 * its VNI 200. No VNI is announced by zebra in this program (there is
 * none): a case that needs a live VNI sets the mark of a live VNI
 * (VNI_FLAG_LIVE) by hand before the command and clears it after. A VNI
 * that zebra announced and nobody configured (a learnt one) is made by a
 * direct call of bgp_evpn_new(), outside a command. An L3VNI of an
 * instance is written by hand into the instance (l3vni) and cleared again.
 * Between two groups of cases the program checks that both VNIs and both
 * instances are as they were after the fixture was made, and prints a case
 * of its own only when they are not.
 *
 * The inputs are these and no others: the two VNIs in the states above,
 * live or not, the route targets of the form AS2:NN, the tenant VRF of VNI
 * 100 being the default VRF or a VRF ID that no instance has.
 */

#include <zebra.h>

#include "command.h"
#include "hash.h"
#include "ipaddr.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "vrf.h"
#include "vty.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_evpn_cli_vni.h"

#define INST_DEF    "router bgp 65001"
#define INST_RED    "router bgp 65001 vrf RED"
#define EVPN	    "address-family l2vpn evpn"
#define VNI_DEF	    "vni 100"
#define VNI_RED	    "vni 200"
#define NOT_EVPN    "This command is only supported under EVPN VRF\n"
#define MALFORMED   "% Malformed Route Distinguisher\n"
#define FAKE_VRF_ID 4242

static struct bgp *def, *red;
static struct bgpevpn *vni100, *vni200;

/* The stand-ins that never run their function. */

void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_flood_control_change", bgp, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct bgpevpn *vpn, int withdraw)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_handle_rd_change", bgp, (uintptr_t)vpn,
				     (uintptr_t)withdraw, 0, 0, 0);
}

int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_install_routes", bgp, (uintptr_t)vpn, 0, 0, 0, 0);
	return 0;
}

int __wrap_bgp_evpn_uninstall_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_uninstall_routes", bgp, (uintptr_t)vpn, 0, 0, 0, 0);
	return 0;
}

int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_handle_export_rt_change", bgp, (uintptr_t)vpn, 0, 0,
				     0, 0);
	return 0;
}

int __wrap_bgp_zebra_advertise_subnet(struct bgp *bgp, int advertise, vni_t vni)
{
	if (probe_running())
		probe_note_call_args("bgp_zebra_advertise_subnet", bgp, (uintptr_t)advertise, vni,
				     0, 0, 0);
	return 0;
}

/* The stand-ins whose function runs behind the record. */

void __wrap_bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_unmap_vni_from_its_rts", bgp, (uintptr_t)vpn, 0, 0,
				     0, 0);
	__real_bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);
}

void __wrap_bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_map_vni_to_its_rts", bgp, (uintptr_t)vpn, 0, 0, 0,
				     0);
	__real_bgp_evpn_map_vni_to_its_rts(bgp, vpn);
}

void __wrap_bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_l2vni_regenerate_effective_import_rts", bgp,
				     (uintptr_t)vpn, 0, 0, 0, 0);
	__real_bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
}

void __wrap_bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_l2vni_regenerate_effective_export_rts", bgp,
				     (uintptr_t)vpn, 0, 0, 0, 0);
	__real_bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);
}

void __wrap_bgp_evpn_derive_auto_rd(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_derive_auto_rd", bgp, (uintptr_t)vpn, 0, 0, 0, 0);
	__real_bgp_evpn_derive_auto_rd(bgp, vpn);
}

struct bgpevpn *__wrap_bgp_evpn_new(struct bgp *bgp, vni_t vni, struct ipaddr *originator_ip,
				    vrf_id_t tenant_vrf_id, struct in_addr mcast_grp,
				    ifindex_t svi_ifindex)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_new", bgp, vni, tenant_vrf_id,
				     (uintptr_t)svi_ifindex, 0, 0);
	return __real_bgp_evpn_new(bgp, vni, originator_ip, tenant_vrf_id, mcast_grp, svi_ifindex);
}

void __wrap_bgp_evpn_free(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_free", bgp, (uintptr_t)vpn, 0, 0, 0, 0);
	__real_bgp_evpn_free(bgp, vpn);
}

/*
 * What a case reads AT each call: the value of its watch function and the
 * bytes the command had printed. Call i of the command is at i, the first
 * WATCHED calls.
 */
#define WATCHED 24
static uint64_t (*watch)(void);
static uint64_t watched[WATCHED];
static char answer_at[WATCHED][512];

static void at_call(const char *callee, struct bgp *bgp)
{
	int i = probe_calls_total() - 1;

	if (i < 0 || i >= WATCHED)
		return;
	watched[i] = watch ? watch() : 0;
	strlcpy(answer_at[i], probe_answer(), sizeof(answer_at[i]));
}

/* A call that is due: its function, its instance and the first arguments. */
struct due {
	const char *callee;
	struct bgp *bgp;
	uintptr_t a0, a1, a2;
};

/* The calls of the last command are exactly the n of due, in that order. */
static void calls_due(const char *when, const struct due *due, int n)
{
	const struct probe_logged *record;
	char at[160];
	int i;

	probe_due(when, "the number of calls of all stand-ins", probe_calls_total(), n);
	for (i = 0; i < n; i++) {
		snprintfrr(at, sizeof(at), "%s, call %d (%s)", when, i, due[i].callee);
		record = probe_logged(i);
		probe_due(at, "the record missing", record == NULL, false);
		if (!record)
			continue;
		probe_due(at, "another function", strcmp(record->callee, due[i].callee) != 0,
			  false);
		/* the arguments of a record are those of its own function */
		if (strcmp(record->callee, due[i].callee) != 0)
			continue;
		probe_due(at, "another instance", (uintptr_t)record->bgp, (uintptr_t)due[i].bgp);
		probe_due(at, "another first argument", record->arg[0], due[i].a0);
		probe_due(at, "another second argument", record->arg[1], due[i].a1);
		probe_due(at, "another third argument", record->arg[2], due[i].a2);
	}
}

/* The watched value at each of the n calls is the one of want. */
static void watched_due(const char *what, const uint64_t *want, int n)
{
	char at[80];
	int i;

	for (i = 0; i < n && i < WATCHED; i++) {
		snprintfrr(at, sizeof(at), "at call %d", i);
		probe_due(at, what, watched[i], want[i]);
	}
}

/* What the command printed in all, and its result. */
static void answer_due(int got, int want, const char *text)
{
	probe_due("after it", "the result", got, want);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
}

/* What the command had printed at call i. */
static void answer_at_due(int i, const char *text)
{
	char at[80];

	snprintfrr(at, sizeof(at), "at call %d", i);
	probe_due(at, "what the command had printed being another",
		  i >= WATCHED || strcmp(answer_at[i], text) != 0, false);
}

/* The calls that are due, built per case in their order. */
#define DUE_MAX WATCHED
static struct due seq[DUE_MAX];
static int seq_n;

static void seq_start(void)
{
	seq_n = 0;
}

static void seq_add(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1)
{
	assert(seq_n < DUE_MAX);
	seq[seq_n++] = (struct due){ callee, bgp, a0, a1, 0 };
}

/*
 * The calls of one change of the import side of vpn in bgp (a route
 * target or the automatic mode): for a live VNI the routes uninstalled
 * first and installed last.
 */
static void seq_import(struct bgp *bgp, struct bgpevpn *vpn, bool live)
{
	if (live)
		seq_add("bgp_evpn_uninstall_routes", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_unmap_vni_from_its_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_l2vni_regenerate_effective_import_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_map_vni_to_its_rts", bgp, (uintptr_t)vpn, 0);
	if (live)
		seq_add("bgp_evpn_install_routes", bgp, (uintptr_t)vpn, 0);
}

/* The calls of one change of the export side of vpn in bgp. */
static void seq_export(struct bgp *bgp, struct bgpevpn *vpn, bool live)
{
	seq_add("bgp_evpn_l2vni_regenerate_effective_export_rts", bgp, (uintptr_t)vpn, 0);
	if (live)
		seq_add("bgp_evpn_handle_export_rt_change", bgp, (uintptr_t)vpn, 0);
}

/*
 * The calls of a change of the export configuration of vpn in bgp that
 * leaves its effective export route targets as they are: the set is
 * computed again, the routes stay as they are.
 */
static void seq_export_kept(struct bgp *bgp, struct bgpevpn *vpn)
{
	seq_add("bgp_evpn_l2vni_regenerate_effective_export_rts", bgp, (uintptr_t)vpn, 0);
}

/*
 * The calls of one change of both sides of a live vpn in bgp, one
 * transition: release the imports, bind import and
 * export, install, then update the local routes.
 */
static void seq_both(struct bgp *bgp, struct bgpevpn *vpn)
{
	seq_add("bgp_evpn_uninstall_routes", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_unmap_vni_from_its_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_l2vni_regenerate_effective_import_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_map_vni_to_its_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_l2vni_regenerate_effective_export_rts", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_install_routes", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_handle_export_rt_change", bgp, (uintptr_t)vpn, 0);
}

/* The calls of an RD change of a live vpn in bgp; with the automatic RD between. */
static void seq_rd(struct bgp *bgp, struct bgpevpn *vpn, bool automatic)
{
	seq_add("bgp_evpn_handle_rd_change", bgp, (uintptr_t)vpn, 1);
	if (automatic)
		seq_add("bgp_evpn_derive_auto_rd", bgp, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_handle_rd_change", bgp, (uintptr_t)vpn, 0);
}

/* The fixture. */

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

/* line in the node of vni_line (NULL: the EVPN node) of instance: it has to succeed. */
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

/* A VNI that zebra announced and nobody configured, made outside a command. */
static struct bgpevpn *learnt_vni(vni_t vni)
{
	struct ipaddr originator = {};
	struct in_addr mcast = { INADDR_ANY };
	struct bgpevpn *vpn;

	ipaddr_set_v4(&originator, def->router_id);
	vpn = bgp_evpn_new(def, vni, &originator, 0, mcast, 0);
	assert(vpn && !CHECK_FLAG(vpn->flags, VNI_FLAG_CFGD));
	return vpn;
}

/*
 * The command under test in the node of vni_line of the instance, with the
 * stand-ins recording: its result. The entries into the EVPN node and the
 * VNI node call no stand-in and print nothing.
 */
static int vni_command(const char *instance, const char *vni_line, const char *line)
{
	const char *lines[3] = { EVPN, vni_line, line };
	int results[3] = { CMD_SUCCESS, CMD_SUCCESS, CMD_SUCCESS };

	memset(watched, 0, sizeof(watched));
	memset(answer_at, 0, sizeof(answer_at));
	probe_session(instance, lines, 3, results);
	probe_due(EVPN, "the result of the entry", results[0], CMD_SUCCESS);
	probe_due(vni_line, "the result of the entry", results[1], CMD_SUCCESS);
	return results[2];
}

/* The same for a command of the EVPN node. */
static int evpn_command(const char *instance, const char *line)
{
	const char *lines[2] = { EVPN, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };

	memset(watched, 0, sizeof(watched));
	memset(answer_at, 0, sizeof(answer_at));
	probe_session(instance, lines, 2, results);
	probe_due(EVPN, "the result of the entry", results[0], CMD_SUCCESS);
	return results[1];
}

/* What every group of cases leaves as it found it, taken after the fixture. */
static struct {
	uint32_t flags;
	struct prefix_rd prd;
	vrf_id_t tenant_vrf_id;
} kept[2];
static struct bgpevpn **const vnis[2] = { &vni100, &vni200 };
static const char *const vni_names[2] = { "VNI 100", "VNI 200 of RED" };

static void kept_take(void)
{
	int i;

	for (i = 0; i < 2; i++) {
		kept[i].flags = (*vnis[i])->flags;
		kept[i].prd = (*vnis[i])->prd;
		kept[i].tenant_vrf_id = (*vnis[i])->tenant_vrf_id;
	}
}

/*
 * VNI i is as kept and has no RD text, no route target, no automatic mode,
 * the flooding mode of its instance and no subnet advertisement. With
 * report: each difference goes to the case.
 */
static bool vni_as_kept(int i, bool report)
{
	struct bgpevpn *vpn = *vnis[i];
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	const char *name = vni_names[i];
	bool same = true;
	bool differs;

	differs = vpn->flags != kept[i].flags;
	same = same && !differs;
	if (report)
		probe_due(name, "the marks", vpn->flags, kept[i].flags);
	/* the value only: the bytes between the members are not the RD's */
	differs = memcmp(vpn->prd.val, kept[i].prd.val, sizeof(vpn->prd.val)) != 0 ||
		  vpn->prd_pretty;
	same = same && !differs;
	if (report)
		probe_due(name, "the RD being another or written as configured", differs, false);
	/* the RD's own fields, as the program of the other EVPN commands compares them */
	differs = vpn->prd.family != kept[i].prd.family ||
		  vpn->prd.prefixlen != kept[i].prd.prefixlen;
	same = same && !differs;
	if (report) {
		probe_due(name, "the RD family", vpn->prd.family, kept[i].prd.family);
		probe_due(name, "the RD length", vpn->prd.prefixlen, kept[i].prd.prefixlen);
	}
	differs = vpn->tenant_vrf_id != kept[i].tenant_vrf_id;
	same = same && !differs;
	if (report)
		probe_due(name, "the tenant VRF", vpn->tenant_vrf_id, kept[i].tenant_vrf_id);
	differs = bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import) != 0 ||
		  bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export) != 0;
	same = same && !differs;
	if (report)
		probe_due(name, "a route target", differs, false);
	differs = rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD ||
		  rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD;
	same = same && !differs;
	if (report)
		probe_due(name, "an automatic route target mode", differs, false);
	differs = vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL || vpn->advertise_subnet;
	same = same && !differs;
	if (report)
		probe_due(name, "a flooding mode or the subnet advertised", differs, false);
	return same;
}

static bool instances_as_kept(bool report)
{
	bool differs;

	differs = hashcount(def->vnihash) != 1 || hashcount(red->vnihash) != 1 ||
		  bgp_evpn_lookup_vni(def, 100) != vni100 ||
		  bgp_evpn_lookup_vni(red, 200) != vni200;
	if (report)
		probe_due("the instances", "the VNIs being others", differs, false);
	if (report)
		probe_due("the instances", "an L3VNI", def->l3vni || red->l3vni, false);
	return !differs && !def->l3vni && !red->l3vni;
}

/* Behind the case after: a case of its own, printed only when the fixture differs. */
static void between(const char *after)
{
	bool same;

	/* the VNIs are read only where they are still the fixture's */
	same = instances_as_kept(false) && vni_as_kept(0, false) && vni_as_kept(1, false);
	if (same)
		return;
	probe_call("no command");
	if (instances_as_kept(true)) {
		vni_as_kept(0, true);
		vni_as_kept(1, true);
	}
	probe_end_case("the fixture after", after);
}

/* The watch functions. */

static struct bgpevpn *watched_vpn;

static uint64_t watch_flood(void)
{
	return watched_vpn->vxlan_flood_ctrl;
}

/*
 * The configuration of watched_vpn: configured 0x1, RD configured 0x2, an
 * export route target 0x4, an import route target 0x8, an automatic mode
 * of import 0x10, of export 0x20, a flooding mode of its own 0x40, the
 * subnet advertised 0x80.
 */
static uint64_t watch_config(void)
{
	struct bgpevpn *vpn = watched_vpn;
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	return (CHECK_FLAG(vpn->flags, VNI_FLAG_CFGD) ? 0x1 : 0) |
	       (CHECK_FLAG(vpn->flags, VNI_FLAG_RD_CFGD) ? 0x2 : 0) |
	       (bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export) ? 0x4 : 0) |
	       (bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import) ? 0x8 : 0) |
	       (rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD ? 0x10 : 0) |
	       (rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD ? 0x20 : 0) |
	       (vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL ? 0x40 : 0) |
	       (vpn->advertise_subnet ? 0x80 : 0);
}

/* The RD of watched_vpn is want_prd: 1. */
static struct prefix_rd want_prd;

static uint64_t watch_rd(void)
{
	return memcmp(watched_vpn->prd.val, want_prd.val, sizeof(want_prd.val)) == 0;
}

static uint64_t watch_rd_configured(void)
{
	return !!CHECK_FLAG(watched_vpn->flags, VNI_FLAG_RD_CFGD);
}

/* want_rt is in the import list of watched_vpn 1, in the export list 2. */
static struct bgp_evpn_cfgd_rt *want_rt;

static uint64_t watch_rt(void)
{
	struct bgp_evpn_rt_config *rt_config = watched_vpn->rt_config;

	return (bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, want_rt) ? 1 : 0) |
	       (bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, want_rt) ? 2 : 0);
}

/* The number of route targets in the import list (low byte) and export list. */
static uint64_t watch_rt_counts(void)
{
	struct bgp_evpn_rt_config *rt_config = watched_vpn->rt_config;

	return bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import) |
	       (bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export) << 8);
}

/* The automatic mode of import (low nibble) and export (high nibble). */
static uint64_t watch_autort(void)
{
	struct bgp_evpn_rt_config *rt_config = watched_vpn->rt_config;

	return rt_config->autort_cfgd_import | (rt_config->autort_cfgd_export << 4);
}

static uint64_t watch_subnet(void)
{
	return watched_vpn->advertise_subnet;
}

/* A route target as the commands parse it, without a wildcard. */
static struct bgp_evpn_cfgd_rt *cfgd_rt_of(const char *str)
{
	struct ecommunity *ecom = ecommunity_str2com(str, ECOMMUNITY_ROUTE_TARGET, 0);
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	assert(ecom);
	cfgd_rt = bgp_evpn_cfgd_rt_from_ecom(ecom, false);
	ecommunity_free(&ecom);
	assert(cfgd_rt);
	return cfgd_rt;
}

static void watch_rt_of(const char *str)
{
	if (want_rt)
		bgp_evpn_cfgd_rt_free(want_rt);
	want_rt = cfgd_rt_of(str);
}

/* A refusal in the VNI node: its result and text, no call. */
static void vni_refused(const char *instance, const char *vni_line, const char *line, int result,
			const char *text, const char *start)
{
	int ret;

	probe_call(line);
	ret = vni_command(instance, vni_line, line);
	answer_due(ret, result, text);
	calls_due("after it", NULL, 0);
	probe_end_case(line, start);
}

/* A command in the VNI node that is due to change nothing: success, no text, no call. */
static void vni_nothing(const char *instance, const char *vni_line, const char *line,
			const char *start)
{
	vni_refused(instance, vni_line, line, CMD_SUCCESS, "", start);
}

/* flooding */

static void flooding_case(void)
{
	static const uint64_t due_disabled[] = { VXLAN_FLOOD_DISABLED };
	static const uint64_t due_inherit[] = { VXLAN_FLOOD_INHERIT_GLOBAL };
	static const uint64_t due_her[] = { VXLAN_FLOOD_HEAD_END_REPL };
	const struct due due[] = {
		{ "bgp_evpn_flood_control_change", def, 0, 0, 0 },
	};
	int ret;

	watched_vpn = vni100;
	watch = watch_flood;

	probe_call("flooding disable");
	ret = vni_command(INST_DEF, VNI_DEF, "flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the flooding mode", due_disabled, array_size(due_disabled));
	probe_end_case("flooding", "disable");

	vni_nothing(INST_DEF, VNI_DEF, "flooding disable", "disable, given again");

	/*
	 * a removal naming another mode than the VNI's changes nothing and
	 * says so.
	 */
	vni_refused(INST_DEF, VNI_DEF, "no flooding head-end-replication", CMD_SUCCESS,
		    "% Value does not match with config\n",
		    "no head-end-replication while disable is set");
	probe_call("no flooding head-end-replication");
	probe_due("after it", "the flooding mode", vni100->vxlan_flood_ctrl, VXLAN_FLOOD_DISABLED);
	probe_end_case("flooding", "no head-end-replication, the mode kept");

	probe_call("no flooding disable");
	ret = vni_command(INST_DEF, VNI_DEF, "no flooding disable");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the flooding mode", due_inherit, array_size(due_inherit));
	probe_end_case("flooding", "no disable while disable is set");

	/* B-d: the VNI inherits now, a removal of a mode is another value */
	vni_refused(INST_DEF, VNI_DEF, "no flooding disable", CMD_SUCCESS,
		    "% Value does not match with config\n", "no disable, not set");

	probe_call("flooding head-end-replication");
	ret = vni_command(INST_DEF, VNI_DEF, "flooding head-end-replication");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the flooding mode", due_her, array_size(due_her));
	probe_end_case("flooding", "head-end-replication");

	watch = NULL;
	/* the removal names the mode in place */
	configure(INST_DEF, VNI_DEF, "no flooding head-end-replication");
	between("flooding");
}

/* vni */

static void vni_case(void)
{
	static const char *const lines[] = { EVPN, "vni 300", "flooding disable" };
	int results[3] = { -1, -1, -1 };
	struct bgpevpn *vpn;
	int ret;

	/* a new VNI, and the session is in its node: the next line is its */
	probe_call("vni 300");
	probe_session(INST_DEF, lines, array_size(lines), results);
	probe_due(EVPN, "the result of the entry", results[0], CMD_SUCCESS);
	probe_due("vni 300", "the result", results[1], CMD_SUCCESS);
	probe_due("flooding disable", "the result", results[2], CMD_SUCCESS);
	probe_due("after it", "what the commands printed being another",
		  strcmp(probe_answer(), "") != 0, false);
	probe_due("after it", "the node", probe_node(), BGP_EVPN_VNI_NODE);
	vpn = bgp_evpn_lookup_vni(def, 300);
	seq_start();
	seq_add("bgp_evpn_new", def, 300, 0);
	seq_add("bgp_evpn_flood_control_change", def, 0, 0);
	calls_due("after it", seq, seq_n);
	probe_due("after it", "the VNI missing", vpn == NULL, false);
	if (vpn) {
		probe_due("after it", "the VNI configured",
			  !!CHECK_FLAG(vpn->flags, VNI_FLAG_CFGD), true);
		probe_due("after it", "its flooding mode", vpn->vxlan_flood_ctrl,
			  VXLAN_FLOOD_DISABLED);
		configure(INST_DEF, NULL, "no vni 300");
	}
	probe_end_case("vni", "a new one, then a line in its node");
	between("vni, a new one");

	probe_call("vni 100");
	ret = evpn_command(INST_DEF, "vni 100");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the node", probe_node(), BGP_EVPN_VNI_NODE);
	probe_end_case("vni", "configured already");
	between("vni, configured already");

	/* a learnt VNI is marked configured, nothing is made */
	vpn = learnt_vni(500);
	probe_call("vni 500");
	ret = evpn_command(INST_DEF, "vni 500");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the node", probe_node(), BGP_EVPN_VNI_NODE);
	probe_due("after it", "the VNI being another", bgp_evpn_lookup_vni(def, 500) != vpn, false);
	probe_due("after it", "the VNI configured", !!CHECK_FLAG(vpn->flags, VNI_FLAG_CFGD), true);
	configure(INST_DEF, NULL, "no vni 500");
	probe_end_case("vni", "learnt");
	between("vni, learnt");

	/* the L3VNI of an instance: refused after the log, nothing made */
	red->l3vni = 400;
	probe_call("vni 400");
	ret = evpn_command(INST_DEF, "vni 400");
	answer_due(ret, CMD_WARNING, "% Failed to create VNI \n");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the node", probe_node(), BGP_EVPN_NODE);
	probe_due("after it", "a VNI made", bgp_evpn_lookup_vni(def, 400) != NULL, false);
	red->l3vni = 0;
	probe_end_case("vni", "the L3VNI of RED");
	between("vni, the L3VNI of RED");
}

/* no vni */

static void no_vni_case(void)
{
	/* the configuration of VNI 300 before the removal, with every bit */
	static const char *const full[] = {
		"rd 65001:300",
		"route-target export 65001:3",
		"route-target import 65001:4",
		"auto-route-target both add-always",
		"flooding disable",
		"advertise-subnet",
	};
	/*
	 * one change to the empty VNI, the release of the
	 * old (RD, imports) before any write, the install after all of them,
	 * the subnet advertisement taken back from zebra too. The mark of a
	 * configured VNI is a part of the change, written first.
	 */
	static const uint64_t due_config[] = {
		0xff, 0xff, 0xff, 0xfe, 0xe4, 0xe4, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	struct bgpevpn *vpn;
	size_t i;
	int ret;

	probe_call("no vni 999");
	ret = evpn_command(INST_DEF, "no vni 999");
	answer_due(ret, CMD_WARNING, "% Specified VNI does not exist\n");
	calls_due("after it", NULL, 0);
	probe_end_case("no vni", "a VNI that does not exist");
	between("no vni, a VNI that does not exist");

	vpn = learnt_vni(500);
	probe_call("no vni 500");
	ret = evpn_command(INST_DEF, "no vni 500");
	answer_due(ret, CMD_WARNING, "% Specified VNI is not configured\n");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the VNI being another", bgp_evpn_lookup_vni(def, 500) != vpn, false);
	bgp_evpn_free(def, vpn);
	probe_end_case("no vni", "learnt");
	between("no vni, learnt");

	/* not live: freed */
	configure(INST_DEF, NULL, "vni 300");
	vpn = bgp_evpn_lookup_vni(def, 300);
	probe_call("no vni 300");
	ret = evpn_command(INST_DEF, "no vni 300");
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_add("bgp_evpn_free", def, (uintptr_t)vpn, 0);
	calls_due("after it", seq, seq_n);
	probe_due("after it", "the VNI there", bgp_evpn_lookup_vni(def, 300) != NULL, false);
	probe_end_case("no vni", "configured, not live");
	between("no vni, configured, not live");

	/* live: each setting removed, the VNI stays, learnt */
	for (i = 0; i < array_size(full); i++)
		configure(INST_DEF, "vni 300", full[i]);
	vpn = bgp_evpn_lookup_vni(def, 300);
	assert(vpn);
	live(vpn, true);
	watched_vpn = vpn;
	watch = watch_config;
	probe_call("no vni 300");
	ret = evpn_command(INST_DEF, "no vni 300");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_add("bgp_evpn_handle_rd_change", def, (uintptr_t)vpn, 1);
	seq_add("bgp_evpn_uninstall_routes", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_unmap_vni_from_its_rts", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_derive_auto_rd", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_l2vni_regenerate_effective_import_rts", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_map_vni_to_its_rts", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_l2vni_regenerate_effective_export_rts", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_install_routes", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_handle_export_rt_change", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_handle_rd_change", def, (uintptr_t)vpn, 0);
	seq_add("bgp_evpn_flood_control_change", def, 0, 0);
	seq_add("bgp_zebra_advertise_subnet", def, 0, 300);
	calls_due("after it", seq, seq_n);
	watched_due("the configuration (configured 1, RD 2, export 4, import 8, auto import 0x10, auto export 0x20, flooding 0x40)",
		    due_config, array_size(due_config));
	probe_due("after it", "the VNI being another", bgp_evpn_lookup_vni(def, 300) != vpn, false);
	probe_due("after it", "the marks", vpn->flags, VNI_FLAG_LIVE);
	live(vpn, false);
	bgp_evpn_free(def, vpn);
	probe_end_case("no vni", "configured with every setting, live");
	between("no vni, live");
}

/* rd and no rd */

static void rd_case(void)
{
	static const uint64_t due_new[] = { 0, 1 };
	static const uint64_t due_auto[] = { 1, 1, 0 };
	const char *text;
	int ret;

	watched_vpn = vni100;

	probe_call("rd 65001:5");
	ret = vni_command(INST_DEF, VNI_DEF, "rd 65001:5");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	assert(str2prefix_rd("65001:5", &want_prd));
	probe_due("after it", "the RD", watch_rd(), 1);
	probe_due("after it", "the RD configured", watch_rd_configured(), 1);
	probe_due("after it", "the RD's text being another",
		  !vni100->prd_pretty || strcmp(vni100->prd_pretty, "65001:5") != 0, false);
	probe_end_case("rd", "not live");

	live(vni100, true);
	assert(str2prefix_rd("65001:6", &want_prd));
	watch = watch_rd;
	probe_call("rd 65001:6");
	ret = vni_command(INST_DEF, VNI_DEF, "rd 65001:6");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_rd(def, vni100, false);
	calls_due("after it", seq, seq_n);
	watched_due("the RD being the new one", due_new, array_size(due_new));
	probe_end_case("rd", "another one, live");

	vni_nothing(INST_DEF, VNI_DEF, "rd 65001:6", "the same, live");
	vni_refused(INST_DEF, VNI_DEF, "rd foo", CMD_WARNING, MALFORMED, "malformed");
	vni_refused(INST_RED, VNI_RED, "rd 65001:7", CMD_WARNING, NOT_EVPN, "EVPN off in RED");
	vni_refused(INST_RED, VNI_RED, "rd foo", CMD_WARNING, NOT_EVPN,
		    "EVPN off in RED, malformed");

	text = "% RD specified does not match configuration for this VNI\n";
	vni_refused(INST_DEF, VNI_DEF, "no rd 65001:9", CMD_WARNING, text, "another one");
	vni_refused(INST_DEF, VNI_DEF, "no rd foo", CMD_WARNING, MALFORMED, "malformed");

	watch = watch_rd_configured;
	probe_call("no rd 65001:6");
	ret = vni_command(INST_DEF, VNI_DEF, "no rd 65001:6");
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_rd(def, vni100, true);
	calls_due("after it", seq, seq_n);
	watched_due("the RD configured", due_auto, array_size(due_auto));
	probe_end_case("no rd", "the configured one, live");

	text = "% RD is not configured for this VNI\n";
	vni_refused(INST_DEF, VNI_DEF, "no rd 65001:6", CMD_WARNING, text, "not configured");
	vni_refused(INST_DEF, VNI_DEF, "no rd", CMD_WARNING, text,
		    "without a value, not configured");

	configure(INST_DEF, VNI_DEF, "rd 65001:8");
	probe_call("no rd");
	ret = vni_command(INST_DEF, VNI_DEF, "no rd");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_rd(def, vni100, true);
	calls_due("after it", seq, seq_n);
	watched_due("the RD configured", due_auto, array_size(due_auto));
	probe_end_case("no rd", "without a value, live");

	vni_refused(INST_RED, VNI_RED, "no rd", CMD_WARNING, NOT_EVPN,
		    "without a value, EVPN off in RED");
	vni_refused(INST_RED, VNI_RED, "no rd 65001:1", CMD_WARNING, NOT_EVPN, "EVPN off in RED");
	live(vni100, false);
	between("rd");
}

/* route-target, no route-target */

#define RT_DUP(rt)  "% RT specified already configured for this VNI: " rt "\n"
#define RT_NONE(rt) "% RT specified does not match configuration for this VNI: " rt "\n"

/*
 * A route-target command on VNI 100 whose calls are those of seq. text_at:
 * the first call behind the text (the text is not there at the call
 * before; 0: the text is there before any call), -1 where no call is
 * behind it.
 */
static void rt_one(const char *line, bool is_live, const char *rt, const uint64_t *due_rt,
		   int result, const char *text, int text_at, const char *start)
{
	int ret;

	live(vni100, is_live);
	watched_vpn = vni100;
	watch_rt_of(rt);
	watch = watch_rt;
	probe_call(line);
	ret = vni_command(INST_DEF, VNI_DEF, line);
	watch = NULL;
	answer_due(ret, result, text);
	calls_due("after it", seq, seq_n);
	watched_due("the route target (import 1, export 2)", due_rt, seq_n);
	if (text_at > 0)
		answer_at_due(text_at - 1, "");
	if (text_at >= 0)
		answer_at_due(text_at, text);
	live(vni100, false);
	probe_end_case(line, start);
}

static void route_target_case(void)
{
	static const uint64_t due_import[] = { 0, 0, 1, 1, 1 };
	static const uint64_t due_export[] = { 2, 2 };
	static const uint64_t due_both_export[] = { 3, 3 };
	/*
	 * a list is one want, one transition: the entries
	 * that pass go in together, a refused entry gives its text before any
	 * call; both directions of `both` are released, bound, then installed
	 * as one (the import's install after the export's regeneration).
	 */
	static const uint64_t due_second[] = { 0, 0, 1, 1, 1 };
	static const uint64_t due_both[] = { 0, 0, 1, 1, 3, 3, 3 };
	static const uint64_t due_not_live[] = { 0, 1, 1 };
	static const uint64_t due_no_both[] = { 3, 3, 2, 2, 0, 0, 0 };
	static const uint64_t due_no_second[] = { 1, 1, 0, 0, 0 };

	seq_start();
	seq_import(def, vni100, true);
	rt_one("route-target import 65001:1", true, "65001:1", due_import, CMD_SUCCESS, "", -1,
	       "import, live");

	seq_start();
	seq_export(def, vni100, true);
	rt_one("route-target export 65001:2", true, "65001:2", due_export, CMD_SUCCESS, "", -1,
	       "export, live");

	/* both: only the direction that does not have it */
	seq_start();
	seq_export(def, vni100, true);
	rt_one("route-target both 65001:1", true, "65001:1", due_both_export, CMD_SUCCESS, "", -1,
	       "both, import has it, live");

	vni_refused(INST_DEF, VNI_DEF, "route-target both 65001:1", CMD_WARNING, RT_DUP("65001:1"),
		    "both, both have it");

	/*
	 * B-g: the second 65001:8 is refused, 65001:8 and 65001:9 go in with
	 * one import transition
	 */
	seq_start();
	seq_import(def, vni100, true);
	rt_one("route-target import 65001:8 65001:8 65001:9", true, "65001:9", due_second,
	       CMD_WARNING, RT_DUP("65001:8"), 0, "a list with one twice, live");

	/* B-g: release the import, bind import and export, install, update */
	seq_start();
	seq_both(def, vni100);
	rt_one("route-target both 65001:10", true, "65001:10", due_both, CMD_SUCCESS, "", -1,
	       "both, neither has it, live");

	vni_refused(INST_DEF, VNI_DEF, "route-target export *:5", CMD_WARNING,
		    "% Wildcard '*' only applicable for import: *:5\n", "export, a wildcard");
	vni_refused(INST_DEF, VNI_DEF, "route-target import foo", CMD_WARNING,
		    "% Malformed Route Target: foo\n", "import, malformed");
	vni_refused(INST_RED, VNI_RED, "route-target import 65001:1", CMD_WARNING, NOT_EVPN,
		    "import, EVPN off in RED");

	seq_start();
	seq_import(def, vni100, false);
	rt_one("route-target import 65001:11", false, "65001:11", due_not_live, CMD_SUCCESS, "",
	       -1, "import, not live");

	/* import 1 8 9 10 11, export 2 1 10 */
	vni_refused(INST_DEF, VNI_DEF, "no route-target import 65001:99", CMD_WARNING,
		    RT_NONE("65001:99"), "import, not configured");

	seq_start();
	seq_both(def, vni100);
	rt_one("no route-target both 65001:1", true, "65001:1", due_no_both, CMD_SUCCESS, "", -1,
	       "no both, both have it, live");

	/* B-g: 65001:99 refused, 65001:8 and 65001:9 out in one transition */
	seq_start();
	seq_import(def, vni100, true);
	rt_one("no route-target import 65001:8 65001:99 65001:9", true, "65001:9", due_no_second,
	       CMD_WARNING, RT_NONE("65001:99"), 0,
	       "no import, a list with one not configured, live");

	vni_refused(INST_DEF, VNI_DEF, "no route-target export *:2", CMD_WARNING,
		    "% Wildcard '*' only applicable for import: *:2\n", "no export, a wildcard");
	vni_refused(INST_RED, VNI_RED, "no route-target import 65001:1", CMD_WARNING, NOT_EVPN,
		    "no import, EVPN off in RED");
}

/* no route-target import|export, without a list: import 10 11, export 2 10 */
static void rt_all_case(void)
{
	static const uint64_t due_import[] = { 0x202, 0x202, 0x200, 0x200, 0x200 };
	static const uint64_t due_export[] = { 0, 0 };
	int ret;

	live(vni100, true);
	watched_vpn = vni100;
	watch = watch_rt_counts;
	probe_call("no route-target import");
	ret = vni_command(INST_DEF, VNI_DEF, "no route-target import");
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_import(def, vni100, true);
	calls_due("after it", seq, seq_n);
	watched_due("the route targets (import, export << 8)", due_import, array_size(due_import));
	probe_end_case("no route-target", "import, live");

	vni_refused(INST_DEF, VNI_DEF, "no route-target import", CMD_WARNING,
		    "% Import RT is not configured for this VNI\n", "import, none");

	probe_call("no route-target export");
	ret = vni_command(INST_DEF, VNI_DEF, "no route-target export");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_export(def, vni100, true);
	calls_due("after it", seq, seq_n);
	watched_due("the route targets (import, export << 8)", due_export, array_size(due_export));
	probe_end_case("no route-target", "export, live");

	vni_refused(INST_DEF, VNI_DEF, "no route-target export", CMD_WARNING,
		    "% Export RT is not configured for this VNI\n", "export, none");
	vni_refused(INST_RED, VNI_RED, "no route-target import", CMD_WARNING, NOT_EVPN,
		    "import, EVPN off in RED");
	live(vni100, false);
	between("route-target");
}

/* auto-route-target, no auto-route-target */

static void autort_one(const char *line, const uint64_t *due_mode, const char *start)
{
	int ret;

	live(vni100, true);
	watched_vpn = vni100;
	watch = watch_autort;
	probe_call(line);
	ret = vni_command(INST_DEF, VNI_DEF, line);
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", seq, seq_n);
	watched_due("the modes (import, export << 4)", due_mode, seq_n);
	live(vni100, false);
	probe_end_case(line, start);
}

static void autort_case(void)
{
	static const uint64_t due_both[] = { 0, 0, 0x02, 0x02, 0x02, 0x22, 0x22 };
	static const uint64_t due_export[] = { 0x12, 0x12 };
	static const uint64_t due_no_import[] = { 0x12, 0x12, 0x10, 0x10, 0x10 };
	static const uint64_t due_no_export[] = { 0 };

	seq_start();
	seq_import(def, vni100, true);
	seq_export(def, vni100, true);
	autort_one("auto-route-target both add-never", due_both, "both, live");

	vni_nothing(INST_DEF, VNI_DEF, "auto-route-target both add-never", "both, given again");

	seq_start();
	seq_export(def, vni100, true);
	autort_one("auto-route-target export add-always", due_export, "export, another mode, live");

	vni_refused(INST_RED, VNI_RED, "auto-route-target both add-never", CMD_WARNING, NOT_EVPN,
		    "EVPN off in RED");

	/* import add-never, export add-always */
	vni_refused(INST_DEF, VNI_DEF, "no auto-route-target import add-always", CMD_WARNING,
		    "% Automatic route-target \"add-always\" is not configured for this VNI\n",
		    "import, another mode");

	/* the mode named matches import only */
	seq_start();
	seq_import(def, vni100, true);
	autort_one("no auto-route-target both add-never", due_no_import,
		   "both, the mode of import, live");

	/*
	 * export add-always to the default without a manual export route
	 * target: the auto route target is in effect before and after
	 */
	seq_start();
	seq_export_kept(def, vni100);
	autort_one("no auto-route-target", due_no_export, "without a direction, export set, live");

	vni_refused(INST_DEF, VNI_DEF, "no auto-route-target", CMD_WARNING,
		    "% Automatic route-target is not configured for this VNI\n", "none set");
	vni_refused(INST_RED, VNI_RED, "no auto-route-target", CMD_WARNING, NOT_EVPN,
		    "no, EVPN off in RED");
	between("auto-route-target");
}

/* advertise-subnet */

static void subnet_case(void)
{
	static const uint64_t due_set[] = { 1 };
	static const uint64_t due_unset[] = { 0 };
	int ret;

	watched_vpn = vni100;
	watch = watch_subnet;
	probe_call("advertise-subnet");
	ret = vni_command(INST_DEF, VNI_DEF, "advertise-subnet");
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_add("bgp_zebra_advertise_subnet", def, 1, 100);
	calls_due("after it", seq, seq_n);
	watched_due("the subnet advertised", due_set, array_size(due_set));
	probe_end_case("advertise-subnet", "the tenant VRF is the default one");

	vni_nothing(INST_DEF, VNI_DEF, "advertise-subnet", "given again");

	probe_call("no advertise-subnet");
	ret = vni_command(INST_DEF, VNI_DEF, "no advertise-subnet");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	seq_start();
	seq_add("bgp_zebra_advertise_subnet", def, 0, 100);
	calls_due("after it", seq, seq_n);
	watched_due("the subnet advertised", due_unset, array_size(due_unset));
	probe_end_case("no advertise-subnet", "set");

	vni_nothing(INST_DEF, VNI_DEF, "no advertise-subnet", "not set");

	/* a tenant VRF without an instance: a warning without a text */
	vni100->tenant_vrf_id = FAKE_VRF_ID;
	vni_refused(INST_DEF, VNI_DEF, "advertise-subnet", CMD_WARNING, "",
		    "the tenant VRF has no instance");
	probe_due("after it", "the subnet advertised", vni100->advertise_subnet, 0);
	vni100->tenant_vrf_id = kept[0].tenant_vrf_id;
	between("advertise-subnet");
}

int main(void)
{
	static const char *const def_lines[] = {
		INST_DEF, "bgp router-id 10.0.0.1", EVPN, "advertise-all-vni", VNI_DEF,
	};
	static const char *const red_lines[] = { INST_RED, EVPN, VNI_RED };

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
	vni200 = bgp_evpn_lookup_vni(red, 200);
	assert(vni100 && vni200);
	assert(vni100->flags == VNI_FLAG_CFGD && vni200->flags == VNI_FLAG_CFGD);
	/* advertise-subnet needs an instance of the tenant VRF: the default one */
	assert(bgp_lookup_by_vrf_id(vni100->tenant_vrf_id) == def);
	assert(!bgp_lookup_by_vrf_id(FAKE_VRF_ID));
	kept_take();
	probe_at_call = at_call;

	flooding_case();
	vni_case();
	no_vni_case();
	rd_case();
	route_target_case();
	rt_all_case();
	autort_case();
	subnet_case();

	probe_at_call = NULL;
	if (want_rt)
		bgp_evpn_cfgd_rt_free(want_rt);
	cli_process_shutdown();
	return probe_failed();
}
