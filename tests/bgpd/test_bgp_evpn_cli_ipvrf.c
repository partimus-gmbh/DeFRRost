// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the thirteen EVPN commands call out to, observed
 * through the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session that entered the instance and its
 * l2vpn evpn node (or only the instance, for `no rd`), as a vty session
 * does it (test_bgp_cli_probe.h). Nothing here names a handler or a
 * function behind one, so the program is the same before and after the
 * code behind the commands moves.
 *
 * The commands: [no] advertise-all-vni, rd, no rd [RD] (also in the
 * instance node), [no] route-target <both|import|export> RTLIST..., [no]
 * auto-route-target ..., [no] route-target <both|import|export> auto,
 * [no] test es ESI [state up|down], [no] test es ESI vni N.
 *
 * The stand-ins and what they record: test_bgp_evpn_cli_ipvrf.h. Each case
 * compares, for the command it gives: the result, every byte the command
 * printed, the number of calls of ALL stand-ins and each call in its order
 * with its instance and arguments, and a value of the instance AT each
 * call (read by the program's function of probe_at_call), with the bytes
 * the command had printed by then where a text comes before a call. A
 * refusal is seen as its text, its result, no call and the value
 * unchanged.
 *
 * The fixture, made by commands: the default instance 65001 with the
 * router-id 10.0.0.1, which is the EVPN instance (bgpd makes it that), and
 * the VRF instance RED, whose VRF does not exist (no VRF ID, no L3VNI),
 * with the RD that `rd` and `no rd` leave behind (derived). So
 * the functions of the route-targets that run behind their record change
 * the configuration of RED and install or withdraw nothing
 * (is_l3vni_live() is false). A case that needs another EVPN instance sets
 * it by a command and takes it back; the case without an EVPN instance
 * clears bm->bgp_evpn by hand and puts it back. Between two cases the
 * program checks that the instances are as they were after the fixture
 * was made, and prints a case of its own only when they are not.
 *
 * The inputs are these and no others: the two instances above, RED's
 * IP-VRF in its l2vpn evpn node, the default instance's l2vpn evpn node
 * for advertise-all-vni and test es (and RED's for both once), the
 * answers 0 and -1 of the four functions of an ES.
 */

#include <zebra.h>

#include "command.h"
#include "ipaddr.h"
#include "memory.h"
#include "printfrr.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_rd.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_evpn_cli_ipvrf.h"

#define INST_DEF "router bgp 65001"
#define INST_RED "router bgp 65001 vrf RED"
#define EVPN	 "address-family l2vpn evpn"
#define ESI	 "00:11:22:33:44:55:66:77:88:99"

#define RD_NONE	    "% RD is not configured for this VRF\n"
#define RD_OTHER    "% RD specified does not match configuration for this VRF\n"
#define RT_HAVE_1   "% RT specified already configured for this VRF: 65001:1\n"
#define RT_HAVE_2   "% RT specified already configured for this VRF: 65001:2\n"
#define RT_NONE_9   "% RT specified does not match configuration for this VRF: 65001:9\n"
#define RT_WILDCARD "% Wildcard '*' only applicable for import: *:5\n"
#define RFC_NONE    "% RFC 8365 compatible automatic route-target is not configured for this VRF\n"
#define AUTO_NONE   "% Automatic route-target is not configured for this VRF\n"
#define AUTO_ALWAYS "% Automatic route-target \"add-always\" is not configured for this VRF\n"
#define DEPR_SET                                                                                  \
	"% \"route-target both auto\" is deprecated, use \"auto-route-target both add-always\"\n"
#define DEPR_UNSET                                                                                \
	"% \"no route-target import auto\" is deprecated, use \"no auto-route-target import add-always\"\n"

static struct bgp *def, *red;

/* The stand-ins. */

/* What the functions of an ES answer, the case's choice. */
static int es_answer;
/* The ESI and the originator IP of the last call of an ES function. */
static esi_t es_esi;
static struct ipaddr es_ip;

#ifdef DEV_BUILD
static void ipvrf_es_answers(int answer)
{
	es_answer = answer;
}
#endif

void __wrap_bgp_set_evpn(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_set_evpn", bgp, 0, 0, 0, 0, 0);
	__real_bgp_set_evpn(bgp);
}

int __wrap_bgp_zebra_advertise_all_vni(struct bgp *bgp, int advertise)
{
	if (probe_running())
		probe_note_call_args("bgp_zebra_advertise_all_vni", bgp, advertise, 0, 0, 0, 0);
	return 0;
}

void __wrap_bgp_evpn_cleanup_on_disable(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_cleanup_on_disable", bgp, 0, 0, 0, 0, 0);
}

void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_handle_vrf_rd_change", bgp_vrf, withdraw, 0, 0, 0,
				     0);
}

void __wrap_bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_derive_auto_rd_for_vrf", bgp, 0, 0, 0, 0, 0);
	__real_bgp_evpn_derive_auto_rd_for_vrf(bgp);
}

void __wrap_bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
							struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_configure_import_rts_for_vrf_batch", bgp_vrf,
				     bgp_evpn_cfgd_rt_slu_count(cfgd_rts), 0, 0, 0, 0);
	__real_bgp_evpn_configure_import_rts_for_vrf_batch(bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
							struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_configure_export_rts_for_vrf_batch", bgp_vrf,
				     bgp_evpn_cfgd_rt_slu_count(cfgd_rts), 0, 0, 0, 0);
	__real_bgp_evpn_configure_export_rts_for_vrf_batch(bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
							  struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_unconfigure_import_rts_for_vrf_batch", bgp_vrf,
				     bgp_evpn_cfgd_rt_slu_count(cfgd_rts), 0, 0, 0, 0);
	__real_bgp_evpn_unconfigure_import_rts_for_vrf_batch(bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
							  struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_unconfigure_export_rts_for_vrf_batch", bgp_vrf,
				     bgp_evpn_cfgd_rt_slu_count(cfgd_rts), 0, 0, 0, 0);
	__real_bgp_evpn_unconfigure_export_rts_for_vrf_batch(bgp_vrf, cfgd_rts);
}

void __wrap_bgp_evpn_configure_import_auto_rt_for_vrf(struct bgp *bgp_vrf,
						      enum bgp_evpn_autort_cfgd autort)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_configure_import_auto_rt_for_vrf", bgp_vrf, autort,
				     0, 0, 0, 0);
	__real_bgp_evpn_configure_import_auto_rt_for_vrf(bgp_vrf, autort);
}

void __wrap_bgp_evpn_configure_export_auto_rt_for_vrf(struct bgp *bgp_vrf,
						      enum bgp_evpn_autort_cfgd autort)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_configure_export_auto_rt_for_vrf", bgp_vrf, autort,
				     0, 0, 0, 0);
	__real_bgp_evpn_configure_export_auto_rt_for_vrf(bgp_vrf, autort);
}

void __wrap_bgp_evpn_unconfigure_import_auto_rt_for_vrf(struct bgp *bgp_vrf)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_unconfigure_import_auto_rt_for_vrf", bgp_vrf, 0, 0,
				     0, 0, 0);
	__real_bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp_vrf);
}

void __wrap_bgp_evpn_unconfigure_export_auto_rt_for_vrf(struct bgp *bgp_vrf)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_unconfigure_export_auto_rt_for_vrf", bgp_vrf, 0, 0,
				     0, 0, 0);
	__real_bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp_vrf);
}

void __wrap_bgp_evpn_handle_autort_change(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call_args("bgp_evpn_handle_autort_change", bgp, 0, 0, 0, 0, 0);
}

int __wrap_bgp_evpn_local_es_add(struct bgp *bgp, esi_t *esi, struct ipaddr originator_ip,
				 bool oper_up, uint16_t df_pref, bool bypass)
{
	if (!probe_running())
		return 0;
	memcpy(&es_esi, esi, sizeof(es_esi));
	es_ip = originator_ip;
	probe_note_call_args("bgp_evpn_local_es_add", bgp, oper_up, df_pref, bypass, 0, 0);
	return es_answer;
}

int __wrap_bgp_evpn_local_es_del(struct bgp *bgp, esi_t *esi)
{
	if (!probe_running())
		return 0;
	memcpy(&es_esi, esi, sizeof(es_esi));
	probe_note_call_args("bgp_evpn_local_es_del", bgp, 0, 0, 0, 0, 0);
	return es_answer;
}

int __wrap_bgp_evpn_local_es_evi_add(struct bgp *bgp, esi_t *esi, vni_t vni)
{
	if (!probe_running())
		return 0;
	memcpy(&es_esi, esi, sizeof(es_esi));
	probe_note_call_args("bgp_evpn_local_es_evi_add", bgp, vni, 0, 0, 0, 0);
	return es_answer;
}

int __wrap_bgp_evpn_local_es_evi_del(struct bgp *bgp, esi_t *esi, vni_t vni)
{
	if (!probe_running())
		return 0;
	memcpy(&es_esi, esi, sizeof(es_esi));
	probe_note_call_args("bgp_evpn_local_es_evi_del", bgp, vni, 0, 0, 0, 0);
	return es_answer;
}

/*
 * What a case reads AT each call: the value of its watch function and the
 * bytes the command had printed. Call i of the command is at i, the first
 * WATCHED calls.
 */
#define WATCHED 16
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

/* A call that is due: its function, its instance and the first argument. */
struct due {
	const char *callee;
	struct bgp *bgp;
	uintptr_t a0;
};

/* The calls of the last command are exactly the n of due, in that order. */
static void calls_due(const struct due *due, int n)
{
	const struct probe_logged *record;
	char at[160];
	int i;

	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), n);
	for (i = 0; i < n; i++) {
		snprintfrr(at, sizeof(at), "call %d (%s)", i, due[i].callee);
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

/* What the command had printed at call i (bounded by the calls compared before). */
static void answer_at_due(int i, const char *text)
{
	char at[80];

	snprintfrr(at, sizeof(at), "at call %d", i);
	if (i >= probe_calls_total() || i >= WATCHED) {
		probe_due(at, "the call missing", true, false);
		return;
	}
	probe_due(at, "what the command had printed being another",
		  strcmp(answer_at[i], text) != 0, false);
}

/* What the command printed in all, and its result. */
static void answer_due(int got, int want, const char *text)
{
	probe_due("after it", "the result", got, want);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
}

/* The fixture. */

/* line after instance and family in a session of its own, unrecorded: its result. */
static int setup(const char *instance, const char *family, const char *line)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (instance)
		ret = probe_execute(vty, instance);
	if (ret == CMD_SUCCESS && family)
		ret = probe_execute(vty, family);
	if (ret == CMD_SUCCESS && line)
		ret = probe_execute(vty, line);
	vty_close(vty);
	return ret;
}

/* setup() of a line that has to succeed, else the program ends. */
static void configure(const char *instance, const char *family, const char *line)
{
	if (setup(instance, family, line) == CMD_SUCCESS)
		return;
	printf("%s, %s, %s: no success\n", instance ? instance : "-", family ? family : "-",
	       line ? line : "-");
	exit(2);
}

/*
 * The command under test in the l2vpn evpn node of the instance (family
 * EVPN) or in the instance's node (family NULL), with the stand-ins
 * recording: its result.
 */
static int evpn_command(const char *instance, const char *family, const char *line)
{
	const char *lines[2] = { family, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };
	int ret;

	memset(watched, 0, sizeof(watched));
	memset(answer_at, 0, sizeof(answer_at));
	if (!family)
		return probe_session(instance, &lines[1], 1, NULL);
	ret = probe_session(instance, lines, 2, results);
	probe_due(family, "the result of the entry", results[0], CMD_SUCCESS);
	return ret;
}

/* What every case leaves as it found it, taken after the fixture. */
static struct {
	struct bgp *bgp_evpn;
	int def_advertise_all_vni;
	int red_advertise_all_vni;
	uint16_t red_vrf_flags;
	struct prefix_rd red_prd;
	bool red_prd_pretty;
	size_t red_import, red_export;
	enum bgp_evpn_autort_cfgd red_autort_import, red_autort_export;
	bool red_rfc_import, red_rfc_export;
} kept;

static void kept_take(void)
{
	const struct bgp_evpn_rt_config *rt_config = red->vrf_route_target_config;

	kept.bgp_evpn = bgp_get_evpn();
	kept.def_advertise_all_vni = def->advertise_all_vni;
	kept.red_advertise_all_vni = red->advertise_all_vni;
	kept.red_vrf_flags = red->vrf_flags;
	kept.red_prd = red->vrf_prd;
	kept.red_prd_pretty = red->vrf_prd_pretty != NULL;
	kept.red_import = bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import);
	kept.red_export = bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export);
	kept.red_autort_import = rt_config->autort_cfgd_import;
	kept.red_autort_export = rt_config->autort_cfgd_export;
	kept.red_rfc_import = red->autort_rfc8365_import;
	kept.red_rfc_export = red->autort_rfc8365_export;
}

/*
 * An RD as one number: its eight bytes on the wire. Only the fields count:
 * struct prefix_rd has padding after family and before val, which `rd`
 * copies whole from the stack of its handler (memcpy in
 * bgp_evpn_vrf_rd_set()) and the derivation of the auto RD leaves as it
 * is (form_auto_rd() writes the fields).
 */
static uint64_t rd_value(const struct prefix_rd *prd)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < 8; i++)
		v = v << 8 | prd->val[i];
	return v;
}

/* The instances are as kept. With report: each difference goes to the case. */
static bool as_kept(bool report)
{
	const struct bgp_evpn_rt_config *rt_config = red->vrf_route_target_config;
	const struct {
		const char *what;
		uint64_t got, want;
	} values[] = {
		{ "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)kept.bgp_evpn },
		{ "advertise-all-vni of the default instance", def->advertise_all_vni,
		  kept.def_advertise_all_vni },
		{ "advertise-all-vni of RED", red->advertise_all_vni, kept.red_advertise_all_vni },
		{ "RED's VRF flags", red->vrf_flags, kept.red_vrf_flags },
		{ "RED's RD", rd_value(&red->vrf_prd), rd_value(&kept.red_prd) },
		{ "RED's RD family", red->vrf_prd.family, kept.red_prd.family },
		{ "RED's RD length", red->vrf_prd.prefixlen, kept.red_prd.prefixlen },
		{ "RED's RD text", red->vrf_prd_pretty != NULL, kept.red_prd_pretty },
		{ "RED's import route-targets",
		  bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import), kept.red_import },
		{ "RED's export route-targets",
		  bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export), kept.red_export },
		{ "RED's import add-mode", rt_config->autort_cfgd_import, kept.red_autort_import },
		{ "RED's export add-mode", rt_config->autort_cfgd_export, kept.red_autort_export },
		{ "RED's import rfc8365", red->autort_rfc8365_import, kept.red_rfc_import },
		{ "RED's export rfc8365", red->autort_rfc8365_export, kept.red_rfc_export },
	};
	bool same = true;
	size_t i;

	for (i = 0; i < array_size(values); i++) {
		same = same && values[i].got == values[i].want;
		if (report)
			probe_due("the fixture", values[i].what, values[i].got, values[i].want);
	}
	return same;
}

/* Behind the case after: a case of its own, printed only when the fixture differs. */
static void between(const char *after)
{
	if (as_kept(false))
		return;
	probe_call("no command");
	as_kept(true);
	probe_end_case("the fixture after", after);
}

/* advertise-all-vni */

static uint64_t watch_def_advertise(void)
{
	return def->advertise_all_vni;
}

static uint64_t watch_red_advertise(void)
{
	return red->advertise_all_vni;
}

static void advertise_all_vni_case(void)
{
	static const uint64_t due_on[] = { 1, 1 };
	static const uint64_t due_off[] = { 0, 0, 0 };
	const struct due set_def[] = {
		{ "bgp_set_evpn", def, 0 },
		{ "bgp_zebra_advertise_all_vni", def, 1 },
	};
	const struct due unset_def[] = {
		{ "bgp_set_evpn", def, 0 },
		{ "bgp_zebra_advertise_all_vni", def, 0 },
		{ "bgp_evpn_cleanup_on_disable", def, 0 },
	};
	const struct due set_red[] = {
		{ "bgp_set_evpn", red, 0 },
		{ "bgp_zebra_advertise_all_vni", red, 1 },
	};
	const struct due unset_red[] = {
		{ "bgp_set_evpn", def, 0 },
		{ "bgp_zebra_advertise_all_vni", red, 0 },
		{ "bgp_evpn_cleanup_on_disable", red, 0 },
	};
	char other[128];
	int ret;

	probe_call("advertise-all-vni");
	watch = watch_def_advertise;
	ret = evpn_command(INST_DEF, EVPN, "advertise-all-vni");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(set_def, array_size(set_def));
	watched_due("advertise-all-vni", due_on, array_size(due_on));
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)def);
	probe_end_case("advertise-all-vni", "in the default instance");

	/* on already, nothing is sent again */
	probe_call("advertise-all-vni");
	ret = evpn_command(INST_DEF, EVPN, "advertise-all-vni");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(NULL, 0);
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)def);
	probe_end_case("advertise-all-vni", "given again");

	probe_call("no advertise-all-vni");
	ret = evpn_command(INST_DEF, EVPN, "no advertise-all-vni");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset_def, array_size(unset_def));
	watched_due("advertise-all-vni", due_off, array_size(due_off));
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)def);
	probe_end_case("no advertise-all-vni", "in the default instance");
	between("no advertise-all-vni, in the default instance");

	probe_call("advertise-all-vni");
	watch = watch_red_advertise;
	ret = evpn_command(INST_RED, EVPN, "advertise-all-vni");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(set_red, array_size(set_red));
	watched_due("advertise-all-vni of RED", due_on, array_size(due_on));
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)red);
	probe_end_case("advertise-all-vni", "in RED");

	/* the text names the instance that has EVPN on */
	probe_call("advertise-all-vni");
	snprintfrr(other, sizeof(other), "%% Please unconfigure EVPN in %s\n", red->name_pretty);
	ret = evpn_command(INST_DEF, EVPN, "advertise-all-vni");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, other);
	calls_due(NULL, 0);
	probe_due("after it", "advertise-all-vni of the default instance", def->advertise_all_vni,
		  0);
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)red);
	probe_end_case("advertise-all-vni",
		       "refused in the default instance while RED has EVPN on");

	/*
	 * the removal in an instance without the flag changes nothing: it does
	 * not make the default instance the EVPN instance while RED keeps its
	 * flag.
	 */
	probe_call("no advertise-all-vni");
	ret = evpn_command(INST_DEF, EVPN, "no advertise-all-vni");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(NULL, 0);
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)red);
	probe_due("after it", "advertise-all-vni of RED", red->advertise_all_vni, 1);
	probe_end_case("no advertise-all-vni", "in the default instance while RED has EVPN on");

	probe_call("no advertise-all-vni");
	watch = watch_red_advertise;
	ret = evpn_command(INST_RED, EVPN, "no advertise-all-vni");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset_red, array_size(unset_red));
	watched_due("advertise-all-vni of RED", due_off, array_size(due_off));
	probe_due("after it", "the EVPN instance", (uintptr_t)bgp_get_evpn(), (uintptr_t)def);
	probe_end_case("no advertise-all-vni", "in RED");
	between("no advertise-all-vni, in RED");
}

/* rd of RED's IP-VRF */

static struct prefix_rd rd_10;

/* RED's mark of a configured RD 1, its RD is 65001:10 2. */
static uint64_t watch_red_rd(void)
{
	return (CHECK_FLAG(red->vrf_flags, BGP_VRF_RD_CFGD) ? 1 : 0) |
	       (memcmp(red->vrf_prd.val, rd_10.val, ECOMMUNITY_SIZE) == 0 ? 2 : 0);
}

static void rd_case(void)
{
	static const uint64_t due_set[] = { 0, 3 };
	static const uint64_t due_unset[] = { 3, 2, 0 };
	const struct due set[] = {
		{ "bgp_evpn_handle_vrf_rd_change", red, 1 },
		{ "bgp_evpn_handle_vrf_rd_change", red, 0 },
	};
	const struct due unset[] = {
		{ "bgp_evpn_handle_vrf_rd_change", red, 1 },
		{ "bgp_evpn_derive_auto_rd_for_vrf", red, 0 },
		{ "bgp_evpn_handle_vrf_rd_change", red, 0 },
	};
	int ret;

	assert(str2prefix_rd("65001:10", &rd_10));
	watch = watch_red_rd;

	probe_call("rd 65001:10");
	ret = evpn_command(INST_RED, EVPN, "rd 65001:10");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(set, array_size(set));
	watched_due("the RD (mark 1, value 2)", due_set, array_size(due_set));
	probe_due("after it", "the RD text being another",
		  !red->vrf_prd_pretty || strcmp(red->vrf_prd_pretty, "65001:10") != 0, false);
	probe_end_case("rd", "a new RD");

	probe_call("rd 65001:10");
	ret = evpn_command(INST_RED, EVPN, "rd 65001:10");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(NULL, 0);
	probe_due("after it", "the RD (mark 1, value 2)", watch_red_rd(), 3);
	probe_end_case("rd", "the same RD again");

	probe_call("no rd 65001:11");
	ret = evpn_command(INST_RED, EVPN, "no rd 65001:11");
	answer_due(ret, CMD_WARNING, RD_OTHER);
	calls_due(NULL, 0);
	probe_due("after it", "the RD (mark 1, value 2)", watch_red_rd(), 3);
	probe_end_case("no rd", "another RD");

	/* the value 65001:10 is gone at the last call: the derived RD */
	probe_call("no rd 65001:10");
	ret = evpn_command(INST_RED, EVPN, "no rd 65001:10");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset, array_size(unset));
	watched_due("the RD (mark 1, value 2)", due_unset, array_size(due_unset));
	probe_due("after it", "an RD text", red->vrf_prd_pretty != NULL, false);
	probe_end_case("no rd", "the configured RD");

	probe_call("no rd 65001:10");
	ret = evpn_command(INST_RED, EVPN, "no rd 65001:10");
	answer_due(ret, CMD_WARNING, RD_NONE);
	calls_due(NULL, 0);
	probe_end_case("no rd", "none configured");
	between("no rd, none configured");

	configure(INST_RED, EVPN, "rd 65001:10");
	probe_call("no rd");
	ret = evpn_command(INST_RED, NULL, "no rd");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset, array_size(unset));
	watched_due("the RD (mark 1, value 2)", due_unset, array_size(due_unset));
	probe_due("after it", "an RD text", red->vrf_prd_pretty != NULL, false);
	probe_end_case("no rd", "without a value, in the instance node");

	probe_call("no rd");
	ret = evpn_command(INST_RED, NULL, "no rd");
	watch = NULL;
	answer_due(ret, CMD_WARNING, RD_NONE);
	calls_due(NULL, 0);
	probe_end_case("no rd", "without a value, none configured");
	between("no rd, without a value");
}

/* route-target of RED's IP-VRF */

/* The number of RED's import route-targets, and of its export ones times 256. */
static uint64_t watch_red_rts(void)
{
	const struct bgp_evpn_rt_config *rt_config = red->vrf_route_target_config;

	return bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_import) |
	       (bgp_evpn_cfgd_rt_slu_count(&rt_config->cfgd_export) << 8);
}

static void route_target_case(void)
{
	static const uint64_t due_two[] = { 0, 2 };
	static const uint64_t due_one_more[] = { 2, 3 };
	static const uint64_t due_export[] = { 3, 3 };
	static const uint64_t due_kept[] = { 3 | (1 << 8), 3 | (1 << 8) };
	static const uint64_t due_del_one[] = { 3 | (1 << 8), 2 | (1 << 8) };
	static const uint64_t due_del_both[] = { 2 | (1 << 8), 1 | (1 << 8) };
	const struct due add_two[] = {
		{ "bgp_evpn_configure_import_rts_for_vrf_batch", red, 2 },
		{ "bgp_evpn_configure_export_rts_for_vrf_batch", red, 0 },
	};
	const struct due add_one[] = {
		{ "bgp_evpn_configure_import_rts_for_vrf_batch", red, 1 },
		{ "bgp_evpn_configure_export_rts_for_vrf_batch", red, 0 },
	};
	const struct due add_export[] = {
		{ "bgp_evpn_configure_import_rts_for_vrf_batch", red, 0 },
		{ "bgp_evpn_configure_export_rts_for_vrf_batch", red, 1 },
	};
	const struct due add_none[] = {
		{ "bgp_evpn_configure_import_rts_for_vrf_batch", red, 0 },
		{ "bgp_evpn_configure_export_rts_for_vrf_batch", red, 0 },
	};
	const struct due del_one[] = {
		{ "bgp_evpn_unconfigure_import_rts_for_vrf_batch", red, 1 },
		{ "bgp_evpn_unconfigure_export_rts_for_vrf_batch", red, 0 },
	};
	const struct due del_both[] = {
		{ "bgp_evpn_unconfigure_import_rts_for_vrf_batch", red, 1 },
		{ "bgp_evpn_unconfigure_export_rts_for_vrf_batch", red, 1 },
	};
	const struct due del_none[] = {
		{ "bgp_evpn_unconfigure_import_rts_for_vrf_batch", red, 0 },
		{ "bgp_evpn_unconfigure_export_rts_for_vrf_batch", red, 0 },
	};
	int ret;

	watch = watch_red_rts;

	probe_call("route-target import 65001:1 65001:2");
	ret = evpn_command(INST_RED, EVPN, "route-target import 65001:1 65001:2");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(add_two, array_size(add_two));
	watched_due("the route-targets (import, export * 256)", due_two, array_size(due_two));
	probe_end_case("route-target", "import, two new");

	/* the text of the configured one is printed before the first call */
	probe_call("route-target import 65001:1 65001:3");
	ret = evpn_command(INST_RED, EVPN, "route-target import 65001:1 65001:3");
	answer_due(ret, CMD_WARNING, RT_HAVE_1);
	calls_due(add_one, array_size(add_one));
	watched_due("the route-targets (import, export * 256)", due_one_more,
		    array_size(due_one_more));
	answer_at_due(0, RT_HAVE_1);
	probe_end_case("route-target", "import, one configured already");

	probe_call("route-target both 65001:1");
	ret = evpn_command(INST_RED, EVPN, "route-target both 65001:1");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(add_export, array_size(add_export));
	watched_due("the route-targets (import, export * 256)", due_export, array_size(due_export));
	probe_end_case("route-target", "both, configured for import");

	/* every one refused: both texts, then both calls with nothing */
	probe_call("route-target import 65001:1 65001:2");
	ret = evpn_command(INST_RED, EVPN, "route-target import 65001:1 65001:2");
	answer_due(ret, CMD_WARNING, RT_HAVE_1 RT_HAVE_2);
	calls_due(add_none, array_size(add_none));
	watched_due("the route-targets (import, export * 256)", due_kept, array_size(due_kept));
	answer_at_due(0, RT_HAVE_1 RT_HAVE_2);
	probe_end_case("route-target", "import, all configured already");

	probe_call("route-target export *:5");
	ret = evpn_command(INST_RED, EVPN, "route-target export *:5");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, RT_WILDCARD);
	calls_due(NULL, 0);
	probe_due("after it", "the route-targets (import, export * 256)", watch_red_rts(),
		  due_kept[0]);
	probe_end_case("route-target", "export, a wildcard");

	probe_call("no route-target import 65001:9 65001:3");
	ret = evpn_command(INST_RED, EVPN, "no route-target import 65001:9 65001:3");
	answer_due(ret, CMD_WARNING, RT_NONE_9);
	calls_due(del_one, array_size(del_one));
	watched_due("the route-targets (import, export * 256)", due_del_one,
		    array_size(due_del_one));
	answer_at_due(0, RT_NONE_9);
	probe_end_case("no route-target", "import, one not configured");

	probe_call("no route-target both 65001:1");
	ret = evpn_command(INST_RED, EVPN, "no route-target both 65001:1");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(del_both, array_size(del_both));
	watched_due("the route-targets (import, export * 256)", due_del_both,
		    array_size(due_del_both));
	probe_end_case("no route-target", "both, configured for both");

	probe_call("no route-target export 65001:9");
	ret = evpn_command(INST_RED, EVPN, "no route-target export 65001:9");
	watch = NULL;
	answer_due(ret, CMD_WARNING, RT_NONE_9);
	calls_due(del_none, array_size(del_none));
	answer_at_due(0, RT_NONE_9);
	probe_end_case("no route-target", "export, not configured");

	configure(INST_RED, EVPN, "no route-target import 65001:2");
	between("no route-target");
}

/* auto-route-target of RED's IP-VRF */

/* RED's add-modes (import, export * 16) and rfc8365 marks (import 256, export 512). */
static uint64_t watch_red_auto(void)
{
	const struct bgp_evpn_rt_config *rt_config = red->vrf_route_target_config;

	return rt_config->autort_cfgd_import | (rt_config->autort_cfgd_export << 4) |
	       (red->autort_rfc8365_import ? 256 : 0) | (red->autort_rfc8365_export ? 512 : 0);
}

#define MODES(import, export) ((import) | ((export) << 4))

static void auto_route_target_case(void)
{
	const enum bgp_evpn_autort_cfgd none = BGP_EVPN_AUTORT_NOT_CFGD;
	const enum bgp_evpn_autort_cfgd never = BGP_EVPN_AUTORT_ADD_NEVER;
	const enum bgp_evpn_autort_cfgd always = BGP_EVPN_AUTORT_ADD_ALWAYS;
	const uint64_t due_never[] = { MODES(none, none), MODES(never, none) };
	const uint64_t due_rfc[] = { MODES(never, never) | 256 };
	const uint64_t due_unset_never[] = { MODES(never, never) | 256 };
	const uint64_t due_all[] = { MODES(none, never) | 256, MODES(none, none) };
	const uint64_t due_depr[] = { MODES(none, none), MODES(always, none) };
	const struct due set_never[] = {
		{ "bgp_evpn_configure_import_auto_rt_for_vrf", red, never },
		{ "bgp_evpn_configure_export_auto_rt_for_vrf", red, never },
	};
	const struct due autort[] = {
		{ "bgp_evpn_handle_autort_change", red, 0 },
	};
	const struct due unset_import[] = {
		{ "bgp_evpn_unconfigure_import_auto_rt_for_vrf", red, 0 },
	};
	const struct due unset_all[] = {
		{ "bgp_evpn_unconfigure_export_auto_rt_for_vrf", red, 0 },
		{ "bgp_evpn_handle_autort_change", red, 0 },
	};
	const struct due set_always[] = {
		{ "bgp_evpn_configure_import_auto_rt_for_vrf", red, always },
		{ "bgp_evpn_configure_export_auto_rt_for_vrf", red, always },
	};
	int ret;

	watch = watch_red_auto;

	probe_call("auto-route-target both add-never");
	ret = evpn_command(INST_RED, EVPN, "auto-route-target both add-never");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(set_never, array_size(set_never));
	watched_due("the add-modes and marks", due_never, array_size(due_never));
	probe_end_case("auto-route-target", "both add-never");

	probe_call("auto-route-target import rfc8365-compatible");
	ret = evpn_command(INST_RED, EVPN, "auto-route-target import rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(autort, array_size(autort));
	watched_due("the add-modes and marks", due_rfc, array_size(due_rfc));
	probe_end_case("auto-route-target", "import rfc8365-compatible");

	probe_call("auto-route-target import rfc8365-compatible");
	ret = evpn_command(INST_RED, EVPN, "auto-route-target import rfc8365-compatible");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(NULL, 0);
	probe_end_case("auto-route-target", "import rfc8365-compatible, given again");

	probe_call("no auto-route-target export rfc8365-compatible");
	ret = evpn_command(INST_RED, EVPN, "no auto-route-target export rfc8365-compatible");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, RFC_NONE);
	calls_due(NULL, 0);
	probe_due("after it", "the add-modes and marks", watch_red_auto(), due_rfc[0]);
	probe_end_case("no auto-route-target", "export rfc8365-compatible, not configured");

	probe_call("no auto-route-target export add-always");
	ret = evpn_command(INST_RED, EVPN, "no auto-route-target export add-always");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, AUTO_ALWAYS);
	calls_due(NULL, 0);
	probe_due("after it", "the add-modes and marks", watch_red_auto(), due_rfc[0]);
	probe_end_case("no auto-route-target", "export add-always, another mode");

	probe_call("no auto-route-target import add-never");
	ret = evpn_command(INST_RED, EVPN, "no auto-route-target import add-never");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset_import, array_size(unset_import));
	watched_due("the add-modes and marks", due_unset_never, array_size(due_unset_never));
	probe_end_case("no auto-route-target", "import add-never");

	/* the add-mode of export, then the rfc8365 mark of import */
	probe_call("no auto-route-target");
	ret = evpn_command(INST_RED, EVPN, "no auto-route-target");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(unset_all, array_size(unset_all));
	watched_due("the add-modes and marks", due_all, array_size(due_all));
	probe_due("after it", "the add-modes and marks", watch_red_auto(), MODES(none, none));
	probe_end_case("no auto-route-target", "without a direction");

	probe_call("no auto-route-target");
	ret = evpn_command(INST_RED, EVPN, "no auto-route-target");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, AUTO_NONE);
	calls_due(NULL, 0);
	probe_end_case("no auto-route-target", "nothing configured");
	between("no auto-route-target");

	/* the deprecated forms: the note comes before the first call */
	probe_call("route-target both auto");
	ret = evpn_command(INST_RED, EVPN, "route-target both auto");
	answer_due(ret, CMD_SUCCESS, DEPR_SET);
	calls_due(set_always, array_size(set_always));
	watched_due("the add-modes and marks", due_depr, array_size(due_depr));
	answer_at_due(0, DEPR_SET);
	probe_end_case("route-target auto", "both");

	probe_call("no route-target import auto");
	ret = evpn_command(INST_RED, EVPN, "no route-target import auto");
	answer_due(ret, CMD_SUCCESS, DEPR_UNSET);
	calls_due(unset_import, array_size(unset_import));
	answer_at_due(0, DEPR_UNSET);
	probe_due("after it", "the add-modes and marks", watch_red_auto(), MODES(none, always));
	probe_end_case("no route-target auto", "import");

	probe_call("no route-target import auto");
	ret = evpn_command(INST_RED, EVPN, "no route-target import auto");
	watch = NULL;
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, DEPR_UNSET AUTO_NONE);
	calls_due(NULL, 0);
	probe_end_case("no route-target auto", "import, not configured");

	configure(INST_RED, EVPN, "no auto-route-target export add-always");
	between("route-target auto");
}

/* test es, a command of a development build */
#ifdef DEV_BUILD

static void es_call_due(const char *what, const esi_t *esi)
{
	probe_due("at the call", what, memcmp(&es_esi, esi, sizeof(es_esi)) != 0, false);
}

static void test_es_case(void)
{
	const struct due add_up[] = { { "bgp_evpn_local_es_add", def, true } };
	const struct due add_down[] = { { "bgp_evpn_local_es_add", def, false } };
	const struct due del[] = { { "bgp_evpn_local_es_del", def, 0 } };
	const struct due evi_add[] = { { "bgp_evpn_local_es_evi_add", def, 100 } };
	const struct due evi_del[] = { { "bgp_evpn_local_es_evi_del", def, 100 } };
	const struct probe_logged *record;
	struct bgp *bgp_evpn;
	esi_t esi;
	int ret;

	assert(str_to_esi(ESI, &esi));

	probe_call("test es " ESI " state up");
	memset(&es_ip, 0, sizeof(es_ip));
	ret = evpn_command(INST_DEF, EVPN, "test es " ESI " state up");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(add_up, array_size(add_up));
	es_call_due("the ESI being another", &esi);
	probe_due("at the call", "the originator IP being another",
		  es_ip.ipa_type != IPADDR_V4 || es_ip.ipaddr_v4.s_addr != def->router_id.s_addr,
		  false);
	record = probe_logged(0);
	probe_due("at the call", "the record missing", record == NULL, false);
	if (record) {
		probe_due("at the call", "the DF preference", record->arg[1], EVPN_MH_DF_PREF_MIN);
		probe_due("at the call", "bypass", record->arg[2], false);
	}
	probe_end_case("test es", "up");

	probe_call("test es " ESI);
	ret = evpn_command(INST_DEF, EVPN, "test es " ESI);
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(add_down, array_size(add_down));
	probe_end_case("test es", "without a state");

	/* in RED's node the commands act on the EVPN instance */
	probe_call("test es " ESI " state down");
	ret = evpn_command(INST_RED, EVPN, "test es " ESI " state down");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(add_down, array_size(add_down));
	probe_end_case("test es", "down, in RED's node");

	probe_call("test es " ESI " state up");
	ipvrf_es_answers(-1);
	ret = evpn_command(INST_DEF, EVPN, "test es " ESI " state up");
	answer_due(ret, CMD_WARNING, "% Failed to add ES\n");
	calls_due(add_up, array_size(add_up));
	probe_end_case("test es", "the add failing");

	probe_call("no test es " ESI);
	ret = evpn_command(INST_DEF, EVPN, "no test es " ESI);
	answer_due(ret, CMD_WARNING, "% Failed to delete ES\n");
	calls_due(del, array_size(del));
	probe_end_case("no test es", "the removal failing");

	probe_call("test es " ESI " vni 100");
	ret = evpn_command(INST_DEF, EVPN, "test es " ESI " vni 100");
	answer_due(ret, CMD_WARNING, "% Failed to ref ES VNI\n");
	calls_due(evi_add, array_size(evi_add));
	probe_end_case("test es vni", "the add failing");

	probe_call("no test es " ESI " vni 100");
	ret = evpn_command(INST_DEF, EVPN, "no test es " ESI " vni 100");
	ipvrf_es_answers(0);
	answer_due(ret, CMD_WARNING, "% Failed to deref ES VNI\n");
	calls_due(evi_del, array_size(evi_del));
	probe_end_case("no test es vni", "the removal failing");

	probe_call("no test es " ESI);
	ret = evpn_command(INST_DEF, EVPN, "no test es " ESI);
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(del, array_size(del));
	es_call_due("the ESI being another", &esi);
	probe_end_case("no test es", "the ES");

	probe_call("test es " ESI " vni 100");
	ret = evpn_command(INST_DEF, EVPN, "test es " ESI " vni 100");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(evi_add, array_size(evi_add));
	es_call_due("the ESI being another", &esi);
	probe_end_case("test es vni", "the ES-VNI");

	probe_call("no test es " ESI " vni 100");
	ret = evpn_command(INST_DEF, EVPN, "no test es " ESI " vni 100");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due(evi_del, array_size(evi_del));
	probe_end_case("no test es vni", "the ES-VNI");

	probe_call("test es foo");
	ret = evpn_command(INST_DEF, EVPN, "test es foo");
	answer_due(ret, CMD_WARNING, "% Malformed ESI\n");
	calls_due(NULL, 0);
	probe_end_case("test es", "a malformed ESI");

	/* the lookup of the EVPN instance comes before the parse */
	bgp_evpn = bm->bgp_evpn;
	bm->bgp_evpn = NULL;
	probe_call("test es foo vni 100");
	ret = evpn_command(INST_DEF, EVPN, "test es foo vni 100");
	bm->bgp_evpn = bgp_evpn;
	answer_due(ret, CMD_WARNING, "% EVPN BGP instance not yet created\n");
	calls_due(NULL, 0);
	probe_end_case("test es vni", "no EVPN instance");

	bm->bgp_evpn = NULL;
	probe_call("no test es " ESI);
	ret = evpn_command(INST_DEF, EVPN, "no test es " ESI);
	bm->bgp_evpn = bgp_evpn;
	answer_due(ret, CMD_WARNING, "% EVPN BGP instance not yet created\n");
	calls_due(NULL, 0);
	probe_end_case("no test es", "no EVPN instance");
	between("test es");
}
#endif /* DEV_BUILD */

int main(void)
{
	cli_process_startup();

	configure(INST_DEF, NULL, "bgp router-id 10.0.0.1");
	configure(INST_RED, NULL, NULL);

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	assert(red->inst_type == BGP_INSTANCE_TYPE_VRF);
	assert(red->vrf_id == VRF_UNKNOWN);
	assert(ntohl(def->router_id.s_addr) == 0x0a000001);
	/* as bgpd makes the default instance */
	assert(bgp_get_evpn() == def);
	assert(!def->advertise_all_vni && !red->advertise_all_vni);
	assert(!CHECK_FLAG(red->vrf_flags, BGP_VRF_RD_CFGD));
	/* RED's RD as every removal of a configured RD leaves it: derived */
	configure(INST_RED, EVPN, "rd 65001:10");
	configure(INST_RED, EVPN, "no rd 65001:10");
	assert(!CHECK_FLAG(red->vrf_flags, BGP_VRF_RD_CFGD) && !red->vrf_prd_pretty);
	kept_take();
	probe_at_call = at_call;

	advertise_all_vni_case();
	rd_case();
	route_target_case();
	auto_route_target_case();
#ifdef DEV_BUILD
	test_es_case();
#endif

	probe_at_call = NULL;
	cli_process_shutdown();
	return probe_failed();
}
