// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The leak transition (bgp_vpn_policy_apply() in
 * bgp_vpn_cfg.c, the leak hold in bgp_leak_hold.c), observed through the
 * classic CLI and, for the hold itself, through its API.
 *
 * The stand-ins of the leak functions record each call and never run the
 * function (as in test_bgp_vpn_cli, whose list they repeat). Two more:
 * bgp_zebra_request_label_range() answers false (no label manager) and
 * counts its calls, bgp_peer_in_replay() records and does nothing. The
 * VRF-to-VRF import (vrf_import_from_vrf(), vrf_unimport_from_vrf()) runs
 * for real here.
 *
 * The fixture, made by commands: the default instance 65001 with the
 * neighbors 192.0.2.2 (accept-own in IPv4 VPN) and 192.0.2.3, both
 * activated in IPv4 VPN; the VRF instances RED, BLUE and GREEN, whose VRFs
 * do not exist. A case that needs RED to import gives it a VRF ID behind
 * the entry of its node. The route-map RM1 permit 10 is made without a
 * command (see test_bgp_vpn_cli.c).
 *
 * Each case says what is due independently of the code: the calls in
 * their order, or none, and the values after the command.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "routemap.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
/* the generation of an instance in the hold */
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_vpn_cfg.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_vpn_policy.h"

#define INST_DEF    "router bgp 65001"
#define INST_RED    "router bgp 65001 vrf RED"
#define INST_BLUE   "router bgp 65001 vrf BLUE"
#define INST_GREEN  "router bgp 65001 vrf GREEN"
#define AF4	    "address-family ipv4 unicast"
#define VPN4	    "address-family ipv4 vpn"
#define FAKE_VRF_ID 4242
#define SOURCE_VPN  "% error: Please unconfigure vpn commands of vrf RED before importing it\n"

static struct bgp *def, *red, *blue, *green;
static struct peer *peer2;
static struct peer *peer3;
static int label_requests;

/* The stand-ins. */

void __wrap_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_to_vrf_withdraw_all", to_bgp, afi, 0, 0, 0, 0);
}

void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_to_vrf_update_all", to_bgp, (uintptr_t)from_bgp,
				     afi, 0, 0, 0);
}

void __wrap_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_from_vrf_withdraw_all", from_bgp, (uintptr_t)to_bgp,
				     afi, 0, 0, 0);
}

void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_from_vrf_update_all", from_bgp, (uintptr_t)to_bgp,
				     afi, 0, 0, 0);
}

void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_no_retain", to_bgp, (uintptr_t)vpn_from, afi, 0, 0,
				     0);
}

void __wrap_vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_zebra_vrf_label_update", bgp, afi, 0, 0, 0, 0);
}

void __wrap_vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_zebra_vrf_sid_update", bgp, afi, 0, 0, 0, 0);
}

void __wrap_vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_zebra_vrf_sid_withdraw", bgp, afi, 0, 0, 0, 0);
}

void __wrap_ensure_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("ensure_vrf_tovpn_sid", vrf, (uintptr_t)vpn, afi, 0, 0, 0);
}

void __wrap_delete_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("delete_vrf_tovpn_sid", vrf, (uintptr_t)vpn, afi, 0, 0, 0);
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	label_requests++;
	return false;
}

enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi, bool refill)
{
	/* a4, the sessions are held (one replay per peer and family) */
	if (probe_running())
		probe_note_call_args("bgp_peer_in_replay", peer->bgp, (uintptr_t)peer, afi, safi,
				     refill, bgp_session_held());
	return BGP_IN_REPLAY_NONE;
}

/*
 * The memory of the instance that reuse_from names is not given back when
 * it is freed: the next instance made takes it, as it is (zeroed), so that
 * a case has an instance made at the address of one that ended without
 * relying on the allocator. Every other allocation runs as it is.
 */
static struct bgp *reuse_from;
static void *reuse_kept;

void *__wrap_qcalloc(struct memtype *mt, size_t size)
{
	void *ptr = reuse_kept;

	if (mt != MTYPE_BGP || !ptr)
		return __real_qcalloc(mt, size);
	reuse_kept = NULL;
	memset(ptr, 0, size);
	return ptr;
}

void __wrap_qfree(struct memtype *mt, void *ptr)
{
	if (mt == MTYPE_BGP && ptr && ptr == reuse_from) {
		reuse_from = NULL;
		reuse_kept = ptr;
		return;
	}
	__real_qfree(mt, ptr);
}

/* A call that is due: its function, its instance and the first arguments. */
struct due {
	const char *callee;
	struct bgp *bgp;
	uintptr_t a0, a1, a2;
};

/* The calls of the last command from call first on are exactly the n of due. */
static void calls_due_from(const char *when, int first, const struct due *due, int n)
{
	const struct probe_logged *record;
	char at[160];
	int i;

	probe_due(when, "the number of calls of all stand-ins", probe_calls_total() - first, n);
	for (i = 0; i < n; i++) {
		snprintfrr(at, sizeof(at), "%s, call %d (%s)", when, i, due[i].callee);
		record = probe_logged(first + i);
		probe_due(at, "the record missing", record == NULL, false);
		if (!record)
			continue;
		probe_due(at, "another function", strcmp(record->callee, due[i].callee) != 0,
			  false);
		if (strcmp(record->callee, due[i].callee) != 0)
			continue;
		probe_due(at, "another instance", (uintptr_t)record->bgp, (uintptr_t)due[i].bgp);
		probe_due(at, "another first argument", record->arg[0], due[i].a0);
		probe_due(at, "another second argument", record->arg[1], due[i].a1);
		probe_due(at, "another third argument", record->arg[2], due[i].a2);
	}
}

static void calls_due(const char *when, const struct due *due, int n)
{
	calls_due_from(when, 0, due, n);
}

/* The fixture. */

static void configure(const char *instance, const char *family, const char *line)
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
	if (ret == CMD_SUCCESS)
		return;
	printf("%s, %s, %s: no success\n", instance ? instance : "-", family ? family : "-",
	       line ? line : "-");
	exit(2);
}

static void configure_lines(const char *instance, const char *const *lines, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		configure(instance, AF4, lines[i]);
}

static void vrf_known(void *arg)
{
	struct bgp *bgp = arg;

	bgp->vrf_id = FAKE_VRF_ID;
}

/* The command in IPv4 unicast of the instance, the stand-ins recording: its result. */
static int command(const char *instance, struct bgp *known, const char *line)
{
	const char *lines[2] = { AF4, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };

	if (known)
		probe_after_enter(vrf_known, known);
	probe_session(instance, lines, 2, results);
	if (known)
		known->vrf_id = VRF_UNKNOWN;
	probe_due("the entry", "the result", results[0], CMD_SUCCESS);
	return results[1];
}

static void answer_due(int got, int want, const char *text)
{
	probe_due("after it", "the result", got, want);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
}

/* RED leaks IPv4 unicast in both directions, or no more. */
static const char *const red_on[] = {
	"rd vpn export 65001:7",
	"rt vpn import 65001:9",
	"import vpn",
	"export vpn",
};
static const char *const red_off[] = {
	"no export vpn",
	"no import vpn",
	"no rt vpn import 65001:9",
	"no rd vpn export 65001:7",
};

/* A route-target list of the values given, as the command parses them. */
static struct ecommunity *rts(const char *const *values, size_t n)
{
	struct ecommunity *ecom = NULL, *add;
	size_t i;

	for (i = 0; i < n; i++) {
		add = ecommunity_str2com(values[i], ECOMMUNITY_ROUTE_TARGET, 0);
		assert(add);
		if (!ecom) {
			ecom = add;
			continue;
		}
		ecommunity_merge(ecom, add);
		ecommunity_free(&add);
	}
	return ecom;
}

/* list has the value at i of want. */
static bool rts_has(const struct ecommunity *list, const struct ecommunity *want, uint32_t i)
{
	uint32_t j;

	for (j = 0; j < list->size; j++)
		if (memcmp(list->val + j * ECOMMUNITY_SIZE, want->val + i * ECOMMUNITY_SIZE,
			   ECOMMUNITY_SIZE) == 0)
			return true;
	return false;
}

/* list holds exactly the values given, each once, in any order. */
static bool rts_are(const struct ecommunity *list, const char *const *values, size_t n)
{
	struct ecommunity *want = rts(values, n);
	bool same = list && list->size == want->size;
	uint32_t i;

	for (i = 0; same && i < want->size; i++)
		same = rts_has(list, want, i);
	ecommunity_free(&want);
	return same;
}

/* A value given again changes nothing and withdraws nothing. */

static void same_again_one(const char *line, const char *start)
{
	int ret;

	configure(INST_RED, AF4, line);
	probe_call(line);
	ret = command(INST_RED, red, line);
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("the same value again", start);
}

static void same_again_case(void)
{
	configure_lines(INST_RED, red_on, array_size(red_on));
	configure(INST_RED, AF4, "rt vpn export 65001:1");

	same_again_one("rd vpn export 65001:7", "the RD, while RED leaks");
	same_again_one("nexthop vpn export 192.0.2.9", "the next hop, while RED leaks");
	same_again_one("rt vpn import 65001:9", "the import route-targets, while RED leaks");
	same_again_one("rt vpn export 65001:1", "the export route-targets, while RED leaks");
	same_again_one("route-map vpn export RM1", "the route-map, while RED leaks");
	same_again_one("label vpn export allocation-mode per-nexthop",
		       "the label mode, while RED leaks");

	configure(INST_RED, AF4, "no label vpn export allocation-mode per-nexthop");
	configure(INST_RED, AF4, "no route-map vpn export RM1");
	configure(INST_RED, AF4, "no nexthop vpn export");
	configure(INST_RED, AF4, "no rt vpn export 65001:1");

	/* no label and none removed */
	probe_call("no label vpn export");
	answer_due(command(INST_RED, red, "no label vpn export"), CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("the same value again", "no label, while RED has none");

	configure_lines(INST_RED, red_off, array_size(red_off));
}

/* The removals without a value. */

static void short_removal_case(void)
{
	const struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn both 65001:9");
	configure(INST_RED, AF4, "route-map vpn import RM1");
	configure(INST_RED, AF4, "route-map vpn export RM1");

	probe_call("no rd vpn export");
	answer_due(command(INST_RED, NULL, "no rd vpn export"), CMD_SUCCESS, "");
	probe_due("after it", "an RD", policy->tovpn_rd_pretty != NULL, false);
	probe_due("after it", "the RD flags",
		  CHECK_FLAG(policy->flags,
			     BGP_VPN_POLICY_TOVPN_RD_SET | BGP_VPN_POLICY_TOVPN_RD_CLI_SET),
		  0);
	probe_end_case("a removal without a value", "no rd vpn export");

	probe_call("no rt vpn import");
	answer_due(command(INST_RED, NULL, "no rt vpn import"), CMD_SUCCESS, "");
	probe_due("after it", "an import list", policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL,
		  false);
	probe_due("after it", "the export list missing",
		  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] == NULL, false);
	probe_end_case("a removal without a value", "no rt vpn import");

	probe_call("no route-target vpn both");
	answer_due(command(INST_RED, NULL, "no route-target vpn both"), CMD_SUCCESS, "");
	probe_due("after it", "an export list", policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL,
		  false);
	probe_due("after it", "the mark of a configured export list",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET), 0);
	probe_end_case("a removal without a value", "no route-target vpn both");

	probe_call("no route-map vpn import");
	answer_due(command(INST_RED, NULL, "no route-map vpn import"), CMD_SUCCESS, "");
	probe_due("after it", "an import route-map",
		  policy->rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_due("after it", "the export route-map missing",
		  policy->rmap_name[BGP_VPN_POLICY_DIR_TOVPN] == NULL, false);
	probe_end_case("a removal without a value", "no route-map vpn import");

	probe_call("no route-map vpn export");
	answer_due(command(INST_RED, NULL, "no route-map vpn export"), CMD_SUCCESS, "");
	probe_due("after it", "an export route-map",
		  policy->rmap_name[BGP_VPN_POLICY_DIR_TOVPN] != NULL, false);
	probe_end_case("a removal without a value", "no route-map vpn export");
}

/* The predicate reads, the writer registers. */

static void label_predicate_case(void)
{
	static const char *const lines[] = {
		"rd vpn export 65001:7",
		"rt vpn export 65001:1",
		"export vpn",
	};
	const char *msg = NULL;
	int active;

	configure_lines(INST_RED, lines, array_size(lines));

	probe_call("label vpn export 100");
	label_requests = 0;
	answer_due(command(INST_RED, NULL, "label vpn export 100"), CMD_SUCCESS, "");
	probe_due("after it", "the requests of the range", label_requests, 1);
	probe_due("after it", "the label", red->vpn_policy[AFI_IP].tovpn_label, 100);
	probe_end_case("the manual label", "set, the label manager refusing");

	probe_call("vpn_leak_to_vpn_active()");
	label_requests = 0;
	active = vpn_leak_to_vpn_active(red, AFI_IP, &msg, false);
	probe_due("after it", "active", active, 0);
	probe_due("after it", "the requests of the range", label_requests, 0);
	probe_due("after it", "the reason being another",
		  !msg || strcmp(msg, "manual label not registered") != 0, false);
	probe_end_case("the manual label", "the predicate asks zebra nothing");

	configure(INST_RED, AF4, "no label vpn export");
	configure(INST_RED, AF4, "no export vpn");
	configure(INST_RED, AF4, "no rt vpn export 65001:1");
	configure(INST_RED, AF4, "no rd vpn export");
}

/*
 * The SNMP statistics of a VRF (bgp_mplsvpn_snmp.c) follow the import and
 * export of VPN routes: whoever applies the policy, the hooks are called by
 * the transition itself. The handlers here count the calls and note
 * whether RED leaks to or from the VPN at the time of the call.
 */
static int stats_inits, stats_changes, stats_unleaked;
static bool stats_mplsvpn;

static int stats_init_seen(struct bgp *bgp)
{
	if (bgp == red) {
		stats_inits++;
		stats_mplsvpn = is_bgp_vrf_mplsvpn(bgp);
		if (!stats_mplsvpn)
			stats_unleaked++;
	}
	return 0;
}

static int stats_change_seen(struct bgp *bgp)
{
	if (bgp == red)
		stats_changes++;
	return 0;
}

/* The policy of RED in afi applied as a model bgpd applies it, the counts kept. */
static void stats_apply_af(afi_t afi, bool export_vpn, bool import_vpn, bool per_nexthop)
{
	struct bgp_vpn_policy_want want;

	bgp_vpn_policy_get(red, afi, &want);
	want.export_vpn = export_vpn;
	want.import_vpn = import_vpn;
	want.label_per_nexthop = per_nexthop;
	bgp_vpn_policy_apply(red, afi, &want, false, NULL);
}

/* The policy of RED in IPv4 applied as a model bgpd applies it. */
static void stats_apply(const char *call, bool export_vpn, bool import_vpn, bool per_nexthop)
{
	probe_call(call);
	stats_inits = stats_changes = stats_unleaked = 0;
	stats_mplsvpn = false;
	stats_apply_af(AFI_IP, export_vpn, import_vpn, per_nexthop);
}

static void snmp_stats_case(void)
{
	hook_register(bgp_snmp_init_stats, stats_init_seen);
	hook_register(bgp_snmp_update_last_changed, stats_change_seen);
	configure(INST_RED, AF4, "rd vpn export 65001:7");

	stats_apply("bgp_vpn_policy_apply(), export on", true, false, false);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 1);
	probe_due("after it", "RED leaking at that call", stats_mplsvpn, true);
	probe_end_case("the SNMP statistics", "export switched on");

	stats_apply("bgp_vpn_policy_apply(), the same again", true, false, false);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 0);
	probe_due("after it", "the calls of bgp_snmp_update_last_changed", stats_changes, 0);
	probe_end_case("the SNMP statistics", "the same policy again");

	stats_apply("bgp_vpn_policy_apply(), import on", true, true, false);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 1);
	probe_due("after it", "RED leaking at that call", stats_mplsvpn, true);
	probe_end_case("the SNMP statistics", "import switched on as well");

	stats_apply("bgp_vpn_policy_apply(), label mode", true, true, true);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 0);
	probe_due("after it", "the calls of bgp_snmp_update_last_changed", stats_changes, 1);
	probe_end_case("the SNMP statistics", "the label mode changed");

	stats_apply("bgp_vpn_policy_apply(), both off", false, false, false);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 1);
	probe_due("after it", "RED leaking at that call", stats_mplsvpn, false);
	probe_end_case("the SNMP statistics", "import and export switched off");

	/*
	 * The import moved from IPv4 to IPv6 inside one hold, as a model
	 * commit applies the families of an instance: RED leaks before and
	 * after, its statistics are never freed in between.
	 */
	stats_apply("bgp_vpn_policy_apply(), import on in IPv4", false, true, false);
	probe_call("bgp_vpn_policy_apply() in a hold, import off in IPv4, on in IPv6");
	stats_inits = stats_changes = stats_unleaked = 0;
	vpn_leak_hold_take();
	stats_apply_af(AFI_IP, false, false, false);
	stats_apply_af(AFI_IP6, false, true, false);
	vpn_leak_hold_release();
	probe_due("after it", "the calls of bgp_snmp_init_stats where RED did not leak",
		  stats_unleaked, 0);
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 1);
	probe_due("after it", "RED leaking at that call", stats_mplsvpn, true);
	probe_end_case("the SNMP statistics", "the import moved to IPv6 in one hold");
	stats_apply_af(AFI_IP6, false, false, false);

	probe_call("import vpn");
	stats_inits = 0;
	answer_due(command(INST_RED, red, "import vpn"), CMD_SUCCESS, "");
	probe_due("after it", "the calls of bgp_snmp_init_stats", stats_inits, 1);
	probe_due("after it", "RED leaking at that call", stats_mplsvpn, true);
	probe_end_case("the SNMP statistics", "the classic command import vpn");

	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rd vpn export 65001:7");
	hook_unregister(bgp_snmp_init_stats, stats_init_seen);
	hook_unregister(bgp_snmp_update_last_changed, stats_change_seen);
}

/* The source of an import from a VRF does not leak to or from the VPN. */

static void import_source_case(void)
{
	int ret;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "export vpn");
	probe_call("import vrf RED");
	ret = command(INST_BLUE, NULL, "import vrf RED");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, SOURCE_VPN);
	calls_due("after it", NULL, 0);
	probe_due("after it", "RED's mark of a VRF-to-VRF source",
		  CHECK_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT), 0);
	probe_due("after it", "BLUE's imports", listcount(blue->vpn_policy[AFI_IP].import_vrf), 0);
	probe_end_case("import vrf", "refused while RED exports to the VPN");
	configure(INST_RED, AF4, "no export vpn");

	configure(INST_RED, AF4, "label vpn export 100");
	probe_call("import vrf RED");
	ret = command(INST_BLUE, NULL, "import vrf RED");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, SOURCE_VPN);
	probe_due("after it", "RED's label", red->vpn_policy[AFI_IP].tovpn_label, 100);
	probe_end_case("import vrf", "refused while RED has a label staged");
	configure(INST_RED, AF4, "no label vpn export");

	configure(INST_RED, AF4, "label vpn export allocation-mode per-nexthop");
	probe_call("import vrf RED");
	ret = command(INST_BLUE, NULL, "import vrf RED");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, SOURCE_VPN);
	probe_end_case("import vrf", "refused while RED has the label mode staged");
	configure(INST_RED, AF4, "no label vpn export allocation-mode per-nexthop");
	configure(INST_RED, AF4, "no rd vpn export");
}

/* The import route-targets are the union of the sources', computed whole. */

static void import_rts_case(void)
{
	static const char *const all[] = { "65001:1", "65001:2", "65001:3" };
	static const char *const green_only[] = { "65001:2", "65001:3" };
	const struct ecommunity *list;

	configure(INST_RED, AF4, "rt vpn export 65001:1 65001:2");
	configure(INST_GREEN, AF4, "rt vpn export 65001:2 65001:3");
	/* staged before the import: not configuration of an importer */
	configure(INST_BLUE, AF4, "rt vpn import 65001:5");
	configure(INST_BLUE, AF4, "import vrf RED");
	configure(INST_BLUE, AF4, "import vrf GREEN");

	probe_call("import vrf RED, import vrf GREEN");
	list = blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN];
	probe_due("after them", "BLUE's import list being another than 1, 2, 3",
		  !rts_are(list, all, array_size(all)), false);
	probe_end_case("import vrf", "two sources sharing a route-target");

	probe_call("no import vrf RED");
	answer_due(command(INST_BLUE, NULL, "no import vrf RED"), CMD_SUCCESS, "");
	list = blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN];
	probe_due("after it", "BLUE's import list being another than 2, 3",
		  !rts_are(list, green_only, array_size(green_only)), false);
	probe_end_case("import vrf", "no RED, GREEN stays");

	configure(INST_BLUE, AF4, "no import vrf GREEN");
	probe_call("no import vrf GREEN");
	probe_due("after it", "BLUE's import list",
		  blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_end_case("import vrf", "no GREEN, the last source");

	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_GREEN, AF4, "no rt vpn export");
}

/* The hold: nothing published while held, installs to the VPN table first. */

static bool is_install(const struct probe_logged *record)
{
	return record && (strcmp(record->callee, "vpn_leak_from_vrf_update_all") == 0 ||
			  strcmp(record->callee, "vpn_leak_to_vrf_update_all") == 0);
}

static void hold_case(void)
{
	static const char *const one[] = { "65001:1" };
	static const char *const nine[] = { "65001:9" };
	struct bgp_vpn_policy_want want;
	struct ecommunity *export_rt = rts(one, 1);
	struct ecommunity *import_rt = rts(nine, 1);
	const struct due due[] = {
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_to_vrf_update_all", blue, (uintptr_t)def, AFI_IP, 0 },
		/* RED's export route-targets changed: peer2 has accept-own */
		{ "bgp_peer_in_replay", def, (uintptr_t)peer2, AFI_IP, SAFI_MPLS_VPN },
	};
	int first, i;
	bool installed = false;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn export 65001:2");
	configure(INST_RED, AF4, "export vpn");

	probe_call("the hold over BLUE's import and RED's export route-targets");
	first = probe_calls_total();
	probe_set_running(true);
	vpn_leak_hold_take();
	/* the importer first: its install must still come after the export's */
	bgp_vpn_policy_get(blue, AFI_IP, &want);
	want.import_vpn = true;
	want.rt[BGP_VPN_POLICY_DIR_FROMVPN] = import_rt;
	bgp_vpn_policy_apply(blue, AFI_IP, &want, false, NULL);
	bgp_vpn_policy_get(red, AFI_IP, &want);
	want.rt[BGP_VPN_POLICY_DIR_TOVPN] = export_rt;
	bgp_vpn_policy_apply(red, AFI_IP, &want, false, NULL);
	for (i = first; i < probe_calls_total(); i++)
		installed = installed || is_install(probe_logged(i));
	probe_due("while held", "an install", installed, false);
	probe_due("while held", "the hold", vpn_leak_held(), true);
	/* the withdrawal of RED's export with its old route-targets, at once */
	probe_due("while held", "the withdrawals", probe_calls_total() - first, 1);
	first = probe_calls_total();
	vpn_leak_hold_release();
	probe_set_running(false);
	probe_due("after the release", "the hold", vpn_leak_held(), false);
	calls_due_from("at the release", first, due, array_size(due));
	probe_end_case("the leak hold", "an importer and an exporter, one release");

	ecommunity_free(&export_rt);
	ecommunity_free(&import_rt);
	configure(INST_BLUE, AF4, "no import vpn");
	configure(INST_BLUE, AF4, "no rt vpn import");
	configure(INST_RED, AF4, "no export vpn");
	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no rd vpn export");
}

/* ACCEPT_OWN reads the export route-targets: their change replays the VPN family. */

static void accept_own_case(void)
{
	const struct due due[] = {
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "bgp_peer_in_replay", def, (uintptr_t)peer2, AFI_IP, SAFI_MPLS_VPN },
	};

	probe_call("rt vpn export 65001:4");
	answer_due(command(INST_RED, NULL, "rt vpn export 65001:4"), CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	probe_end_case("accept-own", "RED's export route-targets set");

	probe_call("rt vpn export 65001:4");
	answer_due(command(INST_RED, NULL, "rt vpn export 65001:4"), CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("accept-own", "the same again");

	configure(INST_RED, AF4, "no rt vpn export");
}

/* The prune: an import whose route-targets change while the VPN table does not retain. */

static void prune_case(void)
{
	const struct due due[] = {
		{ "vpn_leak_to_vrf_withdraw_all", red, AFI_IP, 0, 0 },
		{ "vpn_leak_to_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		/* one replay of each peer of the VPN family, in the peer list's order */
		{ "bgp_peer_in_replay", def, (uintptr_t)peer2, AFI_IP, SAFI_MPLS_VPN },
		{ "bgp_peer_in_replay", def, (uintptr_t)peer3, AFI_IP, SAFI_MPLS_VPN },
		/* the prune is the VPN table's, with every instance's interest */
		{ "vpn_leak_no_retain", def, (uintptr_t)def, AFI_IP, 0 },
	};
	int ret, i, first = 0;

	configure_lines(INST_RED, red_on, array_size(red_on));
	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);

	probe_call("rt vpn import 65001:8");
	ret = command(INST_RED, red, "rt vpn import 65001:8");
	answer_due(ret, CMD_SUCCESS, "");
	/*
	 * The interest grew (a route-target nobody imported): each peer of the
	 * VPN family is asked again once, between the install and the prune,
	 * and nothing else is called there.
	 */
	probe_due("after it", "the withdrawal first",
		  probe_logged(0) && strcmp(probe_logged(0)->callee, due[0].callee) == 0, true);
	for (i = 1; i < probe_calls_total(); i++)
		if (probe_logged(i) && strcmp(probe_logged(i)->callee, due[1].callee) == 0)
			first = i;
	probe_due("after it", "the install missing", first > 0, true);
	calls_due_from("after the install", first + 1, &due[2], 3);
	probe_end_case("the prune", "import route-targets changed, the VPN table not retaining");

	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_RED, AF4, "no rt vpn import");
	configure_lines(INST_RED, red_off, array_size(red_off));
}

/*
 * The hold names an instance by its generation, not by its address: GREEN
 * has an install recorded, ends and a new GREEN is made at its address
 * while the hold is open. The record is the old GREEN's: the release drops
 * it and installs nothing for the new one.
 */
static void hold_generation_case(void)
{
	struct bgp *old = green, *made;
	uint64_t generation = green->generation;
	int first;

	probe_call("GREEN ends and is made again at its address inside the hold");
	vpn_leak_hold_take();
	vpn_leak_hold_note(green, AFI_IP, BGP_VPN_POLICY_DIR_TOVPN, true, false);
	reuse_from = green;
	configure("no router bgp 65001 vrf GREEN", NULL, NULL);
	probe_due("after its end", "GREEN's memory kept for the next instance", reuse_kept == old,
		  true);
	configure(INST_GREEN, NULL, NULL);
	green = bgp_lookup_by_name("GREEN");
	made = green;
	reuse_from = NULL;
	reuse_kept = NULL;
	probe_due("after the make", "the new GREEN at the old address", made == old, true);
	probe_due("after the make", "the new GREEN of another generation",
		  made && made->generation != generation, true);

	first = probe_calls_total();
	probe_set_running(true);
	vpn_leak_hold_release();
	probe_set_running(false);
	probe_due("after the release", "the hold", vpn_leak_held(), false);
	calls_due_from("at the release", first, NULL, 0);
	probe_end_case("the leak hold", "an instance made at the address of one that ended");
}

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	cli_process_startup();

	assert(route_map_index_get(route_map_get("RM1"), RMAP_PERMIT, 10));
	configure(INST_DEF, NULL, "neighbor 192.0.2.2 remote-as 65001");
	configure(INST_DEF, NULL, "neighbor 192.0.2.3 remote-as 65001");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.2 activate");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.3 activate");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.2 accept-own");
	configure(INST_RED, NULL, NULL);
	configure(INST_BLUE, NULL, NULL);
	configure(INST_GREEN, NULL, NULL);

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	green = bgp_lookup_by_name("GREEN");
	assert(def && red && blue && green);
	peer2 = lookup(def, "192.0.2.2");
	assert(peer2 && CHECK_FLAG(peer2->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN));
	peer3 = lookup(def, "192.0.2.3");
	assert(peer3 && peer3->afc[AFI_IP][SAFI_MPLS_VPN]);
	assert(CHECK_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL));

	same_again_case();
	short_removal_case();
	label_predicate_case();
	snmp_stats_case();
	import_source_case();
	import_rts_case();
	hold_case();
	accept_own_case();
	prune_case();
	/* last, it replaces GREEN */
	hold_generation_case();

	cli_process_shutdown();
	return probe_failed();
}
