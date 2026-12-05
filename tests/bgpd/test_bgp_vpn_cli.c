// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the eight VPN commands call out to, observed through
 * the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session that entered the instance and the
 * address family, as a vty session does it (test_bgp_cli_probe.h). Nothing
 * here names a handler or a function behind one, so the program is the
 * same before and after the code behind the commands moves.
 *
 * The commands: [no] rt vpn <import|export|both>, [no] route-map vpn
 * <import|export>, [no] import vrf route-map, [no] import vrf NAME, [no]
 * <import|export> vpn, [no] bgp retain route-target all. `rt redirect
 * import` calls nothing and has no case here (its tables pin it).
 *
 * The stand-ins and what they record: test_bgp_vpn_cli.h. Each case
 * compares, for the command it gives: the result, every byte the command
 * printed, the number of calls of ALL stand-ins and each call in its order
 * with its instance and arguments, and a value of the instance AT each
 * call (the route-target lists, a route-map, a flag), read by the
 * program's function of probe_at_call. A refusal is seen as its text, its
 * result, no call and the value unchanged.
 *
 * The fixture, made by commands: the default instance 65001 with the
 * neighbors 192.0.2.2 and 192.0.2.3, both activated in IPv4 VPN; the VRF
 * instances RED and BLUE, whose VRFs do not exist (no VRF ID); the view V.
 * The route-map RM1 permit 10 is made without a command, as
 * test_bgp_membership.c makes its maps: `route-map` is a command of the
 * northbound layer, and this process has no candidate configuration and no
 * YANG module of route-maps. A case that needs RED to import from the VPN
 * table gives RED a VRF ID by hand behind the entry of its node and takes
 * it back after the command. A case that needs RED to leak configures it
 * (RD, an import route-target, import and export vpn) and removes that
 * again. Flags that only another command could set (the import from a
 * VRF, which the stand-in of vrf_import_from_vrf() never does) are set by
 * hand and cleared again. Between two cases the program checks that every
 * instance is as it was after the fixture was made, and prints a case of
 * its own only when it is not.
 *
 * A removal is given with a value (`no rt vpn import 65001:9`). The short
 * forms `no rt vpn DIR`, `no route-map vpn DIR` and `no rd vpn export`
 * run the same body as the forms with a value (test_bgp_vpn_policy has
 * their cases).
 *
 * The setters run one leak transition each
 * (bgp_vpn_policy_apply()), and `rt vpn both` and `import vrf` hold the
 * leaks over the whole command: the installs (vpn_leak_postchange()) come
 * at the release, to the VPN table before from it. The release is in an
 * object file of its own (bgpd/bgp_leak_hold.c), so its calls cross object
 * files and the stand-ins record them in their order.
 *
 * The inputs are these and no others: the instances and states above,
 * IPv4 unicast (IPv6 unicast for one import vrf case), the retain flag of
 * the default instance set (as bgpd makes it) or cleared by hand, the
 * soft clear answering 0 or BGP_ERR_SOFT_RECONFIG_UNCONFIGURED. A text
 * that a command prints only to a shell session (the note of a missing
 * route-map) is not seen: the session here is one of a terminal.
 */

#include <zebra.h>

#include "command.h"
#include "hook.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "routemap.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_vpn_cli.h"

#define NO_VPN	  "% error: Please unconfigure import vrf commands before using vpn commands\n"
#define NO_VRF	  "% error: Please unconfigure vpn to vrf commands before using import vrf commands\n"
#define TEXT_VIEW "% import|export vpn valid only for bgp vrf or default instance\n"
#define MALFORMED "Malformed community-list value\n"
#define SOFT_IN_2                                                                                 \
	"% BGP: Inbound soft reconfig for 192.0.2.2 not possible as it\n      has neither refresh capability, nor inbound soft reconfig\n"
#define SOFT_IN_3                                                                                 \
	"% BGP: Inbound soft reconfig for 192.0.2.3 not possible as it\n      has neither refresh capability, nor inbound soft reconfig\n"

#define INST_DEF    "router bgp 65001"
#define INST_RED    "router bgp 65001 vrf RED"
#define INST_BLUE   "router bgp 65001 vrf BLUE"
#define INST_VIEW   "router bgp 65001 view V"
#define AF4	    "address-family ipv4 unicast"
#define AF6	    "address-family ipv6 unicast"
#define VPN4	    "address-family ipv4 vpn"
#define VPN6	    "address-family ipv6 vpn"
#define FAKE_VRF_ID 4242

static struct bgp *def, *red, *blue, *view;
static struct peer *peer2, *peer3;

/* The stand-ins. */

/* The name the last import or unimport was handed, copied at its call. */
static char import_name[64];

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

void __wrap_vrf_import_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *name,
				afi_t afi, safi_t safi)
{
	if (!probe_running())
		return;
	strlcpy(import_name, name ? name : "(null)", sizeof(import_name));
	probe_note_call_args("vrf_import_from_vrf", to_bgp, (uintptr_t)from_bgp, afi, safi, 0, 0);
}

void __wrap_vrf_unimport_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *name,
				  afi_t afi, safi_t safi)
{
	if (!probe_running())
		return;
	strlcpy(import_name, name ? name : "(null)", sizeof(import_name));
	probe_note_call_args("vrf_unimport_from_vrf", to_bgp, (uintptr_t)from_bgp, afi, safi, 0, 0);
}

/* The function of the hook bgp_snmp_init_stats. */
static int snmp_init_stats(struct bgp *bgp)
{
	if (probe_running())
		probe_note_call("bgp_snmp_init_stats", bgp);
	return 0;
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

/* RED leaks IPv4 unicast in both directions, or no more. */
static void red_leaking(bool on)
{
	static const char *const on_lines[] = {
		"rd vpn export 65001:7",
		"rt vpn import 65001:9",
		"import vpn",
		"export vpn",
	};
	static const char *const off_lines[] = {
		"no export vpn",
		"no import vpn",
		"no rt vpn import 65001:9",
		"no rd vpn export 65001:7",
	};
	size_t i;

	for (i = 0; i < array_size(on_lines); i++)
		configure(INST_RED, AF4, on ? on_lines[i] : off_lines[i]);
}

/* The fixture step behind the entry of RED's node: RED has a VRF ID. */
static void vrf_known(void *arg)
{
	struct bgp *bgp = arg;

	bgp->vrf_id = FAKE_VRF_ID;
}

/*
 * The command under test in the address family of the instance, with the
 * stand-ins recording: its result. known: the instance has a VRF ID during
 * the command (it has none before and after).
 */
static int vpn_command(const char *instance, struct bgp *known, const char *family,
		       const char *line)
{
	const char *lines[2] = { family, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };

	memset(watched, 0, sizeof(watched));
	memset(answer_at, 0, sizeof(answer_at));
	if (known)
		probe_after_enter(vrf_known, known);
	probe_session(instance, lines, 2, results);
	if (known)
		known->vrf_id = VRF_UNKNOWN;
	probe_due(family, "the result of the entry", results[0], CMD_SUCCESS);
	return results[1];
}

/* What every case leaves as it found it, per instance, taken after the fixture. */
#define INSTANCES 4
static struct bgp **const instances[INSTANCES] = { &def, &red, &blue, &view };
static const char *const instance_names[INSTANCES] = { "the default instance", "RED", "BLUE",
						       "the view" };
static struct {
	uint16_t af_flags[AFI_MAX][SAFI_MAX];
	uint32_t policy_flags[AFI_MAX];
	vrf_id_t vrf_id;
} kept[INSTANCES];

static void kept_take(void)
{
	struct bgp *bgp;
	int i;
	afi_t afi;

	for (i = 0; i < INSTANCES; i++) {
		bgp = *instances[i];
		memcpy(kept[i].af_flags, bgp->af_flags, sizeof(kept[i].af_flags));
		for (afi = AFI_IP; afi < AFI_MAX; afi++)
			kept[i].policy_flags[afi] = bgp->vpn_policy[afi].flags;
		kept[i].vrf_id = bgp->vrf_id;
	}
}

/*
 * Instance i is as kept, has no route-target list, no route-map name and
 * no imported VRF. With report: each difference goes to the case.
 */
static bool instance_as_kept(int i, bool report)
{
	struct bgp *bgp = *instances[i];
	bool same = true;
	char when[96];
	bool differs;
	afi_t afi;

	differs = memcmp(kept[i].af_flags, bgp->af_flags, sizeof(kept[i].af_flags)) != 0;
	same = same && !differs;
	if (report)
		probe_due(instance_names[i], "the flags of an address family being others",
			  differs, false);
	differs = bgp->vrf_id != kept[i].vrf_id;
	same = same && !differs;
	if (report)
		probe_due(instance_names[i], "the VRF ID", bgp->vrf_id, kept[i].vrf_id);
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		snprintfrr(when, sizeof(when), "%s, %s", instance_names[i], afi2str(afi));
		differs = bgp->vpn_policy[afi].flags != kept[i].policy_flags[afi];
		same = same && !differs;
		if (report)
			probe_due(when, "the leak flags", bgp->vpn_policy[afi].flags,
				  kept[i].policy_flags[afi]);
		differs = bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] ||
			  bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN] ||
			  bgp->vpn_policy[afi].import_redirect_rtlist;
		same = same && !differs;
		if (report)
			probe_due(when, "a route-target list", differs, false);
		differs = bgp->vpn_policy[afi].rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] ||
			  bgp->vpn_policy[afi].rmap_name[BGP_VPN_POLICY_DIR_TOVPN];
		same = same && !differs;
		if (report)
			probe_due(when, "a route-map name", differs, false);
		differs = listcount(bgp->vpn_policy[afi].import_vrf) != 0;
		same = same && !differs;
		if (report)
			probe_due(when, "an imported VRF", differs, false);
	}
	return same;
}

/* Behind the case after: a case of its own, printed only when the fixture differs. */
static void between(const char *after)
{
	bool same = true;
	int i;

	for (i = 0; i < INSTANCES; i++)
		same = instance_as_kept(i, false) && same;
	if (same)
		return;
	probe_call("no command");
	for (i = 0; i < INSTANCES; i++)
		instance_as_kept(i, true);
	probe_end_case("the fixture after", after);
}

/* A route-target list of one or two values, as the command parses them. */
static struct ecommunity *rts(const char *one, const char *two)
{
	struct ecommunity *ecom = ecommunity_str2com(one, ECOMMUNITY_ROUTE_TARGET, 0);
	struct ecommunity *add;

	assert(ecom);
	if (two) {
		add = ecommunity_str2com(two, ECOMMUNITY_ROUTE_TARGET, 0);
		assert(add);
		ecommunity_merge(ecom, add);
		ecommunity_free(&add);
	}
	return ecom;
}

/* The lists of RED's IPv4 unicast against want_rt: import 1, export 2. */
static struct ecommunity *want_rt;

static bool same_rts(const struct ecommunity *list)
{
	return list && ecommunity_cmp(list, want_rt);
}

static uint64_t watch_red_rts(void)
{
	const struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	return (same_rts(policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN]) ? 1 : 0) |
	       (same_rts(policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN]) ? 2 : 0);
}

static uint64_t watch_red_export_rts(void)
{
	return red->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL;
}

/* rt vpn */

static void rt_vpn_both_case(void)
{
	static const uint64_t due_lists[] = { 0, 1, 3, 3, 3, 3 };
	const struct due due[] = {
		{ "vpn_leak_to_vrf_withdraw_all", red, AFI_IP, 0, 0 },
		{ "vpn_leak_from_vrf_withdraw_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_to_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
	};
	int ret;

	probe_call("rt vpn both 65001:1 65001:2");
	red_leaking(true);
	want_rt = rts("65001:1", "65001:2");
	watch = watch_red_rts;
	ret = vpn_command(INST_RED, red, AF4, "rt vpn both 65001:1 65001:2");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	/*
	 * each direction withdrawn with its old list, import first; both
	 * installed at the release with the new lists, export first
	 */
	calls_due("after it", due, array_size(due));
	watched_due("the lists being the new ones (import 1, export 2)", due_lists,
		    array_size(due_lists));
	probe_due("after it", "the mark of a configured export list",
		  CHECK_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET),
		  BGP_VPN_POLICY_TOVPN_RT_CLI_SET);
	ecommunity_free(&want_rt);
	configure(INST_RED, AF4, "no rt vpn both 65001:1");
	red_leaking(false);
	probe_end_case("rt vpn", "both, while RED leaks");
	between("rt vpn, both, while RED leaks");
}

static void no_rt_vpn_export_case(void)
{
	static const uint64_t due_list[] = { 1, 0, 0, 0 };
	const struct due due[] = {
		{ "vpn_leak_from_vrf_withdraw_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
	};
	int ret;

	probe_call("no rt vpn export 65001:3");
	red_leaking(true);
	configure(INST_RED, AF4, "rt vpn export 65001:3");
	watch = watch_red_export_rts;
	ret = vpn_command(INST_RED, red, AF4, "no rt vpn export 65001:3");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("an export list", due_list, array_size(due_list));
	probe_due("after it", "the mark of a configured export list",
		  CHECK_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_RT_CLI_SET), 0);
	probe_due("after it", "the import list missing",
		  red->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] == NULL, false);
	red_leaking(false);
	probe_end_case("rt vpn", "no export, while RED leaks");
	between("rt vpn, no export, while RED leaks");
}

/* A refusal of the leak rule comes before the parse of the list. */
static void rt_vpn_refused_case(void)
{
	int ret;

	probe_call("rt vpn import foo");
	SET_FLAG(blue->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	ret = vpn_command(INST_BLUE, NULL, AF4, "rt vpn import foo");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, NO_VPN);
	calls_due("after it", NULL, 0);
	probe_due("after it", "an import list",
		  blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	UNSET_FLAG(blue->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	probe_end_case("rt vpn", "refused while BLUE imports from a VRF, with a malformed list");
	between("rt vpn, refused while BLUE imports from a VRF");

	probe_call("rt vpn import foo");
	ret = vpn_command(INST_RED, NULL, AF4, "rt vpn import foo");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, MALFORMED);
	calls_due("after it", NULL, 0);
	probe_due("after it", "an import list",
		  red->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_end_case("rt vpn", "a malformed list");
	between("rt vpn, a malformed list");
}

/* route-map vpn */

static uint64_t watch_red_import_map(void)
{
	return red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] != NULL;
}

static void route_map_vpn_case(void)
{
	static const uint64_t due_map[] = { 0, 1 };
	static const uint64_t due_gone[] = { 1, 0 };
	const struct due due[] = {
		{ "vpn_leak_to_vrf_withdraw_all", red, AFI_IP, 0, 0 },
		{ "vpn_leak_to_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
	};
	const struct due due_export[] = {
		{ "vpn_leak_from_vrf_withdraw_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
	};
	const char *name;
	int ret;

	probe_call("route-map vpn import RM1");
	red_leaking(true);
	watch = watch_red_import_map;
	ret = vpn_command(INST_RED, red, AF4, "route-map vpn import RM1");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the route-map", due_map, array_size(due_map));
	probe_end_case("route-map vpn", "import with a route-map, while RED leaks");

	probe_call("no route-map vpn import RM1");
	ret = vpn_command(INST_RED, red, AF4, "no route-map vpn import RM1");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the route-map", due_gone, array_size(due_gone));
	probe_due("after it", "a route-map name",
		  red->vpn_policy[AFI_IP].rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_end_case("route-map vpn", "no import, while RED leaks");

	/* the transition completes without the route-map too */
	probe_call("route-map vpn export NOPE");
	ret = vpn_command(INST_RED, red, AF4, "route-map vpn export NOPE");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_export, array_size(due_export));
	name = red->vpn_policy[AFI_IP].rmap_name[BGP_VPN_POLICY_DIR_TOVPN];
	probe_due("after it", "the name being another", !name || strcmp(name, "NOPE") != 0, false);
	probe_due("after it", "a route-map",
		  red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN] != NULL, false);
	configure(INST_RED, AF4, "no route-map vpn export NOPE");
	red_leaking(false);
	probe_end_case("route-map vpn", "export with a route-map that does not exist");
	between("route-map vpn");

	probe_call("route-map vpn import RM1");
	SET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT);
	ret = vpn_command(INST_RED, NULL, AF4, "route-map vpn import RM1");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, NO_VPN);
	calls_due("after it", NULL, 0);
	probe_due("after it", "a route-map name",
		  red->vpn_policy[AFI_IP].rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	UNSET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT);
	probe_end_case("route-map vpn", "refused while RED exports to a VRF");
	between("route-map vpn, refused");
}

/* import vrf route-map */

/* BLUE's import from VRFs: the flag 1, a route-map 2. */
static uint64_t watch_blue_vrf_import(void)
{
	return (CHECK_FLAG(blue->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT)
			? 1
			: 0) |
	       (blue->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] ? 2 : 0);
}

static void import_vrf_route_map_case(void)
{
	static const uint64_t due_set[] = { 3 };
	static const uint64_t due_kept[] = { 1 };
	static const uint64_t due_gone[] = { 0 };
	const struct due due[] = {
		{ "vpn_leak_to_vrf_update_all", blue, (uintptr_t)def, AFI_IP, 0 },
	};
	struct list *imports = blue->vpn_policy[AFI_IP].import_vrf;
	char *entry;
	int ret;

	/* BLUE has no VRF ID: its import is not active and nothing is withdrawn */
	probe_call("import vrf route-map RM1");
	watch = watch_blue_vrf_import;
	ret = vpn_command(INST_BLUE, NULL, AF4, "import vrf route-map RM1");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the import (flag 1, route-map 2)", due_set, array_size(due_set));
	probe_end_case("import vrf route-map", "a route-map");

	/* a VRF on the list keeps the flag */
	probe_call("no import vrf route-map");
	entry = XSTRDUP(MTYPE_TMP, "RED");
	listnode_add(imports, entry);
	ret = vpn_command(INST_BLUE, NULL, AF4, "no import vrf route-map");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the import (flag 1, route-map 2)", due_kept, array_size(due_kept));
	listnode_delete(imports, entry);
	XFREE(MTYPE_TMP, entry);
	probe_end_case("import vrf route-map", "no route-map, while BLUE imports a VRF");

	/* none on the list: the flag goes, the import ends: nothing to install */
	configure(INST_BLUE, AF4, "import vrf route-map RM1");
	probe_call("no import vrf route-map RM9");
	ret = vpn_command(INST_BLUE, NULL, AF4, "no import vrf route-map RM9");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the import (flag 1, route-map 2)", watch_blue_vrf_import(),
		  due_gone[0]);
	probe_end_case("import vrf route-map", "no route-map, while BLUE imports no VRF");
	between("import vrf route-map");

	/* the transition completes without the route-map, the flag is set */
	probe_call("import vrf route-map NOPE");
	ret = vpn_command(INST_BLUE, NULL, AF4, "import vrf route-map NOPE");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	probe_due("after it", "the import (flag 1, route-map 2)", watch_blue_vrf_import(), 1);
	configure(INST_BLUE, AF4, "no import vrf route-map");
	probe_end_case("import vrf route-map", "a route-map that does not exist");
	between("import vrf route-map, a route-map that does not exist");

	probe_call("import vrf route-map RM1");
	SET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	ret = vpn_command(INST_RED, NULL, AF4, "import vrf route-map RM1");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, NO_VRF);
	calls_due("after it", NULL, 0);
	probe_due("after it", "a route-map name",
		  red->vpn_policy[AFI_IP].rmap_name[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_due("after it", "the flag of the import",
		  CHECK_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT), 0);
	UNSET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	probe_end_case("import vrf route-map", "refused while RED exports to the VPN");
	between("import vrf route-map, refused");
}

/* import vrf NAME */

static void import_vrf_one(const char *line, afi_t afi, const char *callee, struct bgp *from,
			   const char *name, const char *start)
{
	const struct due due[] = {
		{ callee, blue, (uintptr_t)from, afi, SAFI_UNICAST },
	};
	int ret;

	probe_call(line);
	import_name[0] = '\0';
	ret = vpn_command(INST_BLUE, NULL, afi == AFI_IP ? AF4 : AF6, line);
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	probe_due("at the call", "the name being another", strcmp(import_name, name) != 0, false);
	probe_end_case("import vrf", start);
	between(start);
}

static void import_vrf_case(void)
{
	struct list *imports = blue->vpn_policy[AFI_IP].import_vrf;
	char *entry;
	int ret;

	import_vrf_one("import vrf RED", AFI_IP, "vrf_import_from_vrf", red, "RED", "RED");
	import_vrf_one("no import vrf RED", AFI_IP, "vrf_unimport_from_vrf", red, "RED", "no RED");
	import_vrf_one("import vrf GONE", AFI_IP6, "vrf_import_from_vrf", NULL, "GONE",
		       "a VRF without an instance, IPv6");
	import_vrf_one("import vrf default", AFI_IP, "vrf_import_from_vrf", def, "default",
		       "the default instance");

	/* imported already: a warning without a text and no call */
	probe_call("import vrf RED");
	entry = XSTRDUP(MTYPE_TMP, "RED");
	listnode_add(imports, entry);
	ret = vpn_command(INST_BLUE, NULL, AF4, "import vrf RED");
	answer_due(ret, CMD_WARNING, "");
	calls_due("after it", NULL, 0);
	probe_due("after it", "the imported VRFs", listcount(imports), 1);
	listnode_delete(imports, entry);
	XFREE(MTYPE_TMP, entry);
	probe_end_case("import vrf", "RED imported already");
	between("import vrf, RED imported already");

	probe_call("import vrf default");
	ret = vpn_command(INST_DEF, NULL, AF4, "import vrf default");
	answer_due(ret, CMD_WARNING, "% Cannot import vrf default into itself\n");
	calls_due("after it", NULL, 0);
	probe_end_case("import vrf", "the default instance into itself");
	between("import vrf, the default instance into itself");

	probe_call("no import vrf BLUE");
	ret = vpn_command(INST_BLUE, NULL, AF4, "no import vrf BLUE");
	answer_due(ret, CMD_WARNING, "% Cannot unimport vrf BLUE into itself\n");
	calls_due("after it", NULL, 0);
	probe_end_case("import vrf", "no BLUE in BLUE");
	between("import vrf, no BLUE in BLUE");

	/* the leak rule comes before the one about the instance itself */
	probe_call("import vrf RED");
	SET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	ret = vpn_command(INST_RED, NULL, AF4, "import vrf RED");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, NO_VRF);
	calls_due("after it", NULL, 0);
	UNSET_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	probe_end_case("import vrf", "RED into itself while RED exports to the VPN");
	between("import vrf, RED into itself while RED exports to the VPN");

	probe_call("import vrf route-map");
	ret = vpn_command(INST_BLUE, NULL, AF4, "import vrf route-map");
	answer_due(ret, CMD_WARNING, "% Must include route-map name\n");
	calls_due("after it", NULL, 0);
	probe_end_case("import vrf", "the name route-map");
	between("import vrf, the name route-map");
}

/* import|export vpn */

static uint64_t watch_red_export(void)
{
	return !!CHECK_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
}

static uint64_t watch_red_import(void)
{
	return !!CHECK_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
}

static void export_vpn_case(void)
{
	static const uint64_t due_set[] = { 1, 1, 1, 1 };
	static const uint64_t due_unset[] = { 1, 0 };
	const struct due due[] = {
		{ "delete_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "ensure_vrf_tovpn_sid", red, (uintptr_t)def, AFI_IP, 0 },
		{ "vpn_leak_from_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "bgp_snmp_init_stats", red, 0, 0, 0 },
	};
	const struct due due_again[] = {
		{ "bgp_snmp_init_stats", red, 0, 0, 0 },
	};
	const struct due due_no[] = {
		{ "vpn_leak_from_vrf_withdraw_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "bgp_snmp_init_stats", red, 0, 0, 0 },
	};
	int ret;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	probe_call("export vpn");
	watch = watch_red_export;
	ret = vpn_command(INST_RED, NULL, AF4, "export vpn");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the export flag", due_set, array_size(due_set));
	probe_end_case("export vpn", "with an RD");

	probe_call("export vpn");
	ret = vpn_command(INST_RED, NULL, AF4, "export vpn");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_again, array_size(due_again));
	probe_end_case("export vpn", "given again");

	/* the retain flag of the default instance is set: no call for it */
	probe_call("no export vpn");
	ret = vpn_command(INST_RED, NULL, AF4, "no export vpn");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_no, array_size(due_no));
	watched_due("the export flag", due_unset, array_size(due_unset));
	configure(INST_RED, AF4, "no rd vpn export 65001:7");
	probe_end_case("export vpn", "no export, with an RD");
	between("export vpn");
}

static void import_vpn_case(void)
{
	/* two calls, the flag set at both */
	static const uint64_t due_set[] = { 1, 1 };
	static const uint64_t due_unset[] = { 1, 0, 0 };
	/*
	 * The soft clear of the VPN peers is one inbound
	 * replay per peer and family, recorded in the session hold the leak
	 * release takes (bgp_peer_in_replay(), which does nothing for the
	 * peers here: none is established), no peer_clear_soft() of its own.
	 * The prune is the VPN table's, with the interest of every instance.
	 */
	const struct due due[] = {
		{ "vpn_leak_to_vrf_update_all", red, (uintptr_t)def, AFI_IP, 0 },
		{ "bgp_snmp_init_stats", red, 0, 0, 0 },
	};
	const struct due due_no[] = {
		{ "vpn_leak_to_vrf_withdraw_all", red, AFI_IP, 0, 0 },
		{ "vpn_leak_no_retain", def, (uintptr_t)def, AFI_IP, 0 },
		{ "bgp_snmp_init_stats", red, 0, 0, 0 },
	};
	int ret;

	/* the default instance does not retain: the VPN peers are cleared */
	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_RED, AF4, "rt vpn import 65001:9");
	probe_call("import vpn");
	watch = watch_red_import;
	ret = vpn_command(INST_RED, red, AF4, "import vpn");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the import flag", due_set, array_size(due_set));
	probe_end_case("import vpn", "while the default instance does not retain");

	probe_call("no import vpn");
	ret = vpn_command(INST_RED, red, AF4, "no import vpn");
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_no, array_size(due_no));
	watched_due("the import flag", due_unset, array_size(due_unset));
	configure(INST_RED, AF4, "no rt vpn import 65001:9");
	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	probe_end_case("import vpn", "no import, while the default instance does not retain");
	between("import vpn");
}

static void imexport_vpn_refused_case(void)
{
	const struct due due_hook[] = {
		{ "bgp_snmp_init_stats", blue, 0, 0, 0 },
	};
	int ret;

	probe_call("export vpn");
	ret = vpn_command(INST_VIEW, NULL, AF4, "export vpn");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, TEXT_VIEW);
	calls_due("after it", NULL, 0);
	probe_end_case("export vpn", "in a view");
	between("export vpn, in a view");

	probe_call("no import vpn");
	ret = vpn_command(INST_VIEW, NULL, AF4, "no import vpn");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, TEXT_VIEW);
	calls_due("after it", NULL, 0);
	probe_end_case("import vpn", "no import, in a view");
	between("import vpn, no import, in a view");

	SET_FLAG(blue->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	probe_call("export vpn");
	ret = vpn_command(INST_BLUE, NULL, AF4, "export vpn");
	answer_due(ret, CMD_WARNING_CONFIG_FAILED, NO_VPN);
	calls_due("after it", NULL, 0);
	probe_end_case("export vpn", "refused while BLUE imports from a VRF");

	/* kept: the removal asks no leak rule */
	probe_call("no export vpn");
	ret = vpn_command(INST_BLUE, NULL, AF4, "no export vpn");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due_hook, array_size(due_hook));
	UNSET_FLAG(blue->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT);
	probe_end_case("export vpn", "no export while BLUE imports from a VRF");
	between("export vpn, no export while BLUE imports from a VRF");
}

/* bgp retain route-target all */

static uint64_t watch_retain(void)
{
	return !!CHECK_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN],
			    BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
}

static void retain_case(void)
{
	static const uint64_t due_clear[] = { 0, 0 };
	static const uint64_t due_set[] = { 1, 1 };
	const struct due due[] = {
		{ "peer_clear_soft", def, (uintptr_t)peer2, AFI_IP, SAFI_MPLS_VPN },
		{ "peer_clear_soft", def, (uintptr_t)peer3, AFI_IP, SAFI_MPLS_VPN },
	};
	int ret;

	probe_call("bgp retain route-target all");
	ret = vpn_command(INST_DEF, NULL, VPN4, "bgp retain route-target all");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("bgp retain route-target all", "set already");

	probe_call("no bgp retain route-target all");
	watch = watch_retain;
	ret = vpn_command(INST_DEF, NULL, VPN4, "no bgp retain route-target all");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", due, array_size(due));
	watched_due("the retain flag", due_clear, array_size(due_clear));
	probe_due("after it", "the type of clear 1",
		  probe_logged(1) ? probe_logged(1)->arg[3] : BGP_CLEAR_HARD, BGP_CLEAR_SOFT_IN);
	probe_end_case("bgp retain route-target all", "no retain");

	probe_call("no bgp retain route-target all");
	ret = vpn_command(INST_DEF, NULL, VPN4, "no bgp retain route-target all");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("bgp retain route-target all", "no retain again");

	/* each text when its clear has answered, the walk goes on */
	probe_call("bgp retain route-target all");
	probe_clear_answers(BGP_ERR_SOFT_RECONFIG_UNCONFIGURED);
	ret = vpn_command(INST_DEF, NULL, VPN4, "bgp retain route-target all");
	probe_clear_answers(0);
	watch = NULL;
	answer_due(ret, CMD_SUCCESS, SOFT_IN_2 SOFT_IN_3);
	calls_due("after it", due, array_size(due));
	watched_due("the retain flag", due_set, array_size(due_set));
	probe_due("at call 0", "what the command had printed being another",
		  strcmp(answer_at[0], "") != 0, false);
	probe_due("at call 1", "what the command had printed being another",
		  strcmp(answer_at[1], SOFT_IN_2) != 0, false);
	probe_end_case("bgp retain route-target all", "retain, the clears failing");
	between("bgp retain route-target all");

	probe_call("bgp retain route-target all");
	ret = vpn_command(INST_DEF, NULL, VPN6, "bgp retain route-target all");
	answer_due(ret, CMD_SUCCESS, "");
	calls_due("after it", NULL, 0);
	probe_end_case("bgp retain route-target all", "IPv6, set already");
	between("bgp retain route-target all, IPv6");
}

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	static const char *const head[] = {
		"neighbor 192.0.2.2 remote-as 65001",
		"neighbor 192.0.2.3 remote-as 65001",
	};
	size_t i;

	cli_process_startup();
	hook_register(bgp_snmp_init_stats, snmp_init_stats);

	assert(route_map_index_get(route_map_get("RM1"), RMAP_PERMIT, 10));
	for (i = 0; i < array_size(head); i++)
		configure(INST_DEF, NULL, head[i]);
	configure(INST_DEF, VPN4, "neighbor 192.0.2.2 activate");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.3 activate");
	configure(INST_RED, NULL, NULL);
	configure(INST_BLUE, NULL, NULL);
	configure(INST_VIEW, NULL, NULL);

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	view = bgp_lookup_by_name("V");
	assert(def && red && blue && view);
	assert(red->inst_type == BGP_INSTANCE_TYPE_VRF && blue->inst_type == BGP_INSTANCE_TYPE_VRF);
	assert(view->inst_type == BGP_INSTANCE_TYPE_VIEW);
	assert(red->vrf_id == VRF_UNKNOWN && blue->vrf_id == VRF_UNKNOWN);
	peer2 = lookup(def, "192.0.2.2");
	peer3 = lookup(def, "192.0.2.3");
	assert(peer2 && peer3);
	assert(peer2->afc[AFI_IP][SAFI_MPLS_VPN] && peer3->afc[AFI_IP][SAFI_MPLS_VPN]);
	/* the clear walks the peers in the order of the list */
	assert(listcount(def->peer) == 2);
	assert(listgetdata(listhead(def->peer)) == peer2);
	/* as bgpd makes an instance */
	assert(CHECK_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL));
	assert(CHECK_FLAG(def->af_flags[AFI_IP6][SAFI_MPLS_VPN],
			  BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL));
	kept_take();
	probe_at_call = at_call;

	rt_vpn_both_case();
	no_rt_vpn_export_case();
	rt_vpn_refused_case();
	route_map_vpn_case();
	import_vrf_route_map_case();
	import_vrf_case();
	export_vpn_case();
	import_vpn_case();
	imexport_vpn_refused_case();
	retain_case();

	probe_at_call = NULL;
	cli_process_shutdown();
	return probe_failed();
}
