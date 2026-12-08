// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The cleanups of the leak code are decided by what was
 * published, not by what could be installed now. Each case is a
 * counterexample, observed where a program can hold the state: the VPN table of the
 * default instance, the leak calls (the stand-ins, test_bgp_vpn_leak.h),
 * and the policy of the instances.
 *
 * The fixture, made by commands: the default instance 65001, whose
 * router-id zebra gives (192.0.2.1), with the neighbors 192.0.2.2
 * (accept-own in IPv4 VPN) and 192.0.2.3, both activated in IPv4 VPN; the
 * VRF instances RED, BLUE, GREEN and ORANGE, whose VRFs do not exist. A
 * case that needs an instance to import gives it a VRF ID behind the entry
 * of its node, as test_bgp_vpn_policy.c does.
 *
 * Each case says what is due independently of the code.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_vpn_leak.h"

#define INST_DEF    "router bgp 65001"
#define INST_RED    "router bgp 65001 vrf RED"
#define INST_BLUE   "router bgp 65001 vrf BLUE"
#define INST_GREEN  "router bgp 65001 vrf GREEN"
#define INST_ORANGE "router bgp 65001 vrf ORANGE"
#define AF4	    "address-family ipv4 unicast"
#define VPN4	    "address-family ipv4 vpn"
#define FAKE_VRF_ID 4242
#define ROUTER_ID_A "192.0.2.1/32"
#define ROUTER_ID_B "192.0.2.9/32"

static struct bgp *def, *red, *blue, *green, *orange;
static struct peer *peer2, *peer3;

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
	return false;
}

enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi, bool refill)
{
	if (!probe_running())
		return __real_bgp_peer_in_replay(peer, afi, safi, refill);
	probe_note_call_args("bgp_peer_in_replay", peer->bgp, (uintptr_t)peer, afi, safi, refill,
			     bgp_session_held());
	return BGP_IN_REPLAY_NONE;
}

void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
				     struct bgp_path_info *path_vrf)
{
	if (!probe_running() || vpn_leak_held()) {
		__real_vpn_leak_from_vrf_update(to_bgp, from_bgp, path_vrf);
		return;
	}
	probe_note_call_args("vpn_leak_from_vrf_update", from_bgp, (uintptr_t)path_vrf, 0, 0, 0, 0);
}

void __wrap_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
				   struct prefix_rd *prd, struct peer *peer)
{
	if (!probe_running()) {
		__real_vpn_leak_to_vrf_update(from_bgp, path_vpn, prd, peer);
		return;
	}
	probe_note_call_args("vpn_leak_to_vrf_update", from_bgp, (uintptr_t)path_vpn, 0, 0, 0, 0);
}

void __wrap_vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn)
{
	if (!probe_running()) {
		__real_vpn_leak_to_vrf_withdraw(path_vpn);
		return;
	}
	probe_note_call_args("vpn_leak_to_vrf_withdraw", NULL, (uintptr_t)path_vpn, 0, 0, 0, 0);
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

/* The calls from first on of callee with instance bgp (NULL: any). */
static int calls_of(int first, const char *callee, const struct bgp *bgp)
{
	const struct probe_logged *record;
	int i, n = 0;

	for (i = first; i < probe_calls_total(); i++) {
		record = probe_logged(i);
		if (record && strcmp(record->callee, callee) == 0 && (!bgp || record->bgp == bgp))
			n++;
	}
	return n;
}

/* A call from first on of callee whose first argument is a0. */
static bool called_with(int first, const char *callee, uintptr_t a0)
{
	const struct probe_logged *record;
	int i;

	for (i = first; i < probe_calls_total(); i++) {
		record = probe_logged(i);
		if (record && strcmp(record->callee, callee) == 0 && record->arg[0] == a0)
			return true;
	}
	return false;
}

/* The router-id zebra gives the default VRF. */
static void zebra_router_id(const char *address)
{
	struct prefix p;

	assert(str2prefix(address, &p));
	bgp_router_id_zebra_bump(VRF_DEFAULT, &p);
}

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

/* list holds exactly the values given, in their order. */
static bool rts_are(const struct ecommunity *list, const char *const *values, size_t n)
{
	struct ecommunity *want = rts(values, n);
	bool same = list && ecommunity_cmp(list, want);

	ecommunity_free(&want);
	return same;
}

/* The RD and the value both read as the same eight bytes. */
static bool rd_is(const struct prefix_rd *rd, const char *value)
{
	struct prefix_rd want;

	assert(str2prefix_rd(value, &want));
	return memcmp(rd->val, want.val, sizeof(want.val)) == 0;
}

/* The RD has no byte set. */
static bool rd_zero(const struct prefix_rd *rd)
{
	static const uint8_t zero[sizeof(rd->val)];

	return memcmp(rd->val, zero, sizeof(zero)) == 0;
}

/* The RD and the export route-targets the router-id id generates for bgp. */
static bool generated_from(const struct bgp *bgp, const char *id)
{
	char value[64];
	const char *values[1] = { value };
	struct prefix p;

	assert(str2prefix(id, &p));
	snprintfrr(value, sizeof(value), "%pI4:%u", &p.u.prefix4, bgp->vrf_rd_id);
	return rd_is(&bgp->vpn_policy[AFI_IP].tovpn_rd, value) &&
	       rts_are(bgp->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_TOVPN], values, 1);
}

/* The RD: its bytes, not its spelling. */

static void rd_spelling_case(void)
{
	const struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	configure(INST_RED, AF4, "rd vpn export 65001:7");

	probe_call("rd vpn export 65001:07");
	answer_due(command(INST_RED, red, "rd vpn export 65001:07"), CMD_SUCCESS, "");
	probe_due("after it", "a leak call", probe_calls_total(), 0);
	probe_due("after it", "the RD another", rd_is(&policy->tovpn_rd, "65001:7"), true);
	probe_due("after it", "the spelling another",
		  !policy->tovpn_rd_pretty || strcmp(policy->tovpn_rd_pretty, "65001:07") != 0,
		  false);
	probe_end_case("the RD by its bytes", "65001:7, then 65001:07");

	probe_call("no rd vpn export");
	answer_due(command(INST_RED, NULL, "no rd vpn export"), CMD_SUCCESS, "");
	probe_due("after it", "the RD flag",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET), 0);
	probe_due("after it", "bytes of the old RD", rd_zero(&policy->tovpn_rd), true);
	probe_due("after it", "an RD read", vpn_policy_rd(red, AFI_IP) != NULL, false);
	probe_end_case("the RD by its bytes", "removed, no bytes left");
}

/*
 * An importer whose RD changes: accept-own excludes its RD, which decides
 * the accept-own paths of the old and the new RD only. With none in the
 * VPN table, RED's imports are neither withdrawn nor replayed.
 */

static void rd_importer_case(void)
{
	int first;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn import 65001:9");
	configure(INST_RED, AF4, "import vpn");

	probe_call("rd vpn export 65001:8");
	answer_due(command(INST_RED, red, "rd vpn export 65001:8"), CMD_SUCCESS, "");
	first = 0;
	probe_due("after it", "the imports of RED withdrawn whole",
		  calls_of(first, "vpn_leak_to_vrf_withdraw_all", red), 0);
	probe_due("after it", "the imports of RED replayed whole",
		  calls_of(first, "vpn_leak_to_vrf_update_all", red), 0);
	probe_due("after it", "a VPN path decided again",
		  calls_of(first, "vpn_leak_to_vrf_update", NULL), 0);
	probe_end_case("the RD of an importer", "65001:7 to 65001:8 while RED imports");

	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import 65001:9");
	configure(INST_RED, AF4, "no rd vpn export");
}

/* No retain: every loss of local interest prunes the VPN table. */

static void prune_last_source_case(void)
{
	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_GREEN, AF4, "rt vpn export 65001:2");
	configure(INST_BLUE, AF4, "import vrf GREEN");

	probe_call("no import vrf GREEN");
	answer_due(command(INST_BLUE, blue, "no import vrf GREEN"), CMD_SUCCESS, "");
	probe_due("after it", "BLUE's import list",
		  blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_due("after it", "the prune of the VPN table", calls_of(0, "vpn_leak_no_retain", def),
		  1);
	probe_end_case("the prune", "the last import vrf removed, the VPN table not retaining");

	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_GREEN, AF4, "no rt vpn export");
}

static void prune_one_source_case(void)
{
	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_GREEN, AF4, "rt vpn export 65001:2");
	configure(INST_ORANGE, AF4, "rt vpn export 65001:3");
	configure(INST_BLUE, AF4, "import vrf GREEN");
	configure(INST_BLUE, AF4, "import vrf ORANGE");

	probe_call("no import vrf GREEN");
	answer_due(command(INST_BLUE, blue, "no import vrf GREEN"), CMD_SUCCESS, "");
	probe_due("after it", "the prune of the VPN table", calls_of(0, "vpn_leak_no_retain", def),
		  1);
	probe_end_case("the prune", "one of two import vrf removed, the VPN table not retaining");

	configure(INST_BLUE, AF4, "no import vrf ORANGE");
	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_GREEN, AF4, "no rt vpn export");
	configure(INST_ORANGE, AF4, "no rt vpn export");
}

/* The end of an importer unimports it from its sources, as `no import vrf` does. */

static void importer_end_case(void)
{
	const struct vpn_policy *policy = &green->vpn_policy[AFI_IP];

	configure(INST_GREEN, AF4, "rt vpn export 65001:2");
	configure(INST_BLUE, AF4, "import vrf GREEN");
	assert(listcount(policy->export_vrf) == 1);

	probe_call("no router bgp 65001 vrf BLUE");
	configure("no router bgp 65001 vrf BLUE", NULL, NULL);
	probe_due("after it", "GREEN's importers", listcount(policy->export_vrf), 0);
	probe_due("after it", "GREEN's mark of a VRF-to-VRF source",
		  CHECK_FLAG(green->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT),
		  0);
	probe_due("after it", "GREEN's generated RD",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET), 0);
	probe_due("after it", "GREEN's prevent label", policy->tovpn_label, MPLS_LABEL_NONE);
	probe_due("after it", "GREEN's configured route-targets kept",
		  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL, true);
	probe_end_case("the end of an importer", "BLUE, the only importer of GREEN, ends");

	probe_call("export vpn");
	answer_due(command(INST_GREEN, NULL, "export vpn"), CMD_SUCCESS, "");
	probe_end_case("the end of an importer", "GREEN may export to the VPN afterwards");

	configure(INST_GREEN, AF4, "no export vpn");
	configure(INST_GREEN, AF4, "no rt vpn export");
	configure(INST_BLUE, NULL, NULL);
	blue = bgp_lookup_by_name("BLUE");
	assert(blue);
}

/* What the router-id generates follows it, also when zebra changes it. */

static void router_id_case(void)
{
	const struct vpn_policy *policy = &def->vpn_policy[AFI_IP];

	configure(INST_BLUE, AF4, "import vrf default");
	assert(CHECK_FLAG(def->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT));

	probe_call("zebra changes the router-id of the default VRF");
	probe_due("before it", "the RD and route-targets of 192.0.2.1",
		  generated_from(def, ROUTER_ID_A), true);
	zebra_router_id(ROUTER_ID_B);
	probe_due("after it", "the router-id", def->router_id.s_addr, htonl(0xc0000209));
	probe_due("after it", "the RD and route-targets of 192.0.2.9",
		  generated_from(def, ROUTER_ID_B), true);
	probe_due("after it", "BLUE's import route-targets another than the default's",
		  !blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] ||
			  !ecommunity_cmp(blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN],
					  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN]),
		  false);
	probe_end_case("the router-id", "zebra, a generated RD and route-targets");

	configure(INST_BLUE, AF4, "no import vrf default");
	zebra_router_id(ROUTER_ID_A);
}

/* The hold records one route, not the family, and nothing for an instance without export. */

static bool network_in_red(const char *network)
{
	struct prefix p;
	struct bgp_dest *dest;
	bool has;

	assert(str2prefix(network, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	has = dest && bgp_dest_has_bgp_path_info_data(dest);
	if (dest)
		bgp_dest_unlock_node(dest);
	return has;
}

static void hold_route_case(void)
{
	int first;

	probe_call("network 10.1.1.0/24 in RED, held, RED without export");
	probe_set_running(true);
	first = probe_calls_total();
	vpn_leak_hold_take();
	configure(INST_RED, AF4, "network 10.1.1.0/24");
	vpn_leak_hold_release();
	probe_set_running(false);
	probe_due("after it", "the network's path missing", network_in_red("10.1.1.0/24"), true);
	probe_due("after it", "a walk of RED's table",
		  calls_of(first, "vpn_leak_from_vrf_update_all", red), 0);
	probe_due("after it", "an export of a route",
		  calls_of(first, "vpn_leak_from_vrf_update", red), 0);
	probe_end_case("the leak hold", "one network, the instance does not export");

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn export 65001:1");
	configure(INST_RED, AF4, "export vpn");

	probe_call("network 10.1.2.0/24 in RED, held, RED exports");
	probe_set_running(true);
	first = probe_calls_total();
	vpn_leak_hold_take();
	configure(INST_RED, AF4, "network 10.1.2.0/24");
	vpn_leak_hold_release();
	probe_set_running(false);
	probe_due("after it", "the network's path missing", network_in_red("10.1.2.0/24"), true);
	probe_due("after it", "a walk of RED's table",
		  calls_of(first, "vpn_leak_from_vrf_update_all", red), 0);
	probe_due("after it", "the exports of the route",
		  calls_of(first, "vpn_leak_from_vrf_update", red), 1);
	probe_end_case("the leak hold", "one network, the instance exports");

	configure(INST_RED, AF4, "no network 10.1.1.0/24");
	configure(INST_RED, AF4, "no network 10.1.2.0/24");
	configure(INST_RED, AF4, "no export vpn");
	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no rd vpn export");
}

/* One replay act: every inbound replay of a release asked for with the sessions held. */

static void one_replay_case(void)
{
	const struct probe_logged *record;
	int first, i, replays = 0, unheld = 0;

	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_RED, AF4, "rt vpn import 65001:9");
	configure(INST_RED, AF4, "rt vpn export 65001:1");
	configure(INST_RED, AF4, "import vpn");

	probe_call("rt vpn both 65001:5");
	answer_due(command(INST_RED, red, "rt vpn both 65001:5"), CMD_SUCCESS, "");
	first = 0;
	for (i = first; i < probe_calls_total(); i++) {
		record = probe_logged(i);
		if (!record || strcmp(record->callee, "bgp_peer_in_replay") != 0)
			continue;
		replays++;
		if (!record->arg[4])
			unheld++;
	}
	/* the soft clear of the import (both peers) and the accept-own replay (peer2) */
	probe_due("after it", "the replays asked for", replays, 3);
	probe_due("after it", "a replay outside the session hold", unheld, 0);
	probe_due("after it", "the session hold left open", bgp_session_held(), false);
	probe_end_case("one replay", "rt vpn both, import soft clear and accept-own");

	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn both");
	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
}

/*
 * The peers are asked again only where the interest in
 * VPN routes grew over the hold: without retain-all a route the peers sent
 * was dropped at its receipt only when no instance imported its
 * route-target. An edit that leaves the interest as it was asks no peer,
 * so a peer without route refresh and storage is not reset for it.
 */

static int replays_from(int first)
{
	return calls_of(first, "bgp_peer_in_replay", def);
}

static void interest_kept_case(void)
{
	UNSET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	configure(INST_RED, AF4, "rt vpn import 65001:9");
	configure(INST_RED, AF4, "import vpn");

	/* RED imports 65001:9 through every command below (its VRF is known) */
	probe_call("rt vpn import 65001:7 in BLUE, which imports nothing");
	answer_due(command(INST_BLUE, red, "rt vpn import 65001:7"), CMD_SUCCESS, "");
	probe_due("after it", "the peers asked again", replays_from(0), 0);
	probe_end_case("the interest kept", "a route-target staged where nothing imports");

	probe_call("no rt vpn import in RED, which imports");
	answer_due(command(INST_RED, red, "no rt vpn import"), CMD_SUCCESS, "");
	probe_due("after it", "the peers asked again", replays_from(0), 0);
	probe_end_case("the interest kept", "the import route-targets removed, interest shrinks");

	probe_call("rt vpn import 65001:9 in RED again");
	answer_due(command(INST_RED, red, "rt vpn import 65001:9"), CMD_SUCCESS, "");
	/* both VPN peers, recorded with the sessions held */
	probe_due("after it", "the peers asked again", replays_from(0), 2);
	probe_end_case("the interest grows", "the import route-target back");

	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import");
	configure(INST_BLUE, AF4, "no rt vpn import");
	SET_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
}

/* ACCEPT_OWN: the stored path of a reflected route decides what a receipt removes. */

static struct prefix_rd own_rd;
static struct prefix own_p;

/* The attributes of a route the reflector sends: own with ORIGINATOR_ID us and ACCEPT_OWN. */
static void reflected_attr(struct attr *attr, bool own)
{
	struct community *com;

	bgp_attr_default_set(attr, def, BGP_ORIGIN_IGP);
	attr->mp_nexthop_global_in.s_addr = htonl(0xc000020a);
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	if (own) {
		attr->originator_id = def->router_id;
		bgp_attr_set(attr, BGP_ATTR_ORIGINATOR_ID);
		com = community_new();
		community_add_val(com, COMMUNITY_ACCEPT_OWN);
		bgp_attr_set_community(attr, community_intern(com));
	}
	bgp_attr_set_ecommunity(attr,
				ecommunity_intern(ecommunity_str2com("65001:1",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	/* as bgp_nlri_parse_ip() does before handing the NLRI to bgp_update() */
	memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));
	attr->attr_intern_reuse.parsed_attr = attr;
}

/* peer2 sends the route (own: as reflected back to us). */
static void receive(bool own)
{
	struct attr attr;
	mpls_label_t label;

	reflected_attr(&attr, own);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(peer2, &own_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

static void withdraw(void)
{
	mpls_label_t label;

	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_withdraw(peer2, &own_p, 0, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     &own_rd, &label, 1);
}

/* The path of peer2 in the VPN table that is not removed, and how many there are. */
static struct bgp_path_info *stored(int *count)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, &own_p, &own_rd);
	struct bgp_path_info *pi, *found = NULL;

	*count = 0;
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == peer2 && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
			(*count)++;
			found = pi;
		}
	bgp_dest_unlock_node(dest);
	return found;
}

static void accept_own_case(void)
{
	struct bgp_path_info *pi, *old;
	int count, first;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.1.0/24", &own_p));
	configure(INST_RED, AF4, "rt vpn export 65001:1");

	probe_call("a reflected route of RED's route-target, ORIGINATOR_ID us, ACCEPT_OWN");
	probe_set_running(true);
	first = probe_calls_total();
	receive(true);
	probe_set_running(false);
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 1);
	probe_due("after it", "the path stored as imported",
		  pi && pi->sub_type == BGP_ROUTE_IMPORTED, true);
	probe_due("after it", "the import into the VRFs",
		  called_with(first, "vpn_leak_to_vrf_update", (uintptr_t)pi), true);
	probe_end_case("accept-own", "admitted");

	/*
	 * RED stops exporting the route-target. The
	 * release of the command removes the stored path at once, with its
	 * imports, before it imports anything (bgp_leak_hold.h, 0.): the
	 * replay of the Adj-RIB-In afterwards finds nothing to admit.
	 */
	old = pi;
	probe_call("rt vpn export 65001:4: no instance exports the route-target");
	probe_set_running(true);
	configure(INST_RED, AF4, "rt vpn export 65001:4");
	probe_set_running(false);
	/*
	 * The path is gone at the release itself: the replay of the peers
	 * (step 3) is a stand-in that does not run, so only the re-evaluation
	 * of step 0 (vpn_leak_accept_own_recheck()) can have removed it. Its
	 * withdrawal of the imports is not seen here: it calls
	 * vpn_leak_to_vrf_withdraw() inside bgp_mplsvpn.c, and --wrap replaces
	 * only a call from another object (as test_bgp_af_cli.h says). The
	 * imports going with a received path are seen where receipt removes
	 * it (bgp_route.c): "withdrawn by the peer" and "admitted, then a
	 * route that is not our own" below.
	 */
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 0);
	probe_end_case("accept-own", "the loss of eligibility at the release");

	probe_call("the same route again, no instance exports its route-target");
	probe_set_running(true);
	receive(true);
	probe_set_running(false);
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 0);
	probe_end_case("accept-own", "the replay after the loss of eligibility");

	configure(INST_RED, AF4, "rt vpn export 65001:1");
	receive(true);
	old = stored(&count);
	assert(count == 1);
	probe_call("the withdrawal of the admitted route");
	probe_set_running(true);
	first = probe_calls_total();
	withdraw();
	probe_set_running(false);
	stored(&count);
	probe_due("after it", "the paths of peer2", count, 0);
	probe_due("after it", "the imports of the stored path withdrawn",
		  called_with(first, "vpn_leak_to_vrf_withdraw", (uintptr_t)old), true);
	probe_end_case("accept-own", "withdrawn by the peer");

	receive(true);
	old = stored(&count);
	assert(count == 1);
	probe_call("the same route without ORIGINATOR_ID us");
	probe_set_running(true);
	first = probe_calls_total();
	receive(false);
	probe_set_running(false);
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 1);
	probe_due("after it", "the path stored as received",
		  pi && pi->sub_type == BGP_ROUTE_NORMAL, true);
	probe_due("after it", "the imports of the accepted path withdrawn",
		  called_with(first, "vpn_leak_to_vrf_withdraw", (uintptr_t)old), true);
	probe_end_case("accept-own", "admitted, then a route that is not our own");

	withdraw();
	configure(INST_RED, AF4, "no rt vpn export");
}

/*
 * The subtype of a received route changes, and the
 * next receipt or withdrawal comes before the best-path run reaps the path
 * stored before (nothing runs the work queue in this program). Each
 * sequence on a prefix of its own, so no removed path of another is in its
 * way.
 */
static void subtype_change_case(void)
{
	struct bgp_path_info *pi, *imported;
	int count, first;

	configure(INST_RED, AF4, "rt vpn export 65001:1");

	assert(str2prefix("10.10.2.0/24", &own_p));
	receive(false);
	receive(true);
	imported = stored(&count);
	assert(count == 1 && imported->sub_type == BGP_ROUTE_IMPORTED);
	probe_call("the withdrawal, the path stored as received not reaped yet");
	probe_set_running(true);
	first = probe_calls_total();
	withdraw();
	probe_set_running(false);
	stored(&count);
	probe_due("after it", "the live paths of peer2", count, 0);
	probe_due("after it", "the imports of the accepted path withdrawn",
		  called_with(first, "vpn_leak_to_vrf_withdraw", (uintptr_t)imported), true);
	probe_end_case("a changed subtype", "received, accepted, withdrawn before the reap");

	assert(str2prefix("10.10.3.0/24", &own_p));
	receive(false);
	receive(true);
	imported = stored(&count);
	assert(count == 1 && imported->sub_type == BGP_ROUTE_IMPORTED);
	probe_call("the accepted route again, the path stored as received not reaped yet");
	receive(true);
	pi = stored(&count);
	probe_due("after it", "the live paths of peer2", count, 1);
	probe_due("after it", "the accepted path kept", pi == imported, true);
	probe_end_case("a changed subtype", "received, accepted, accepted again before the reap");
	withdraw();

	assert(str2prefix("10.10.4.0/24", &own_p));
	receive(false);
	receive(true);
	imported = stored(&count);
	assert(count == 1 && imported->sub_type == BGP_ROUTE_IMPORTED);
	probe_call("the route not our own again, the path stored as received not reaped yet");
	probe_set_running(true);
	first = probe_calls_total();
	receive(false);
	probe_set_running(false);
	pi = stored(&count);
	probe_due("after it", "the live paths of peer2", count, 1);
	probe_due("after it", "the path stored as received",
		  pi && pi->sub_type == BGP_ROUTE_NORMAL, true);
	probe_due("after it", "the imports of the accepted path withdrawn",
		  called_with(first, "vpn_leak_to_vrf_withdraw", (uintptr_t)imported), true);
	probe_end_case("a changed subtype", "received, accepted, received again before the reap");
	withdraw();

	configure(INST_RED, AF4, "no rt vpn export");
}

/* peer2 sends own_p as an ordinary route, with the route-target 65001:1 or without any. */
static void receive_plain(bool with_rt)
{
	struct attr attr;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	attr.mp_nexthop_global_in.s_addr = htonl(0xc000020a);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	if (with_rt)
		bgp_attr_set_ecommunity(&attr,
					ecommunity_intern(
						ecommunity_str2com("65001:1",
								   ECOMMUNITY_ROUTE_TARGET, 0)));
	memset(&attr.attr_intern_reuse, 0, sizeof(attr.attr_intern_reuse));
	attr.attr_intern_reuse.parsed_attr = &attr;
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(peer2, &own_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

/*
 * An UPDATE that drops the last extended community of
 * the route takes back the imports its route-targets made, as one that
 * changes them does.
 */
static void last_extcommunity_case(void)
{
	struct bgp_path_info *pi, *old;
	int count, first;

	assert(str2prefix("10.10.5.0/24", &own_p));
	receive_plain(true);
	old = stored(&count);
	assert(count == 1 && old->sub_type == BGP_ROUTE_NORMAL);

	probe_call("the same route without extended communities");
	probe_set_running(true);
	first = probe_calls_total();
	receive_plain(false);
	probe_set_running(false);
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 1);
	probe_due("after it", "the path kept, retain-all", pi == old, true);
	probe_due("after it", "the imports of the route-targets it had withdrawn",
		  called_with(first, "vpn_leak_to_vrf_withdraw", (uintptr_t)old), true);
	probe_end_case("an UPDATE", "without its last extended community");

	probe_call("the route-target again");
	probe_set_running(true);
	first = probe_calls_total();
	receive_plain(true);
	probe_set_running(false);
	probe_due("after it", "a withdrawal of imports",
		  calls_of(first, "vpn_leak_to_vrf_withdraw", NULL), 0);
	probe_due("after it", "the import walk",
		  calls_of(first, "vpn_leak_to_vrf_update", NULL) > 0, true);
	probe_end_case("an UPDATE", "with an extended community again");
	withdraw();
}

/*
 * The imports of VPN paths of two transports (MPLS, SRv6). Two paths
 * advertised independently (two peers) have an import each in a VRF, and
 * the withdrawal of one takes back its own import only. One path that the
 * peer replaces by one of the other transport (the same RD, prefix and
 * path id) keeps the import of the old transport beside the new one until
 * the path is withdrawn: leak_update() does not let the one replace the
 * other. RED imports 65001:1, its VRF known while the routes come and go.
 */

#define ANY_TRANSPORT -1

/*
 * from sends own_p under own_rd with the path id given and the route-target
 * 65001:1: an SRv6 service where srv6, the label value, the MED med where
 * not 0, the AS path aspath where not NULL.
 */
static void receive_vpn(struct peer *from, uint32_t id, bool srv6, uint32_t value, uint32_t med,
			const char *aspath)
{
	struct bgp_attr_srv6_service *service;
	struct attr attr;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	attr.mp_nexthop_global_in.s_addr = htonl(0xc000020a);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(ecommunity_str2com("65001:1",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	if (srv6) {
		service = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*service));
		assert(inet_pton(AF_INET6, "2001:db8:1::", &service->sid) == 1);
		service->endpoint_behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT4;
		bgp_attr_set_srv6_l3service(&attr, bgp_attr_srv6_l3service_intern(service));
	}
	if (med) {
		attr.med = med;
		bgp_attr_set(&attr, BGP_ATTR_MULTI_EXIT_DISC);
	}
	if (aspath) {
		aspath_unintern(&attr.aspath);
		attr.aspath = aspath_intern(aspath_str2aspath(aspath, ASNOTATION_PLAIN));
	}
	memset(&attr.attr_intern_reuse, 0, sizeof(attr.attr_intern_reuse));
	attr.attr_intern_reuse.parsed_attr = &attr;
	encode_label(value, &label);
	bgp_set_valid_label(&label);
	bgp_update(from, &own_p, id, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_unintern_sub(&attr);
}

static void withdraw_vpn(struct peer *from, uint32_t id)
{
	mpls_label_t label;

	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_withdraw(from, &own_p, id, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     &own_rd, &label, 1);
}

/* The live path of own_p under own_rd that from sent with the path id given, NULL if none. */
static struct bgp_path_info *vpn_path(struct peer *from, uint32_t id)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, &own_p, &own_rd);
	struct bgp_path_info *pi, *found = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && pi->addpath_rx_id == id &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

/*
 * The live imports in the table of bgp of own_p: of the parent path parent
 * (NULL: of any), the valid ones only where valid, of the transport asked
 * for (1 SRv6, 0 not SRv6, ANY_TRANSPORT either).
 */
static int imports_of(struct bgp *bgp, const struct bgp_path_info *parent, bool valid,
		      int transport)
{
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &own_p);
	struct bgp_path_info *pi;
	int n = 0;

	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (pi->sub_type != BGP_ROUTE_IMPORTED || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		if (parent &&
		    (!pi->extra || !pi->extra->vrfleak || pi->extra->vrfleak->parent != parent))
			continue;
		if (valid && !CHECK_FLAG(pi->flags, BGP_PATH_VALID))
			continue;
		if (transport != ANY_TRANSPORT &&
		    !!bgp_attr_get_srv6_l3service(pi->attr) != transport)
			continue;
		n++;
	}
	bgp_dest_unlock_node(dest);
	return n;
}

/* The live import of parent in the table of bgp, NULL if none. */
static struct bgp_path_info *import_of(struct bgp *bgp, const struct bgp_path_info *parent)
{
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &own_p);
	struct bgp_path_info *pi, *found = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->sub_type == BGP_ROUTE_IMPORTED &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra && pi->extra->vrfleak &&
		    pi->extra->vrfleak->parent == parent)
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

static void two_transports_case(void)
{
	struct bgp_path_info *mpls, *srv6, *pi, *old;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.9.0/24", &own_p));
	configure(INST_RED, AF4, "rt vpn import 65001:1");
	configure(INST_RED, AF4, "import vpn");
	red->vrf_id = FAKE_VRF_ID;

	probe_call("an MPLS path from 192.0.2.2, an SRv6 path from 192.0.2.3, the first withdrawn");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	receive_vpn(peer3, 0, true, 200, 0, NULL);
	mpls = vpn_path(peer2, 0);
	srv6 = vpn_path(peer3, 0);
	probe_due("before the withdrawal", "the two paths", mpls && srv6 && mpls != srv6, true);
	probe_due("before the withdrawal", "the imports in RED",
		  imports_of(red, NULL, false, ANY_TRANSPORT), 2);
	probe_due("before the withdrawal", "the valid MPLS import of the MPLS path",
		  imports_of(red, mpls, true, false), 1);
	probe_due("before the withdrawal", "the valid SRv6 import of the SRv6 path",
		  imports_of(red, srv6, true, true), 1);
	withdraw_vpn(peer2, 0);
	probe_due("after it", "the imports in RED", imports_of(red, NULL, false, ANY_TRANSPORT), 1);
	probe_due("after it", "the valid SRv6 import of the SRv6 path",
		  imports_of(red, srv6, true, true), 1);
	withdraw_vpn(peer3, 0);
	probe_due("after the second withdrawal", "the imports in RED",
		  imports_of(red, NULL, false, ANY_TRANSPORT), 0);
	probe_end_case("two VPN paths of two transports",
		       "one withdrawn, the other keeps its import");

	assert(str2prefix("10.10.13.0/24", &own_p));
	probe_call("an MPLS path from 192.0.2.2, replaced by an SRv6 path, then withdrawn");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	old = vpn_path(peer2, 0);
	receive_vpn(peer2, 0, true, 200, 0, NULL);
	pi = vpn_path(peer2, 0);
	probe_due("after the replacement", "the one path replaced in place", pi && pi == old, true);
	probe_due("after the replacement", "the imports of the path",
		  imports_of(red, pi, false, ANY_TRANSPORT), 2);
	probe_due("after the replacement", "its valid SRv6 import",
		  imports_of(red, pi, true, true), 1);
	probe_due("after the replacement", "its MPLS import", imports_of(red, pi, false, false), 1);
	withdraw_vpn(peer2, 0);
	probe_due("after the withdrawal", "the imports in RED",
		  imports_of(red, NULL, false, ANY_TRANSPORT), 0);
	probe_end_case("a VPN path replaced by another transport",
		       "the old transport's import kept until the withdrawal");

	red->vrf_id = VRF_UNKNOWN;
	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import");
}

/*
 * A contributor of a summary-only aggregate that goes away or is replaced
 * leaves the aggregate, which lifts its suppression. That exports nothing
 * of it to the VPN: a contributor withdrawn was taken from the VPN before,
 * one replaced is exported by what replaces it, in its final state
 * (suppressed again). RED exports to the VPN and aggregates 10.11.0.0/16
 * summary-only: its network 10.11.1.0/24 and its import of a VPN route of
 * 10.11.2.0/24 contribute.
 */

/* RED's live path of prefix of the subtype sub_type, NULL if none. */
static struct bgp_path_info *red_path(const char *prefix, int sub_type)
{
	struct bgp_path_info *pi, *found = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->sub_type == sub_type && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

static void aggregate_contributor_case(void)
{
	struct bgp_path_info *pi, *parent;
	int first;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn export 65001:9");
	configure(INST_RED, AF4, "export vpn");
	configure(INST_RED, AF4, "rt vpn import 65001:1");
	configure(INST_RED, AF4, "import vpn");
	configure(INST_RED, AF4, "aggregate-address 10.11.0.0/16 summary-only");
	red->vrf_id = FAKE_VRF_ID;

	configure(INST_RED, AF4, "network 10.11.1.0/24");
	pi = red_path("10.11.1.0/24", BGP_ROUTE_STATIC);
	probe_call("no network 10.11.1.0/24 in RED, a suppressed contributor");
	probe_due("before it", "the network suppressed", pi && bgp_path_suppressed(pi), true);
	probe_set_running(true);
	first = probe_calls_total();
	configure(INST_RED, AF4, "no network 10.11.1.0/24");
	probe_set_running(false);
	probe_due("after it", "the network's path live",
		  !!red_path("10.11.1.0/24", BGP_ROUTE_STATIC), false);
	probe_due("after it", "an export of the network",
		  called_with(first, "vpn_leak_from_vrf_update", (uintptr_t)pi), false);
	probe_end_case("a contributor of a summary-only aggregate", "withdrawn, not exported");

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.11.2.0/24", &own_p));
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	parent = vpn_path(peer2, 0);
	pi = parent ? import_of(red, parent) : NULL;
	probe_call(
		"the VPN route of 10.11.2.0/24 again with a MED, its import a suppressed contributor");
	probe_due("before it", "the import suppressed", pi && bgp_path_suppressed(pi), true);
	probe_set_running(true);
	first = probe_calls_total();
	receive_vpn(peer2, 0, false, 100, 20, NULL);
	/* the import walk, which the stand-in only records during the receipt */
	if (parent)
		__real_vpn_leak_to_vrf_update(def, parent, &own_rd, peer2);
	probe_set_running(false);
	probe_due("after it", "the import replaced in place", pi && import_of(red, parent) == pi,
		  true);
	probe_due("after it", "the import with the MED", pi && pi->attr->med == 20, true);
	probe_due("after it", "the import suppressed", pi && bgp_path_suppressed(pi), true);
	probe_due("after it", "an export of the import",
		  called_with(first, "vpn_leak_from_vrf_update", (uintptr_t)pi), false);
	probe_end_case("a contributor of a summary-only aggregate", "replaced, not exported");

	withdraw_vpn(peer2, 0);
	red->vrf_id = VRF_UNKNOWN;
	configure(INST_RED, AF4, "no aggregate-address 10.11.0.0/16 summary-only");
	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import");
	configure(INST_RED, AF4, "no export vpn");
	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no rd vpn export");
}

/*
 * A path that dampening keeps as history after its withdrawal is no source
 * of a leak: the walk of a family at an edit of the export (or the import)
 * route-targets visits it and makes no VPN path (no import) of it. RED
 * exports 65001:9 under 65001:7 and imports 65001:1.
 */

/* The live VPN path in the default instance that pi of RED leaked, NULL if none. */
static struct bgp_path_info *vpn_child_of(const struct bgp_path_info *pi)
{
	const struct prefix *p = bgp_dest_get_prefix(pi->net);
	struct bgp_path_info *child, *found = NULL;
	struct prefix_rd rd;
	struct bgp_dest *dest;

	assert(str2prefix_rd("65001:7", &rd));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, p, &rd);
	if (!dest)
		return NULL;
	for (child = bgp_dest_get_bgp_path_info(dest); child; child = child->next)
		if (child->sub_type == BGP_ROUTE_IMPORTED &&
		    !CHECK_FLAG(child->flags, BGP_PATH_REMOVED) && child->extra &&
		    child->extra->vrfleak && child->extra->vrfleak->parent == pi)
			found = child;
	bgp_dest_unlock_node(dest);
	return found;
}

/* Reaps the paths of dest that are marked removed, as the processing of dest would. */
static void reap_removed(struct bgp_dest *dest)
{
	struct bgp_path_info *pi, *next;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = next) {
		next = pi->next;
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_reap(dest, pi);
	}
}

static void history_path_case(void)
{
	struct prefix_rd rd;
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *parent;

	configure(INST_RED, AF4, "rd vpn export 65001:7");
	configure(INST_RED, AF4, "rt vpn export 65001:9");
	configure(INST_RED, AF4, "export vpn");
	configure(INST_RED, AF4, "rt vpn import 65001:1");
	configure(INST_RED, AF4, "import vpn");
	red->vrf_id = FAKE_VRF_ID;

	configure(INST_RED, AF4, "network 10.12.1.0/24");
	pi = red_path("10.12.1.0/24", BGP_ROUTE_STATIC);
	probe_call("the export walk over RED's network kept as history");
	probe_due("before it", "the network's VPN path", pi && vpn_child_of(pi), true);
	if (pi) {
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_HISTORY);
		vpn_leak_from_vrf_withdraw(def, red, pi);
	}
	probe_due("before it", "the VPN path after the withdrawal", pi && vpn_child_of(pi), false);
	if (pi)
		vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the VPN path, the removed one still stored", pi && vpn_child_of(pi),
		  false);
	if (pi) {
		assert(str2prefix_rd("65001:7", &rd));
		dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN,
					    bgp_dest_get_prefix(pi->net), &rd);
		if (dest) {
			reap_removed(dest);
			bgp_dest_unlock_node(dest);
		}
		vpn_leak_from_vrf_update(def, red, pi);
	}
	probe_due("after it", "the VPN path, the removed one reaped", pi && vpn_child_of(pi),
		  false);
	probe_end_case("a path kept as history", "exported by the walk");
	if (pi)
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_HISTORY);
	configure(INST_RED, AF4, "no network 10.12.1.0/24");

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.12.2.0/24", &own_p));
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	parent = vpn_path(peer2, 0);
	probe_call("the import walk over a VPN path kept as history");
	probe_due("before it", "the import in RED", parent && import_of(red, parent), true);
	if (parent) {
		bgp_path_info_set_flag(parent->net, parent, BGP_PATH_HISTORY);
		vpn_leak_to_vrf_withdraw(parent);
	}
	probe_due("before it", "the import after the withdrawal", parent && import_of(red, parent),
		  false);
	if (parent)
		vpn_leak_to_vrf_update(def, parent, &own_rd, peer2);
	probe_due("after it", "the import, the removed one still stored",
		  parent && import_of(red, parent), false);
	if (parent) {
		dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &own_p);
		if (dest) {
			reap_removed(dest);
			bgp_dest_unlock_node(dest);
		}
		vpn_leak_to_vrf_update(def, parent, &own_rd, peer2);
	}
	probe_due("after it", "the import, the removed one reaped",
		  parent && import_of(red, parent), false);
	probe_end_case("a path kept as history", "imported by the walk");
	if (parent)
		bgp_path_info_unset_flag(parent->net, parent, BGP_PATH_HISTORY);

	withdraw_vpn(peer2, 0);
	red->vrf_id = VRF_UNKNOWN;
	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import");
	configure(INST_RED, AF4, "no export vpn");
	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no rd vpn export");
}

/*
 * The import of a VPN path into a VRF that refuses the path takes back
 * every import an earlier version of it made there, of every transport.
 * PURPLE (AS 65002) imports 65001:1. A path comes with an MPLS label,
 * then again with an SRv6 service and 65002 in its AS path: PURPLE
 * refuses it (an AS loop), its MPLS import goes as well.
 */
static void refused_import_case(void)
{
	struct bgp_path_info *pi;
	struct bgp *purple;

	configure("router bgp 65002 vrf PURPLE", AF4, "rt vpn import 65001:1");
	configure("router bgp 65002 vrf PURPLE", AF4, "import vpn");
	purple = bgp_lookup_by_name("PURPLE");
	assert(purple);
	purple->vrf_id = FAKE_VRF_ID + 1;
	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.14.0/24", &own_p));

	probe_call("an MPLS path, then the path with an SRv6 service and PURPLE's AS");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	pi = vpn_path(peer2, 0);
	probe_due("before it", "the imports of the path in PURPLE",
		  pi ? imports_of(purple, pi, false, ANY_TRANSPORT) : 0, 1);
	receive_vpn(peer2, 0, true, 200, 0, "65002");
	probe_due("after it", "the path stored", !!vpn_path(peer2, 0), true);
	probe_due("after it", "the imports in PURPLE",
		  imports_of(purple, NULL, false, ANY_TRANSPORT), 0);
	probe_end_case("an import refused", "an AS loop after a change of transport");

	withdraw_vpn(peer2, 0);
	purple->vrf_id = VRF_UNKNOWN;
	configure(NULL, NULL, "no router bgp 65002 vrf PURPLE");
}

/*
 * A labeled EVPN IP prefix route that bgpd projects into the VPN table is
 * stored as imported, under the EVPN peer, with the EVPN route as its
 * originator (bgp_evpn.c). It is no accept-own admission: an edit of an
 * export route-target elsewhere keeps it and its import, and a VPN route
 * of the same peer, RD and prefix is a path of its own, whose receipt and
 * withdrawal keep the projection, and so does an enhanced route refresh
 * of the VPN family alone, which the peer answers without the projection's
 * prefix. RED imports 65001:1, 192.0.2.3 is the EVPN peer.
 */

/* The EVPN route a projection stands for: only compared, never read. */
static struct bgp_path_info type5_route;

static struct bgp_path_info *project(void)
{
	struct bgp_dest *dest = bgp_afi_node_get(def->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP,
						 SAFI_MPLS_VPN, &own_p, &own_rd);
	struct bgp_path_info *pi;
	struct attr attr;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	attr.mp_nexthop_global_in.s_addr = htonl(0xc000020b);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(ecommunity_str2com("65001:1",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, peer3, bgp_attr_intern(&attr), dest);
	SET_FLAG(pi->flags, BGP_PATH_VALID);
	bgp_evpn_path_info_extra_get(pi);
	pi->extra->evpn->type5_originator = &type5_route;
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern_sub(&attr);
	return pi;
}

/* The live path from sent of the subtype sub_type of own_p under own_rd, NULL if none. */
static struct bgp_path_info *vpn_path_of(struct peer *from, int sub_type)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, &own_p, &own_rd);
	struct bgp_path_info *pi, *found = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && pi->sub_type == sub_type &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

/* pi is live and still the projection of type5_route with its next hop. */
static bool projection_intact(struct bgp_path_info *pi)
{
	return !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->sub_type == BGP_ROUTE_IMPORTED &&
	       pi->extra && pi->extra->evpn && pi->extra->evpn->type5_originator == &type5_route &&
	       pi->attr->mp_nexthop_global_in.s_addr == htonl(0xc000020b);
}

static void projection_case(void)
{
	struct bgp_path_info *pi, *received;
	struct bgp_dest *dest;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.15.0/24", &own_p));
	configure(INST_RED, AF4, "rt vpn import 65001:1");
	configure(INST_RED, AF4, "import vpn");
	red->vrf_id = FAKE_VRF_ID;
	pi = project();
	vpn_leak_to_vrf_update(def, pi, &own_rd, peer3);

	probe_call("rt vpn export 65001:6 in BLUE, a projection of an EVPN route imported in RED");
	probe_due("before it", "RED's valid import of the projection",
		  imports_of(red, pi, true, ANY_TRANSPORT), 1);
	configure(INST_BLUE, AF4, "rt vpn export 65001:6");
	probe_due("after it", "the projection intact", projection_intact(pi), true);
	probe_due("after it", "RED's valid import of the projection",
		  imports_of(red, pi, true, ANY_TRANSPORT), 1);
	probe_end_case("a projection of an EVPN route", "kept at an export route-target edit");

	probe_call(
		"192.0.2.3 sends a VPN route of the projection's RD and prefix, then withdraws it");
	receive_vpn(peer3, 0, false, 100, 0, NULL);
	received = vpn_path_of(peer3, BGP_ROUTE_NORMAL);
	probe_due("after the receipt", "the received path of its own", received && received != pi,
		  true);
	probe_due("after the receipt", "the projection intact", projection_intact(pi), true);
	withdraw_vpn(peer3, 0);
	probe_due("after the withdrawal", "the received path live",
		  !!vpn_path_of(peer3, BGP_ROUTE_NORMAL), false);
	probe_due("after the withdrawal", "the projection intact", projection_intact(pi), true);
	probe_due("after the withdrawal", "RED's valid import of the projection",
		  imports_of(red, pi, true, ANY_TRANSPORT), 1);
	probe_end_case("a projection of an EVPN route",
		       "a VPN route of the same peer, RD and prefix");

	probe_call(
		"an enhanced route refresh of the VPN routes of 192.0.2.3, without the projection");
	receive_vpn(peer3, 0, false, 100, 0, NULL);
	received = vpn_path_of(peer3, BGP_ROUTE_NORMAL);
	SET_FLAG(peer3->af_sflags[AFI_IP][SAFI_MPLS_VPN], PEER_STATUS_ENHANCED_REFRESH);
	bgp_set_stale_route(peer3, AFI_IP, SAFI_MPLS_VPN);
	UNSET_FLAG(peer3->af_sflags[AFI_IP][SAFI_MPLS_VPN], PEER_STATUS_ENHANCED_REFRESH);
	probe_due("at its begin", "the received path stale",
		  received && CHECK_FLAG(received->flags, BGP_PATH_STALE), true);
	probe_due("at its begin", "the projection stale", !!CHECK_FLAG(pi->flags, BGP_PATH_STALE),
		  false);
	bgp_clear_stale_route(peer3, AFI_IP, SAFI_MPLS_VPN);
	probe_due("at its end", "the received path live", !!vpn_path_of(peer3, BGP_ROUTE_NORMAL),
		  false);
	probe_due("at its end", "the projection intact", projection_intact(pi), true);
	probe_due("at its end", "RED's valid import of the projection",
		  imports_of(red, pi, true, ANY_TRANSPORT), 1);
	probe_end_case("a projection of an EVPN route", "a VPN-only enhanced route refresh");

	if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
		vpn_leak_to_vrf_withdraw(pi);
		dest = pi->net;
		bgp_rib_remove(dest, pi, peer3, AFI_IP, SAFI_MPLS_VPN);
	}
	red->vrf_id = VRF_UNKNOWN;
	configure(INST_BLUE, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no import vpn");
	configure(INST_RED, AF4, "no rt vpn import");
}

/*
 * The VRF of an RD's owner comes after an accept-own route of that RD,
 * which the default instance imports: the walk that the VRF's coming
 * starts imports it into the default instance, as into a VRF instance,
 * with RED as the source of the import. RED owns the RD, BLUE exports the
 * route-target (admission).
 */
static void late_owner_vrf_case(void)
{
	struct bgp_path_info *pi, *child;
	int count;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.10.0/24", &own_p));
	configure(INST_RED, AF4, "rd vpn export 65001:1");
	configure(INST_BLUE, AF4, "rt vpn export 65001:1");
	configure(INST_DEF, AF4, "rt vpn import 65001:1");
	configure(INST_DEF, AF4, "import vpn");

	probe_call("an accept-own route of RED's RD, RED's VRF comes afterwards");
	receive(true);
	stored(&count);
	probe_due("before the VRF", "the paths of peer2", count, 1);
	probe_due("before the VRF", "the imports in the default instance",
		  imports_of(def, NULL, false, ANY_TRANSPORT), 0);
	red->vrf_id = FAKE_VRF_ID;
	vpn_leak_postchange_all();
	pi = stored(&count);
	child = pi ? import_of(def, pi) : NULL;
	probe_due("after it", "the imports in the default instance",
		  imports_of(def, NULL, false, ANY_TRANSPORT), 1);
	probe_due("after it", "the valid import of peer2's path",
		  pi ? imports_of(def, pi, true, ANY_TRANSPORT) : 0, 1);
	probe_due("after it", "RED the source of the import",
		  child && child->extra->vrfleak->bgp_orig == red, true);
	probe_end_case("the VRF of an RD's owner", "late, the default instance imports");

	probe_call("RED's VRF gone, the walk again");
	red->vrf_id = VRF_UNKNOWN;
	vpn_leak_postchange_all();
	probe_due("after it", "the imports in the default instance",
		  imports_of(def, NULL, false, ANY_TRANSPORT), 0);
	probe_end_case("an import refused", "the VRF of its source gone");

	withdraw();
	configure(INST_DEF, AF4, "no import vpn");
	configure(INST_DEF, AF4, "no rt vpn import");
	configure(INST_BLUE, AF4, "no rt vpn export");
	configure(INST_RED, AF4, "no rd vpn export");
}

/*
 * An RD written, changed or removed decides
 * again the imports of the accept-own paths of the VPN table that carry
 * the old or the new RD, and nothing else: the import of an accept-own
 * route takes its source by the RD (bgp_lookup_by_rd()) and skips the
 * instance of that RD; no other import reads an RD. GREEN imports from the
 * VPN table (its VRF known during the command), BLUE exports nothing and
 * writes an RD: no import is withdrawn or replayed whole.
 *
 * The withdrawal of a path's imports is not seen here (vpn_leak_rd_changed()
 * calls vpn_leak_to_vrf_withdraw() inside bgp_mplsvpn.c, --wrap replaces
 * only a call from another object); the import at the release is, from
 * bgp_leak_hold.c.
 */
static void rd_owner_case(void)
{
	struct bgp_path_info *pi;
	int count;

	configure(INST_GREEN, AF4, "rt vpn import 65001:1");
	configure(INST_GREEN, AF4, "import vpn");
	assert(str2prefix_rd("65001:1", &own_rd));

	/* the control: an ordinary route of the RD BLUE takes, no accept-own path */
	assert(str2prefix("10.10.6.0/24", &own_p));
	receive_plain(true);
	pi = stored(&count);
	assert(count == 1 && pi->sub_type == BGP_ROUTE_NORMAL);
	probe_call("rd vpn export 65001:1 in BLUE, an ordinary route of that RD");
	answer_due(command(INST_BLUE, green, "rd vpn export 65001:1"), CMD_SUCCESS, "");
	probe_due("after it", "GREEN's imports withdrawn whole",
		  calls_of(0, "vpn_leak_to_vrf_withdraw_all", green), 0);
	probe_due("after it", "GREEN's imports replayed whole",
		  calls_of(0, "vpn_leak_to_vrf_update_all", green), 0);
	probe_due("after it", "a VPN path decided again",
		  calls_of(0, "vpn_leak_to_vrf_update", NULL), 0);
	probe_end_case("an RD edit elsewhere", "no accept-own path of the old or the new RD");
	configure(INST_BLUE, AF4, "no rd vpn export");
	withdraw();

	/* a reflected route of that RD, admitted by RED's route target: no instance has the RD */
	configure(INST_RED, AF4, "rt vpn export 65001:1");
	assert(str2prefix("10.10.7.0/24", &own_p));
	receive(true);
	pi = stored(&count);
	probe_call("rd vpn export 65001:1 in BLUE, the RD of a reflected route");
	probe_due("before it", "the reflected route stored as accept-own",
		  count == 1 && pi && CHECK_FLAG(pi->flags, BGP_PATH_ACCEPT_OWN), true);
	answer_due(command(INST_BLUE, green, "rd vpn export 65001:1"), CMD_SUCCESS, "");
	probe_due("after it", "GREEN's imports withdrawn whole",
		  calls_of(0, "vpn_leak_to_vrf_withdraw_all", green), 0);
	probe_due("after it", "GREEN's imports replayed whole",
		  calls_of(0, "vpn_leak_to_vrf_update_all", green), 0);
	probe_due("after it", "the VPN paths decided again",
		  calls_of(0, "vpn_leak_to_vrf_update", NULL), 1);
	probe_due("after it", "the reflected route decided again",
		  called_with(0, "vpn_leak_to_vrf_update", (uintptr_t)pi), true);
	probe_end_case("an RD edit elsewhere", "the RD of a reflected route, its source now BLUE");

	configure(INST_BLUE, AF4, "no rd vpn export");
	withdraw();
	configure(INST_RED, AF4, "no rt vpn export");
	configure(INST_GREEN, AF4, "no import vpn");
	configure(INST_GREEN, AF4, "no rt vpn import");
}

/*
 * The route target an RD gives a source of
 * `import vrf` that has no export route target is made from the RD's
 * bytes, of the RD's type (ecommunity_route_target_of_rd(), the model's
 * source uses it too). Its text, parsed back, would lose the AS4 type of
 * an AS below 65536 (no command writes that RD, the model does: its bytes
 * are written here) and give none for AS 0 in asdot+ (the notation
 * `router bgp ... as-notation dot+` sets, written here into the instance).
 */

/* list holds the one value eval. */
static bool rt_one_is(const struct ecommunity *list, const struct ecommunity_val *eval)
{
	return list && list->size == 1 && memcmp(list->val, eval->val, ECOMMUNITY_SIZE) == 0;
}

static void rt_of_rd_case(void)
{
	static const uint8_t as4_65001_7[] = { 0, RD_TYPE_AS4, 0, 0, 0xfd, 0xe9, 0, 7 };
	struct vpn_policy *policy = &green->vpn_policy[AFI_IP];
	enum asnotation_mode notation = green->asnotation;
	struct ecommunity_val eval;

	configure(INST_GREEN, AF4, "rd vpn export 65001:7");
	memcpy(policy->tovpn_rd.val, as4_65001_7, sizeof(as4_65001_7));
	encode_route_target_as4(65001, 7, &eval, true);
	probe_call("import vrf GREEN, GREEN's RD AS4 65001:7");
	configure(INST_BLUE, AF4, "import vrf GREEN");
	probe_due("after it", "GREEN's export route target another than AS4 65001:7",
		  !rt_one_is(policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN], &eval), false);
	probe_due("after it", "BLUE's import route target another than AS4 65001:7",
		  !rt_one_is(blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN], &eval),
		  false);
	probe_end_case("the route target of an RD", "AS4 65001:7, an AS below 65536");
	configure(INST_BLUE, AF4, "no import vrf GREEN");
	configure(INST_GREEN, AF4, "no rd vpn export");

	configure(INST_GREEN, AF4, "rd vpn export 0:7");
	green->asnotation = ASNOTATION_DOTPLUS;
	encode_route_target_as(0, 7, &eval, true);
	probe_call("import vrf GREEN, GREEN's RD 0:7 in asdot+");
	configure(INST_BLUE, AF4, "import vrf GREEN");
	probe_due("after it", "GREEN's export route target another than AS2 0:7",
		  !rt_one_is(policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN], &eval), false);
	probe_due("after it", "BLUE's import route target another than AS2 0:7",
		  !rt_one_is(blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN], &eval),
		  false);
	probe_end_case("the route target of an RD", "AS 0 in asdot+");
	green->asnotation = notation;
	configure(INST_BLUE, AF4, "no import vrf GREEN");
	configure(INST_GREEN, AF4, "no rd vpn export");
}

/*
 * An instance made when no RD index is left
 * (vrf_rd_id 0) derives no RD and no route-target for its export to VPN,
 * where before it derived router-id:0, the RD every such instance shares.
 */
static char rd_holders[BGP_RD_INDEX_MAX + 1];

/* The count of the import route-targets of bgp. */
static uint32_t rt_count(const struct bgp *bgp)
{
	const struct ecommunity *rts = bgp->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN];

	return rts ? rts->size : 0;
}

static uint16_t rd_held[BGP_RD_INDEX_MAX + 1];

static void rd_index_zero_case(void)
{
	struct bgp *purple;
	const struct vpn_policy *policy;
	unsigned int n = 0, i;
	uint32_t blue_rts;

	while (n < array_size(rd_held) &&
	       bgp_rd_index_alloc(&rd_held[n], BGP_RD_INDEX_TREE, &rd_holders[n]))
		n++;
	configure("router bgp 65001 vrf PURPLE", NULL, NULL);
	purple = bgp_lookup_by_name("PURPLE");
	assert(purple && purple->vrf_rd_id == 0);
	policy = &purple->vpn_policy[AFI_IP];

	blue_rts = rt_count(blue);
	probe_call("BLUE imports from PURPLE, which has no RD index");
	configure(INST_BLUE, AF4, "import vrf PURPLE");
	probe_due("after it", "PURPLE has an RD to export with",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET) != 0, false);
	probe_due("after it", "PURPLE's RD without a byte", rd_zero(&policy->tovpn_rd), true);
	probe_due("after it", "PURPLE's export route-targets",
		  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL, false);
	probe_due("after it", "BLUE's count of import route-targets", rt_count(blue), blue_rts);
	probe_end_case("the RD index", "none left, a VRF-to-VRF export");

	probe_call("a router-id change of PURPLE");
	vpn_handle_router_id_update(purple, false, true);
	probe_due("after it", "PURPLE has an RD to export with",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET) != 0, false);
	probe_due("after it", "PURPLE's RD without a byte", rd_zero(&policy->tovpn_rd), true);
	probe_due("after it", "PURPLE's export route-targets",
		  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL, false);
	probe_end_case("the RD index", "none left, a router-id change");

	configure(INST_BLUE, AF4, "no import vrf PURPLE");
	configure("no router bgp 65001 vrf PURPLE", NULL, NULL);
	for (i = 0; i < n; i++)
		bgp_rd_index_release(rd_held[i], &rd_holders[i]);
	/* the allocation that failed left its holder waiting for any index */
	if (n < array_size(rd_holders))
		bgp_rd_index_release(0, &rd_holders[n]);
}

/*
 * A hidden default instance is deleted a second time at the end of the
 * process (bgp_exit()): the unimport of that delete reads its lists, which
 * live as long as the instance.
 */

static void hidden_default_case(void)
{
	afi_t afi;

	configure(INST_BLUE, AF4, "import vrf default");
	configure("no router bgp 65001", NULL, NULL);
	assert(bgp_get_default() == def && IS_BGP_INSTANCE_HIDDEN(def));

	probe_call("the unimport of the second delete");
	probe_due("before it", "the default's import list absent",
		  def->vpn_policy[AFI_IP].import_vrf == NULL, false);
	bgp_vpn_leak_unimport(def);
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		probe_due("after it", "the default's import list absent",
			  def->vpn_policy[afi].import_vrf == NULL, false);
		probe_due("after it", "names in the default's import list",
			  def->vpn_policy[afi].import_vrf
				  ? listcount(def->vpn_policy[afi].import_vrf)
				  : 0,
			  0);
	}
	probe_due("after it", "BLUE's import vrf default kept",
		  listcount(blue->vpn_policy[AFI_IP].import_vrf), 1);
	probe_end_case("the hidden default instance", "its unimport at the end of the process");

	configure(INST_BLUE, AF4, "no import vrf default");
	configure(INST_DEF, NULL, NULL);
	assert(bgp_get_default() == def && !IS_BGP_INSTANCE_HIDDEN(def));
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

	configure(INST_DEF, NULL, "neighbor 192.0.2.2 remote-as 65001");
	configure(INST_DEF, NULL, "neighbor 192.0.2.3 remote-as 65001");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.2 activate");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.3 activate");
	configure(INST_DEF, VPN4, "neighbor 192.0.2.2 accept-own");
	configure(INST_RED, NULL, "no bgp network import-check");
	configure(INST_BLUE, NULL, NULL);
	configure(INST_GREEN, NULL, NULL);
	configure(INST_ORANGE, NULL, NULL);

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	green = bgp_lookup_by_name("GREEN");
	orange = bgp_lookup_by_name("ORANGE");
	assert(def && red && blue && green && orange);
	zebra_router_id(ROUTER_ID_A);
	assert(def->router_id.s_addr == htonl(0xc0000201));
	peer2 = lookup(def, "192.0.2.2");
	peer3 = lookup(def, "192.0.2.3");
	assert(peer3);
	assert(peer2 && CHECK_FLAG(peer2->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN));
	assert(CHECK_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL));

	rd_spelling_case();
	rd_importer_case();
	prune_last_source_case();
	prune_one_source_case();
	router_id_case();
	hold_route_case();
	one_replay_case();
	interest_kept_case();
	accept_own_case();
	subtype_change_case();
	last_extcommunity_case();
	rd_owner_case();
	rt_of_rd_case();
	rd_index_zero_case();
	two_transports_case();
	aggregate_contributor_case();
	history_path_case();
	refused_import_case();
	projection_case();
	late_owner_vrf_case();
	/* last: BLUE ends and is made again */
	importer_end_case();
	/* after all that need the default instance's neighbors: it is hidden and made again */
	hidden_default_case();

	cli_process_shutdown();
	return probe_failed();
}
