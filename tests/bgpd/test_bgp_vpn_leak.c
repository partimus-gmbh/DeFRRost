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
 * The fixture, made by a commit of a model bgpd: vrf default with BGP
 * 65001 and the router-id 192.0.2.1, with the neighbors 192.0.2.2
 * (accept-own in IPv4 VPN) and 192.0.2.3, both enabled in IPv4 VPN; the
 * vrfs RED and BLUE and, up to the last case that needs them, GREEN and
 * ORANGE with BGP 65001, whose VRFs do not exist, and PURPLE with another
 * AS where a case needs one. The neighbors are away where a block of cases
 * does not use them. A case that needs an instance to import gives it a VRF
 * ID by hand, as test_bgp_vpn_policy.c does. Every commit writes the whole tree: the
 * leak policy, the networks, the aggregates and the dampening of each
 * instance's IPv4 unicast as the case last set them.
 *
 * Each case says what is due independently of the code.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "linklist.h"
#include "memory.h"
#include "network.h"
#include "northbound.h"
#include "policy_hold.h"
#include "json.h"
#include "prefix.h"
#include "printfrr.h"
#include "srv6.h"
#include "workqueue.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_revalidate.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_export.h"
#include "bgpd/bgp_vpn_label.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_vpn_leak.h"

#define FAKE_VRF_ID 4242

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

static struct bgp *def, *red, *blue, *green, *orange;
static struct peer *peer2, *peer3;

/* The stand-ins. */

/* the import walks run as in bgpd, outside the probe */
static bool import_walks;

void __wrap_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_to_vrf_withdraw_all", to_bgp, afi, 0, 0, 0, 0);
	else if (import_walks)
		__real_vpn_leak_to_vrf_withdraw_all(to_bgp, afi);
}

void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_to_vrf_update_all", to_bgp, (uintptr_t)from_bgp,
				     afi, 0, 0, 0);
	else if (import_walks)
		__real_vpn_leak_to_vrf_update_all(to_bgp, from_bgp, afi);
}

/* the export walks run as in bgpd, outside the probe */
static bool export_walks;

void __wrap_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_from_vrf_withdraw_all", from_bgp, (uintptr_t)to_bgp,
				     afi, 0, 0, 0);
	else if (export_walks)
		__real_vpn_leak_from_vrf_withdraw_all(to_bgp, from_bgp, afi);
}

void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (probe_running())
		probe_note_call_args("vpn_leak_from_vrf_update_all", from_bgp, (uintptr_t)to_bgp,
				     afi, 0, 0, 0);
	else if (export_walks)
		__real_vpn_leak_from_vrf_update_all(to_bgp, from_bgp, afi);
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

/*
 * The VRF devices of the VRF ids the cases give their instances, up: zebra
 * announces a VRF with its device. A case takes them away with
 * vrf_device_known false.
 */
static bool vrf_device_known = true;
static struct interface vrf_device[] = {
	{ .name = "vrf-dev0", .ifindex = 100, .flags = IFF_UP },
	{ .name = "vrf-dev1", .ifindex = 101, .flags = IFF_UP },
	{ .name = "vrf-dev2", .ifindex = 102, .flags = IFF_UP },
	{ .name = "vrf-dev3", .ifindex = 103, .flags = IFF_UP },
};

/* zebra was connected: until then every next hop counts as reachable */
static bool zebra_seen;

int __wrap_bgp_zebra_num_connects(void)
{
	return zebra_seen;
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	if (vrf_id == VRF_UNKNOWN || vrf_id < FAKE_VRF_ID ||
	    vrf_id - FAKE_VRF_ID >= array_size(vrf_device))
		return __real_if_get_vrf_loopback(vrf_id);
	return vrf_device_known ? &vrf_device[vrf_id - FAKE_VRF_ID] : NULL;
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi, bool refill)
{
	if (!probe_running())
		return __real_bgp_peer_in_replay(peer, afi, safi, refill);
	probe_note_call_args("bgp_peer_in_replay", peer->bgp, (uintptr_t)peer, afi, safi, refill,
			     bgp_session_held());
	return BGP_IN_REPLAY_NONE;
}

/* The sources passed outside a recorded commit, from the last run_selections() on. */
static const struct bgp_path_info *passed[16];
static unsigned int passed_total;

void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
				     struct bgp_path_info *path_vrf)
{
	if (!probe_running() || vpn_leak_held()) {
		if (passed_total < array_size(passed))
			passed[passed_total] = path_vrf;
		passed_total++;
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

/* a case swallows the withdrawals from outside bgp_mplsvpn.c, counted */
static bool outs_swallowed;
static unsigned int outs;

void __wrap_vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn)
{
	if (outs_swallowed) {
		outs++;
		return;
	}
	if (!probe_running()) {
		__real_vpn_leak_to_vrf_withdraw(path_vpn);
		return;
	}
	probe_note_call_args("vpn_leak_to_vrf_withdraw", NULL, (uintptr_t)path_vpn, 0, 0, 0, 0);
}

unsigned int __wrap_bgp_vpn_policy_apply(struct bgp *bgp, afi_t afi,
					 const struct bgp_vpn_policy_want *want,
					 struct bgp_cfg_out *out)
{
	struct bgp_vpn_policy_want with = *want;
	unsigned int dir;

	for (dir = 0; dir < BGP_VPN_POLICY_DIR_MAX; dir++)
		if (!with.rmap_name[dir])
			with.rmap_name[dir] = bgp->vpn_policy[afi].rmap[dir].name;
	return __real_bgp_vpn_policy_apply(bgp, afi, &with, out);
}

/* The callback of the last request for RED's IPv4 export label, NULL for none. */
static int (*red_label_request)(mpls_label_t label, void *labelid, bool allocated);

void __wrap_bgp_lp_get(int type, void *labelid,
		       int (*cbfunc)(mpls_label_t label, void *labelid, bool allocated))
{
	if (red && labelid == &red->vpn_policy[AFI_IP])
		red_label_request = cbfunc;
	__real_bgp_lp_get(type, labelid, cbfunc);
}

/*
 * The extended communities freed while a case watches are kept, not
 * freed, until the watch ends, so no address freed in it is handed out
 * again in it. A flush that meets one of them counts it and leaves it.
 */
static bool ecom_watch;
static struct ecommunity *ecom_freed[16];
static int ecom_freed_count;
static int flushes_of_freed;

void __wrap_ecommunity_free(struct ecommunity **ecom)
{
	if (!ecom_watch || !*ecom) {
		__real_ecommunity_free(ecom);
		return;
	}
	assert(ecom_freed_count < (int)array_size(ecom_freed));
	ecom_freed[ecom_freed_count++] = *ecom;
	*ecom = NULL;
}

void __wrap_bgp_attr_flush(struct attr *attr)
{
	struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	int i;

	for (i = 0; ecom_watch && ecom && i < ecom_freed_count; i++)
		if (ecom_freed[i] == ecom) {
			flushes_of_freed++;
			bgp_attr_set_ecommunity(attr, NULL);
			break;
		}
	__real_bgp_attr_flush(attr);
}

static void ecom_watch_start(void)
{
	flushes_of_freed = 0;
	ecom_watch = true;
}

static void ecom_watch_end(void)
{
	ecom_watch = false;
	while (ecom_freed_count)
		__real_ecommunity_free(&ecom_freed[--ecom_freed_count]);
}

/*
 * The tree. Per vrf entry: the members of the vpn-leaking container of its
 * IPv4 unicast ("" none), its networks and aggregates (the other members
 * of IPv4 unicast), more leaves of its BGP, its AS, and whether it is in
 * the tree; for vrf default the members of its vpn-leaking and
 * retain-all-vpn-routes of its IPv4 VPN. A case sets them before it
 * commits and tree_reset() puts them back.
 */
#define RD(n)                                                                                      \
	"\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,\"assigned-number\":" #n \
	"}}"
#define RD_AS4(n)                                                                                  \
	"\"export-route-distinguisher\":{\"as4\":{\"administrator\":65001,\"assigned-number\":" #n \
	"}}"
#define RD_AS0(n)                                                                                 \
	"\"export-route-distinguisher\":{\"as2\":{\"administrator\":0,\"assigned-number\":" #n "}}"
#define RT(n)		  "{\"global-admin\":65001,\"local-admin\":" #n "}"
#define EXPORT_RT(list)	  "\"export-route-target\":{\"as2\":[" list "]}"
#define IMPORT_RT(list)	  "\"import-route-target\":{\"as2\":[" list "]}"
#define FROM(name)	  "{\"instance\":\"" name "\"}"
#define IMPORT_FROM(list) "\"import-from-instance\":[" list "]"
#define IMPORT_ON	  "\"import-from-vpn\":true"
#define EXPORT_ON	  "\"export-to-vpn\":true"
#define LABEL		  "\"export-label\":100"
#define LABEL_AUTO	  "\"export-label\":\"auto\""
#define NETWORKS(list)	  "\"network\":[" list "]"
#define NETWORK(prefix)	  "{\"prefix\":\"" prefix "\"}"
#define AGGREGATE	  "\"aggregate\":[{\"prefix\":\"10.11.0.0/16\",\"summary-only\":true}]"
#define GROUPS		  "\"group\":[{\"name\":\"GOLD\"},{\"name\":\"SILVER\"}],"
/* RED exports 65001:9 under 65001:7 and imports 65001:1 */
#define RED_LEAKS                                                                                 \
	RD(7) "," EXPORT_RT(RT(9)) "," LABEL "," EXPORT_ON "," IMPORT_RT(RT(1)) "," IMPORT_ON

enum { I_RED, I_BLUE, I_GREEN, I_ORANGE, I_PURPLE, I_COUNT };
static const char *const names[I_COUNT] = { "RED", "BLUE", "GREEN", "ORANGE", "PURPLE" };
static const char *leak[I_COUNT];
static const char *unicast[I_COUNT];
static const char *more[I_COUNT];
static uint32_t inst_as[I_COUNT];
static bool made[I_COUNT];
/* GREEN and ORANGE are in the fixture */
static bool four_vrfs = true;
static const char *def_leak;
static const char *def_unicast;
/* more leaves of the base's BGP, and of its neighbor 192.0.2.2 */
static const char *def_more;
static const char *peer2_more;
/* the two neighbors of the default instance: in the tree, and in the fixture */
static bool def_neighbors;
static bool two_neighbors = true;
/* the base's router ID, NULL for none */
static const char *def_rid;
static bool retain;

/* a, b and c joined by commas, the empty ones left out */
static void joined(char *to, size_t size, const char *a, const char *b, const char *c)
{
	const char *parts[3] = { a, b, c };
	size_t len = 0;
	int i;

	to[0] = '\0';
	for (i = 0; i < 3; i++) {
		if (!parts[i] || !parts[i][0])
			continue;
		len += snprintfrr(to + len, size - len, "%s%s", len ? "," : "", parts[i]);
		assert(len < size);
	}
}

/* The address-family container of an instance, "" where it has nothing. */
static void families_text(char *to, size_t size, const char *leaking, const char *others,
			  const char *vpn)
{
	char vl[1024] = "", af[2048], all[2560];

	if (leaking && leaking[0])
		snprintfrr(vl, sizeof(vl), "\"vpn-leaking\":{%s}", leaking);
	joined(af, sizeof(af), vl, others, NULL);
	all[0] = '\0';
	if (af[0])
		snprintfrr(all, sizeof(all), "\"ipv4-unicast\":{%s}", af);
	if (vpn && vpn[0])
		snprintfrr(all + strlen(all), sizeof(all) - strlen(all), "%s\"ipv4-vpn\":{%s}",
			   all[0] ? "," : "", vpn);
	to[0] = '\0';
	if (all[0])
		snprintfrr(to, size, ",\"address-family\":{%s}", all);
}

static void l3vpn_text(char *to, size_t size, int inst)
{
	char af[2560];

	to[0] = '\0';
	if (!made[inst])
		return;
	families_text(af, sizeof(af), leak[inst], unicast[inst], NULL);
	snprintfrr(to, size,
		   ",{\"name\":\"%s\",\"type\":\"tenant\",\"linux-vrf\":\"%s\",\"frr-bgp:bgp\":{\"autonomous-system\":%u,"
		   "\"network-requires-rib-route\":false%s%s%s}}",
		   names[inst], names[inst], inst_as[inst], more[inst][0] ? "," : "", more[inst],
		   af);
}

/* the text of the tree of the last commit */
static char tree_text[16384];

/*
 * The rules that read nothing but the candidate say the same of a tree each
 * time: one they took is not asked again. A sequence commits the same few
 * trees many times, and what the rest of bgpd makes of them is what counts.
 */
int __wrap_bgp_model_instance_rules(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len)
{
	static char *taken[1024];
	static size_t taken_n;
	int ret;

	for (size_t i = 0; i < taken_n; i++)
		if (!strcmp(taken[i], tree_text))
			return NB_OK;
	ret = __real_bgp_model_instance_rules(candidate, changes, errmsg, errmsg_len);
	if (ret == NB_OK && taken_n < array_size(taken))
		taken[taken_n++] = strdup(tree_text);
	return ret;
}

/* Commit the tree; due to be taken. */
static bool tree_commit(void)
{
	char inst[I_COUNT][3072], def_af[2560], rid[64] = "", peers[1024] = "";
	int i;

	for (i = 0; i < I_COUNT; i++)
		l3vpn_text(inst[i], sizeof(inst[i]), i);
	families_text(def_af, sizeof(def_af), def_leak, def_unicast,
		      retain ? NULL : "\"retain-all-vpn-routes\":false");
	if (def_rid)
		snprintfrr(rid, sizeof(rid), "\"router-id\":\"%s\",", def_rid);
	if (def_neighbors)
		snprintfrr(peers, sizeof(peers),
			   "\"neighbor\":["
			   "{\"address\":\"192.0.2.2\",%s\"remote-as\":65001,\"address-family\":"
			   "{\"ipv4-vpn\":{\"admin-state\":\"enable\",\"accept-own\":true}}},"
			   "{\"address\":\"192.0.2.3\",\"remote-as\":65001,\"address-family\":"
			   "{\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}],",
			   peer2_more);
	snprintfrr(tree_text, sizeof(tree_text),
		   "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,%s%s%s\"network-requires-rib-route\":false%s}}"
		   "%s%s%s%s%s]}",
		   rid, def_more, peers, def_af, inst[I_RED], inst[I_BLUE], inst[I_GREEN],
		   inst[I_ORANGE], inst[I_PURPLE]);
	if (model_committed(tree_text))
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

/* The tree of the fixture, not committed. */
static void tree_clear(void)
{
	int i;

	for (i = 0; i < I_COUNT; i++) {
		leak[i] = unicast[i] = more[i] = "";
		inst_as[i] = 65001;
		made[i] = i == I_RED || i == I_BLUE || (four_vrfs && i != I_PURPLE);
	}
	def_leak = def_unicast = def_more = peer2_more = "";
	def_rid = "192.0.2.1";
	retain = true;
	def_neighbors = two_neighbors;
}

/* The tree of the fixture, committed. */
static void tree_reset(void)
{
	tree_clear();
	tree_setup();
}

/*
 * The commit under test, the stand-ins recording from the first call on
 * (a session without lines starts the counts of the frame at zero), with
 * the VRF of known (NULL: none) known during the commit.
 */
static void tree_commit_recorded(struct bgp *known)
{
	probe_session(NULL, NULL, 0, NULL);
	if (known)
		known->vrf_id = FAKE_VRF_ID;
	probe_set_running(true);
	probe_due("the commit", "being refused", tree_commit(), true);
	probe_set_running(false);
	if (known)
		known->vrf_id = VRF_UNKNOWN;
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

/* The RD removed leaves no bytes behind. */

static void rd_removed_case(void)
{
	const struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	leak[I_RED] = RD(7);
	tree_setup();

	probe_call("export-route-distinguisher removed");
	leak[I_RED] = "";
	tree_commit_recorded(NULL);
	probe_due("after it", "the RD flag",
		  CHECK_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET), 0);
	probe_due("after it", "bytes of the old RD", rd_zero(&policy->tovpn_rd), true);
	probe_due("after it", "an RD read", vpn_policy_rd(red, AFI_IP) != NULL, false);
	probe_end_case("the RD by its bytes", "removed, no bytes left");
	tree_reset();
}

/*
 * An importer whose RD changes: accept-own excludes its RD, which decides
 * the accept-own paths of the old and the new RD only. With none in the
 * VPN table, RED's imports are neither withdrawn nor replayed.
 */

static void rd_importer_case(void)
{
	leak[I_RED] = RD(7) "," IMPORT_RT(RT(9)) "," IMPORT_ON;
	tree_setup();

	probe_call("export-route-distinguisher 65001:8");
	leak[I_RED] = RD(8) "," IMPORT_RT(RT(9)) "," IMPORT_ON;
	tree_commit_recorded(red);
	probe_due("after it", "the imports of RED withdrawn whole",
		  calls_of(0, "vpn_leak_to_vrf_withdraw_all", red), 0);
	probe_due("after it", "the imports of RED replayed whole",
		  calls_of(0, "vpn_leak_to_vrf_update_all", red), 0);
	probe_due("after it", "a VPN path decided again",
		  calls_of(0, "vpn_leak_to_vrf_update", NULL), 0);
	probe_end_case("the RD of an importer", "65001:7 to 65001:8 while RED imports");
	tree_reset();
}

/* No retain: every loss of local interest prunes the VPN table. */

static void prune_last_source_case(void)
{
	retain = false;
	leak[I_GREEN] = RD(2) "," EXPORT_RT(RT(2));
	leak[I_BLUE] = IMPORT_FROM(FROM("GREEN"));
	tree_setup();

	probe_call("import-from-instance GREEN removed");
	leak[I_BLUE] = "";
	tree_commit_recorded(blue);
	probe_due("after it", "BLUE's import list",
		  blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN] != NULL, false);
	probe_due("after it", "the prune of the VPN table", calls_of(0, "vpn_leak_no_retain", def),
		  1);
	probe_end_case("the prune", "the last import vrf removed, the VPN table not retaining");
	tree_reset();
}

static void prune_one_source_case(void)
{
	retain = false;
	leak[I_GREEN] = RD(2) "," EXPORT_RT(RT(2));
	leak[I_ORANGE] = RD(3) "," EXPORT_RT(RT(3));
	leak[I_BLUE] = IMPORT_FROM(FROM("GREEN") "," FROM("ORANGE"));
	tree_setup();

	probe_call("import-from-instance GREEN removed, ORANGE kept");
	leak[I_BLUE] = IMPORT_FROM(FROM("ORANGE"));
	tree_commit_recorded(blue);
	probe_due("after it", "the prune of the VPN table", calls_of(0, "vpn_leak_no_retain", def),
		  1);
	probe_end_case("the prune", "one of two import vrf removed, the VPN table not retaining");
	tree_reset();
}

/*
 * The import map goes, and with it the interest of BLUE, which names it. As in
 * a commit the hook runs once, under the hold, when the map is gone already.
 */
static void prune_import_map_case(void)
{
	policy_put("BLUE-IMPORTS", "accept");
	retain = false;
	leak[I_BLUE] = IMPORT_RT(RT(9)) "," IMPORT_ON;
	tree_setup();
	bgp_rmap_bind(&blue->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], "BLUE-IMPORTS");
	blue->vrf_id = FAKE_VRF_ID;

	probe_call("the import map of BLUE goes");
	probe_session(NULL, NULL, 0, NULL);
	probe_set_running(true);
	policy_ends("BLUE-IMPORTS");
	probe_set_running(false);
	probe_due("after it", "the prune of the VPN table", calls_of(0, "vpn_leak_no_retain", def),
		  1);
	probe_end_case("the prune", "the import map deleted, the VPN table not retaining");

	blue->vrf_id = VRF_UNKNOWN;
	bgp_rmap_bind(&blue->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	tree_reset();
}

/* The end of an importer unimports it from its sources, as the removal of the import does. */

static void importer_end_case(void)
{
	const struct vpn_policy *policy = &green->vpn_policy[AFI_IP];

	leak[I_GREEN] = RD(2) "," EXPORT_RT(RT(2));
	leak[I_BLUE] = IMPORT_FROM(FROM("GREEN"));
	tree_setup();
	assert(listcount(policy->export_vrf) == 1);

	probe_call("vrf BLUE removed");
	made[I_BLUE] = false;
	leak[I_BLUE] = "";
	tree_commit_recorded(NULL);
	probe_due("after it", "GREEN's importers", listcount(policy->export_vrf), 0);
	probe_due("after it", "GREEN exported by name", vrf_export_named(green, AFI_IP), false);
	probe_due("after it", "GREEN's prevent label", policy->tovpn_label, MPLS_LABEL_NONE);
	probe_due("after it", "GREEN's configured RD kept", rd_is(&policy->tovpn_rd, "65001:2"),
		  true);
	probe_due("after it", "GREEN's configured route-targets kept",
		  policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN] != NULL, true);
	probe_end_case("the end of an importer", "BLUE, the only importer of GREEN, ends");

	probe_call("export-to-vpn true in GREEN");
	leak[I_GREEN] = RD(2) "," EXPORT_RT(RT(2)) "," LABEL "," EXPORT_ON;
	tree_commit_recorded(NULL);
	probe_due("after it", "GREEN exporting to the VPN",
		  CHECK_FLAG(green->af_flags[AFI_IP][SAFI_UNICAST],
			     BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) != 0,
		  true);
	probe_end_case("the end of an importer", "GREEN may export to the VPN afterwards");

	tree_reset();
	blue = bgp_lookup_by_name("BLUE");
	assert(blue);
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
	probe_call("network 10.1.1.0/24 in RED, RED without export");
	unicast[I_RED] = NETWORKS(NETWORK("10.1.1.0/24"));
	tree_commit_recorded(red);
	probe_due("after it", "the network's path missing", network_in_red("10.1.1.0/24"), true);
	probe_due("after it", "a walk of RED's table",
		  calls_of(0, "vpn_leak_from_vrf_update_all", red), 0);
	probe_due("after it", "an export of a route", calls_of(0, "vpn_leak_from_vrf_update", red),
		  0);
	probe_end_case("the leak hold", "one network, the instance does not export");

	leak[I_RED] = RD(7) "," EXPORT_RT(RT(1)) "," LABEL "," EXPORT_ON;
	tree_setup();

	probe_call("network 10.1.2.0/24 in RED, RED exports");
	unicast[I_RED] = NETWORKS(NETWORK("10.1.1.0/24") "," NETWORK("10.1.2.0/24"));
	tree_commit_recorded(red);
	probe_due("after it", "the network's path missing", network_in_red("10.1.2.0/24"), true);
	probe_due("after it", "a walk of RED's table",
		  calls_of(0, "vpn_leak_from_vrf_update_all", red), 0);
	probe_due("after it", "the exports of the route",
		  calls_of(0, "vpn_leak_from_vrf_update", red), 1);
	probe_end_case("the leak hold", "one network, the instance exports");
	tree_reset();
}

/* One replay act: every inbound replay of a release asked for with the sessions held. */

static void one_replay_case(void)
{
	const struct probe_logged *record;
	int i, replays = 0, unheld = 0;

	retain = false;
	leak[I_RED] = IMPORT_RT(RT(9)) "," EXPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();

	probe_call("import and export route-target 65001:5");
	leak[I_RED] = IMPORT_RT(RT(5)) "," EXPORT_RT(RT(5)) "," IMPORT_ON;
	tree_commit_recorded(red);
	for (i = 0; i < probe_calls_total(); i++) {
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
	tree_reset();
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
	retain = false;
	leak[I_RED] = IMPORT_RT(RT(9) "," RT(8)) "," IMPORT_ON;
	tree_setup();

	/* RED imports 65001:9 through every commit below (its VRF is known) */
	probe_call("import-route-target 65001:7 in BLUE, which imports nothing");
	leak[I_BLUE] = IMPORT_RT(RT(7));
	tree_commit_recorded(red);
	probe_due("after it", "the peers asked again", replays_from(0), 0);
	probe_end_case("the interest kept", "a route-target staged where nothing imports");

	probe_call("import-route-target 65001:8 removed in RED, which imports");
	leak[I_RED] = IMPORT_RT(RT(9)) "," IMPORT_ON;
	tree_commit_recorded(red);
	probe_due("after it", "the peers asked again", replays_from(0), 0);
	probe_end_case("the interest kept", "an import route-target removed, interest shrinks");

	probe_call("import-route-target 65001:8 in RED again");
	leak[I_RED] = IMPORT_RT(RT(9) "," RT(8)) "," IMPORT_ON;
	tree_commit_recorded(red);
	/* both VPN peers, recorded with the sessions held */
	probe_due("after it", "the peers asked again", replays_from(0), 2);
	probe_end_case("the interest grows", "the import route-target back");
	tree_reset();
}

/* ACCEPT_OWN: the stored path of a reflected route decides what a receipt removes. */

static struct prefix_rd own_rd;
static struct prefix own_p;

/* The IPv4 next hop (host order) of a VPN route, in both members bgp_mp_reach_parse() fills. */
static void vpn_next_hop(struct attr *attr, in_addr_t nexthop)
{
	attr->mp_nexthop_global_in.s_addr = htonl(nexthop);
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	attr->nexthop = attr->mp_nexthop_global_in;
}

/* The attributes of a route the reflector sends: own with ORIGINATOR_ID us and ACCEPT_OWN. */
static void reflected_attr(struct attr *attr, bool own)
{
	struct community *com;

	bgp_attr_default_set(attr, def, BGP_ORIGIN_IGP);
	vpn_next_hop(attr, 0xc000020a);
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
}

/* peer2 sends the route (own: as reflected back to us). */
static void receive(bool own)
{
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;

	reflected_attr(&attr, own);
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(peer2, &own_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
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
	leak[I_RED] = EXPORT_RT(RT(1));
	tree_setup();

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
	 * release of the commit removes the stored path at once, with its
	 * imports, before it imports anything (bgp_leak_hold.h, 0.): the
	 * replay of the Adj-RIB-In afterwards finds nothing to admit.
	 */
	old = pi;
	probe_call("export-route-target 65001:4: no instance exports the route-target");
	leak[I_RED] = EXPORT_RT(RT(4));
	tree_commit_recorded(NULL);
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

	leak[I_RED] = EXPORT_RT(RT(1));
	tree_setup();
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
	tree_reset();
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

	leak[I_RED] = EXPORT_RT(RT(1));
	tree_setup();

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

	tree_reset();
}

/* peer2 sends own_p as an ordinary route, with the route-target 65001:1 or without any. */
static void receive_plain(bool with_rt)
{
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	vpn_next_hop(&attr, 0xc000020a);
	if (with_rt)
		bgp_attr_set_ecommunity(&attr,
					ecommunity_intern(
						ecommunity_str2com("65001:1",
								   ECOMMUNITY_ROUTE_TARGET, 0)));
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(peer2, &own_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

/*
 * The imports of VPN paths of two transports (MPLS, SRv6). Two paths
 * advertised independently (two peers) have an import each in a VRF, and
 * the withdrawal of one takes back its own import only. One path that the
 * peer replaces by one of the other transport (the same RD, prefix and
 * path id) has one import, which follows it: the import of the old
 * transport would forward to what the peer took back. RED imports 65001:1,
 * its VRF known while the routes come and go.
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
	struct bgp_attr_section section;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	vpn_next_hop(&attr, 0xc000020a);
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
	bgp_attr_section_begin(&section, &attr);
	encode_label(value, &label);
	bgp_set_valid_label(&label);
	bgp_update(from, &own_p, id, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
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

/*
 * An UPDATE that drops the last extended community of the route takes back
 * the imports its route-targets made, as one that changes them does: by the
 * decision that follows the change alone, no withdrawal comes before it. RED
 * imports 65001:1.
 */
static void last_extcommunity_case(void)
{
	struct bgp_path_info *pi, *old;
	int count, first;

	leak[I_RED] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	assert(str2prefix("10.10.5.0/24", &own_p));
	receive_plain(true);
	old = stored(&count);
	assert(count == 1 && old->sub_type == BGP_ROUTE_NORMAL);

	probe_call("the same route without extended communities");
	probe_due("before it", "RED's imports of the path",
		  imports_of(red, old, false, ANY_TRANSPORT), 1);
	receive_plain(false);
	pi = stored(&count);
	probe_due("after it", "the paths of peer2", count, 1);
	probe_due("after it", "the path kept, retain-all", pi == old, true);
	probe_due("after it", "RED's imports of the path",
		  imports_of(red, old, false, ANY_TRANSPORT), 0);
	probe_end_case("an UPDATE", "without its last extended community");

	probe_call("the route-target again, then the same route without it");
	receive_plain(true);
	probe_due("with it again", "RED's imports of the path",
		  imports_of(red, old, false, ANY_TRANSPORT), 1);
	probe_set_running(true);
	first = probe_calls_total();
	receive_plain(false);
	probe_set_running(false);
	probe_due("without it", "a withdrawal of imports",
		  calls_of(first, "vpn_leak_to_vrf_withdraw", NULL), 0);
	probe_due("without it", "the decision of the importers",
		  called_with(first, "vpn_leak_to_vrf_update", (uintptr_t)old), true);
	probe_end_case("an UPDATE", "with an extended community again");
	withdraw();
	red->vrf_id = VRF_UNKNOWN;
	tree_reset();
}

static void two_transports_case(void)
{
	struct bgp_path_info *mpls, *srv6, *pi, *old;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.9.0/24", &own_p));
	leak[I_RED] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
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
		  imports_of(red, pi, false, ANY_TRANSPORT), 1);
	probe_due("after the replacement", "its valid SRv6 import",
		  imports_of(red, pi, true, true), 1);
	probe_due("after the replacement", "its MPLS import", imports_of(red, pi, false, false), 0);
	withdraw_vpn(peer2, 0);
	probe_due("after the withdrawal", "the imports in RED",
		  imports_of(red, NULL, false, ANY_TRANSPORT), 0);
	probe_end_case("a VPN path replaced by another transport",
		       "one import, of the new transport");

	red->vrf_id = VRF_UNKNOWN;
	tree_reset();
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
static struct bgp_path_info *path_in(struct bgp *bgp, const char *prefix, int sub_type)
{
	struct bgp_path_info *pi, *found = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->sub_type == sub_type && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

static struct bgp_path_info *red_path(const char *prefix, int sub_type)
{
	return path_in(red, prefix, sub_type);
}

static void aggregate_contributor_case(void)
{
	struct bgp_path_info *pi, *parent;
	int first;

	leak[I_RED] = RED_LEAKS;
	unicast[I_RED] = AGGREGATE;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;

	unicast[I_RED] = AGGREGATE "," NETWORKS(NETWORK("10.11.1.0/24"));
	tree_setup();
	pi = red_path("10.11.1.0/24", BGP_ROUTE_STATIC);
	probe_call("network 10.11.1.0/24 removed in RED, a suppressed contributor");
	probe_due("before it", "the network suppressed", pi && bgp_path_suppressed(pi), true);
	unicast[I_RED] = AGGREGATE;
	tree_commit_recorded(NULL);
	first = 0;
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
	tree_reset();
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

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;

	unicast[I_RED] = NETWORKS(NETWORK("10.12.1.0/24"));
	tree_setup();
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
	unicast[I_RED] = "";
	tree_setup();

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
	tree_reset();
}

/*
 * The route-leak show lists a prefix while one of its sources waits for its
 * label. RED exports 65001:9 under 65001:7 with an automatic label that is
 * not given, so its network 10.14.1.0/24 waits for it. A redistributed
 * route of the same prefix, of origin incomplete, is denied by the export
 * route-map. Its export, after the network's or before it, ends no wait of
 * the network.
 */

/* RED's show lists prefix in routesWaiting, waiting for a label. */
static bool waiting_for_label(const char *prefix)
{
	json_object *json = json_object_new_object(), *export, *routes, *why;
	bool found;

	bgp_vpn_label_show_json(red, AFI_IP, json);
	found = json_object_object_get_ex(json, "labelExport", &export) &&
		json_object_object_get_ex(export, "routesWaiting", &routes) &&
		json_object_object_get_ex(routes, prefix, &why) &&
		!strcmp(json_object_get_string(why), "label");
	json_object_free(json);
	return found;
}

static void source_wait_case(void)
{
	struct bgp_path_info *network, *redist;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	policy_put("RED-EXPORT", "reject origin incomplete accept");
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], "RED-EXPORT");
	unicast[I_RED] = NETWORKS(NETWORK("10.14.1.0/24"));
	tree_setup();
	network = red_path("10.14.1.0/24", BGP_ROUTE_STATIC);
	assert(network);

	assert(str2prefix("10.14.1.0/24", &p));
	dest = bgp_node_get(red->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, red, BGP_ORIGIN_INCOMPLETE);
	redist = info_make(ZEBRA_ROUTE_STATIC, BGP_ROUTE_REDISTRIBUTE, 0, red->peer_self,
			   bgp_attr_intern(&attr), dest);
	bgp_path_info_add(dest, redist);

	probe_call("the network exported, then the redistributed route");
	probe_due("before it", "the prefix waiting for a label", waiting_for_label("10.14.1.0/24"),
		  true);
	vpn_leak_from_vrf_update(def, red, redist);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.14.1.0/24"),
		  true);
	probe_end_case("two sources of one prefix",
		       "the denied one exported after the waiting one");

	vpn_leak_from_vrf_withdraw(def, red, network);
	probe_call("the redistributed route exported, then the network");
	vpn_leak_from_vrf_update(def, red, redist);
	vpn_leak_from_vrf_update(def, red, network);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.14.1.0/24"),
		  true);
	probe_end_case("two sources of one prefix",
		       "the denied one exported before the waiting one");

	vpn_leak_from_vrf_withdraw(def, red, redist);
	bgp_path_info_reap(dest, redist);
	bgp_dest_unlock_node(dest);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	red->vrf_id = VRF_UNKNOWN;
	tree_reset();
}

/*
 * The VPN export copies of a source are those its state and RED's policy
 * want, found through the source's record: RED exports 65001:9 under
 * 65001:7 with the label 100. Each case is due whatever the copies were
 * before, and what each event changes is read in the default instance's
 * VPN table after its processing.
 */

/*
 * The processing of every instance, until no destination waits or limit
 * queues were run (one run takes what waits in the queue of one instance).
 * The number of queues run.
 */
static unsigned int run_queues_at_most(unsigned int limit)
{
	struct listnode *node;
	struct bgp *bgp;
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	unsigned int before, runs = 0;

	monotime(&ev.real);
	do {
		before = runs;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			if (runs < limit && bgp->process_queue &&
			    !work_queue_empty(bgp->process_queue)) {
				ev.arg = bgp->process_queue;
				work_queue_run(&ev);
				runs++;
			}
	} while (runs != before);
	return runs;
}

/* The processing of every instance, until no destination waits. */
static void run_queues(void)
{
	run_queues_at_most(UINT_MAX);
}

/* The copies not removed of pi under rd_text, with an SRv6 service or without. */
static int copies_of(const struct bgp_path_info *pi, const char *rd_text, bool srv6)
{
	const struct prefix *p = bgp_dest_get_prefix(pi->net);
	struct bgp_path_info *child;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	int n = 0;

	assert(str2prefix_rd(rd_text, &rd));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, p, &rd);
	if (!dest)
		return 0;
	for (child = bgp_dest_get_bgp_path_info(dest); child; child = child->next)
		if (!CHECK_FLAG(child->flags, BGP_PATH_REMOVED) && child->extra &&
		    child->extra->vrfleak && child->extra->vrfleak->parent == pi &&
		    !!bgp_attr_get_srv6_l3service(child->attr) == srv6)
			n++;
	bgp_dest_unlock_node(dest);
	return n;
}

/* The VPN paths not removed of prefix under 65001:7 that RED exported. */
static int red_exports_of(const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	struct prefix p;
	int n = 0;

	assert(str2prefix_rd("65001:7", &rd) && str2prefix(prefix, &p));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p, &rd);
	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra && pi->extra->vrfleak &&
		    pi->extra->vrfleak->bgp_orig == red)
			n++;
	bgp_dest_unlock_node(dest);
	return n;
}

/* An SRv6 SID of RED's IPv4 export, set by hand, or taken away. */
static void red_sid(bool set)
{
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];

	if (set) {
		policy->tovpn_sid_locator = srv6_locator_alloc("RED-LOC");
		policy->tovpn_sid = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
		assert(inet_pton(AF_INET6, "2001:db8:7::100", policy->tovpn_sid) == 1);
		return;
	}
	srv6_locator_free(policy->tovpn_sid_locator);
	policy->tovpn_sid_locator = NULL;
	XFREE(MTYPE_BGP_SRV6_SID, policy->tovpn_sid);
}

static struct bgp_path_info *red_network_exported(const char *prefix)
{
	static char networks[64];

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	snprintfrr(networks, sizeof(networks), NETWORKS(NETWORK("%s")), prefix);
	unicast[I_RED] = networks;
	tree_setup();
	run_queues();
	return red_path(prefix, BGP_ROUTE_STATIC);
}

static void red_end(void)
{
	run_queues();
	red->vrf_id = VRF_UNKNOWN;
	tree_reset();
	run_queues();
}

static void export_removed_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.1.0/24");

	assert(pi);
	probe_call("RED's network flagged removed without a withdrawal, then exported");
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_REMOVED);
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("a source and its copies", "flagged removed, exported");
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_REMOVED);
	red_end();
}

static void export_two_transports_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.2.0/24");
	struct bgp_labels labels = { .num_labels = 1 };

	assert(pi);
	encode_label(500, &labels.label[0]);
	bgp_path_info_extra_get(pi);
	pi->extra->labels = bgp_labels_intern(&labels);
	red_sid(true);
	probe_call("RED's labelled network exported over MPLS and SRv6, then withdrawn");
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("before it", "the MPLS copy", copies_of(pi, "65001:7", false), 1);
	probe_due("before it", "the SRv6 copy", copies_of(pi, "65001:7", true), 1);
	vpn_leak_from_vrf_withdraw(def, red, pi);
	run_queues();
	probe_due("after it", "the MPLS copy", copies_of(pi, "65001:7", false), 0);
	probe_due("after it", "the SRv6 copy", copies_of(pi, "65001:7", true), 0);
	probe_end_case("a source and its copies", "of two transports, withdrawn");
	red_sid(false);
	bgp_labels_unintern(&pi->extra->labels);
	red_end();
}

static void export_inactive_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.3.0/24");
	uint16_t *flags = &red->af_flags[AFI_IP][SAFI_UNICAST];

	assert(pi);
	probe_call("RED's export off by hand, without the walk, then its network exported");
	UNSET_FLAG(*flags, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_due("after it", "the network on a per-next-hop label",
		  CHECK_FLAG(pi->flags, BGP_PATH_MPLSVPN_LABEL_NH), 0);
	probe_end_case("a source and its copies", "its family not exporting");
	SET_FLAG(*flags, BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT);
	red_end();
}

static void export_summary_replaced_case(void)
{
	struct bgp_path_info *pi, *summary, *contributor;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	unicast[I_RED] = AGGREGATE "," NETWORKS(NETWORK("10.11.3.0/24"));
	tree_setup();
	run_queues();
	summary = red_path("10.11.0.0/16", BGP_ROUTE_AGGREGATE);
	assert(summary);

	probe_call("a contributor of origin incomplete replaces RED's summary");
	probe_due("before it", "the summary's copies", copies_of(summary, "65001:7", false), 1);
	assert(str2prefix("10.11.4.0/24", &p));
	dest = bgp_node_get(red->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, red, BGP_ORIGIN_INCOMPLETE);
	contributor = info_make(ZEBRA_ROUTE_STATIC, BGP_ROUTE_REDISTRIBUTE, 0, red->peer_self,
				bgp_attr_intern(&attr), dest);
	/* usable, so the aggregate takes it at its add and gives it up at its reap */
	bgp_path_info_flags_init(contributor, BGP_PATH_VALID);
	bgp_path_info_add(dest, contributor);
	run_queues();
	pi = red_path("10.11.0.0/16", BGP_ROUTE_AGGREGATE);
	probe_due("after it", "a new summary", pi && pi != summary, true);
	probe_due("after it", "the VPN paths of the summary's prefix",
		  red_exports_of("10.11.0.0/16"), 1);
	probe_end_case("a source and its copies", "a summary replaced by another origin");

	bgp_path_info_reap(dest, contributor);
	bgp_dest_unlock_node(dest);
	red_end();
}

static void export_rd_changed_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.5.0/24");

	assert(pi);
	probe_call("RED's RD 65001:7 to 65001:1 without the walk, then its network exported");
	leak[I_RED] = RD(1) "," EXPORT_RT(RT(9)) "," LABEL "," EXPORT_ON
						 "," IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the copy under 65001:7", copies_of(pi, "65001:7", false), 0);
	probe_due("after it", "the copy under 65001:1", copies_of(pi, "65001:1", false), 1);
	probe_end_case("a source and its copies", "an RD changed without the walk");
	red_end();
}

static void export_wait_no_default_case(void)
{
	struct bgp_path_info *pi;

	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	unicast[I_RED] = NETWORKS(NETWORK("10.16.6.0/24"));
	tree_setup();
	pi = red_path("10.16.6.0/24", BGP_ROUTE_STATIC);

	assert(pi);
	probe_call("RED's network waiting for its label, withdrawn without a default instance");
	probe_due("before it", "the prefix waiting", waiting_for_label("10.16.6.0/24"), true);
	vpn_leak_from_vrf_withdraw(NULL, red, pi);
	probe_due("after it", "the prefix waiting", waiting_for_label("10.16.6.0/24"), false);
	probe_end_case("a source and its copies", "waiting, withdrawn without a default instance");
	red_end();
}

/* The copy not removed of pi under 65001:7, NULL for none. */
static struct bgp_path_info *the_copy(const struct bgp_path_info *pi)
{
	return copies_of(pi, "65001:7", false) + copies_of(pi, "65001:7", true) == 1
		       ? vpn_child_of(pi)
		       : NULL;
}

static void export_transport_kept_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.7.0/24");
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	struct bgp_path_info *copy;

	assert(pi);
	copy = the_copy(pi);
	probe_call("RED's label 100 set to none by hand, with the walks");
	probe_due("before it", "one copy", !!copy, true);
	export_walks = true;
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	policy->tovpn_label = MPLS_LABEL_NONE;
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	run_queues();
	probe_due("after it", "the same copy", copy && the_copy(pi) == copy, true);
	probe_due("after it", "the copy with the implicit null",
		  copy && bgp_labels_is_implicit_null(copy), true);
	probe_end_case("a source and its copies", "a label value to no label, the same path");

	probe_call("an SRv6 SID set by hand while the label is none, with the walks");
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	red_sid(true);
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	run_queues();
	probe_due("after it", "the same copy", copy && the_copy(pi) == copy, true);
	probe_due("after it", "the copy with an SRv6 service",
		  copy && !!bgp_attr_get_srv6_l3service(copy->attr), true);
	probe_end_case("a source and its copies", "no label to an SRv6 SID, the same path");

	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	red_sid(false);
	policy->tovpn_label = 100;
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
	export_walks = false;
	red_end();
}

/*
 * A copy's transport is what bgpd reads of the path: an SRv6 L3 service,
 * the source's own one that the copy inherits or the exporter's SID, else
 * its label. The source's own service is set by hand, as a route received
 * with one carries it.
 */
static void source_service(struct bgp_path_info *pi)
{
	struct bgp_attr_srv6_service *service;
	struct attr attr;

	service = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*service));
	service->endpoint_behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT4;
	assert(inet_pton(AF_INET6, "2001:db8:99::1", &service->sid) == 1);
	bgp_attr_dup_into(&attr, pi->attr);
	bgp_attr_set_srv6_l3service(&attr, service);
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	bgp_attr_flush(&attr);
}

/* The transport pi's record names for the copy, 0 for none. */
static uint8_t transport_of(const struct bgp_path_info *copy)
{
	return copy && copy->extra && copy->extra->vrfleak ? copy->extra->vrfleak->link.transport
							   : 0;
}

static void export_inherited_service_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.9.0/24");
	struct bgp_path_info *before, *after;
	struct in6_addr own;

	assert(pi);
	before = the_copy(pi);
	probe_call(
		"RED's network exported with the label 100, then with an SRv6 service of its own");
	probe_due("before it", "the copy recorded as MPLS", transport_of(before),
		  BGP_VPN_EXPORT_MPLS);
	source_service(pi);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	after = the_copy(pi);
	probe_due("after it", "the copies with an SRv6 service", copies_of(pi, "65001:7", true), 1);
	probe_due("after it", "the copies without", copies_of(pi, "65001:7", false), 0);
	probe_due("after it", "a new path", after && after != before, true);
	probe_due("after it", "the copy recorded as SRv6", transport_of(after),
		  BGP_VPN_EXPORT_SRV6);
	probe_end_case("a source and its copies",
		       "an SRv6 service of its own, the copy a new path of SRv6");

	probe_call("RED's SID set by hand, the network exported again");
	before = the_copy(pi);
	red_sid(true);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	after = the_copy(pi);
	probe_due("after it", "the same path", after && after == before, true);
	assert(inet_pton(AF_INET6, "2001:db8:99::1", &own) == 1);
	probe_due("after it", "the copies with an SRv6 service", copies_of(pi, "65001:7", true), 1);
	probe_due("after it", "the copies without", copies_of(pi, "65001:7", false), 0);
	probe_due("after it", "the copy with RED's SID, not the network's own",
		  after && bgp_attr_get_srv6_l3service(after->attr) &&
			  memcmp(&bgp_attr_get_srv6_l3service(after->attr)->sid, &own, sizeof(own)),
		  true);
	probe_due("after it", "the copy recorded as SRv6", transport_of(after),
		  BGP_VPN_EXPORT_SRV6);
	probe_end_case("a source and its copies",
		       "an SRv6 service of its own, a label and RED's SID, one copy");
	red_sid(false);
	red_end();
}

/*
 * A take-over the write refuses changes no record: RED's copy, flagged
 * removed and waiting for its reap, is taken over by the null label while
 * RED's VRF is unknown.
 */
static void export_refused_takeover_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.10.0/24");
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	struct bgp_path_info *copy;

	assert(pi);
	copy = the_copy(pi);
	assert(copy);
	probe_call("RED's copy flagged removed, no label, RED's VRF unknown, then exported");
	bgp_path_info_set_flag(copy->net, copy, BGP_PATH_REMOVED);
	policy->tovpn_label = MPLS_LABEL_NONE;
	red->vrf_id = VRF_UNKNOWN;
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the copy still removed",
		  !!CHECK_FLAG(copy->flags, BGP_PATH_REMOVED), true);
	probe_due("after it", "the copy recorded as MPLS", transport_of(copy), BGP_VPN_EXPORT_MPLS);
	probe_end_case("a source and its copies", "a take-over refused, the record unchanged");
	red->vrf_id = FAKE_VRF_ID;
	policy->tovpn_label = 100;
	vpn_leak_from_vrf_update(def, red, pi);
	red_end();
}

/*
 * A source kept as history asks for the automatic label as the export of
 * any source does: the grant of that label exports it once it is usable
 * again. RED's network is kept as history before RED exports, so no other
 * source asked for the label.
 */
static void export_history_label_case(void)
{
	struct bgp_path_info *pi;

	unicast[I_RED] = NETWORKS(NETWORK("10.16.8.0/24"));
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	bgp_static_add(red);
	run_queues();
	pi = red_path("10.16.8.0/24", BGP_ROUTE_STATIC);
	assert(pi);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_HISTORY);

	probe_call("RED exports with an automatic label, its only network kept as history");
	red_label_request = NULL;
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON;
	export_walks = true;
	tree_setup();
	export_walks = false;
	run_queues();
	probe_due("after it", "the automatic label asked for", !!red_label_request, true);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.16.8.0/24"),
		  true);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("a source and its copies", "kept as history, the automatic label asked for");

	probe_call("the network usable again without an export, then the label given");
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_HISTORY);
	export_walks = true;
	if (red_label_request)
		red_label_request(200, &red->vpn_policy[AFI_IP], true);
	export_walks = false;
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.16.8.0/24"),
		  false);
	probe_end_case("a source and its copies",
		       "back from history, exported at the label's grant");
	red_end();
}

/*
 * A source that dampening suppresses has no copy, whichever pass looks at
 * it: its export with the flag set removes the copy, its export without
 * the flag makes it again. With the automatic label pending, a suppressed
 * source asks for the label and waits, as one kept as history does.
 */
static void export_damped_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.18.1.0/24");

	assert(pi);
	probe_call("RED's network flagged damped, then exported");
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_DAMPED);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("a source and its copies", "damped, exported");

	probe_call("RED's network no longer flagged damped, then exported");
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_DAMPED);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	probe_end_case("a source and its copies", "no longer damped, exported");
	red_end();
}

static void export_damped_label_case(void)
{
	struct bgp_path_info *pi;

	unicast[I_RED] = NETWORKS(NETWORK("10.18.2.0/24"));
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	bgp_static_add(red);
	run_queues();
	pi = red_path("10.18.2.0/24", BGP_ROUTE_STATIC);
	assert(pi);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_DAMPED);

	probe_call("RED exports with an automatic label, its only network damped");
	red_label_request = NULL;
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON;
	export_walks = true;
	tree_setup();
	export_walks = false;
	run_queues();
	probe_due("after it", "the automatic label asked for", !!red_label_request, true);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.18.2.0/24"),
		  true);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("a source and its copies", "damped, the automatic label asked for");

	probe_call("the network no longer damped without an export, then the label given");
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_DAMPED);
	export_walks = true;
	if (red_label_request)
		red_label_request(200, &red->vpn_policy[AFI_IP], true);
	export_walks = false;
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.18.2.0/24"),
		  false);
	probe_end_case("a source and its copies",
		       "no longer damped, exported at the label's grant");
	red_end();
}

/*
 * The end of a dampening passes what it lets go. RED dampens its IPv4
 * unicast (a half-life and a longest suppression of one minute, one flap
 * suppresses: its penalty 1000 is above 900, and stays above the reuse at
 * 750 for the case), and exports its network. A flap, as bgpd dampens a
 * withdrawal and the announcement after it, suppresses the network: the
 * withdrawal takes its copy, the announcement keeps it suppressed. The
 * clear of RED's dampening makes it usable and exports it, unless the
 * network's peer or RED is being deleted.
 */
#define DAMPING                                                                                   \
	"\"dampening\":{\"enabled\":true,\"half-life\":1,\"reuse-threshold\":750,"                \
	"\"suppress-threshold\":900,\"max-suppress-time\":1}"

static struct bgp_path_info *red_network_dampened(const char *prefix)
{
	static char text[256];

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	snprintfrr(text, sizeof(text), NETWORKS(NETWORK("%s")) "," DAMPING, prefix);
	unicast[I_RED] = text;
	tree_setup();
	run_queues();
	return red_path(prefix, BGP_ROUTE_STATIC);
}

/* pi suppressed by a flap: dampened as withdrawn, its copy withdrawn, dampened as announced. */
static void red_flap(struct bgp_path_info *pi)
{
	bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	vpn_leak_from_vrf_withdraw(def, red, pi);
	bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
}

/* pi is suppressed and not kept as history. */
static bool suppressed(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_DAMPED) && !CHECK_FLAG(pi->flags, BGP_PATH_HISTORY);
}

static void red_damping_clear(void)
{
	bgp_damp_info_clear(red, &red->damp[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST);
	run_queues();
}

static void damping_end_case(void)
{
	struct bgp_path_info *pi = red_network_dampened("10.18.3.0/24");

	assert(pi);
	probe_call("RED's network suppressed by a flap, then RED's dampening cleared");
	probe_due("before it", "RED's dampening",
		  !!CHECK_FLAG(red->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_DAMPENING), true);
	red_flap(pi);
	probe_due("before it", "the network suppressed", suppressed(pi), true);
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	red_damping_clear();
	probe_due("after it", "the network suppressed", suppressed(pi), false);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	probe_end_case("the end of a dampening", "the clear of all its routes");

	probe_call("RED's network exported, suppressed again with its copy, then exported");
	vpn_leak_from_vrf_update(def, red, pi);
	bgp_damp_withdraw(pi, pi->net, AFI_IP, SAFI_UNICAST, 0);
	bgp_damp_update(pi, pi->net, AFI_IP, SAFI_UNICAST);
	probe_due("before it", "the network suppressed", suppressed(pi), true);
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("the end of a dampening", "a suppressed network exported");
	red_end();
}

/* The flap and the clear of pi, its copy there before, with what is being deleted set around the clear. */
static void deleted_clear(struct bgp_path_info *pi, const char *what, void (*deleting)(bool))
{
	probe_call(what);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	red_flap(pi);
	probe_due("before it", "the network suppressed", suppressed(pi), true);
	deleting(true);
	bgp_damp_info_clear(red, &red->damp[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST);
	deleting(false);
	run_queues();
	probe_due("after it", "the network suppressed", suppressed(pi), false);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
}

static void peer_deleting(bool on)
{
	if (on)
		SET_FLAG(red->peer_self->flags, PEER_FLAG_DELETE);
	else
		UNSET_FLAG(red->peer_self->flags, PEER_FLAG_DELETE);
}

static void peer_deleted(bool on)
{
	static enum bgp_fsm_status was;

	if (on) {
		was = red->peer_self->connection->status;
		red->peer_self->connection->status = Deleted;
	} else {
		red->peer_self->connection->status = was;
	}
}

static void instance_deleting(bool on)
{
	if (on)
		SET_FLAG(red->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	else
		UNSET_FLAG(red->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static void damping_end_deleted_case(void)
{
	struct bgp_path_info *pi = red_network_dampened("10.18.4.0/24");

	assert(pi);
	deleted_clear(pi, "RED's network suppressed, its peer being deleted at the clear",
		      peer_deleting);
	probe_end_case("the end of a dampening", "its peer being deleted");
	deleted_clear(pi, "RED's network suppressed, its peer deleted at the clear", peer_deleted);
	probe_end_case("the end of a dampening", "its peer deleted");
	deleted_clear(pi, "RED's network suppressed, RED being deleted at the clear",
		      instance_deleting);
	probe_end_case("the end of a dampening", "its instance being deleted");
	red_end();
}

/*
 * The oracle: the VPN export copies of RED's sources after any sequence of
 * events are what a rebuild from RED's state gives (the exporter-wide
 * withdrawal and export of bgpd, the processing run until idle): for each
 * copy not removed its source, RD, transport, attribute and label, and
 * each source's wait and per-next-hop label. The record's audit finds no
 * error. Checked after each group of cases and after each event of 200
 * seeded sequences of 10 events over RED (exporting under 65001:7 or 65001:1 with
 * the label 100, automatic or none, an SRv6 SID or none, an export
 * route-map denying or none, two networks, BLUE importing or not).
 */
struct oracle_copy {
	const struct bgp_path_info *source;
	struct prefix_rd rd;
	uint8_t transport;
	const struct attr *attr;
	mpls_label_t label;
};

struct oracle_snapshot {
	struct oracle_copy copies[64];
	unsigned int n;
	/* per source of RED: whether it waits, whether it holds a per-next-hop label */
	const struct bgp_path_info *sources[16];
	bool waits[16];
	bool on_label[16];
	unsigned int sources_n;
};

/* the copies the sequences compared, so a run that compares none shows */
static unsigned long oracle_copies;

static int oracle_copy_cmp(const void *a, const void *b)
{
	const struct oracle_copy *x = a, *y = b;

	if (x->source != y->source)
		return x->source < y->source ? -1 : 1;
	if (memcmp(x->rd.val, y->rd.val, sizeof(x->rd.val)))
		return memcmp(x->rd.val, y->rd.val, sizeof(x->rd.val));
	return (int)x->transport - (int)y->transport;
}

static void oracle_take(struct oracle_snapshot *snap)
{
	struct bgp_rd_iter it;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	memset(snap, 0, sizeof(*snap));
	for (table = bgp_rd_first(&it, def->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&it))
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) || !pi->extra ||
				    !pi->extra->vrfleak || pi->extra->vrfleak->bgp_orig != red ||
				    snap->n == array_size(snap->copies))
					continue;
				snap->copies[snap->n++] = (struct oracle_copy){
					.source = pi->extra->vrfleak->parent,
					.rd = table->rd,
					.transport = pi->extra->vrfleak->link.transport,
					.attr = pi->attr,
					.label = BGP_PATH_INFO_NUM_LABELS(pi)
							 ? pi->extra->labels->label[0]
							 : MPLS_INVALID_LABEL,
				};
			}
	qsort(snap->copies, snap->n, sizeof(snap->copies[0]), oracle_copy_cmp);
	for (dest = bgp_table_top(red->rib[AFI_IP][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (snap->sources_n == array_size(snap->sources))
				continue;
			snap->sources[snap->sources_n] = pi;
			snap->waits[snap->sources_n] = bgp_vpn_label_wait_of(red, AFI_IP, pi);
			snap->on_label[snap->sources_n++] = CHECK_FLAG(pi->flags,
								       BGP_PATH_MPLSVPN_LABEL_NH);
		}
}

static bool oracle_same(const struct oracle_snapshot *a, const struct oracle_snapshot *b)
{
	if (a->n != b->n || a->sources_n != b->sources_n)
		return false;
	for (unsigned int i = 0; i < a->n; i++)
		if (oracle_copy_cmp(&a->copies[i], &b->copies[i]) ||
		    a->copies[i].attr != b->copies[i].attr ||
		    a->copies[i].label != b->copies[i].label)
			return false;
	for (unsigned int i = 0; i < a->sources_n; i++)
		if (a->sources[i] != b->sources[i] || a->waits[i] != b->waits[i] ||
		    a->on_label[i] != b->on_label[i])
			return false;
	return true;
}

/*
 * RED gets an SRv6 SID and loses it: its exports are told, and a walk over all
 * instances behind that changes none of them.
 */
static void export_sid_told_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.16.12.0/24");
	struct oracle_snapshot *told = XCALLOC(MTYPE_TMP, sizeof(*told));
	struct oracle_snapshot *walked = XCALLOC(MTYPE_TMP, sizeof(*walked));

	assert(pi);
	SET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO);
	probe_call("RED gets an SRv6 SID, then loses it");
	for (int set = 1; set >= 0; set--) {
		red_sid(set);
		vpn_leak_source_changed(red);
		run_queues();
		probe_due(set ? "with it" : "without it", "the SRv6 copy",
			  copies_of(pi, "65001:7", true), set);
		oracle_take(told);
		vpn_leak_postchange_all();
		run_queues();
		oracle_take(walked);
		probe_due(set ? "with it" : "without it", "the same behind a walk over all",
			  oracle_same(told, walked), true);
	}
	probe_end_case("a source and its copies", "an SRv6 SID that comes and goes");
	XFREE(MTYPE_TMP, told);
	XFREE(MTYPE_TMP, walked);
	red_end();
	UNSET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO);
}

/* After what: the copies of RED against a rebuild, and the audit. */
static bool oracle_check(const char *after)
{
	struct oracle_snapshot *now = XCALLOC(MTYPE_TMP, sizeof(*now));
	struct oracle_snapshot *again = XCALLOC(MTYPE_TMP, sizeof(*again));
	struct bgp_copy_audit audit;
	bool same;

	run_queues();
	oracle_take(now);
	__real_vpn_leak_from_vrf_withdraw_all(def, red, AFI_IP);
	__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	run_queues();
	oracle_take(again);
	same = oracle_same(now, again);
	oracle_copies += now->n;
	bgp_copy_audit(&audit, NULL, NULL);
	if (!same || bgp_copy_audit_errors(&audit))
		printf("the oracle, %s: %u copies, %u after the rebuild, %u errors of the audit\n",
		       after, now->n, again->n, bgp_copy_audit_errors(&audit));
	same = same && !bgp_copy_audit_errors(&audit);
	XFREE(MTYPE_TMP, now);
	XFREE(MTYPE_TMP, again);
	return same;
}

/* The state of a sequence over RED. */
static bool seq_net[2];
static bool seq_rd1, seq_auto, seq_blue;

static void seq_commit(void)
{
	static char networks[128];

	leak[I_RED] = seq_rd1 ? (seq_auto ? RD(1) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON
					  : RD(1) "," EXPORT_RT(RT(9)) "," LABEL "," EXPORT_ON)
			      : (seq_auto ? RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON
					  : RD(7) "," EXPORT_RT(RT(9)) "," LABEL "," EXPORT_ON);
	leak[I_BLUE] = seq_blue ? IMPORT_RT(RT(9)) "," IMPORT_ON : "";
	snprintfrr(networks, sizeof(networks), "%s%s%s%s%s",
		   seq_net[0] || seq_net[1] ? "\"network\":[" : "",
		   seq_net[0] ? NETWORK("10.19.1.0/24") : "", seq_net[0] && seq_net[1] ? "," : "",
		   seq_net[1] ? NETWORK("10.19.2.0/24") : "", seq_net[0] || seq_net[1] ? "]" : "");
	unicast[I_RED] = networks;
	tree_setup();
}

/* Every source of RED exported, as a walk would. */
static void seq_pass_all(void)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	for (dest = bgp_table_top(red->rib[AFI_IP][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			vpn_leak_from_vrf_update(def, red, pi);
}

/* A source of RED, the n-th, NULL for none. */
static struct bgp_path_info *seq_source(unsigned int n)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	for (dest = bgp_table_top(red->rib[AFI_IP][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!n--) {
				bgp_dest_unlock_node(dest);
				return pi;
			}
	return NULL;
}

static void seq_event(const char *deny, unsigned int ev)
{
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	struct bgp_path_info *pi;

	switch (ev) {
	case 0:
	case 1:
		seq_net[ev] = !seq_net[ev];
		seq_commit();
		return;
	case 2:
		/* the RD, with the walks */
		seq_rd1 = !seq_rd1;
		seq_commit();
		return;
	case 3:
		/* the RD without the walks, then a pass of every source */
		seq_rd1 = !seq_rd1;
		export_walks = false;
		seq_commit();
		export_walks = true;
		seq_pass_all();
		return;
	case 4:
		/* the label, manual or automatic and not granted */
		seq_auto = !seq_auto;
		seq_commit();
		return;
	case 5:
		/* no label, or the label of the configuration again */
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		policy->tovpn_label = policy->tovpn_label == MPLS_LABEL_NONE ? 100
									     : MPLS_LABEL_NONE;
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		return;
	case 6:
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		red_sid(!policy->tovpn_sid);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		return;
	case 7:
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		bgp_rmap_bind(&policy->rmap[BGP_VPN_POLICY_DIR_TOVPN],
			      policy->rmap[BGP_VPN_POLICY_DIR_TOVPN].name ? NULL : deny);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		return;
	case 8:
		/* the hold taken, every source exported under it, released */
		vpn_leak_hold_take();
		seq_pass_all();
		vpn_leak_hold_release();
		return;
	case 9:
	case 10:
		/* a source flagged removed, with its withdrawal or without */
		pi = seq_source(frr_weak_random() % 2);
		if (!pi || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			return;
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_REMOVED);
		if (ev == 9)
			vpn_leak_from_vrf_withdraw(def, red, pi);
		return;
	case 11:
		/* the removed paths of RED reaped, the processing run */
		for (unsigned int i = 0; (pi = seq_source(i)); i++)
			if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
				bgp_path_info_reap(pi->net, pi);
				i = (unsigned int)-1;
			}
		run_queues();
		return;
	case 12:
		seq_blue = !seq_blue;
		blue->vrf_id = seq_blue ? FAKE_VRF_ID + 1 : VRF_UNKNOWN;
		seq_commit();
		return;
	}
}
#define SEQ_EVENTS 13
#define SEQ_DEPTH  10
#define SEQUENCES  200

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

/* The fixture without its neighbors, for cases that do not use them, or with new ones. */
static void neighbors_there(bool there)
{
	two_neighbors = there;
	tree_reset();
	peer2 = there ? lookup(def, "192.0.2.2") : NULL;
	peer3 = there ? lookup(def, "192.0.2.3") : NULL;
}

/*
 * The tree of the fixture without the instances and the neighbors, which the
 * sequences do not use: each of them costs in every commit.
 */
static void seq_tree_reset(void)
{
	tree_clear();
	made[I_GREEN] = made[I_ORANGE] = def_neighbors = false;
	tree_setup();
}

/* The whole fixture again: the instances and the neighbors that were away are new ones. */
static void seq_end(void)
{
	tree_reset();
	run_queues();
	green = bgp_lookup_by_name("GREEN");
	orange = bgp_lookup_by_name("ORANGE");
	assert(green && orange);
	peer2 = lookup(def, "192.0.2.2");
	peer3 = lookup(def, "192.0.2.3");
}

static void oracle_sequences(void)
{
	static const char deny[] = "RED-DENY";
	unsigned int seed = 20261221, failed = 0;
	char after[64];

	policy_put(deny, "reject");
	printf("the oracle: seed %u\n", seed);
	srandom(seed);
	seq_tree_reset();
	for (unsigned int n = 0; n < SEQUENCES; n++) {
		memset(seq_net, 0, sizeof(seq_net));
		seq_rd1 = seq_auto = seq_blue = false;
		export_walks = true;
		seq_net[0] = true;
		seq_commit();
		/* the VRF known: the exports the walk of its arrival makes */
		red->vrf_id = FAKE_VRF_ID;
		__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
		for (unsigned int d = 0; d < SEQ_DEPTH; d++) {
			seq_event(deny, frr_weak_random() % SEQ_EVENTS);
			snprintfrr(after, sizeof(after), "sequence %u, event %u", n, d);
			failed += !oracle_check(after);
		}
		bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
		if (red->vpn_policy[AFI_IP].tovpn_sid)
			red_sid(false);
		export_walks = false;
		red->vrf_id = VRF_UNKNOWN;
		blue->vrf_id = VRF_UNKNOWN;
		seq_tree_reset();
		run_queues();
	}
	seq_end();
	printf("the oracle: %lu copies compared\n", oracle_copies);
	probe_call("200 sequences of 10 events over RED");
	probe_due("after them", "the sequences whose copies are not a rebuild's", failed, 0);
	probe_due("after them", "some copies compared", oracle_copies > 0, true);
	probe_end_case("the oracle", "200 seeded sequences");
}

/* What the rpki module answers: a validator says invalid of every prefix or of none. */
static bool rpki_def_invalid, rpki_red_invalid;

static int rpki_answer(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	return (peer->bgp == def && rpki_def_invalid) || (peer->bgp == red && rpki_red_invalid)
		       ? RPKI_INVALID
		       : RPKI_NOTFOUND;
}

/* The policy name refuses what a validator says is invalid. */
static void rpki_policy(const char *name)
{
	static bool installed;
	char text[32];

	if (!installed)
		hook_register(bgp_rpki_prefix_status, rpki_answer);
	installed = true;
	snprintfrr(text, sizeof(text), "reject rpki %d accept", RPKI_INVALID);
	policy_put(name, text);
}

/*
 * The oracle of the imports. Five instances import: RED by route target,
 * BLUE by route target, GREEN by name (from RED), PURPLE (AS 65002) by
 * route target and through an import map, and the default instance. The
 * paths of the VPN table are RED's exported network 10.21.1.0/24 and one
 * path each of 192.0.2.2 and 192.0.2.3 for one prefix under RED's RD. After
 * each event
 * - each instance has exactly one live import of each path it wants and
 *   none of any other: counted in the tables by the reference of each
 *   import to its path, and compared with a decision written here from what
 *   the sequence set, not from the record or the code,
 * - the imports are those of a rebuild (every instance drained, every
 *   import reaped, every instance imported again), field by field.
 */
struct imp_copy {
	const struct bgp *target;
	const struct bgp_path_info *source;
	/* held, so no other attribute gets its address */
	struct attr *attr;
	mpls_label_t labels[BGP_MAX_LABELS];
	uint8_t num_labels;
	uint32_t flags;
	const struct bgp *bgp_orig;
	bool evpn_forwarding;
	uint32_t srte_color;
	const struct peer *peer_orig;
	/* the next-hop entry it is on, by its key */
	bool on_nexthop;
	struct prefix nexthop;
	ifindex_t nexthop_ifindex;
	uint32_t nexthop_color;
	const struct bgp *nexthop_bgp;
};

struct imp_snapshot {
	struct imp_copy copies[64];
	unsigned int n;
	/* a copy found no room */
	bool full;
};

/* What the sequence set. */
struct imp_received {
	bool there;
	/* its route target 65001:rt */
	int rt;
	/* its AS path has PURPLE's AS */
	bool loops;
	/* reflected back with ACCEPT_OWN, under RED's RD */
	bool own;
	/* long-lived stale since it was received */
	bool stale;
};

static struct {
	struct imp_received received[2];
	bool network;
	/* RED exports to the VPN, where GREEN does not name it */
	bool red_exports;
	bool red_known;
	/* RED's RD is 65001:1, not 65001:7 */
	bool red_rd1;
	/* BLUE: off, 65001:1, 65001:1 and 65001:9, 65001:2 */
	int blue;
	/* GREEN names RED, which then exports to GREEN alone and imports nothing */
	bool green;
	bool purple;
	/*
	 * PURPLE's import map: none, one that denies, permits, denies what is
	 * invalid, denies what a neighbor of GOLD sent and adds 10 to the local
	 * preference of the rest
	 */
	int purple_map;
	bool base;
	/* the group of 192.0.2.2: none, GOLD, SILVER */
	int group;
	/* the default local preference of vrf default and of RED is 200, not 100 */
	bool def_pref;
	bool red_pref;
	/* the default of RED when its network was made: the network keeps it */
	bool network_pref;
} imp;

static struct bgp *imp_purple;
static const char *const imp_maps[] = { NULL, "PURPLE-DENY", "PURPLE-PERMIT", "PURPLE-NOT-INVALID",
					"PURPLE-NOT-GOLD" };
static struct prefix imp_p;
static struct prefix_rd imp_rd;
/* the imports compared, so a run that compares none shows */
static unsigned long imp_compared;
/* those of them whose local preference is made from a default that was changed */
static unsigned long imp_raised;

static struct bgp *imp_target(unsigned int i)
{
	struct bgp *const targets[] = { def, red, blue, green, imp_purple };

	return targets[i];
}
#define IMP_TARGETS 5

static struct bgp_path_info *imp_vpn_parent(const struct bgp_path_info *pi)
{
	struct bgp_path_info *parent;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra || !pi->extra->vrfleak)
		return NULL;
	parent = pi->extra->vrfleak->parent;
	return parent && is_pi_family_vpn(parent) ? parent : NULL;
}

static int imp_copy_cmp(const void *a, const void *b)
{
	const struct imp_copy *x = a, *y = b;

	if (x->target != y->target)
		return x->target < y->target ? -1 : 1;
	if (x->source != y->source)
		return x->source < y->source ? -1 : 1;
	return 0;
}

static void imp_take(struct imp_snapshot *snap)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	memset(snap, 0, sizeof(*snap));
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		for (dest = bgp_table_top(imp_target(i)->rib[AFI_IP][SAFI_UNICAST]); dest;
		     dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				struct imp_copy *c;

				if (!imp_vpn_parent(pi) || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					continue;
				if (snap->n == array_size(snap->copies)) {
					snap->full = true;
					continue;
				}
				c = &snap->copies[snap->n++];
				c->target = imp_target(i);
				c->source = imp_vpn_parent(pi);
				c->attr = bgp_attr_intern(pi->attr);
				c->num_labels = BGP_PATH_INFO_NUM_LABELS(pi);
				for (unsigned int l = 0; l < c->num_labels; l++)
					c->labels[l] = pi->extra->labels->label[l];
				c->flags = pi->flags & (BGP_PATH_VALID | BGP_PATH_ANNC_NH_SELF |
							BGP_PATH_ACCEPT_OWN);
				c->bgp_orig = pi->extra->vrfleak->bgp_orig;
				c->evpn_forwarding = pi->extra->vrfleak->evpn_forwarding;
				c->srte_color = pi->extra->srte_color;
				c->peer_orig = pi->extra->vrfleak->peer_orig;
				if (pi->nexthop) {
					c->on_nexthop = true;
					prefix_copy(&c->nexthop, &pi->nexthop->prefix);
					c->nexthop_ifindex = pi->nexthop->ifindex_ipv6_ll;
					c->nexthop_color = pi->nexthop->srte_color;
					c->nexthop_bgp = pi->nexthop->bgp;
				}
			}
	qsort(snap->copies, snap->n, sizeof(snap->copies[0]), imp_copy_cmp);
}

static void imp_give_back(struct imp_snapshot *snap)
{
	for (unsigned int i = 0; i < snap->n; i++)
		bgp_attr_unintern(&snap->copies[i].attr);
}

/* The first field in which two imports differ, NULL for none. */
static const char *imp_differs(const struct imp_copy *a, const struct imp_copy *b)
{
	if (a->target != b->target)
		return "the target";
	if (a->source != b->source)
		return "the source";
	if (a->attr != b->attr)
		return "the attribute";
	if (a->num_labels != b->num_labels || memcmp(a->labels, b->labels, sizeof(a->labels)))
		return "the labels";
	if (a->flags != b->flags)
		return "valid, next hop self or accept-own";
	if (a->bgp_orig != b->bgp_orig)
		return "the source instance";
	if (a->evpn_forwarding != b->evpn_forwarding)
		return "the forwarding";
	if (a->srte_color != b->srte_color)
		return "the color";
	if (a->peer_orig != b->peer_orig)
		return "the peer";
	if (a->on_nexthop != b->on_nexthop || a->nexthop_ifindex != b->nexthop_ifindex ||
	    a->nexthop_color != b->nexthop_color || a->nexthop_bgp != b->nexthop_bgp ||
	    (a->on_nexthop && !prefix_same(&a->nexthop, &b->nexthop)))
		return "the next-hop entry";
	return NULL;
}

/* The number of paths of to's table that are imports, live or removed. */
static unsigned int imp_left(struct bgp *to)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (dest = bgp_table_top(to->rib[AFI_IP][SAFI_UNICAST]); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n += !!imp_vpn_parent(pi);
	return n;
}

static void imp_import_all(void)
{
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		__real_vpn_leak_to_vrf_update_all(imp_target(i), def, AFI_IP);
}

/* The imports are a rebuild's. */
static bool imp_rebuilt_same(const char *after)
{
	struct imp_snapshot *now = XCALLOC(MTYPE_TMP, sizeof(*now));
	struct imp_snapshot *again = XCALLOC(MTYPE_TMP, sizeof(*again));
	const char *differs = NULL;
	bool same;

	run_queues();
	imp_take(now);
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		__real_vpn_leak_to_vrf_withdraw_all(imp_target(i), AFI_IP);
	run_queues();
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		if (imp_left(imp_target(i)))
			differs = "an import that is not reaped";
	imp_import_all();
	run_queues();
	imp_take(again);
	if (now->full || again->full)
		differs = "more imports than the program compares";
	for (unsigned int i = 0; !differs && now->n == again->n && i < now->n; i++)
		differs = imp_differs(&now->copies[i], &again->copies[i]);
	same = now->n == again->n && !differs;
	if (!same)
		printfrr("the imports, %s: %u, %u after the rebuild%s%s\n", after, now->n,
			 again->n, differs ? ", different: " : "", differs ? differs : "");
	imp_compared += now->n;
	imp_give_back(now);
	imp_give_back(again);
	XFREE(MTYPE_TMP, now);
	XFREE(MTYPE_TMP, again);
	return same;
}

/* to wants the path pi of the VPN table: the decision, from what was set. */
static bool imp_wants(const struct bgp *to, const struct bgp_path_info *pi)
{
	const struct bgp *source = pi->extra && pi->extra->vrfleak ? pi->extra->vrfleak->bgp_orig
								   : NULL;
	const struct imp_received *rcv = pi->peer == peer2   ? &imp.received[0]
					 : pi->peer == peer3 ? &imp.received[1]
							     : NULL;
	bool own = rcv && rcv->own;
	int rt = rcv ? rcv->rt : 9;

	assert(!source == !!rcv && (!source || source == red));
	if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED | BGP_PATH_HISTORY) || source == to)
		return false;
	/* the source instance, of an accept-own route the one with its RD */
	if ((source || (own && !imp.red_rd1)) && !imp.red_known)
		return false;

	if (to == green)
		/* the route targets of RED, and RED by its name */
		return imp.green && source;
	/* RED named by GREEN offers its routes to GREEN alone */
	if (source && (imp.green || !imp.red_exports))
		return false;
	if (to == def)
		return imp.base && rt == 9;
	if (to == red)
		return imp.red_known && !imp.green && rt == 1;
	if (to == blue)
		return imp.blue == 1   ? rt == 1
		       : imp.blue == 2 ? rt == 1 || rt == 9
		       : imp.blue == 3 ? rt == 2
				       : false;
	assert(to == imp_purple);
	/* the validator of the instance the route came to */
	if (imp.purple_map == 3 && (source ? rpki_red_invalid : rpki_def_invalid))
		return false;
	/* the group of the neighbor that sent it */
	if (imp.purple_map == 4 && rcv == &imp.received[0] && imp.group == 1)
		return false;
	return imp.purple && imp.purple_map != 1 && !(rcv && rcv->loops);
}

/*
 * The import pi in to of the path source has the local preference and the
 * stale mark that the inputs of now give, and is valid as its source is.
 */
static bool imp_right(const struct bgp *to, const struct bgp_path_info *pi,
		      const struct bgp_path_info *source, const char *after)
{
	const struct imp_received *rcv = source->peer == peer2	 ? &imp.received[0]
					 : source->peer == peer3 ? &imp.received[1]
								 : NULL;
	bool adds = to == imp_purple && imp.purple_map == 4;
	uint32_t due = adds ? ((rcv ? imp.def_pref : imp.network_pref) ? 210 : 110) : 0;
	uint32_t is = bgp_attr_exists(pi->attr, BGP_ATTR_LOCAL_PREF) ? pi->attr->local_pref : 0;
	struct community *com = bgp_attr_get_community(pi->attr);
	bool marked = com && community_include(com, COMMUNITY_LLGR_STALE);
	bool valid = CHECK_FLAG(pi->flags, BGP_PATH_VALID);

	imp_raised += due == 210;
	if (is == due && marked == (rcv && rcv->stale) &&
	    valid == !!CHECK_FLAG(source->flags, BGP_PATH_VALID))
		return true;
	printfrr("the imports, %s: %pBD in %s, local preference %u, due %u, %s, %s\n", after,
		 pi->net, to->name_pretty, is, due, marked ? "marked as stale" : "not marked",
		 valid ? "valid" : "not valid");
	return false;
}

/* Each live import of the path source in the target i is right. */
static bool imp_all_right(unsigned int i, const struct bgp_path_info *source, const char *after)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp *to = imp_target(i);
	bool right = true;

	for (dest = bgp_table_top(to->rib[AFI_IP][SAFI_UNICAST]); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
			    imp_vpn_parent(pi) == source)
				right = imp_right(to, pi, source, after) && right;
	return right;
}

/* The live imports of the path source in the table of to. */
static unsigned int imp_live(struct bgp *to, const struct bgp_path_info *source)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (dest = bgp_table_top(to->rib[AFI_IP][SAFI_UNICAST]); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n += !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
			     (source ? imp_vpn_parent(pi) == source : !!imp_vpn_parent(pi));
	return n;
}

/* Each instance has what it wants of each path, and nothing else. */
static bool imp_count_same(const char *after)
{
	struct bgp_rd_iter it;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	unsigned int due[IMP_TARGETS] = {};
	bool same = true;

	for (table = bgp_rd_first(&it, def->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&it))
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				for (unsigned int i = 0; i < IMP_TARGETS; i++) {
					bool wants = imp_wants(imp_target(i), pi);
					unsigned int n = imp_live(imp_target(i), pi);

					due[i] += wants;
					if (n == wants) {
						same = imp_all_right(i, pi, after) && same;
						continue;
					}
					printfrr("the imports, %s: %u of %pBD (%s) in %s, due %u\n",
						 after, n, dest,
						 pi->peer == peer2   ? "192.0.2.2"
						 : pi->peer == peer3 ? "192.0.2.3"
								     : "RED",
						 imp_target(i)->name_pretty, wants);
					same = false;
				}
	/* nor an import of a path that is in the table no more */
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		if (same && imp_live(imp_target(i), NULL) != due[i]) {
			printfrr("the imports, %s: %u in %s, due %u\n", after,
				 imp_live(imp_target(i), NULL), imp_target(i)->name_pretty, due[i]);
			same = false;
		}
	return same;
}

static bool imp_check(const char *after)
{
	struct bgp_copy_audit audit;
	bool same = imp_count_same(after);

	run_queues();
	/* the processing imports nothing and removes nothing */
	same = imp_count_same(after) && same;
	same = imp_rebuilt_same(after) && same;
	bgp_copy_audit(&audit, NULL, NULL);
	if (bgp_copy_audit_errors(&audit))
		printfrr("the imports, %s: %u errors of the audit\n", after,
			 bgp_copy_audit_errors(&audit));
	return same && !bgp_copy_audit_errors(&audit);
}

/* The path of 192.0.2.2 or 192.0.2.3 that is not removed. */
static struct bgp_path_info *imp_path(int n)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, &imp_p, &imp_rd);
	struct bgp_path_info *pi, *found = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == (n ? peer3 : peer2) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

/* 192.0.2.2 (n 0) or 192.0.2.3 sends its path as imp.received[n] says, or withdraws it. */
static void imp_receive(int n)
{
	struct imp_received *rcv = &imp.received[n];
	struct peer *from = n ? peer3 : peer2;
	struct bgp_path_info *pi;
	struct community *com;
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;
	bool other = false;
	char rt[16];

	rcv->stale = false;
	encode_label(100 + n, &label);
	bgp_set_valid_label(&label);
	/*
	 * The path kept as history goes with its withdrawal here, or before the
	 * route comes back with or without accept-own, as another path.
	 */
	pi = imp_path(n);
	if (pi && CHECK_FLAG(pi->flags, BGP_PATH_HISTORY))
		other = !!CHECK_FLAG(pi->flags, BGP_PATH_ACCEPT_OWN) != rcv->own;
	if (!rcv->there || other) {
		if (pi && CHECK_FLAG(pi->flags, BGP_PATH_HISTORY))
			bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_HISTORY);
		bgp_withdraw(from, &imp_p, 0, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, &imp_rd, &label, 1);
	}
	if (!rcv->there)
		return;
	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	/* as from the wire, without one: no default left in the field */
	attr.local_pref = 0;
	vpn_next_hop(&attr, 0xc000020a + n);
	if (rcv->own) {
		attr.originator_id = def->router_id;
		bgp_attr_set(&attr, BGP_ATTR_ORIGINATOR_ID);
		com = community_new();
		community_add_val(com, COMMUNITY_ACCEPT_OWN);
		bgp_attr_set_community(&attr, community_intern(com));
	}
	snprintfrr(rt, sizeof(rt), "65001:%d", rcv->rt);
	bgp_attr_set_ecommunity(&attr, ecommunity_intern(
					       ecommunity_str2com(rt, ECOMMUNITY_ROUTE_TARGET, 0)));
	if (rcv->loops) {
		aspath_unintern(&attr.aspath);
		attr.aspath = aspath_intern(aspath_str2aspath("65002", ASNOTATION_PLAIN));
	}
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, &imp_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &imp_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

static void imp_commit(void)
{
	static const char *const blues[] = {
		"",
		IMPORT_RT(RT(1)) "," IMPORT_ON,
		IMPORT_RT(RT(1) "," RT(9)) "," IMPORT_ON,
		IMPORT_RT(RT(2)) "," IMPORT_ON,
	};
	static const char *const groups[] = { "", "\"group\":\"GOLD\",", "\"group\":\"SILVER\"," };
	static char red_leak[768], base_more[128];

	snprintfrr(red_leak, sizeof(red_leak), "%s,%s%s%s", imp.red_rd1 ? RD(1) : RD(7),
		   EXPORT_RT(RT(9)), imp.green ? "" : "," LABEL "," IMPORT_RT(RT(1)) "," IMPORT_ON,
		   !imp.green && imp.red_exports ? "," EXPORT_ON : "");
	leak[I_RED] = red_leak;
	unicast[I_RED] = imp.network ? NETWORKS(NETWORK("10.21.1.0/24")) : "";
	leak[I_BLUE] = blues[imp.blue];
	leak[I_GREEN] = imp.green ? IMPORT_FROM(FROM("RED")) : "";
	leak[I_PURPLE] = imp.purple ? IMPORT_RT(RT(1) "," RT(2) "," RT(9)) "," IMPORT_ON : "";
	def_leak = imp.base ? IMPORT_RT(RT(9)) "," IMPORT_ON : "";
	snprintfrr(base_more, sizeof(base_more), "%s%s", GROUPS,
		   imp.def_pref ? "\"default-local-preference\":200," : "");
	def_more = base_more;
	peer2_more = groups[imp.group];
	more[I_RED] = imp.red_pref ? "\"default-local-preference\":200" : "";
	tree_setup();
}

/*
 * RED's VRF comes or goes, with what bgpd's callbacks for it do, in their
 * order: the end drains, the start installs, and each asks last for the
 * accept-own routes that have RED as their source.
 */
static void imp_red_known(bool known)
{
	imp.red_known = known;
	if (known) {
		red->vrf_id = FAKE_VRF_ID;
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, red);
	} else {
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, red);
		red->vrf_id = VRF_UNKNOWN;
	}
	vpn_leak_rd_changed(AFI_IP, NULL, vpn_policy_rd(red, AFI_IP));
}

static void imp_event(unsigned int ev);

/* An event that also runs inside a hold: not 14, 15 and the hold itself. */
static void imp_held_event(void)
{
	unsigned int ev = frr_weak_random() % 20;

	imp_event(ev < 14 ? ev : ev + 2);
}

static void imp_event(unsigned int ev)
{
	struct prefix covers;
	struct imp_received *rcv;
	struct bgp_path_info *pi;
	int n = frr_weak_random() % 2;

	rcv = &imp.received[n];
	switch (ev) {
	case 0:
	case 1:
		/* a path received, or changed in its route target alone */
		rcv->there = true;
		rcv->rt = rcv->rt == 1 ? 2 : rcv->rt == 2 ? 9 : 1;
		/* accept-own wants a route target that RED exports */
		rcv->own = rcv->own && rcv->rt == 9;
		imp_receive(n);
		return;
	case 2:
		rcv->there = true;
		rcv->rt = rcv->rt ? rcv->rt : 1;
		rcv->loops = !rcv->loops;
		imp_receive(n);
		return;
	case 3:
		/* 192.0.2.2 reflects RED's own route, or sends one of its own */
		rcv = &imp.received[0];
		rcv->there = true;
		rcv->own = !rcv->own;
		rcv->rt = 9;
		imp_receive(0);
		return;
	case 4:
		rcv->there = false;
		imp_receive(n);
		return;
	case 5:
		imp.network = !imp.network;
		imp.network_pref = imp.red_pref;
		imp_commit();
		return;
	case 6:
		imp.red_exports = !imp.red_exports;
		imp_commit();
		return;
	case 7:
		imp.blue = (imp.blue + 1 + n) % 4;
		imp_commit();
		return;
	case 8:
		imp.green = !imp.green;
		imp_commit();
		return;
	case 9:
		imp.purple = !imp.purple;
		imp_commit();
		return;
	case 10:
		imp.base = !imp.base;
		imp_commit();
		return;
	case 11:
		/* the import map of PURPLE, by the writer of the policy */
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, imp_purple);
		imp.purple_map = (imp.purple_map + 1 + n) % 5;
		bgp_rmap_bind(&imp_purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      imp_maps[imp.purple_map]);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, imp_purple);
		return;
	case 12:
		/* RED's RD, which the accept-own route names */
		imp.red_rd1 = !imp.red_rd1;
		imp_commit();
		return;
	case 13:
		imp_red_known(!imp.red_known);
		return;
	case 14:
		/* a path kept as history after its withdrawal, or back from it */
		pi = imp_path(n);
		if (!pi)
			return;
		if (CHECK_FLAG(pi->flags, BGP_PATH_HISTORY)) {
			bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_HISTORY);
			vpn_leak_to_vrf_update(def, pi, &imp_rd, pi->peer);
		} else {
			vpn_leak_to_vrf_withdraw(pi);
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_HISTORY);
		}
		return;
	case 15:
		/* nothing changed: every importer decides again */
		imp_import_all();
		return;
	case 16:
		/* the base's validator answers otherwise, for a prefix over all */
		rpki_def_invalid = !rpki_def_invalid;
		assert(str2prefix("10.21.0.0/16", &covers));
		bgp_revalidate_vpn_policies(def, AFI_IP, &covers);
		return;
	case 17:
		/* RED's, for all it knows */
		rpki_red_invalid = !rpki_red_invalid;
		vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
		return;
	case 18:
		/* the restart time of a neighbor ends: what it sent is long-lived stale */
		rcv->stale = rcv->there;
		bgp_set_llgr_stale(n ? peer3 : peer2, AFI_IP, SAFI_MPLS_VPN);
		return;
	case 19:
		imp.group = (imp.group + 1 + n) % 3;
		imp_commit();
		return;
	case 20:
		imp.def_pref = !imp.def_pref;
		imp_commit();
		return;
	case 21:
		imp.red_pref = !imp.red_pref;
		imp_commit();
		return;
	case 22:
		vpn_leak_hold_take();
		imp_held_event();
		imp_held_event();
		imp_held_event();
		vpn_leak_hold_release();
		return;
	}
}
#define IMP_EVENTS    23
#define IMP_SEQUENCES 60

/* The events that only update paths: no drain, no hold. */
static bool imp_updates_only(unsigned int ev)
{
	return ev <= 4 || ev == 14 || ev == 15 || ev == 18;
}

/*
 * What the leak code does to the imports of one path, per instance: how
 * often one was flagged removed, taken back, and its IP prefix route
 * withdrawn. The wrappers count while a path is watched, and run.
 */
struct import_acts {
	unsigned int flagged;
	unsigned int restored;
};
static const struct bgp_path_info *acts_source;
static struct import_acts acts[IMP_TARGETS];
/* the live imports of any path flagged since the last clear, by target and source */
static struct {
	const struct bgp *target;
	const struct bgp_path_info *source;
} flagged[64];
static unsigned int flagged_total;

static struct import_acts *acts_of(struct bgp_dest *dest, const struct bgp_path_info *pi)
{
	if (!acts_source || imp_vpn_parent(pi) != acts_source)
		return NULL;
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		if (imp_target(i) && bgp_dest_table(dest)->bgp == imp_target(i))
			return &acts[i];
	return NULL;
}

void __wrap_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct import_acts *a = acts_of(dest, pi);

	if (a)
		a->flagged++;
	if (imp_vpn_parent(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
		if (flagged_total < array_size(flagged)) {
			flagged[flagged_total].target = bgp_dest_table(dest)->bgp;
			flagged[flagged_total].source = imp_vpn_parent(pi);
		}
		flagged_total++;
	}
	__real_bgp_path_info_mark_for_delete(dest, pi);
}

void __wrap_bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct import_acts *a = acts_of(dest, pi);

	if (a)
		a->restored++;
	__real_bgp_path_info_restore(dest, pi);
}

/*
 * The live imports flagged since the last clear that their target wants all
 * the same. Before the processing, which can reap their sources.
 */
static unsigned int imp_flagged_wanted(void)
{
	unsigned int n = flagged_total > array_size(flagged);

	for (unsigned int i = 0; i < flagged_total && i < array_size(flagged); i++)
		n += imp_wants(flagged[i].target, flagged[i].source);
	return n;
}

static void import_sequences(void)
{
	unsigned int seed = 20261222, failed = 0, kept = 0;
	char after[80];

	policy_put(imp_maps[1], "reject");
	policy_put(imp_maps[2], "accept");
	rpki_policy(imp_maps[3]);
	policy_put(imp_maps[4], "reject group GOLD accept add-local-preference 10");
	assert(str2prefix("10.21.2.0/24", &imp_p) && str2prefix_rd("65001:7", &imp_rd));
	made[I_PURPLE] = true;
	made[I_ORANGE] = false;
	inst_as[I_PURPLE] = 65002;
	tree_setup();
	imp_purple = bgp_lookup_by_name("PURPLE");
	assert(imp_purple && imp_purple->as == 65002);
	/* what the cases before left where the stand-ins did not drain an import */
	for (unsigned int i = 0; i < IMP_TARGETS; i++)
		__real_vpn_leak_to_vrf_withdraw_all(imp_target(i), AFI_IP);
	run_queues();

	printf("the imports: seed %u\n", seed);
	srandom(seed);
	for (unsigned int n = 0; n < IMP_SEQUENCES; n++) {
		memset(&imp, 0, sizeof(imp));
		rpki_def_invalid = rpki_red_invalid = false;
		imp.network = imp.red_exports = imp.red_known = true;
		imp.blue = 1;
		/* every other one starts with a map that reads the group and the default */
		imp.purple = n % 2;
		imp.purple_map = n % 2 ? 4 : 0;
		bgp_rmap_bind(&imp_purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      imp_maps[imp.purple_map]);
		export_walks = import_walks = true;
		red->vrf_id = FAKE_VRF_ID;
		blue->vrf_id = FAKE_VRF_ID + 1;
		green->vrf_id = FAKE_VRF_ID + 2;
		imp_purple->vrf_id = FAKE_VRF_ID + 3;
		imp_commit();
		for (unsigned int d = 0; d < SEQ_DEPTH; d++) {
			unsigned int ev = frr_weak_random() % IMP_EVENTS;

			flagged_total = 0;
			imp_event(ev);
			if (imp_updates_only(ev))
				kept += imp_flagged_wanted();
			snprintfrr(after, sizeof(after), "sequence %u, step %u, event %u", n, d,
				   ev);
			failed += !imp_check(after);
		}
		imp.received[0] = imp.received[1] = (struct imp_received){};
		imp_receive(0);
		imp_receive(1);
		bgp_rmap_bind(&imp_purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      NULL);
		imp.network = false;
		imp_commit();
		run_queues();
		for (unsigned int i = 0; i < IMP_TARGETS; i++)
			failed += imp_left(imp_target(i)) != 0;
	}
	rpki_def_invalid = rpki_red_invalid = false;
	imp.blue = 0;
	imp.green = imp.purple = imp.base = false;
	imp.group = 0;
	imp.def_pref = imp.red_pref = false;
	imp_commit();
	export_walks = import_walks = false;
	red->vrf_id = blue->vrf_id = green->vrf_id = imp_purple->vrf_id = VRF_UNKNOWN;
	seq_end();
	printf("the imports: %lu compared\n", imp_compared);
	probe_call("60 sequences of 10 events over the imports of five instances");
	probe_due("after them", "the steps whose imports are not what is wanted", failed, 0);
	probe_due("after them", "the imports that stay wanted, flagged by an update", kept, 0);
	probe_due("after them", "some imports compared", imp_compared > 0, true);
	probe_due("after them", "some with a preference made from a default of 200",
		  imp_raised > 0, true);
	probe_end_case("the oracle of the imports", "60 seeded sequences");
}

/*
 * The import of a VPN path into a VRF that refuses the path takes back
 * the import an earlier version of it made there, whatever its transport.
 * PURPLE (AS 65002) imports 65001:1. A path comes with an MPLS label,
 * then again with an SRv6 service and 65002 in its AS path: PURPLE
 * refuses it (an AS loop), its MPLS import goes as well.
 */
static void refused_import_case(void)
{
	struct bgp_path_info *pi;
	struct bgp *purple;

	made[I_PURPLE] = true;
	inst_as[I_PURPLE] = 65002;
	leak[I_PURPLE] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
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
	tree_reset();
}

/*
 * The AS path of an import. RED (AS 65001) exports a network under 65001:9,
 * PURPLE (AS 65003) imports it and puts RED's AS in front of the path. An
 * AS path that is not interned belongs to the attribute under way: the one
 * PURPLE's import map makes goes when RED's AS is added to a copy of it,
 * and an import that changes nothing leaves no AS path behind. The AS path
 * of the VPN path, interned, stays its holders'.
 */
static void import_aspath_case(void)
{
	static const char policy[] = "PURPLE-IMPORT-AS";
	struct bgp_path_info *pi, *copy, *import;
	struct prefix_rd *rd;
	struct bgp *purple;
	size_t paths;

	made[I_PURPLE] = true;
	inst_as[I_PURPLE] = 65003;
	leak[I_PURPLE] = IMPORT_RT(RT(9)) "," IMPORT_ON;
	tree_setup();
	purple = bgp_lookup_by_name("PURPLE");
	assert(purple && purple->as == 65003);
	purple->vrf_id = FAKE_VRF_ID + 1;
	pi = red_network_exported("10.18.1.0/24");
	copy = pi ? the_copy(pi) : NULL;
	assert(copy);
	rd = (struct prefix_rd *)bgp_dest_rd(copy->net);
	assert(rd && str2prefix("10.18.1.0/24", &own_p));
	policy_put(policy, "accept prepend 65030");

	probe_call("RED's network imported by PURPLE without a map, then again");
	vpn_leak_to_vrf_update(def, copy, rd, NULL);
	run_queues();
	import = import_of(purple, copy);
	probe_due("before it", "the AS path RED's AS alone",
		  import && !strcmp(aspath_print(import->attr->aspath), "65001"), true);
	paths = MTYPE_AS_PATH->n_alloc;
	vpn_leak_to_vrf_update(def, copy, rd, NULL);
	run_queues();
	probe_due("after it", "the AS paths held beyond those before it",
		  MTYPE_AS_PATH->n_alloc - paths, 0);
	probe_due("after it", "the holders of the VPN path's AS path",
		  copy->attr->aspath->refcnt > 0, true);
	probe_end_case("the AS path of an import", "another AS, no import map");

	bgp_rmap_bind(&purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], policy);
	probe_call("RED's network imported by PURPLE through a map that prepends, then again");
	vpn_leak_to_vrf_update(def, copy, rd, NULL);
	run_queues();
	import = import_of(purple, copy);
	probe_due("before it", "the AS path RED's AS and the one prepended",
		  import && !strcmp(aspath_print(import->attr->aspath), "65001 65030"), true);
	paths = MTYPE_AS_PATH->n_alloc;
	vpn_leak_to_vrf_update(def, copy, rd, NULL);
	run_queues();
	probe_due("after it", "the AS paths held beyond those before it",
		  MTYPE_AS_PATH->n_alloc - paths, 0);
	probe_end_case("the AS path of an import", "another AS, the import map prepends");

	bgp_rmap_bind(&purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	red_end();
	purple = bgp_lookup_by_name("PURPLE");
	if (purple)
		purple->vrf_id = VRF_UNKNOWN;
}

/*
 * A labeled EVPN IP prefix route that bgpd projects into the VPN table is
 * stored as imported, under the EVPN peer (bgp_evpn_vpn_table.h). It is no accept-own admission: an edit of an
 * export route-target elsewhere keeps it and its import, and a VPN route
 * of the same peer, RD and prefix is a path of its own, whose receipt and
 * withdrawal keep the projection, and so does an enhanced route refresh
 * of the VPN family alone, which the peer answers without the projection's
 * prefix. RED imports 65001:1, 192.0.2.3 is the EVPN peer.
 */

/* The EVPN route of from and its projection, linked by hand. */
static struct bgp_path_info *project(struct peer *from)
{
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct bgp_labels labels = { .num_labels = 1 };
	struct bgp_path_info *pi, *route;
	struct bgp_dest *dest;
	struct attr attr;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	vpn_next_hop(&attr, 0xc000020b);
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(ecommunity_str2com("65001:1",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	encode_label(100, &labels.label[0]);
	bgp_set_valid_label(&labels.label[0]);
	evp.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp.prefix.prefix_addr.ip_prefix_length = own_p.prefixlen;
	ipaddr_set_v4(&evp.prefix.prefix_addr.ip, own_p.u.prefix4);
	dest = bgp_afi_node_get(def->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
				(struct prefix *)&evp, &own_rd);
	route = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, from, bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(route, BGP_PATH_VALID);
	bgp_path_info_labels_init(route, &labels);
	bgp_path_info_add(dest, route);
	bgp_dest_unlock_node(dest);

	dest = bgp_afi_node_get(def->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN, &own_p,
				&own_rd);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, from, bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_copy_link(bgp_path_info_projection_new(pi), pi, route, BGP_COPY_VPN_PROJECTION);
	bgp_path_info_labels_init(pi, &labels);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	bgp_attr_unintern_sub(&attr);
	return pi;
}

/* The EVPN route of the projection pi goes, and pi with it. */
static void project_end(struct bgp_path_info *pi)
{
	struct bgp_path_info *route = evpn_vpn_copy_route(pi);

	bgp_rib_remove(route->net, route, route->peer, AFI_L2VPN, SAFI_EVPN);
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

/* pi is live and still a projection with its next hop. */
static bool projection_intact(struct bgp_path_info *pi)
{
	return !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->sub_type == BGP_ROUTE_IMPORTED &&
	       vpn_path_is_evpn_projection(pi) &&
	       pi->attr->mp_nexthop_global_in.s_addr == htonl(0xc000020b);
}

static void projection_case(void)
{
	struct bgp_path_info *pi, *received;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.15.0/24", &own_p));
	leak[I_RED] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	pi = project(peer3);
	vpn_leak_to_vrf_update(def, pi, &own_rd, peer3);

	probe_call(
		"export-route-target 65001:6 in BLUE, a projection of an EVPN route imported in RED");
	probe_due("before it", "RED's valid import of the projection",
		  imports_of(red, pi, true, ANY_TRANSPORT), 1);
	leak[I_BLUE] = EXPORT_RT(RT(6));
	tree_setup();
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

	project_end(pi);
	red->vrf_id = VRF_UNKNOWN;
	tree_reset();
}

/* The live paths of own_p under own_rd that the peer from sent as VPN routes. */
static unsigned int vpn_paths_sent(struct peer *from)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, &own_p, &own_rd);
	struct bgp_path_info *pi;
	unsigned int n = 0;

	if (!dest)
		return 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_path_sent_by(pi, from) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			n++;
	bgp_dest_unlock_node(dest);
	return n;
}

/*
 * An accept-own route is stored as imported too. Beside a projection of the
 * same peer, RD and prefix it is a path of its own all the same: it is found
 * when the peer sends it again and when the peer withdraws it. 192.0.2.2 is the
 * peer, and RED exports 65001:1, by which its route is admitted.
 */
static void projection_beside_accept_own_case(void)
{
	struct bgp_path_info *pi;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.16.0/24", &own_p));
	leak[I_RED] = EXPORT_RT(RT(1));
	tree_setup();
	pi = project(peer2);

	probe_call("192.0.2.2 sends an accept-own route of the projection's RD and prefix twice");
	receive(true);
	probe_due("after the receipt", "the received paths", vpn_paths_sent(peer2), 1);
	receive(true);
	probe_due("after the second", "the received paths", vpn_paths_sent(peer2), 1);
	probe_due("after the second", "the projection intact", projection_intact(pi), true);
	probe_end_case("a projection of an EVPN route", "an accept-own route sent again");

	probe_call("192.0.2.2 withdraws the accept-own route");
	withdraw();
	probe_due("after the withdrawal", "the received paths", vpn_paths_sent(peer2), 0);
	probe_due("after the withdrawal", "the projection intact", projection_intact(pi), true);
	probe_end_case("a projection of an EVPN route", "an accept-own route withdrawn");

	project_end(pi);
	tree_reset();
}

/*
 * The VRF of an RD's owner comes after an accept-own route of that RD,
 * which the default instance imports: the walk that the VRF's coming
 * starts imports it into the default instance, as into a VRF instance,
 * with RED as the source of the import. RED owns the RD, BLUE exports the
 * route-target (admission). The import forwards through RED's VRF device:
 * while the VRF is known without it, the import is not valid, and the walk
 * that the device's coming starts makes it valid.
 */
static void late_owner_vrf_case(void)
{
	struct bgp_path_info *pi, *child;
	int count;

	assert(str2prefix_rd("65001:1", &own_rd));
	assert(str2prefix("10.10.10.0/24", &own_p));
	leak[I_RED] = RD(1);
	leak[I_BLUE] = EXPORT_RT(RT(1));
	def_leak = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();

	probe_call("an accept-own route of RED's RD, RED's VRF comes afterwards, its device last");
	receive(true);
	stored(&count);
	probe_due("before the VRF", "the paths of peer2", count, 1);
	probe_due("before the VRF", "the imports in the default instance",
		  imports_of(def, NULL, false, ANY_TRANSPORT), 0);
	vrf_device_known = false;
	red->vrf_id = FAKE_VRF_ID;
	vpn_leak_postchange_all();
	pi = stored(&count);
	probe_due("before the device", "the imports in the default instance",
		  imports_of(def, NULL, false, ANY_TRANSPORT), 1);
	probe_due("before the device", "the valid import of peer2's path",
		  pi ? imports_of(def, pi, true, ANY_TRANSPORT) : 0, 0);
	vrf_device_known = true;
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
	tree_reset();
}

/*
 * An RD written, changed or removed decides
 * again the imports of the accept-own paths of the VPN table that carry
 * the old or the new RD, and nothing else: the import of an accept-own
 * route takes its source by the RD (bgp_lookup_by_rd()) and skips the
 * instance of that RD; no other import reads an RD. GREEN imports from the
 * VPN table (its VRF known during the commit), BLUE exports nothing and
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

	leak[I_GREEN] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
	assert(str2prefix_rd("65001:1", &own_rd));

	/* the control: an ordinary route of the RD BLUE takes, no accept-own path */
	assert(str2prefix("10.10.6.0/24", &own_p));
	receive_plain(true);
	pi = stored(&count);
	assert(count == 1 && pi->sub_type == BGP_ROUTE_NORMAL);
	probe_call("export-route-distinguisher 65001:1 in BLUE, an ordinary route of that RD");
	leak[I_BLUE] = RD(1);
	tree_commit_recorded(green);
	probe_due("after it", "GREEN's imports withdrawn whole",
		  calls_of(0, "vpn_leak_to_vrf_withdraw_all", green), 0);
	probe_due("after it", "GREEN's imports replayed whole",
		  calls_of(0, "vpn_leak_to_vrf_update_all", green), 0);
	probe_due("after it", "a VPN path decided again",
		  calls_of(0, "vpn_leak_to_vrf_update", NULL), 0);
	probe_end_case("an RD edit elsewhere", "no accept-own path of the old or the new RD");
	leak[I_BLUE] = "";
	tree_setup();
	withdraw();

	/* a reflected route of that RD, admitted by RED's route target: no instance has the RD */
	leak[I_RED] = EXPORT_RT(RT(1));
	tree_setup();
	assert(str2prefix("10.10.7.0/24", &own_p));
	receive(true);
	pi = stored(&count);
	probe_call("export-route-distinguisher 65001:1 in BLUE, the RD of a reflected route");
	probe_due("before it", "the reflected route stored as accept-own",
		  count == 1 && pi && CHECK_FLAG(pi->flags, BGP_PATH_ACCEPT_OWN), true);
	leak[I_BLUE] = RD(1);
	tree_commit_recorded(green);
	probe_due("after it", "GREEN's imports withdrawn whole",
		  calls_of(0, "vpn_leak_to_vrf_withdraw_all", green), 0);
	probe_due("after it", "GREEN's imports replayed whole",
		  calls_of(0, "vpn_leak_to_vrf_update_all", green), 0);
	probe_due("after it", "the VPN paths decided again",
		  calls_of(0, "vpn_leak_to_vrf_update", NULL), 1);
	probe_due("after it", "the reflected route decided again",
		  called_with(0, "vpn_leak_to_vrf_update", (uintptr_t)pi), true);
	probe_end_case("an RD edit elsewhere", "the RD of a reflected route, its source now BLUE");

	leak[I_BLUE] = "";
	tree_setup();
	withdraw();
	tree_reset();
}

/*
 * The route target an RD gives a source of import-from-instance that has
 * no export route target is made from the RD's bytes, of the RD's type
 * (ecommunity_route_target_of_rd()). Its text, parsed back, would lose
 * the AS4 type of an AS below 65536 and give none for AS 0 in asdot+.
 */

/* list holds the one value eval. */
static bool rt_one_is(const struct ecommunity *list, const struct ecommunity_val *eval)
{
	return list && list->size == 1 && memcmp(list->val, eval->val, ECOMMUNITY_SIZE) == 0;
}

static void rt_of_rd_case(void)
{
	struct vpn_policy *policy = &green->vpn_policy[AFI_IP];
	struct ecommunity_val eval;

	leak[I_GREEN] = RD_AS4(7);
	tree_setup();
	encode_route_target_as4(65001, 7, &eval, true);
	probe_call("import-from-instance GREEN, GREEN's RD AS4 65001:7");
	leak[I_BLUE] = IMPORT_FROM(FROM("GREEN"));
	tree_commit_recorded(NULL);
	probe_due("after it", "GREEN's export route target another than AS4 65001:7",
		  !rt_one_is(policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN], &eval), false);
	probe_due("after it", "BLUE's import route target another than AS4 65001:7",
		  !rt_one_is(blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN], &eval),
		  false);
	probe_end_case("the route target of an RD", "AS4 65001:7, an AS below 65536");
	tree_reset();

	leak[I_GREEN] = RD_AS0(7);
	more[I_GREEN] = "\"as-notation\":\"dot-plus\"";
	tree_setup();
	encode_route_target_as(0, 7, &eval, true);
	probe_call("import-from-instance GREEN, GREEN's RD 0:7 in asdot+");
	probe_due("before it", "GREEN's notation", green->asnotation, ASNOTATION_DOTPLUS);
	leak[I_BLUE] = IMPORT_FROM(FROM("GREEN"));
	tree_commit_recorded(NULL);
	probe_due("after it", "GREEN's export route target another than AS2 0:7",
		  !rt_one_is(policy->rtlist[BGP_VPN_POLICY_DIR_TOVPN], &eval), false);
	probe_due("after it", "BLUE's import route target another than AS2 0:7",
		  !rt_one_is(blue->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN], &eval),
		  false);
	probe_end_case("the route target of an RD", "AS 0 in asdot+");
	tree_reset();
}

/*
 * After each group of cases: the record of copies agrees with the
 * references of the copies the leak functions made (bgp_copy.h), every
 * link's copy is in a table, no copy was set twice and no source freed
 * while copies held it.
 */
/*
 * RED's export map takes the route target its policy added away and
 * leaves a site of origin: the copy is withdrawn, and the attribute's
 * lists are freed by the flush of the attribute, once.
 */
static void export_map_rt_case(void)
{
	static const char policy[] = "RED-EXPORT-EC";
	struct bgp_path_info *pi = red_network_exported("10.17.1.0/24");

	assert(pi);
	policy_put(policy, "accept add-soo 65001:6 remove-rt 65001:9");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);

	probe_call("RED's network exported through a map that deletes the route target");
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 1);
	ecom_watch_start();
	vpn_leak_from_vrf_update(def, red, pi);
	ecom_watch_end();
	run_queues();
	probe_due("after it", "the flushes that met a list freed before them", flushes_of_freed, 0);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("the extended communities of an export", "the map deletes the route target");

	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	red_end();
}

/*
 * RED's export map sets no extended community: the copy is withdrawn, and
 * the list the policy added goes when the map drops it, at each export.
 */
static void export_map_none_case(void)
{
	static const char policy[] = "RED-EXPORT-EC";
	struct bgp_path_info *pi = red_network_exported("10.17.2.0/24");
	size_t lists;

	assert(pi);
	policy_put(policy, "accept set-extended-community none");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();

	probe_call("RED's network exported again through a map that sets no extended community");
	probe_due("before it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	lists = MTYPE_ECOMMUNITY->n_alloc;
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the extended communities held beyond those before it",
		  MTYPE_ECOMMUNITY->n_alloc - lists, 0);
	probe_due("after it", "the network's copy", copies_of(pi, "65001:7", false), 0);
	probe_end_case("the extended communities of an export", "the map sets none");

	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	red_end();
}

static void copy_audit(const char *after)
{
	struct bgp_copy_audit audit;

	probe_call("the audit of the record of copies");
	bgp_copy_audit(&audit, NULL, NULL);
	probe_due(after, "the errors", bgp_copy_audit_errors(&audit), 0);
	probe_due(after, "the copies set twice", audit.relinks, 0);
	probe_due(after, "the sources freed while copies held them", audit.sources_freed, 0);
	probe_due(after, "the links whose copy is in no table walked", audit.links_not_found, 0);
	probe_due(after, "RED's copies a rebuild's", oracle_check(after), true);
	probe_end_case("the copy record", after);
}

/*
 * The paths and events outside an update that reach RED's export: RED
 * exports 65001:9 under 65001:7 with the label 100 (RED_LEAKS), has the
 * router ID 192.0.2.7 and the iBGP neighbor 192.0.2.9 in IPv4 unicast.
 */
#define RED_NEIGHBOR                                                                              \
	"\"router-id\":\"192.0.2.7\",\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65001}]"

static struct peer *red_peer;

/* The passes of the export, counted where each pass plans its copies. */
static uint64_t export_passes;

unsigned int __wrap_bgp_vpn_export_plan(const struct bgp_vpn_export_outcome *outcome,
					const struct bgp_vpn_export_have *have, unsigned int n,
					struct bgp_vpn_export_op *ops)
{
	export_passes++;
	return __real_bgp_vpn_export_plan(outcome, have, n, ops);
}

/* The writes of an attribute of a path in a table. */
static unsigned int attr_writes;

void __wrap_bgp_path_attr_set(struct bgp_dest *dest, struct bgp_path_info *pi, struct attr *attr,
			      unsigned int how)
{
	attr_writes++;
	__real_bgp_path_attr_set(dest, pi, attr, how);
}

static void red_with_neighbor(void)
{
	leak[I_RED] = RED_LEAKS;
	more[I_RED] = RED_NEIGHBOR;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	red_peer = lookup(red, "192.0.2.9");
	assert(red_peer);
}

/* The live path of prefix in RED that from sent, flagged flag where it is not 0. */
static struct bgp_path_info *red_path_of(const char *prefix, struct peer *from, uint32_t flag)
{
	struct bgp_path_info *pi, *found = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    (!flag || CHECK_FLAG(pi->flags, flag)))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

/* prefix as from, a neighbor of RED, sends it: hop the next hop, the communities given. */
static struct bgp_path_info *red_receive_by(struct peer *from, const char *prefix,
					    struct in_addr hop, struct community *com,
					    struct ecommunity *ecom)
{
	struct attr attr;
	struct bgp_attr_section section;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_attr_default_set(&attr, red, BGP_ORIGIN_IGP);
	attr.nexthop = hop;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	if (com)
		bgp_attr_set_community(&attr, community_intern(com));
	if (ecom)
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, &p, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
	return red_path_of(prefix, from, 0);
}

/* The same with itself the next hop. */
static struct bgp_path_info *red_receive_from(struct peer *from, const char *prefix,
					      struct community *com, struct ecommunity *ecom)
{
	return red_receive_by(from, prefix, from->connection->su.sin.sin_addr, com, ecom);
}

/* prefix from RED's neighbor, with the communities given (NULL: none); its path. */
static struct bgp_path_info *red_receive(const char *prefix, struct community *com,
					 struct ecommunity *ecom)
{
	return red_receive_from(red_peer, prefix, com, ecom);
}

static void red_withdraw_from(struct peer *from, const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_withdraw(from, &p, 0, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL,
		     NULL, 0);
}

static void red_withdraw(const char *prefix)
{
	red_withdraw_from(red_peer, prefix);
}

/* The copies of pi under RED's RD, 99 for no path. */
static uint64_t red_copies(const struct bgp_path_info *pi)
{
	return pi ? (uint64_t)copies_of(pi, "65001:7", false) : 99;
}

/*
 * A path flagged UPA is announced to UPA neighbors only, which the VPN
 * families never have: it has no copy, whichever entry passes it.
 */
static struct ecommunity *upa_extcommunity_flags(uint8_t flags)
{
	struct ecommunity_val eval = { .val = { ECOMMUNITY_ENCODE_OPAQUE,
						ECOMMUNITY_OPAQUE_SUBTYPE_UPA, flags, 0, 192, 0, 2,
						9 } };
	struct ecommunity *ecom = ecommunity_new();

	ecommunity_add_val(ecom, &eval, false, false);
	return ecom;
}

static struct ecommunity *upa_extcommunity(void)
{
	return upa_extcommunity_flags(0);
}

static void upa_received_case(void)
{
	struct bgp_path_info *pi;

	red_with_neighbor();
	probe_call("10.17.1.0/24 from RED's neighbor with the UPA extended community");
	pi = red_receive("10.17.1.0/24", NULL, upa_extcommunity());
	assert(pi);
	probe_due("after it", "the path flagged UPA", CHECK_FLAG(pi->flags, BGP_PATH_UPA) != 0,
		  true);
	probe_due("after it", "the path's copies", red_copies(pi), 0);
	probe_end_case("a UPA path", "received");

	probe_call("the walk of RED's family over the received UPA path");
	vpn_leak_from_vrf_withdraw(def, red, pi);
	__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	probe_due("after it", "the path's copies", red_copies(pi), 0);
	probe_end_case("a UPA path", "received, the walk of the family");

	probe_call("an update of the received UPA path held, then the hold released");
	vpn_leak_from_vrf_withdraw(def, red, pi);
	vpn_leak_hold_take();
	vpn_leak_from_vrf_update(def, red, pi);
	vpn_leak_hold_release();
	probe_due("after it", "the path's copies", red_copies(pi), 0);
	probe_end_case("a UPA path", "received, held and released");

	red_withdraw("10.17.1.0/24");
	red_end();
}

/* pi is flagged as due: as a UPA path, and with its D-bit honored. */
static void upa_flags_due(const struct bgp_path_info *pi, bool upa, bool drop)
{
	probe_due("after it", "the path flagged UPA", CHECK_FLAG(pi->flags, BGP_PATH_UPA) != 0,
		  upa);
	probe_due("after it", "the path flagged with the D-bit",
		  CHECK_FLAG(pi->flags, BGP_PATH_UPA_DROP) != 0, drop);
}

/*
 * The peer announces the prefix again without the first path being reaped:
 * whether the path is a UPA path follows each announcement, and its copy
 * follows that.
 */
static void upa_replaced_case(void)
{
	struct bgp_path_info *pi;

	red_with_neighbor();
	pi = red_receive("10.17.2.0/24", NULL, upa_extcommunity());
	assert(pi && red_copies(pi) == 0);
	probe_call("a received UPA path replaced by an announcement without the community");
	probe_due("after it", "the same path", red_receive("10.17.2.0/24", NULL, NULL) == pi, true);
	upa_flags_due(pi, false, false);
	probe_due("after it", "the path's copies", red_copies(pi), 1);
	probe_end_case("a UPA path", "replaced by a route");

	pi = red_receive("10.17.4.0/24", NULL, NULL);
	assert(pi);
	probe_call("a received route replaced by a UPA announcement");
	probe_due("before it", "the path's copies", red_copies(pi), 1);
	probe_due("after it", "the same path",
		  red_receive("10.17.4.0/24", NULL, upa_extcommunity()) == pi, true);
	upa_flags_due(pi, true, false);
	probe_due("after it", "the path's copies", red_copies(pi), 0);
	probe_end_case("a UPA path", "in place of a route");
	red_withdraw("10.17.4.0/24");

	pi = red_receive("10.17.5.0/24", NULL, upa_extcommunity());
	assert(pi);

	probe_call("the UPA path withdrawn and announced as a route before its reap");
	red_withdraw("10.17.5.0/24");
	probe_due("after it", "the same path", red_receive("10.17.5.0/24", NULL, NULL) == pi, true);
	upa_flags_due(pi, false, false);
	probe_due("after it", "the path's copies", red_copies(pi), 1);
	probe_end_case("a UPA path", "withdrawn and announced again as a route");
	red_withdraw("10.17.2.0/24");
	red_withdraw("10.17.5.0/24");
	red_end();
}

/*
 * The D-bit of an announcement counts from a neighbor with UPA only, and
 * follows each announcement as well.
 */
static void upa_drop_case(void)
{
	struct bgp_path_info *pi;

	red_with_neighbor();
	probe_call("a UPA announcement with the D-bit from a neighbor without UPA");
	pi = red_receive("10.17.3.0/24", NULL, upa_extcommunity_flags(BGP_UPA_FLAG_DROP));
	assert(pi);
	upa_flags_due(pi, true, false);
	probe_end_case("the D-bit of a UPA path", "a neighbor without UPA");

	SET_FLAG(red_peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA);
	probe_call("a route, then a UPA announcement with the D-bit, the neighbor with UPA");
	red_receive("10.17.3.0/24", NULL, NULL);
	red_receive("10.17.3.0/24", NULL, upa_extcommunity_flags(BGP_UPA_FLAG_DROP));
	upa_flags_due(pi, true, true);
	probe_end_case("the D-bit of a UPA path", "in place of a route");

	probe_call("the same announcement without the D-bit");
	red_receive("10.17.3.0/24", NULL, upa_extcommunity());
	upa_flags_due(pi, true, false);
	probe_end_case("the D-bit of a UPA path", "gone from the announcement");

	probe_call("the D-bit again, then a route");
	red_receive("10.17.3.0/24", NULL, upa_extcommunity_flags(BGP_UPA_FLAG_DROP));
	red_receive("10.17.3.0/24", NULL, NULL);
	upa_flags_due(pi, false, false);
	probe_end_case("the D-bit of a UPA path", "replaced by a route");
	UNSET_FLAG(red_peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA);
	red_withdraw("10.17.3.0/24");
	red_end();
}

#define UPA_AGGREGATE                                                                             \
	"\"aggregate\":[{\"prefix\":\"10.18.0.0/16\","                                            \
	"\"unreachable-prefix-announcement\":{\"enabled\":true}}]"

static void upa_aggregate_case(void)
{
	struct bgp_path_info *upa;

	red_with_neighbor();
	unicast[I_RED] = UPA_AGGREGATE "," NETWORKS(NETWORK("10.18.1.0/24"));
	tree_setup();
	run_queues();
	unicast[I_RED] = UPA_AGGREGATE;
	tree_setup();
	run_queues();
	upa = red_path_of("10.18.1.0/24", red->peer_self, BGP_PATH_UPA);
	probe_call("the walk of RED's family after its aggregate with UPA lost its contributor");
	probe_due("before it", "the aggregate's UPA path of the contributor", !!upa, true);
	__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	probe_due("after it", "the UPA path's copies", red_copies(upa), 0);
	probe_end_case("a UPA path", "of an aggregate, the walk of the family");
	red_end();
}

/*
 * The long-lived stale mark of a neighbor's paths changes their attribute:
 * the copy of a marked path carries LLGR_STALE after the mark, one pass
 * for it, and a path with NO_LLGR, which the mark skips, keeps its copy as
 * it was.
 */
static bool has_community(const struct attr *attr, uint32_t value)
{
	return bgp_attr_get_community(attr) &&
	       community_include(bgp_attr_get_community(attr), value);
}

static void llgr_stale_case(void)
{
	struct community *no_llgr = community_new();
	struct bgp_path_info *plain, *kept, *copy;
	struct attr *kept_attr;

	community_add_val(no_llgr, COMMUNITY_NO_LLGR);
	red_with_neighbor();
	plain = red_receive("10.19.1.0/24", NULL, NULL);
	kept = red_receive("10.19.2.0/24", no_llgr, NULL);
	run_queues();
	assert(plain && kept);
	probe_call("the long-lived stale mark of the paths of RED's neighbor");
	probe_due("before it", "the copy of the path without a community", !!the_copy(plain), true);
	probe_due("before it", "the copy of the path with NO_LLGR", !!the_copy(kept), true);
	kept_attr = the_copy(kept) ? the_copy(kept)->attr : NULL;
	export_passes = 0;
	bgp_set_llgr_stale(red_peer, AFI_IP, SAFI_UNICAST);
	copy = the_copy(plain);
	probe_due("after it", "the path marked", has_community(plain->attr, COMMUNITY_LLGR_STALE),
		  true);
	probe_due("after it", "its copy with LLGR_STALE",
		  copy && has_community(copy->attr, COMMUNITY_LLGR_STALE), true);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_due("after it", "the copy of the path with NO_LLGR as it was",
		  the_copy(kept) && the_copy(kept)->attr == kept_attr, true);
	probe_end_case("the long-lived stale mark", "a path and one with NO_LLGR");

	red_withdraw("10.19.1.0/24");
	red_withdraw("10.19.2.0/24");
	red_end();
}

/*
 * A redistribution metric is written into the redistributed paths held.
 * Without a registration in zebra nothing else passes them: the copy
 * follows the metric inside its commit. With one, the commit ends the
 * registration and withdraws the paths, zebra sends them again: no copy
 * of the new metric is made in between.
 */
#define REDIST_KERNEL		"\"redistribute\":[{\"protocol\":\"kernel\"}]"
#define REDIST_KERNEL_METRIC(m) "\"redistribute\":[{\"protocol\":\"kernel\",\"metric\":" #m "}]"

static void red_kernel_registered(bool registered)
{
	bgp_zclient_redist_write(red, AFI_IP, ZEBRA_ROUTE_KERNEL, 0, registered);
}

static uint64_t copy_med(const struct bgp_path_info *pi)
{
	struct bgp_path_info *copy = pi ? the_copy(pi) : NULL;

	return copy ? copy->attr->med : 99;
}

static void redistribute_metric_case(void)
{
	union g_addr nexthop = { .ipv4.s_addr = htonl(0xc000020a) };
	struct bgp_path_info *pi;
	struct prefix p;

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	unicast[I_RED] = REDIST_KERNEL;
	tree_setup();
	assert(str2prefix("10.20.1.0/24", &p));
	bgp_redistribute_add(red, &p, &nexthop, 0, NEXTHOP_TYPE_IPV4, 0, BLACKHOLE_UNSPEC, 0,
			     ZEBRA_ROUTE_KERNEL, 0, 0, 0, NULL);
	run_queues();
	pi = red_path("10.20.1.0/24", BGP_ROUTE_REDISTRIBUTE);
	assert(pi);

	probe_call("the redistribution metric 7 set, no registration in zebra");
	red_kernel_registered(false);
	probe_due("before it", "the copy's MED", copy_med(pi), 0);
	unicast[I_RED] = REDIST_KERNEL_METRIC(7);
	tree_setup();
	probe_due("after it", "the path's MED", pi->attr->med, 7);
	probe_due("after it", "the copy's MED", copy_med(pi), 7);
	probe_end_case("a redistribution metric", "set without a registration");

	probe_call("the redistribution metric unset, no registration in zebra");
	red_kernel_registered(false);
	unicast[I_RED] = REDIST_KERNEL;
	tree_setup();
	probe_due("after it", "the path's MED", pi->attr->med, 0);
	probe_due("after it", "the copy's MED", copy_med(pi), 0);
	probe_end_case("a redistribution metric", "unset without a registration");

	probe_call("the redistribution metric 9 set, registered in zebra");
	red_kernel_registered(true);
	unicast[I_RED] = REDIST_KERNEL_METRIC(9);
	tree_setup();
	probe_due("after it", "RED's copies of the prefix", red_exports_of("10.20.1.0/24"), 0);
	probe_end_case("a redistribution metric", "set with a registration");

	red_kernel_registered(false);
	red_end();
}

/* A write of the source pi that leaves the attribute of its copy: is that marked, and where does it go */
static void source_moved(struct bgp_path_info *pi, const struct attr *had, bool moves,
			 const char *way)
{
	struct bgp_path_info *copy = the_copy(pi);
	struct bgp_path_way goes;
	struct prefix wanted;

	assert(copy && str2prefix(way, &wanted));
	goes = bgp_path_way(copy);
	probe_due("after it", "the copy's attribute the one it had", copy->attr == had, true);
	probe_due("after it", "the copy marked as changed",
		  !!CHECK_FLAG(copy->flags, BGP_PATH_ATTR_CHANGED), moves);
	probe_due("after it", "the copy goes where the source goes",
		  prefix_same(&goes.address, &wanted), true);
	run_queues();
	probe_due("behind the selection", "the copy marked as changed",
		  !!CHECK_FLAG(copy->flags, BGP_PATH_ATTR_CHANGED), false);
}

static void source_written(struct bgp_path_info *pi, const char *global, ifindex_t link)
{
	struct attr attr;

	bgp_attr_dup_into(&attr, pi->attr);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	assert(inet_pton(AF_INET6, global, &attr.mp_nexthop_global) == 1);
	assert(inet_pton(AF_INET6, "fe80::2", &attr.mp_nexthop_local) == 1);
	attr.nh_lla_ifindex = link;
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	vpn_leak_from_vrf_update(def, red, pi);
}

/*
 * RED's export has a next hop for others, so its copies keep their attribute
 * whatever the source does. A source without an entry moves: to another gateway,
 * to another link of the same one, and with another global address beside it.
 */
static void copy_moves_case(void)
{
	union g_addr nexthop = { .ipv4.s_addr = htonl(0xc000020a) };
	struct vpn_policy *policy = &red->vpn_policy[AFI_IP];
	struct bgp_path_info *pi;
	struct attr *had;
	struct prefix p;

	leak[I_RED] = RED_LEAKS;
	unicast[I_RED] = REDIST_KERNEL;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	assert(str2prefix("10.20.2.0/24", &p));
	bgp_redistribute_add(red, &p, &nexthop, 5, NEXTHOP_TYPE_IPV4_IFINDEX, 0, BLACKHOLE_UNSPEC,
			     0, ZEBRA_ROUTE_KERNEL, 0, 0, 0, NULL);
	SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);
	assert(str2prefix("192.0.2.77/32", &policy->tovpn_nexthop));
	__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	run_queues();
	pi = red_path("10.20.2.0/24", BGP_ROUTE_REDISTRIBUTE);
	assert(pi && the_copy(pi));
	/* held, so that its address is not another attribute's */
	had = bgp_attr_intern(the_copy(pi)->attr);
	assert(had->nexthop.s_addr == policy->tovpn_nexthop.u.prefix4.s_addr);

	probe_call("the source over another gateway");
	nexthop.ipv4.s_addr = htonl(0xc000020b);
	bgp_redistribute_add(red, &p, &nexthop, 5, NEXTHOP_TYPE_IPV4_IFINDEX, 0, BLACKHOLE_UNSPEC,
			     0, ZEBRA_ROUTE_KERNEL, 0, 0, 0, NULL);
	source_moved(pi, had, true, "192.0.2.11/32");
	probe_end_case("a copy with a next hop for others", "the source moves");

	probe_call("the source over another interface");
	bgp_redistribute_add(red, &p, &nexthop, 6, NEXTHOP_TYPE_IPV4_IFINDEX, 0, BLACKHOLE_UNSPEC,
			     0, ZEBRA_ROUTE_KERNEL, 0, 0, 0, NULL);
	probe_due("after it", "the interface that the copy names", the_copy(pi)->attr->nh_ifindex,
		  0);
	source_moved(pi, had, true, "192.0.2.11/32");
	probe_end_case("a copy with a next hop for others", "the interface of the source alone");

	probe_call("the source exported again, as it is");
	vpn_leak_from_vrf_update(def, red, pi);
	source_moved(pi, had, false, "192.0.2.11/32");
	probe_end_case("a copy with a next hop for others", "the source exported again");

	probe_call("the source over a link");
	source_written(pi, "2001:db8::1", 6);
	source_moved(pi, had, true, "fe80::2/128");
	source_written(pi, "2001:db8::1", 7);
	source_moved(pi, had, true, "fe80::2/128");
	probe_end_case("a copy with a next hop for others", "the link of the source alone");

	probe_call("the source with another global address beside the same way");
	source_written(pi, "2001:db8::2", 7);
	source_moved(pi, had, true, "fe80::2/128");
	probe_end_case("a copy with a next hop for others",
		       "the global address of the source alone");

	bgp_attr_unintern(&had);
	UNSET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_NEXTHOP_SET);
	memset(&policy->tovpn_nexthop, 0, sizeof(policy->tovpn_nexthop));
	red_end();
}

/*
 * Every VPN copy carries the base's router ID as its originator ID: a new
 * one, configured or told by zebra, reaches the copies of RED and of the
 * base, each source passed once. The base exports 65001:5 under 65001:5
 * with the label 105, its network 10.21.2.0/24; RED exports 10.21.1.0/24.
 */
#define DEF_LEAKS RD(5) "," EXPORT_RT(RT(5)) ",\"export-label\":105," EXPORT_ON

/* The live path of the network prefix of the base. */
static struct bgp_path_info *base_network(const char *prefix)
{
	struct bgp_path_info *pi, *found = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(def->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->sub_type == BGP_ROUTE_STATIC && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = pi;
	bgp_dest_unlock_node(dest);
	return found;
}

/* The copy of pi under rd_text, NULL for none or more than one. */
static struct bgp_path_info *copy_under(const struct bgp_path_info *pi, const char *rd_text)
{
	const struct prefix *p = bgp_dest_get_prefix(pi->net);
	struct bgp_path_info *child, *found = NULL;
	struct bgp_dest *dest;
	struct prefix_rd rd;
	int n = 0;

	assert(str2prefix_rd(rd_text, &rd));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, p, &rd);
	if (!dest)
		return NULL;
	for (child = bgp_dest_get_bgp_path_info(dest); child; child = child->next)
		if (!CHECK_FLAG(child->flags, BGP_PATH_REMOVED) && child->extra &&
		    child->extra->vrfleak && child->extra->vrfleak->parent == pi) {
			found = child;
			n++;
		}
	bgp_dest_unlock_node(dest);
	return n == 1 ? found : NULL;
}

/* The copy of pi under rd_text has the originator ID id. */
static bool originated_by(const struct bgp_path_info *pi, const char *rd_text, const char *id)
{
	struct bgp_path_info *copy = copy_under(pi, rd_text);
	struct in_addr want;

	assert(inet_pton(AF_INET, id, &want) == 1);
	return copy && bgp_attr_exists(copy->attr, BGP_ATTR_ORIGINATOR_ID) &&
	       copy->attr->originator_id.s_addr == want.s_addr;
}

static void zebra_router_id(const char *id)
{
	struct prefix p;

	assert(str2prefix(id, &p));
	bgp_router_id_zebra_bump(VRF_DEFAULT, &p);
}

static void router_id_case(void)
{
	struct bgp_path_info *red_pi, *def_pi;
	struct in_addr same;

	export_walks = true;
	def_leak = DEF_LEAKS;
	def_unicast = NETWORKS(NETWORK("10.21.2.0/24"));
	red_pi = red_network_exported("10.21.1.0/24");
	def_pi = base_network("10.21.2.0/24");
	assert(red_pi && def_pi);

	probe_call("the base's router ID 192.0.2.21 configured");
	probe_due("before it", "RED's copy from 192.0.2.1",
		  originated_by(red_pi, "65001:7", "192.0.2.1"), true);
	probe_due("before it", "the base's copy from 192.0.2.1",
		  originated_by(def_pi, "65001:5", "192.0.2.1"), true);
	export_passes = 0;
	def_rid = "192.0.2.21";
	tree_setup();
	probe_due("after it", "RED's copy from 192.0.2.21",
		  originated_by(red_pi, "65001:7", "192.0.2.21"), true);
	probe_due("after it", "the base's copy from 192.0.2.21",
		  originated_by(def_pi, "65001:5", "192.0.2.21"), true);
	probe_due("after it", "the passes of the export", export_passes, 2);
	probe_end_case("the base's router ID", "configured");

	probe_call("the base's router ID configured again, unchanged");
	assert(inet_pton(AF_INET, "192.0.2.21", &same) == 1);
	export_passes = 0;
	bgp_router_id_static_set(def, same);
	probe_due("after it", "the passes of the export", export_passes, 0);
	probe_end_case("the base's router ID", "unchanged");

	/* zebra's router ID taken once the configured one goes */
	zebra_router_id("192.0.2.22/32");
	def_rid = NULL;
	tree_setup();
	probe_call("the base's router ID 192.0.2.23 from zebra");
	probe_due("before it", "the base's copy from 192.0.2.22",
		  originated_by(def_pi, "65001:5", "192.0.2.22"), true);
	export_passes = 0;
	zebra_router_id("192.0.2.23/32");
	probe_due("after it", "RED's copy from 192.0.2.23",
		  originated_by(red_pi, "65001:7", "192.0.2.23"), true);
	probe_due("after it", "the base's copy from 192.0.2.23",
		  originated_by(def_pi, "65001:5", "192.0.2.23"), true);
	probe_due("after it", "the passes of the export", export_passes, 2);
	probe_end_case("the base's router ID", "from zebra");

	export_walks = false;
	red_end();
	zebra_router_id("0.0.0.0/32");
}

/*
 * A source without a valid next hop has no copy, whichever entry passes
 * it, as its next hop has no forwarding: VALID is flagged by hand here as
 * the check of a next hop leaves it. With the automatic label pending such
 * a source asks for the label and waits, as one kept as history does.
 */
static void export_invalid_case(void)
{
	struct bgp_path_info *pi = red_network_exported("10.22.1.0/24");

	assert(pi);
	probe_call("RED's network without a valid next hop, exported");
	probe_due("before it", "the network's copy", red_copies(pi), 1);
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the network's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop", "exported");

	probe_call("the walk of RED's family over the network without a valid next hop");
	vpn_leak_from_vrf_withdraw(def, red, pi);
	__real_vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	probe_due("after it", "the network's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop", "the walk of the family");

	probe_call("an update of the network without a valid next hop held, then released");
	vpn_leak_from_vrf_withdraw(def, red, pi);
	vpn_leak_hold_take();
	vpn_leak_from_vrf_update(def, red, pi);
	vpn_leak_hold_release();
	probe_due("after it", "the network's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop", "held and released");

	probe_call("RED's network with a valid next hop again, exported");
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the network's copy", red_copies(pi), 1);
	probe_end_case("a source without a valid next hop", "valid again, exported");
	red_end();
}

static void export_invalid_label_case(void)
{
	struct bgp_path_info *pi;

	unicast[I_RED] = NETWORKS(NETWORK("10.22.2.0/24"));
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	bgp_static_add(red);
	run_queues();
	pi = red_path("10.22.2.0/24", BGP_ROUTE_STATIC);
	assert(pi);
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);

	probe_call("RED exports with an automatic label, its only network not valid");
	red_label_request = NULL;
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL_AUTO "," EXPORT_ON;
	export_walks = true;
	tree_setup();
	run_queues();
	probe_due("after it", "the automatic label asked for", !!red_label_request, true);
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.22.2.0/24"),
		  true);
	probe_due("after it", "the network's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop", "the automatic label asked for");

	probe_call("the label given");
	if (red_label_request)
		red_label_request(200, &red->vpn_policy[AFI_IP], true);
	export_walks = false;
	run_queues();
	probe_due("after it", "the prefix waiting for a label", waiting_for_label("10.22.2.0/24"),
		  false);
	probe_due("after it", "the network's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop", "the label's grant");
	red_end();
}

/* The import of bgp of a type-5 route of prefix, as the default instance has it from peer3. */
struct type5_import {
	struct bgp_dest *evpn_dest, *dest;
	struct bgp_path_info *parent, *pi;
};

static struct type5_import type5_import_make(struct bgp *bgp, const char *prefix,
					     const char *rd_text)
{
	struct prefix evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct type5_import im;
	struct prefix_rd rd;
	struct attr attr;
	struct prefix p;

	assert(str2prefix(prefix, &p) && str2prefix_rd(rd_text, &rd));
	evp.u.prefix_evpn.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp.u.prefix_evpn.prefix_addr.ip_prefix_length = p.prefixlen;
	SET_IPADDR_V4(&evp.u.prefix_evpn.prefix_addr.ip);
	evp.u.prefix_evpn.prefix_addr.ip.ipaddr_v4 = p.u.prefix4;
	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = htonl(0xc0000203);
	attr.mp_nexthop_len = 0;
	im.evpn_dest = bgp_afi_node_get(def->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN, &evp,
					&rd);
	im.parent = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer3, bgp_attr_intern(&attr),
			      im.evpn_dest);
	bgp_path_info_flags_init(im.parent, BGP_PATH_VALID);
	bgp_path_info_add(im.evpn_dest, im.parent);

	im.dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	im.pi = info_make(im.parent->type, BGP_ROUTE_IMPORTED, 0, im.parent->peer,
			  bgp_attr_intern(&attr), im.dest);
	bgp_path_info_flags_init(im.pi, BGP_PATH_VALID);
	bgp_path_info_extra_get(im.pi)->vrfleak =
		XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK, sizeof(struct bgp_path_info_extra_vrfleak));
	bgp_path_info_leak_parent_set(im.pi, im.parent, BGP_COPY_EVPN_IMPORT, 0);
	bgp_path_info_add(im.dest, im.pi);
	return im;
}

static void type5_import_end(struct bgp *bgp, struct type5_import *im)
{
	vpn_leak_from_vrf_withdraw(def, bgp, im->pi);
	run_queues();
	bgp_path_info_reap(im->dest, im->pi);
	bgp_dest_unlock_node(im->dest);
	bgp_path_info_reap(im->evpn_dest, im->parent);
	bgp_dest_unlock_node(im->evpn_dest);
}

/*
 * RED's import of a type-5 route of 192.0.2.3, made as bgpd makes it
 * (bgp_create_evpn_bgp_path_info()). Its gateway IP not resolved leaves it
 * without VALID. A copy that descends from an EVPN route is not checked for
 * its own next hop: with a copy it would be announced.
 */
static void export_invalid_evpn_case(void)
{
	struct type5_import im;
	struct bgp_path_info *pi;

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	im = type5_import_make(red, "10.22.3.0/24", "65001:3");
	pi = im.pi;

	probe_call("RED's import of a type-5 route, its gateway IP resolved, exported");
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the import's copy", red_copies(pi), 1);
	probe_end_case("a source without a valid next hop",
		       "an EVPN import, its gateway IP resolved");

	probe_call("the import's gateway IP not resolved, exported");
	bgp_path_info_unset_flag(im.dest, pi, BGP_PATH_VALID);
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the import's copy", red_copies(pi), 0);
	probe_end_case("a source without a valid next hop",
		       "an EVPN import, its gateway IP not resolved");

	type5_import_end(red, &im);
	red_end();
}

/*
 * GREEN imports from RED, with the EVPN forwarding of the route itself and not by RED's
 * device. RED has a type-5 route with a gateway IP. The gateway is
 * an address of RED: GREEN's copy depends on what RED's import depends on, whatever
 * GREEN has under that address.
 */
static void leaked_gateway_case(void)
{
	struct bgp_route_evpn *overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
	struct bgp_path_info *copy;
	struct bgp *importer;
	struct type5_import im;
	struct attr attr;

	made[I_GREEN] = true;
	leak[I_RED] = RD(7);
	leak[I_GREEN] = IMPORT_FROM("{\"instance\":\"RED\",\"evpn-route-next-hop\":\"direct\"}");
	tree_setup();
	importer = bgp_lookup_by_name("GREEN");
	assert(importer);
	red->vrf_id = FAKE_VRF_ID;
	importer->vrf_id = FAKE_VRF_ID + 1;
	im = type5_import_make(red, "10.22.4.0/24", "65001:3");
	overlay->type = OVERLAY_INDEX_GATEWAY_IP;
	assert(str2ipaddr("10.9.9.9", &overlay->gw_ip) == 0);
	bgp_attr_dup_into(&attr, im.pi->attr);
	bgp_attr_set_evpn_overlay(&attr, overlay);
	bgp_path_attr_set(im.dest, im.pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	bgp_path_nht_sync(im.pi);

	probe_call("RED's import of a type-5 route with a gateway IP, imported in GREEN");
	vpn_leak_from_vrf_update(def, red, im.pi);
	run_queues();
	copy = path_in(importer, "10.22.4.0/24", BGP_ROUTE_IMPORTED);
	probe_due("after it", "GREEN's copy", !!copy, true);
	probe_due("after it", "RED's import has an entry of RED",
		  im.pi->nexthop && im.pi->nexthop->bgp == red, true);
	probe_due("after it", "GREEN's copy is on that entry",
		  copy && copy->nexthop && copy->nexthop == im.pi->nexthop, true);
	probe_end_case("a gateway IP", "leaked to another instance");

	type5_import_end(red, &im);
	importer->vrf_id = VRF_UNKNOWN;
	red_end();
}

/*
 * RED's export map sets the MED to the IGP metric of the source's next hop
 * ("set metric igp"). An answer of zebra that changes only that metric
 * passes each source of the entry once, its copy on the same entry adds no
 * pass. A network of a tenant is passed by the walk of its prefix after the
 * answer, not by the entry's. The answer is written into the entry by hand.
 */
static void next_hop_answer(struct bgp_nexthop_cache *bnc, uint32_t metric, uint16_t changes)
{
	SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	bnc->nexthop_num = 1;
	bnc->metric = metric;
	bnc->change_flags = changes;
	export_passes = 0;
	evaluate_paths(bnc);
}

static void next_hop_metric_case(void)
{
	static const char policy[] = "RED-EXPORT-IGP";
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *pi;

	policy_put(policy, "accept set-metric igp");
	red_with_neighbor();
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);
	pi = red_receive("10.23.1.0/24", NULL, NULL);
	run_queues();
	assert(pi && pi->nexthop && LIST_EMPTY(&pi->nexthop->peers));
	bnc = pi->nexthop;
	next_hop_answer(bnc, 10, 0);
	vpn_leak_from_vrf_update(def, red, pi);

	probe_call("the metric of the path's next hop from 10 to 30, nothing else changed");
	probe_due("before it", "the copy's MED", copy_med(pi), 10);
	probe_due("before it", "the copy on the path's next hop entry",
		  the_copy(pi) && the_copy(pi)->nexthop == bnc, true);
	next_hop_answer(bnc, 30, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the copy's MED", copy_med(pi), 30);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_end_case("the metric of a next hop", "changed alone");

	probe_call("the metric from 30 to 40, the resolution changed as well");
	next_hop_answer(bnc, 40, BGP_NEXTHOP_METRIC_CHANGED | BGP_NEXTHOP_CHANGED);
	probe_due("after it", "the copy's MED", copy_med(pi), 40);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_end_case("the metric of a next hop", "changed with the resolution");

	probe_call("the resolution changed, the metric not");
	next_hop_answer(bnc, 40, BGP_NEXTHOP_CHANGED);
	probe_due("after it", "the passes of the export", export_passes, 0);
	probe_end_case("the metric of a next hop", "unchanged, the resolution changed");

	probe_call("the metric from 40 to 50, RED without an export map");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	vpn_leak_from_vrf_update(def, red, pi);
	next_hop_answer(bnc, 50, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the copy's MED", copy_med(pi), 0);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_end_case("the metric of a next hop", "changed, no export map");

	red_withdraw("10.23.1.0/24");
	red_end();
}

/* The network pi of bgp on an entry of the import check, as with the check on. */
static struct bgp_nexthop_cache *import_checked(struct bgp *bgp, struct bgp_path_info *pi)
{
	SET_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK);
	bgp_path_nht_sync(pi);
	assert(pi->nexthop && CHECK_FLAG(pi->nexthop->flags, BGP_STATIC_ROUTE));
	return pi->nexthop;
}

static void import_check_off(struct bgp *bgp, struct bgp_path_info *pi)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_IMPORT_CHECK);
	bgp_unlink_nexthop(pi);
}

static void next_hop_metric_network_case(void)
{
	struct bgp_path_info *red_pi, *def_pi;

	def_leak = DEF_LEAKS;
	def_unicast = NETWORKS(NETWORK("10.23.3.0/24"));
	red_pi = red_network_exported("10.23.2.0/24");
	def_pi = base_network("10.23.3.0/24");
	assert(red_pi && def_pi);

	probe_call("the metric of the import check's entry of RED's network");
	next_hop_answer(import_checked(red, red_pi), 30, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_end_case("the metric of a next hop", "a network of a tenant, import-checked");
	import_check_off(red, red_pi);

	probe_call("the metric of the import check's entry of the base's network");
	next_hop_answer(import_checked(def, def_pi), 30, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the passes of the export", export_passes, 1);
	probe_end_case("the metric of a next hop", "a network of the base, import-checked");
	import_check_off(def, def_pi);
	red_end();
}

/*
 * A next hop's answers go past a path that is withdrawn, kept by dampening
 * as history or not reaped yet. The announcement that brings the path back,
 * the same as before or another, gives it the state of its next hop as it
 * is then: valid or not, its metric, and so its copy. RED's neighbor is an
 * eBGP one here, RED dampens and one flap does not suppress, and its export
 * map sets the MED to the metric.
 */
#define RED_EBGP_NEIGHBOR                                                                         \
	"\"router-id\":\"192.0.2.7\",\"ebgp-requires-policy\":false,"                             \
	"\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":65009}]"
#define DAMPING_HISTORY                                                                           \
	"\"dampening\":{\"enabled\":true,\"half-life\":1,\"reuse-threshold\":750,"                \
	"\"suppress-threshold\":2000,\"max-suppress-time\":1}"

static void next_hop_answered_away_case(void)
{
	static const char policy[] = "RED-EXPORT-IGP";
	struct community *com = community_new();
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *pi;

	community_add_val(com, 0xfde90001);
	policy_put(policy, "accept set-metric igp");
	leak[I_RED] = RED_LEAKS;
	more[I_RED] = RED_EBGP_NEIGHBOR;
	unicast[I_RED] = DAMPING_HISTORY;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	red_peer = lookup(red, "192.0.2.9");
	assert(red_peer && red_peer->sort == BGP_PEER_EBGP);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);
	pi = red_receive("10.25.1.0/24", NULL, NULL);
	run_queues();
	assert(pi && pi->nexthop && LIST_EMPTY(&pi->nexthop->peers));
	bnc = pi->nexthop;

	probe_call(
		"a path of an unresolved next hop withdrawn, its next hop resolved, the path announced again as it was");
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	vpn_leak_from_vrf_update(def, red, pi);
	red_withdraw("10.25.1.0/24");
	run_queues();
	probe_due("before it", "the path kept as history",
		  !!CHECK_FLAG(pi->flags, BGP_PATH_HISTORY), true);
	next_hop_answer(bnc, 10, BGP_NEXTHOP_CHANGED | BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the same path", red_receive("10.25.1.0/24", NULL, NULL) == pi, true);
	probe_due("after it", "the path kept as history or suppressed",
		  !!CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE), false);
	probe_due("after it", "the path valid", !!CHECK_FLAG(pi->flags, BGP_PATH_VALID), true);
	probe_due("after it", "the path's copies", red_copies(pi), 1);
	probe_due("after it", "the copy's MED", copy_med(pi), 10);
	probe_end_case("a path back from its withdrawal", "from history, its next hop resolved");

	probe_call(
		"the path withdrawn, the metric from 10 to 30, the path announced again as it was");
	run_queues();
	red_withdraw("10.25.1.0/24");
	probe_due("before it", "a change of the metric to announce",
		  !!CHECK_FLAG(pi->flags, BGP_PATH_IGP_CHANGED), false);
	next_hop_answer(bnc, 30, BGP_NEXTHOP_METRIC_CHANGED);
	red_receive("10.25.1.0/24", NULL, NULL);
	probe_due("after it", "the path's metric", bgp_path_igp_metric(pi), 30);
	probe_due("after it", "a change of the metric to announce",
		  !!CHECK_FLAG(pi->flags, BGP_PATH_IGP_CHANGED), true);
	probe_due("after it", "the copy's MED", copy_med(pi), 30);
	probe_end_case("a path back from its withdrawal", "from history, a new metric");
	red_withdraw("10.25.1.0/24");
	unicast[I_RED] = "";
	tree_setup();
	run_queues();
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);

	probe_call(
		"no dampening, a path withdrawn, the metric to 40, another announcement before its reap");
	pi = red_receive("10.25.2.0/24", NULL, NULL);
	run_queues();
	assert(pi && pi->nexthop);
	bnc = pi->nexthop;
	next_hop_answer(bnc, 20, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("before it", "the copy's MED", copy_med(pi), 20);
	red_withdraw("10.25.2.0/24");
	next_hop_answer(bnc, 40, BGP_NEXTHOP_METRIC_CHANGED);
	probe_due("after it", "the same path", red_receive("10.25.2.0/24", com, NULL) == pi, true);
	probe_due("after it", "the path's metric", bgp_path_igp_metric(pi), 40);
	probe_due("after it", "the copy's MED", copy_med(pi), 40);
	probe_end_case("a path back from its withdrawal", "before its reap, a new metric");

	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	red_withdraw("10.25.2.0/24");
	red_end();
}

#define BLUE_LEAKS                                                                                \
	RD(8)                                                                                     \
	"," EXPORT_RT(RT(1)) ",\"export-label\":108," EXPORT_ON "," IMPORT_RT(RT(9)) "," IMPORT_ON

/*
 * The next-hop entries of a route, its VPN copy and the import of that in BLUE,
 * under every sequence of a few events. The entries, the leak and the selection
 * are bgpd's own; an answer is written into the entry by hand. What is due is
 * worked out from the events alone.
 */
#define NHE_PREFIX "10.25.9.1/32"

enum nhe_event {
	NHE_FIRST = 0, /* received by a next hop */
	NHE_SECOND,    /* by another one */
	NHE_ITSELF,    /* by its own address, which is not tracked */
	NHE_WITHDRAWN,
	NHE_SETTLED, /* the selections run, removed paths leave their tables */
	NHE_RULE,    /* the neighbor's single-hop rule turns, nobody is asked */
	NHE_DEVICE,  /* RED's device turns, with the walk of its event */
	NHE_REACHED, /* an answer to the entry of the route */
	NHE_UNREACHED,
	NHE_EVENTS,
};

#define NHE_LENGTH 4

static const char *const nhe_hops[] = { "192.0.2.9", "192.0.2.10", "10.25.9.1" };

/* the route as the events say it is */
static struct {
	int hop; /* of nhe_hops, -1: it is withdrawn */
	bool need;
	bool rule;
	bool device;
	/*
	 * the last answer to each next hop, by its need: an entry keeps it as
	 * long as a path holds it, one that is removed and not settled too
	 */
	bool reached[2][2];
} nhe;

/* The route goes from its next hop. Its copies, if it had any, still hold the entry. */
static void nhe_leaves(void)
{
	if (nhe.hop >= 0 && nhe.hop != NHE_ITSELF && !nhe.device)
		nhe.reached[nhe.hop][nhe.need] = false;
}

static struct bgp_path_info *nhe_route(void)
{
	return red_path_of(NHE_PREFIX, red_peer, 0);
}

static void nhe_answer(bool reached)
{
	struct bgp_path_info *pi = nhe_route();

	if (!pi || !pi->nexthop)
		return;
	nhe.reached[nhe.hop][nhe.need] = reached;
	if (reached) {
		next_hop_answer(pi->nexthop, 10, BGP_NEXTHOP_CHANGED);
		return;
	}
	UNSET_FLAG(pi->nexthop->flags, BGP_NEXTHOP_VALID);
	pi->nexthop->nexthop_num = 0;
	pi->nexthop->change_flags = BGP_NEXTHOP_CHANGED;
	evaluate_paths(pi->nexthop);
}

static void nhe_happens(enum nhe_event event)
{
	struct bgp_path_info *pi;
	struct in_addr hop;

	switch (event) {
	case NHE_FIRST:
	case NHE_SECOND:
	case NHE_ITSELF:
		/* the same route again changes nothing */
		if (nhe.hop != (int)event) {
			nhe_leaves();
			nhe.need = nhe.rule;
		}
		nhe.hop = event;
		assert(inet_pton(AF_INET, nhe_hops[event], &hop) == 1);
		red_receive_by(red_peer, NHE_PREFIX, hop, NULL, NULL);
		return;
	case NHE_WITHDRAWN:
		nhe.hop = -1;
		if (nhe_route())
			red_withdraw(NHE_PREFIX);
		return;
	case NHE_SETTLED:
		run_queues();
		for (int i = 0; i < 4; i++)
			if (i / 2 != nhe.hop || i % 2 != nhe.need)
				nhe.reached[i / 2][i % 2] = false;
		return;
	case NHE_RULE:
		nhe.rule = !nhe.rule;
		COND_FLAG(red_peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK, !nhe.rule);
		return;
	case NHE_DEVICE:
		nhe.device = !nhe.device;
		COND_FLAG(vrf_device[0].flags, IFF_UP, nhe.device);
		pi = nhe_route();
		if (pi)
			vpn_leak_from_vrf_update(def, red, pi);
		return;
	case NHE_REACHED:
	case NHE_UNREACHED:
		nhe_answer(event == NHE_REACHED);
		return;
	case NHE_EVENTS:
		return;
	}
}

/* An entry without a user is one that a path did not let go. */
static bool nhe_entries_used(void)
{
	struct bgp_nexthop_cache *bnc;

	frr_each (bgp_nexthop_cache, &red->nexthop_cache_table[AFI_IP], bnc)
		if (LIST_EMPTY(&bnc->paths) && LIST_EMPTY(&bnc->peers))
			return false;
	return true;
}

/* A copy is on the entry of its source, or on none where it forwards nowhere. */
static const char *nhe_copy_wrong(const struct bgp_path_info *pi, const struct bgp_path_info *copy)
{
	if (!nhe.device)
		return copy->nexthop || CHECK_FLAG(copy->flags, BGP_PATH_VALID)
			       ? "a copy without a device is on no entry and not valid"
			       : NULL;
	if (copy->nexthop != pi->nexthop)
		return "a copy is on the entry of its source";
	return !CHECK_FLAG(copy->flags, BGP_PATH_VALID) ? "a copy is valid as its source" : NULL;
}

static const char *nhe_wrong(void)
{
	const struct bgp_path_info *pi = nhe_route(), *copy, *import;
	struct prefix p;

	if (!nhe_entries_used())
		return "an entry has a user";
	if (!pi != (nhe.hop < 0))
		return "the route is there";
	if (!pi)
		return NULL;
	if (nhe.hop == NHE_ITSELF)
		return pi->nexthop || CHECK_FLAG(pi->flags, BGP_PATH_VALID)
			       ? "a route by its own address is on no entry and not valid"
			       : NULL;
	assert(str2prefix(nhe_hops[nhe.hop], &p));
	if (!pi->nexthop || !prefix_same(&pi->nexthop->prefix, &p))
		return "the route is on the entry of its next hop";
	if (pi->nexthop->must_be_connected != nhe.need)
		return "it is on the one of its neighbor's rule";
	if (!!CHECK_FLAG(pi->flags, BGP_PATH_VALID) != nhe.reached[nhe.hop][nhe.need])
		return "it is valid as the last answer says";
	copy = the_copy(pi);
	if (copy && nhe_copy_wrong(pi, copy))
		return nhe_copy_wrong(pi, copy);
	import = copy ? path_in(blue, NHE_PREFIX, BGP_ROUTE_IMPORTED) : NULL;
	return import ? nhe_copy_wrong(pi, import) : NULL;
}

/* A new start: no route, no entry, the rule and the device there. */
static void nhe_begin(void)
{
	if (nhe_route())
		red_withdraw(NHE_PREFIX);
	run_queues();
	UNSET_FLAG(red_peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK);
	SET_FLAG(vrf_device[0].flags, IFF_UP);
	nhe.hop = -1;
	nhe.need = false;
	memset(nhe.reached, 0, sizeof(nhe.reached));
	nhe.rule = nhe.device = true;
	assert(bgp_nexthop_cache_count(&red->nexthop_cache_table[AFI_IP]) == 0);
}

static void next_hop_inputs_case(void);
static void asked_run(struct bgp *bgp);

#define WRITER_NEIGHBORS(internal, external, more)                                                \
	"\"router-id\":\"192.0.2.7\",\"group\":[{\"name\":\"g\"" more "}],\"neighbor\":["         \
	"{\"address\":\"192.0.2.9\",\"remote-as\":65001" internal "},"                            \
	"{\"address\":\"192.0.2.10\",\"remote-as\":65009,\"group\":\"g\"" external "}]"
#define WRITER_CLIENT ",\"address-family\":{\"ipv4-unicast\":{\"route-reflector-client\":true}}"

/*
 * Every setting that a next-hop question reads, committed and taken back: who
 * writes it says so, for the neighbor or the instance.
 */
static void next_hop_writers_case(void)
{
#define CHECKED	  (1U << BGP_NHT_INPUT_IMPORT_CHECK)
#define CONNECTED (1U << BGP_NHT_INPUT_CONNECTED)
#define CAPABLE	  (1U << BGP_NHT_INPUT_CAPABILITY)
#define CLIENT	  (1U << BGP_NHT_INPUT_CLIENT)
	static const struct {
		const char *what, *tree;
		/* of the internal neighbor and of the external one */
		unsigned int internal, external;
	} writers[] = {
		{ "the connected check of the instance",
		  "\"ebgp-next-hop-connected-check\":false," WRITER_NEIGHBORS("", "", ""),
		  CONNECTED, CONNECTED },
		{ "the connected check of a neighbor",
		  WRITER_NEIGHBORS("", ",\"connected-check\":false", ""), 0, CONNECTED },
		{ "the connected check of its group",
		  WRITER_NEIGHBORS("", "", ",\"connected-check\":false"), 0, CONNECTED },
		{ "the hop limit of a neighbor", WRITER_NEIGHBORS("", ",\"ebgp-multihop\":2", ""),
		  0, CONNECTED },
		{ "the capability of a neighbor",
		  WRITER_NEIGHBORS("", ",\"capability\":{\"link-local-next-hop\":true}", ""), 0,
		  CAPABLE },
		{ "the capability of its group",
		  WRITER_NEIGHBORS("", "", ",\"capability\":{\"link-local-next-hop\":true}"), 0,
		  CAPABLE },
		{ "a reflector client", WRITER_NEIGHBORS(WRITER_CLIENT, "", ""), CLIENT, 0 },
	};
	const char *const plain = WRITER_NEIGHBORS("", "", "");

	leak[I_RED] = RED_LEAKS;
	more[I_RED] = plain;
	tree_setup();
	for (unsigned int i = 0; i < 2 * array_size(writers); i++) {
		const struct peer *internal, *external;
		bool back = i % 2;
		char what[64];

		asked_run(red);
		more[I_RED] = back ? plain : writers[i / 2].tree;
		snprintfrr(what, sizeof(what), "%s%s", writers[i / 2].what,
			   back ? ", taken back" : "");
		probe_call(what);
		tree_setup();
		internal = lookup(red, "192.0.2.9");
		external = lookup(red, "192.0.2.10");
		probe_due("after it", "the inputs of the internal neighbor", internal->nht_inputs,
			  writers[i / 2].internal);
		probe_due("after it", "the inputs of the external neighbor", external->nht_inputs,
			  writers[i / 2].external);
		probe_due("after it", "the readers are asked soon", !!red->t_nht_inputs, true);
	}
	asked_run(red);
	probe_call("the import check of the instance");
	bgp_instance_network_import_check_set(red);
	probe_due("after it", "the inputs of the instance", red->nht_inputs, CHECKED);
	asked_run(red);
	bgp_instance_network_import_check_unset(red);
	probe_due("taken back", "the inputs of the instance", red->nht_inputs, CHECKED);
	asked_run(red);
	probe_due("after all", "inputs that wait", red->nht_inputs || red->t_nht_inputs, false);
	probe_end_case("the next-hop entry of a copy", "who writes a setting says so");
#undef CHECKED
#undef CONNECTED
#undef CAPABLE
#undef CLIENT
	red_end();
}

static void next_hop_entries_case(void)
{
	unsigned int sequences = 1, wrong = 0, copies = 0, imports = 0;
	struct bgp_path_info *pi;

	leak[I_RED] = RED_LEAKS;
	leak[I_BLUE] = BLUE_LEAKS;
	more[I_RED] = RED_EBGP_NEIGHBOR;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	blue->vrf_id = FAKE_VRF_ID + 1;
	red_peer = lookup(red, "192.0.2.9");
	/* with it a route that is its own next hop is refused */
	SET_FLAG(red->flags, BGP_FLAG_IMPORT_CHECK);
	zebra_seen = true;

	probe_call("the neighbor's single-hop rule off, its route exported again");
	nhe_begin();
	nhe_happens(NHE_FIRST);
	nhe_happens(NHE_REACHED);
	run_queues();
	nhe_happens(NHE_RULE);
	pi = nhe_route();
	vpn_leak_from_vrf_update(def, red, pi);
	run_queues();
	probe_due("after it", "the copy", !!the_copy(pi), true);
	probe_due("after it", "the copy on the entry of the route",
		  the_copy(pi) && the_copy(pi)->nexthop == pi->nexthop, true);
	probe_due("after it", "the copy valid",
		  the_copy(pi) && CHECK_FLAG(the_copy(pi)->flags, BGP_PATH_VALID), true);
	probe_end_case("the next-hop entry of a copy",
		       "a setting of the source's neighbor changed");

	probe_call("every sequence of events");
	for (unsigned int i = 0; i < NHE_LENGTH; i++)
		sequences *= NHE_EVENTS;
	for (unsigned int sequence = 0; sequence < sequences; sequence++) {
		unsigned int rest = sequence;

		nhe_begin();
		for (unsigned int i = 0; i < NHE_LENGTH; i++, rest /= NHE_EVENTS) {
			const char *what;

			nhe_happens(rest % NHE_EVENTS);
			what = nhe_wrong();
			if (what) {
				if (wrong++ < 5)
					printf("  not as due: %s, sequence %u after event %u\n",
					       what, sequence, i);
				break;
			}
			pi = nhe_route();
			copies += pi && the_copy(pi) && the_copy(pi)->nexthop;
			pi = path_in(blue, NHE_PREFIX, BGP_ROUTE_IMPORTED);
			imports += pi && pi->nexthop;
		}
	}
	nhe_begin();
	probe_due("after all", "sequences with something not as due", wrong, 0);
	probe_due("after all", "copies and imports seen on an entry", copies && imports, true);
	probe_end_case("the next-hop entry of a copy", "every sequence of 4 events");

	next_hop_inputs_case();

	zebra_seen = false;
	UNSET_FLAG(red->flags, BGP_FLAG_IMPORT_CHECK);
	blue->vrf_id = VRF_UNKNOWN;
	red_end();
}

/*
 * The same route and copies while the settings change that its question reads,
 * with the event that asks the readers again. An entry that has no answer yet
 * takes no route away. A route is by the first next hop or by itself, the need
 * of the neighbor and the import check of RED turn.
 */
enum asked_event {
	ASKED_BY_ANOTHER = 0,
	ASKED_BY_ITSELF,
	ASKED_WITHDRAWN,
	ASKED_SETTLED,
	ASKED_NEED,  /* the connected check of the neighbor turns */
	ASKED_CHECK, /* the import check of RED turns */
	ASKED_AGAIN, /* the event of both runs */
	ASKED_REACHED,
	ASKED_UNREACHED,
	ASKED_EVENTS,
};

#define ASKED_LENGTH 5

/* an entry by its next hop, itself or not, and by the need. NOWHERE for none */
enum { ASKED_ENTRIES = 4, NOWHERE = 4 };

static struct {
	/* the route is there, was withdrawn and is still in its table, or is not */
	bool there, leaving;
	bool itself, need, check;
	/* a setting turned and nobody was asked yet */
	bool due;
	bool valid;
	unsigned int at;
	/* the copies, as the route above */
	bool copied, copies_leaving;
	unsigned int copies_at;
	/* by entry, 0 without an answer */
	enum { ANSWER_NONE = 0, ANSWER_GOOD, ANSWER_BAD } answer[ASKED_ENTRIES + 1];
} asked;

static unsigned int asked_place(void)
{
	return asked.itself && asked.check ? NOWHERE : asked.itself * 2 + asked.need;
}

/* the export follows the route, an entry without a path ends */
static void asked_follow(void)
{
	if (asked.there && asked.valid) {
		asked.copied = true;
		asked.copies_leaving = false;
		asked.copies_at = asked.at;
	} else if (asked.copied) {
		asked.copied = false;
		asked.copies_leaving = true;
	}
	for (unsigned int e = 0; e < ASKED_ENTRIES; e++)
		if (!((asked.there || asked.leaving) && asked.at == e) &&
		    !((asked.copied || asked.copies_leaving) && asked.copies_at == e))
			asked.answer[e] = ANSWER_NONE;
}

/* the event that waits for changed settings of bgp runs */
static void asked_run(struct bgp *bgp)
{
	struct event at = { .arg = bgp, .master = bm->master, .yield = ULONG_MAX };
	void (*look)(struct event *e);

	if (!bgp->t_nht_inputs)
		return;
	look = bgp->t_nht_inputs->func;
	event_cancel(&bgp->t_nht_inputs);
	look(&at);
}

static void asked_answer(bool good)
{
	struct bgp_path_info *pi = nhe_route();

	if (!pi || !pi->nexthop)
		return;
	SET_FLAG(pi->nexthop->flags, BGP_NEXTHOP_ANSWERED);
	nhe_answer(good);
	asked.answer[asked.at] = good ? ANSWER_GOOD : ANSWER_BAD;
	asked.valid = good;
}

static void asked_receive(bool itself)
{
	struct in_addr hop;

	assert(inet_pton(AF_INET, itself ? nhe_hops[NHE_ITSELF] : nhe_hops[NHE_FIRST], &hop) == 1);
	red_receive_by(red_peer, NHE_PREFIX, hop, NULL, NULL);
	/* the same route again asks nothing */
	if (asked.there && asked.itself == itself)
		return;
	asked.there = true;
	asked.leaving = false;
	asked.itself = itself;
	asked.at = asked_place();
	asked.valid = asked.answer[asked.at] == ANSWER_GOOD;
}

static void asked_happens(enum asked_event event)
{
	switch (event) {
	case ASKED_BY_ANOTHER:
	case ASKED_BY_ITSELF:
		asked_receive(event == ASKED_BY_ITSELF);
		break;
	case ASKED_WITHDRAWN:
		if (asked.there) {
			red_withdraw(NHE_PREFIX);
			asked.leaving = true;
		}
		asked.there = false;
		break;
	case ASKED_SETTLED:
		run_queues();
		asked.leaving = asked.copies_leaving = false;
		break;
	case ASKED_NEED:
		asked.need = !asked.need;
		COND_FLAG(red_peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK, !asked.need);
		bgp_nht_input_changed(red, red_peer, BGP_NHT_INPUT_CONNECTED);
		asked.due = true;
		break;
	case ASKED_CHECK:
		asked.check = !asked.check;
		COND_FLAG(red->flags, BGP_FLAG_IMPORT_CHECK, asked.check);
		bgp_nht_input_changed(red, NULL, BGP_NHT_INPUT_IMPORT_CHECK);
		asked.due = true;
		break;
	case ASKED_AGAIN:
		asked_run(red);
		if (!asked.due)
			break;
		asked.due = false;
		if (!asked.there)
			break;
		asked.at = asked_place();
		if (asked.at == NOWHERE)
			asked.valid = false;
		else if (asked.answer[asked.at])
			asked.valid = asked.answer[asked.at] == ANSWER_GOOD;
		break;
	case ASKED_REACHED:
	case ASKED_UNREACHED:
		asked_answer(event == ASKED_REACHED);
		break;
	case ASKED_EVENTS:
		break;
	}
	asked_follow();
}

static const char *asked_wrong(void)
{
	const struct bgp_path_info *pi = nhe_route(), *copy, *import;
	struct prefix p;

	if (!nhe_entries_used())
		return "an entry has a user";
	if (!!pi != asked.there)
		return "the route is there";
	if (!pi)
		return NULL;
	if (!!CHECK_FLAG(pi->flags, BGP_PATH_VALID) != asked.valid)
		return "the route is valid as the last answer says";
	if (!pi->nexthop != (asked.at == NOWHERE))
		return "the route is on an entry";
	assert(str2prefix(nhe_hops[asked.itself ? NHE_ITSELF : NHE_FIRST], &p));
	if (pi->nexthop && (!prefix_same(&pi->nexthop->prefix, &p) ||
			    pi->nexthop->must_be_connected != asked.at % 2))
		return "the entry is that of its question";
	copy = the_copy(pi);
	if (copy && CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
		copy = NULL;
	import = path_in(blue, NHE_PREFIX, BGP_ROUTE_IMPORTED);
	if (!!copy != asked.valid || !!import != asked.valid)
		return "a valid route has its copies";
	if (!copy)
		return NULL;
	if (copy->nexthop != pi->nexthop || import->nexthop != pi->nexthop)
		return "the copies are on the entry of the route";
	return !CHECK_FLAG(copy->flags, BGP_PATH_VALID) ||
			       !CHECK_FLAG(import->flags, BGP_PATH_VALID)
		       ? "the copies are valid"
		       : NULL;
}

static void asked_begin(void)
{
	if (nhe_route())
		red_withdraw(NHE_PREFIX);
	run_queues();
	UNSET_FLAG(red_peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK);
	UNSET_FLAG(red->flags, BGP_FLAG_IMPORT_CHECK);
	asked_run(red);
	memset(&asked, 0, sizeof(asked));
	asked.need = true;
	asked.at = asked.copies_at = NOWHERE;
	assert(bgp_nexthop_cache_count(&red->nexthop_cache_table[AFI_IP]) == 0);
}

static void next_hop_inputs_case(void)
{
	enum bgp_fsm_status status = red_peer->connection->status;
	unsigned int sequences = 1, wrong = 0, copies = 0;

	/* the copies are not refused by checks of their own */
	UNSET_FLAG(def->flags, BGP_FLAG_IMPORT_CHECK);
	UNSET_FLAG(blue->flags, BGP_FLAG_IMPORT_CHECK);
	red_peer->connection->status = Established;

	probe_call("every sequence of settings, routes and answers");
	for (unsigned int i = 0; i < ASKED_LENGTH; i++)
		sequences *= ASKED_EVENTS;
	/* from no route, and from a valid one of each kind */
	for (unsigned int sequence = 0; sequence < 3 * sequences; sequence++) {
		unsigned int rest = sequence / 3;

		asked_begin();
		if (sequence % 3) {
			asked_happens(sequence % 3 == 1 ? ASKED_BY_ANOTHER : ASKED_BY_ITSELF);
			asked_happens(ASKED_REACHED);
			asked_happens(ASKED_SETTLED);
		}
		for (unsigned int i = 0; i < ASKED_LENGTH; i++, rest /= ASKED_EVENTS) {
			const char *what;

			asked_happens(rest % ASKED_EVENTS);
			what = asked_wrong();
			copies += asked.copied;
			if (!what)
				continue;
			if (wrong++ < 5)
				printf("  not as due: %s, sequence %u after event %u\n", what,
				       sequence, i);
			break;
		}
	}
	asked_begin();
	probe_due("after all", "sequences with something not as due", wrong, 0);
	probe_due("after all", "copies seen", !!copies, true);
	probe_end_case("the next-hop entry of a copy", "every sequence with changed settings");

	red_peer->connection->status = status;
}

/*
 * An export route-map reads the RPKI answer of the validator of the
 * instance the source's peer belongs to: for RED's import of a type-5 route
 * the default instance's, for RED's network RED's own. A change at a
 * validator for a prefix passes the sources that validator answers for,
 * whatever instance exports them, and no other. When every answer may have
 * changed, every source of an export whose map asks is passed.
 */
#define LABEL_BLUE "\"export-label\":101"

/* The passes of the export while the change of bgp's validator for prefix is taken. */
static uint64_t rpki_changed(struct bgp *bgp, const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	export_passes = 0;
	bgp_revalidate_vpn_policies(bgp, AFI_IP, &p);
	return export_passes;
}

/* The same when every answer of a validator may have changed: whose is not said. */
static uint64_t rpki_all_changed(void)
{
	export_passes = 0;
	export_walks = true;
	vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	export_walks = false;
	return export_passes;
}

static void rpki_answer_case(void)
{
	static const char policy[] = "RED-EXPORT-RPKI", plain[] = "RED-EXPORT-PLAIN",
			  calls[] = "RED-EXPORT-CALLS";
	struct type5_import im, blue_im;
	struct bgp_path_info *network;

	rpki_policy(policy);
	policy_put(plain, "accept");
	policy_put(calls, "accept call RED-EXPORT-RPKI");

	leak[I_BLUE] = RD(8) "," EXPORT_RT(RT(8)) "," LABEL_BLUE "," EXPORT_ON;
	network = red_network_exported("10.24.2.0/24");
	blue->vrf_id = FAKE_VRF_ID + 1;
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], policy);
	im = type5_import_make(red, "10.24.1.0/24", "65001:3");
	blue_im = type5_import_make(blue, "10.24.3.0/24", "65001:3");
	vpn_leak_from_vrf_update(def, red, im.pi);
	vpn_leak_from_vrf_update(def, blue, blue_im.pi);

	probe_call("the base's validator says invalid of the prefix of RED's import");
	probe_due("before it", "the import's copy", red_copies(im.pi), 1);
	probe_due("before it", "the network's copy", red_copies(network), 1);
	rpki_def_invalid = true;
	probe_due("after it", "the passes of the export", rpki_changed(def, "10.24.1.0/24"), 1);
	probe_due("after it", "the import's copy", red_copies(im.pi), 0);
	probe_due("after it", "the network's copy", red_copies(network), 1);
	probe_end_case("an RPKI answer", "of the base for one prefix, invalid");

	probe_call("the base's validator no longer says invalid of a prefix that covers it");
	rpki_def_invalid = false;
	probe_due("after it", "the passes of the export", rpki_changed(def, "10.24.0.0/16"), 1);
	probe_due("after it", "the import's copy", red_copies(im.pi), 1);
	probe_end_case("an RPKI answer", "of the base for one prefix, no longer invalid");

	probe_call("the base's validator says invalid of every prefix");
	rpki_def_invalid = true;
	probe_due("after it", "the passes of the export", rpki_all_changed(), 2);
	probe_due("after it", "the import's copy", red_copies(im.pi), 0);
	probe_end_case("an RPKI answer", "of the base for every prefix, invalid");

	probe_call("the base's validator is stopped");
	rpki_def_invalid = false;
	probe_due("after it", "the passes of the export", rpki_all_changed(), 2);
	probe_due("after it", "the import's copy", red_copies(im.pi), 1);
	probe_end_case("an RPKI answer", "of the base for every prefix, no longer invalid");

	probe_call("RED's validator says invalid of every prefix");
	rpki_red_invalid = true;
	probe_due("after it", "the passes of the export for the import's prefix",
		  rpki_changed(red, "10.24.1.0/24"), 0);
	probe_due("after it", "the passes of the export", rpki_all_changed(), 2);
	probe_due("after it", "the import's copy", red_copies(im.pi), 1);
	probe_due("after it", "the network's copy", red_copies(network), 0);
	rpki_red_invalid = false;
	probe_due("after its end", "the passes of the export", rpki_changed(red, "10.24.2.0/24"),
		  1);
	probe_due("after its end", "the network's copy", red_copies(network), 1);
	probe_end_case("an RPKI answer", "of the exporting instance");

	probe_call("the base's validator says invalid, RED's export map calls the one that asks");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], calls);
	rpki_def_invalid = true;
	probe_due("after it", "the passes of the export", rpki_all_changed(), 2);
	probe_due("after it", "the import's copy", red_copies(im.pi), 0);
	rpki_def_invalid = false;
	rpki_all_changed();
	probe_due("after its end", "the import's copy", red_copies(im.pi), 1);
	probe_end_case("an RPKI answer", "read in a called map");

	probe_call("the base's validator changes, RED's export map does not ask it");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], plain);
	probe_due("after it", "the passes of the export", rpki_all_changed(), 0);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	probe_due("after it, no export map", "the passes of the export", rpki_all_changed(), 0);
	probe_end_case("an RPKI answer", "not read by the export map");

	type5_import_end(blue, &blue_im);
	type5_import_end(red, &im);
	blue->vrf_id = VRF_UNKNOWN;
	red_end();
}

/*
 * The export map reads what the selection of a prefix decides: whether the
 * source is the selected path, the number of its multipaths and their
 * cumulative bandwidth ("set extcommunity bandwidth num-multipaths" and
 * "cumulative", for the selected path only). The old and the new selected
 * path are passed to the export once each after the selection, before the
 * next one: a copy carries the bandwidth of the selection as it stands.
 * RED exports as RED_LEAKS says. One path counts as 1 Mbit/s, the reference
 * bandwidth of bgpd.
 */
#define ONE_PATH_BW 125000

static const char selection_policy[] = "RED-EXPORT-LB";

/* RED's export policy sets the link bandwidth to what ("multipaths", "cumulative"). */
static void selection_map_set(const char *what)
{
	char text[48];

	snprintfrr(text, sizeof(text), "accept set-bandwidth %s", what);
	policy_put(selection_policy, text);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], selection_policy);
}

static void selection_map_end(void)
{
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
}

/* A commit of RED's IPv4 unicast, its export map as it was. */
static void red_unicast_commit(const char *members)
{
	struct bgp_rmap kept = {};

	bgp_rmap_bind(&kept, red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN].name);
	unicast[I_RED] = members;
	tree_setup();
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], kept.name);
	bgp_rmap_bind(&kept, NULL);
}

/* The processing of every instance, the sources it passes noted. */
static void run_selections(void)
{
	passed_total = 0;
	run_queues();
}

static uint64_t passes_of(const struct bgp_path_info *pi)
{
	unsigned int i;
	uint64_t n = 0;

	assert(passed_total <= array_size(passed));
	for (i = 0; i < passed_total; i++)
		n += passed[i] == pi;
	return n;
}

/* The link bandwidth of the copy of pi in bytes per second, 0 none, 99 no copy. */
static uint64_t copy_bandwidth(const struct bgp_path_info *pi)
{
	struct bgp_path_info *copy = pi ? the_copy(pi) : NULL;
	uint64_t bandwidth = 0;

	if (!copy)
		return 99;
	if (!ecommunity_linkbw_present(bgp_attr_get_ecommunity(copy->attr), &bandwidth))
		return 0;
	return bandwidth;
}

static bool is_selected(const struct bgp_path_info *pi)
{
	return pi && bgp_dest_selected(pi->net) == pi;
}

/* A redistributed route of prefix in RED, made by hand, passed to the export. */
static struct bgp_path_info *red_redistributed(const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_get(red->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, red, BGP_ORIGIN_INCOMPLETE);
	pi = info_make(ZEBRA_ROUTE_STATIC, BGP_ROUTE_REDISTRIBUTE, 0, red->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_process(red, dest, pi, AFI_IP, SAFI_UNICAST);
	vpn_leak_from_vrf_update(def, red, pi);
	return pi;
}

static void red_redistributed_end(struct bgp_path_info *pi)
{
	struct bgp_dest *dest = pi->net;

	vpn_leak_from_vrf_withdraw(def, red, pi);
	bgp_path_info_mark_for_delete(dest, pi);
	bgp_process(red, dest, pi, AFI_IP, SAFI_UNICAST);
	run_queues();
	bgp_dest_unlock_node(dest);
}

#define SELECTION_NETWORK NETWORKS(NETWORK("10.26.1.0/24"))

static void export_selection_case(void)
{
	struct bgp_path_info *network, *redist;

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	selection_map_set("multipaths");
	red_unicast_commit(SELECTION_NETWORK);
	network = red_path("10.26.1.0/24", BGP_ROUTE_STATIC);
	assert(network);
	vpn_leak_from_vrf_update(def, red, network);
	redist = red_redistributed("10.26.1.0/24");

	probe_call("RED's network and a redistributed route of one prefix, the network selected");
	probe_due("before it", "the bandwidth of the network's copy", copy_bandwidth(network), 0);
	run_selections();
	probe_due("after it", "the network selected", is_selected(network), true);
	probe_due("after it", "the bandwidth of the network's copy", copy_bandwidth(network),
		  ONE_PATH_BW);
	probe_due("after it", "the bandwidth of the other's copy", copy_bandwidth(redist), 0);
	probe_due("after it", "the passes of the network", passes_of(network), 1);
	probe_due("after it", "the passes of the other", passes_of(redist), 0);
	probe_end_case("the selection of an exported prefix", "the first selected path");

	probe_call("the network withdrawn, the redistributed route selected");
	red_unicast_commit("");
	run_selections();
	probe_due("after it", "the redistributed route selected", is_selected(redist), true);
	probe_due("after it", "the bandwidth of its copy", copy_bandwidth(redist), ONE_PATH_BW);
	probe_due("after it", "the passes of the redistributed route", passes_of(redist), 1);
	probe_due("after it", "the passes of every source", passed_total, 1);
	probe_due("after it", "RED's copies of the prefix", red_exports_of("10.26.1.0/24"), 1);
	probe_end_case("the selection of an exported prefix", "the selected path removed");

	probe_call("the network back, selected again");
	red_unicast_commit(SELECTION_NETWORK);
	network = red_path("10.26.1.0/24", BGP_ROUTE_STATIC);
	run_selections();
	probe_due("after it", "the network selected", is_selected(network), true);
	probe_due("after it", "the bandwidth of the network's copy", copy_bandwidth(network),
		  ONE_PATH_BW);
	probe_due("after it", "the bandwidth of the other's copy", copy_bandwidth(redist), 0);
	probe_due("after it", "the passes of the network", passes_of(network), 1);
	probe_due("after it", "the passes of the other", passes_of(redist), 1);
	probe_end_case("the selection of an exported prefix", "another path selected");

	probe_call("the prefix selected again, nothing changed");
	bgp_process(red, network->net, network, AFI_IP, SAFI_UNICAST);
	run_selections();
	probe_due("after it", "the passes of every source", passed_total, 0);
	probe_due("after it", "the bandwidth of the network's copy", copy_bandwidth(network),
		  ONE_PATH_BW);
	probe_end_case("the selection of an exported prefix", "nothing changed");

	probe_call("the network withdrawn, RED without an export map");
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	red_unicast_commit("");
	run_selections();
	probe_due("after it", "the redistributed route selected", is_selected(redist), true);
	probe_due("after it", "the passes of every source", passed_total, 0);
	probe_due("after it", "the bandwidth of its copy", copy_bandwidth(redist), 0);
	probe_end_case("the selection of an exported prefix", "no export map");

	red_redistributed_end(redist);
	selection_map_end();
	red_end();
}

/*
 * Three iBGP neighbors of RED, their sessions up by hand, whose paths of
 * one prefix form a multipath: the lowest router ID, that of the first, is
 * the last tie-break, which leaves them equal. A change of a member that is not selected
 * leaves the selected path, and the destination's version, as they are.
 */
#define RED_NEIGHBORS                                                                             \
	"\"router-id\":\"192.0.2.7\",\"neighbor\":["                                              \
	"{\"address\":\"192.0.2.9\",\"remote-as\":65001},"                                        \
	"{\"address\":\"192.0.2.10\",\"remote-as\":65001},"                                       \
	"{\"address\":\"192.0.2.11\",\"remote-as\":65001}]"
#define MULTIPATH_PREFIX "10.26.2.0/24"

static struct ecommunity *bandwidth_extcommunity(uint64_t bandwidth)
{
	struct ecommunity *ecom = ecommunity_new();
	struct ecommunity_val eval;

	encode_lb_extcomm(65001, bandwidth, false, &eval, false);
	ecommunity_add_val(ecom, &eval, false, false);
	return ecom;
}

static void session_up(struct peer *from, bool up)
{
	from->connection->status = up ? Established : Idle;
}

static void export_selection_multipath_case(void)
{
	static const char *const addresses[] = { "192.0.2.9", "192.0.2.10", "192.0.2.11" };
	struct peer *from[array_size(addresses)];
	struct bgp_path_info *best, *member, *third;
	struct attr attr, *had;
	uint64_t version;
	unsigned int i;

	leak[I_RED] = RED_LEAKS;
	more[I_RED] = RED_NEIGHBORS;
	unicast[I_RED] = "\"maximum-paths\":{\"ibgp\":3}";
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	for (i = 0; i < array_size(addresses); i++) {
		from[i] = lookup(red, addresses[i]);
		assert(from[i]);
		from[i]->remote_id = from[i]->connection->su.sin.sin_addr;
		session_up(from[i], true);
	}
	selection_map_set("cumulative");

	probe_call("one prefix of two neighbors, the bandwidths 1000 and 2000");
	best = red_receive_from(from[0], MULTIPATH_PREFIX, NULL, bandwidth_extcommunity(1000));
	member = red_receive_from(from[1], MULTIPATH_PREFIX, NULL, bandwidth_extcommunity(2000));
	assert(best && member);
	run_selections();
	probe_due("after it", "the first neighbor's path selected", is_selected(best), true);
	probe_due("after it", "the multipaths", bgp_path_info_mpath_count(best->net), 2);
	probe_due("after it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  3000);
	probe_due("after it", "the bandwidth of the other's copy", copy_bandwidth(member), 2000);
	probe_end_case("the multipath of an exported prefix", "two paths");

	probe_call("the path not selected is touched and waits for the selection");
	bgp_process(red, member->net, member, AFI_IP, SAFI_UNICAST);
	probe_due("before it runs", "the path beside the selected one",
		  bgp_path_info_mpath_first(best) == member, true);
	probe_due("before it runs", "a third one", !!bgp_path_info_mpath_next(member), false);
	bgp_path_info_set_flag(member->net, member, BGP_PATH_DAMPED);
	probe_due("before it runs", "the path beside the selected one, suppressed now",
		  bgp_path_info_mpath_first(best) == member, true);
	bgp_path_info_unset_flag(member->net, member, BGP_PATH_DAMPED);
	run_selections();
	probe_due("after it", "the path beside the selected one",
		  bgp_path_info_mpath_first(best) == member, true);
	probe_end_case("the multipath of an exported prefix", "a member waits");

	probe_call("the same while the selected path alone has next hop capabilities");
	had = bgp_attr_intern(best->attr);
	bgp_attr_dup_into(&attr, best->attr);
	bgp_attr_set(&attr, BGP_ATTR_NHC);
	bgp_path_attr_set(best->net, best, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	red->lb_handling = BGP_LINK_BW_IGNORE_BW;
	run_selections();
	bgp_process(red, member->net, member, AFI_IP, SAFI_UNICAST);
	probe_due("before it runs", "the weights by the next-next hops",
		  bgp_path_info_mpath_chkwtd(red, best->net) == BGP_WECMP_BEHAVIOR_NNHN_COUNT,
		  true);
	red->lb_handling = BGP_LINK_BW_ECMP;
	bgp_path_attr_set(best->net, best, had, BGP_PATH_ATTR_SET_ROUTE);
	run_selections();
	probe_end_case("the multipath of an exported prefix", "a member waits, the weights");

	probe_call("the bandwidth of the path not selected from 2000 to 5000");
	version = best->net->version;
	red_receive_from(from[1], MULTIPATH_PREFIX, NULL, bandwidth_extcommunity(5000));
	run_selections();
	probe_due("after it", "the first neighbor's path selected", is_selected(best), true);
	probe_due("after it", "the destination's version", best->net->version, version);
	probe_due("after it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  6000);
	probe_due("after it", "the passes of the selected path", passes_of(best), 1);
	probe_due("after it", "the passes of every source", passed_total, 1);
	probe_end_case("the multipath of an exported prefix", "the bandwidth of a member");

	probe_call("the map sets the bandwidth of the count, a third path");
	selection_map_set("multipaths");
	vpn_leak_from_vrf_update(def, red, best);
	probe_due("before it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  2 * ONE_PATH_BW);
	version = best->net->version;
	third = red_receive_from(from[2], MULTIPATH_PREFIX, NULL, bandwidth_extcommunity(5000));
	assert(third);
	run_selections();
	probe_due("after it", "the first neighbor's path selected", is_selected(best), true);
	probe_due("after it", "the destination's version", best->net->version, version);
	probe_due("after it", "the multipaths", bgp_path_info_mpath_count(best->net), 3);
	probe_due("after it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  3 * ONE_PATH_BW);
	probe_due("after it", "the passes of the selected path", passes_of(best), 1);
	probe_due("after it", "the passes of every source", passed_total, 1);
	probe_end_case("the multipath of an exported prefix", "a third path");

	probe_call("the second path withdrawn");
	red_withdraw_from(from[1], MULTIPATH_PREFIX);
	run_selections();
	probe_due("after it", "the first neighbor's path selected", is_selected(best), true);
	probe_due("after it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  2 * ONE_PATH_BW);
	probe_due("after it", "the passes of the selected path", passes_of(best), 1);
	probe_due("after it", "the passes of every source", passed_total, 1);
	probe_end_case("the multipath of an exported prefix", "a member withdrawn");

	probe_call("the second path in place of the third, of the same bandwidth");
	red_withdraw_from(from[2], MULTIPATH_PREFIX);
	red_receive_from(from[1], MULTIPATH_PREFIX, NULL, bandwidth_extcommunity(5000));
	run_selections();
	probe_due("after it", "the multipaths", bgp_path_info_mpath_count(best->net), 2);
	probe_due("after it", "the passes of every source", passed_total, 0);
	probe_due("after it", "the bandwidth of the selected path's copy", copy_bandwidth(best),
		  2 * ONE_PATH_BW);
	probe_end_case("the multipath of an exported prefix", "a member of the same bandwidth");

	red_withdraw_from(from[0], MULTIPATH_PREFIX);
	red_withdraw_from(from[1], MULTIPATH_PREFIX);
	run_queues();
	for (i = 0; i < array_size(addresses); i++)
		session_up(from[i], false);
	selection_map_end();
	red_end();
}

/*
 * What the comparison of a copy reads at its source. RED's neighbor has sent a
 * route, PURPLE imports it, its policy sets MED 0, and has a route of its own
 * neighbor beside it. The copy is compared with the MED of its source and not
 * with its own, so a change of it can leave the copy as it is and PURPLE selects
 * again all the same. The two routes differ in nothing but the router ID of the
 * neighbor, RED's has the lower one: each of these writes alone makes it lose.
 */
#define COMPARED_PREFIX "10.20.4.0/24"
#define COMPARED_MED	50
#define PURPLE_NEIGHBOR                                                                           \
	"\"router-id\":\"192.0.2.8\",\"neighbor\":[{\"address\":\"192.0.2.19\",\"remote-as\":65001}]"

enum compared_write {
	COMPARED_HIGHER_MED,
	COMPARED_AS_PATH,
	COMPARED_ORIGIN,
	COMPARED_ORIGINATOR_ID,
	COMPARED_CLUSTER_LIST,
	COMPARED_WRITES,
};

static const char *const compared_writes[COMPARED_WRITES] = {
	[COMPARED_HIGHER_MED] = "a higher MED",
	[COMPARED_AS_PATH] = "a longer AS path",
	[COMPARED_ORIGIN] = "another ORIGIN",
	[COMPARED_ORIGINATOR_ID] = "a higher ORIGINATOR_ID",
	[COMPARED_CLUSTER_LIST] = "the ORIGINATOR_ID of the other and a CLUSTER_LIST",
};

static struct bgp *compared_purple;
static struct peer *compared_rival;

/* COMPARED_PREFIX with med from a neighbor of bgp */
static struct bgp_path_info *compared_receive(struct bgp *bgp, struct peer *from, uint32_t med)
{
	struct bgp_attr_section section;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	struct attr attr;

	assert(str2prefix(COMPARED_PREFIX, &p));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop = from->connection->su.sin.sin_addr;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	bgp_attr_set_med(&attr, med);
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, &p, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);

	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from)
			break;
	bgp_dest_unlock_node(dest);
	assert(pi);
	return pi;
}

/* The attribute alone is written, no pass of the export follows */
static void compared_write(struct bgp_path_info *pi, enum compared_write what)
{
	struct in_addr id = compared_rival->remote_id;
	struct attr attr;

	bgp_attr_dup_into(&attr, pi->attr);
	switch (what) {
	case COMPARED_HIGHER_MED:
		bgp_attr_set_med(&attr, COMPARED_MED + 1);
		break;
	case COMPARED_AS_PATH:
		attr.aspath = aspath_add_seq(aspath_dup(attr.aspath), 65009);
		break;
	case COMPARED_ORIGIN:
		attr.origin = BGP_ORIGIN_INCOMPLETE;
		break;
	case COMPARED_ORIGINATOR_ID:
		id.s_addr = htonl(ntohl(id.s_addr) + 1);
		bgp_attr_set_originator_id(&attr, id);
		break;
	case COMPARED_CLUSTER_LIST:
		bgp_attr_set_originator_id(&attr, id);
		bgp_attr_prepend_cluster_id(red, &attr);
		break;
	case COMPARED_WRITES:
		assert(!"no write");
	}
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
}

/* The comparisons in PURPLE until nothing waits any more */
static uint64_t compared_runs(void)
{
	uint64_t runs = compared_purple->bestpath_runs;

	run_queues();
	return compared_purple->bestpath_runs - runs;
}

static struct bgp_path_info *compared_import(const struct bgp_path_info *source)
{
	struct bgp_path_info *copy = the_copy(source);

	assert(copy && str2prefix(COMPARED_PREFIX, &own_p));
	return import_of(compared_purple, copy);
}

static void compared_sources_case(void)
{
	static const char policy[] = "PURPLE-IMPORT-MED";
	struct bgp_path_info *source, *import, *rival;
	struct attr *had, *before;
	uint64_t once, version;
	char what[96];

	made[I_PURPLE] = true;
	leak[I_PURPLE] = IMPORT_RT(RT(9)) "," IMPORT_ON;
	more[I_PURPLE] = PURPLE_NEIGHBOR;
	red_with_neighbor();
	compared_purple = bgp_lookup_by_name("PURPLE");
	assert(compared_purple);
	compared_purple->vrf_id = FAKE_VRF_ID + 1;
	compared_rival = lookup(compared_purple, "192.0.2.19");
	assert(compared_rival);
	session_up(red_peer, true);
	session_up(compared_rival, true);
	red_peer->remote_id = red_peer->connection->su.sin.sin_addr;
	compared_rival->remote_id = compared_rival->connection->su.sin.sin_addr;
	policy_put(policy, "accept set-metric 0");
	bgp_rmap_bind(&compared_purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
		      policy);

	source = compared_receive(red, red_peer, COMPARED_MED);
	run_queues();
	import = compared_import(source);
	assert(import);
	had = bgp_attr_intern(import->attr);

	probe_call("RED's route with a higher MED, nothing beside its copies");
	compared_receive(red, red_peer, COMPARED_MED + 1);
	probe_due("after it", "the comparisons in PURPLE", compared_runs(), 0);
	probe_end_case("a source and the comparison of its copy", "the copy alone");
	compared_receive(red, red_peer, COMPARED_MED);
	run_queues();

	rival = compared_receive(compared_purple, compared_rival, COMPARED_MED);
	run_queues();
	bgp_process(compared_purple, import->net, import, AFI_IP, SAFI_UNICAST);
	once = compared_runs();
	assert(once);

	probe_call("RED's route with a higher MED, PURPLE's policy sets 0 again");
	probe_due("before it", "the copy selected", bgp_path_is_selected(import), true);
	compared_receive(red, red_peer, COMPARED_MED + 1);
	run_queues();
	probe_due("after it", "the copy's attribute the one it had", import->attr == had, true);
	probe_due("after it", "PURPLE's own route selected", bgp_path_is_selected(rival), true);
	probe_end_case("a source and the comparison of its copy", "a MED that loses");

	probe_call("the same route once more");
	version = rival->net->version;
	compared_receive(red, red_peer, COMPARED_MED + 1);
	probe_due("after it", "the comparisons in PURPLE", compared_runs(), 0);
	probe_due("after it", "the version in PURPLE", rival->net->version, version);
	probe_end_case("a source and the comparison of its copy", "the same message again");

	probe_call("RED's route with a MED that wins, then with another one that wins");
	compared_receive(red, red_peer, COMPARED_MED - 1);
	run_queues();
	probe_due("before it", "the copy selected", bgp_path_is_selected(import), true);
	version = import->net->version;
	compared_receive(red, red_peer, COMPARED_MED - 2);
	probe_due("after it", "the comparisons in PURPLE, those of one selection", compared_runs(),
		  once);
	probe_due("after it", "the copy selected", bgp_path_is_selected(import), true);
	probe_due("after it", "the version in PURPLE", import->net->version, version);
	probe_end_case("a source and the comparison of its copy", "a MED that wins as before");

	compared_receive(red, red_peer, COMPARED_MED);
	run_queues();
	for (unsigned int i = 0; i < COMPARED_WRITES; i++) {
		before = bgp_attr_intern(source->attr);
		probe_call(compared_writes[i]);
		probe_due("before it", "the copy selected", bgp_path_is_selected(import), true);
		compared_write(source, i);
		probe_due("after it", "the copy marked as changed",
			  !!CHECK_FLAG(import->flags, BGP_PATH_ATTR_CHANGED), false);
		run_queues();
		probe_due("after it", "PURPLE's own route selected", bgp_path_is_selected(rival),
			  true);
		bgp_path_attr_set(source->net, source, before, BGP_PATH_ATTR_SET_ROUTE);
		run_queues();
		probe_due("behind its end", "the copy selected", bgp_path_is_selected(import),
			  true);
		snprintfrr(what, sizeof(what), "the source with %s", compared_writes[i]);
		probe_end_case("a source and the comparison of its copy", what);
	}

	probe_call("RED's route is stale, then it comes again as it was");
	bgp_path_info_set_flag(source->net, source, BGP_PATH_STALE);
	probe_due("before it", "the comparisons in PURPLE", compared_runs(), 0);
	compared_receive(red, red_peer, COMPARED_MED);
	probe_due("after it", "the route stale", !!CHECK_FLAG(source->flags, BGP_PATH_STALE),
		  false);
	probe_due("after it", "the comparisons in PURPLE, those of one selection", compared_runs(),
		  once);
	probe_end_case("a source and the comparison of its copy", "the source stale no longer");

	bgp_attr_unintern(&had);
	bgp_rmap_bind(&compared_purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	red_withdraw(COMPARED_PREFIX);
	red_withdraw_from(compared_rival, COMPARED_PREFIX);
	run_queues();
	session_up(red_peer, false);
	session_up(compared_rival, false);
	compared_purple->vrf_id = VRF_UNKNOWN;
	red_end();
}

/*
 * One neighbor's path that carries a bandwidth of its own: selected again
 * or exported again without a change, nothing is passed and nothing is
 * written. Its own bandwidth changed, its copy has the new one.
 */
static void export_selection_unchanged_case(void)
{
	struct bgp_path_info *pi;

	red_with_neighbor();
	selection_map_set("cumulative");
	session_up(red_peer, true);
	pi = red_receive("10.26.7.0/24", NULL, bandwidth_extcommunity(1000));
	run_queues();
	assert(is_selected(pi));

	probe_call("the only path, of the bandwidth 1000, selected again");
	probe_due("before it", "the bandwidth of its copy", copy_bandwidth(pi), 1000);
	attr_writes = 0;
	bgp_process(red, pi->net, pi, AFI_IP, SAFI_UNICAST);
	run_selections();
	probe_due("after it", "the passes of every source", passed_total, 0);
	probe_due("after it", "the writes of an attribute", attr_writes, 0);
	probe_end_case("the only path of an exported prefix", "selected again");

	probe_call("the path exported again");
	attr_writes = 0;
	vpn_leak_from_vrf_update(def, red, pi);
	probe_due("after it", "the queues run", run_queues_at_most(10), 0);
	probe_due("after it", "the writes of an attribute", attr_writes, 0);
	probe_due("after it", "the bandwidth of its copy", copy_bandwidth(pi), 1000);
	probe_end_case("the only path of an exported prefix", "exported again");

	probe_call("the bandwidth of the path from 1000 to 4000");
	red_receive("10.26.7.0/24", NULL, bandwidth_extcommunity(4000));
	run_queues();
	probe_due("after it", "the bandwidth of its copy", copy_bandwidth(pi), 4000);
	probe_end_case("the only path of an exported prefix", "another bandwidth");

	red_withdraw("10.26.7.0/24");
	run_queues();
	session_up(red_peer, false);
	selection_map_end();
	red_end();
}

/*
 * RED and BLUE have the network 10.26.8.0/24 each and import that of the
 * other: RED exports 65001:9 under 65001:7 and imports 65001:1, BLUE exports
 * 65001:1 under 65001:8 and imports 65001:9. Both export maps permit all.
 */
#define RECIPROCAL_PREFIX "10.26.8.0/24"
/* more queue runs than any sequence that ends takes */
#define RUNS_LIMIT 40

static void reciprocal_setup(const char *export, const char *red_import, const char *blue_import)
{
	leak[I_RED] = RED_LEAKS;
	leak[I_BLUE] = BLUE_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	blue->vrf_id = FAKE_VRF_ID + 1;
	unicast[I_RED] = unicast[I_BLUE] = NETWORKS(NETWORK(RECIPROCAL_PREFIX));
	tree_setup();
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], export);
	bgp_rmap_bind(&blue->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], export);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], red_import);
	bgp_rmap_bind(&blue->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], blue_import);
}

/* No export map reads the selection anymore: the queues run empty. */
static void reciprocal_end(void)
{
	struct bgp *both[] = { red, blue };
	unsigned int i;

	for (i = 0; i < array_size(both); i++) {
		bgp_rmap_bind(&both[i]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
		bgp_rmap_bind(&both[i]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	}
	run_queues();
	unicast[I_RED] = unicast[I_BLUE] = "";
	tree_setup();
	run_queues();
	blue->vrf_id = VRF_UNKNOWN;
	red_end();
}

/* pi of bgp gets the bandwidth as its own, as from its origin, and is exported. */
static void bandwidth_given(struct bgp *bgp, struct bgp_path_info *pi, uint64_t bandwidth)
{
	struct attr attr;

	bgp_attr_dup_into(&attr, pi->attr);
	bgp_attr_set_ecommunity(&attr, bandwidth_extcommunity(bandwidth));
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	vpn_leak_from_vrf_update(def, bgp, pi);
}

/*
 * Each imports the other's network with a bandwidth its import map sets,
 * and prefers its own: what one exports changes no selected path of the
 * other, so the event ends. The writes are that of the network and of its
 * copy: the import keeps the bandwidth its map sets, so it is not written. The
 * tables of the two are processed once each, and once that of the import, whose
 * comparison reads the network.
 */
static void reciprocal_imports_case(void)
{
	static const char permit[] = "RECIPROCAL-EXPORT", import[] = "RECIPROCAL-IMPORT";
	struct bgp_path_info *red_net, *blue_net;

	policy_put(permit, "accept");
	policy_put(import, "accept set-weight 1 set-bandwidth 8");
	reciprocal_setup(permit, import, import);
	red_net = path_in(red, RECIPROCAL_PREFIX, BGP_ROUTE_STATIC);
	blue_net = path_in(blue, RECIPROCAL_PREFIX, BGP_ROUTE_STATIC);
	assert(red_net && blue_net);

	probe_call("RED and BLUE import each other's network, both of a bandwidth");
	bandwidth_given(red, red_net, 1000);
	bandwidth_given(blue, blue_net, 2000);
	probe_due("after it", "the queues still busy",
		  run_queues_at_most(RUNS_LIMIT) == RUNS_LIMIT, false);
	probe_due("after it", "RED's network selected", is_selected(red_net), true);
	probe_due("after it", "BLUE's network selected", is_selected(blue_net), true);
	probe_due("after it", "RED's import of BLUE's network",
		  !!path_in(red, RECIPROCAL_PREFIX, BGP_ROUTE_IMPORTED), true);
	probe_due("after it", "BLUE's import of RED's network",
		  !!path_in(blue, RECIPROCAL_PREFIX, BGP_ROUTE_IMPORTED), true);
	probe_end_case("two VRFs that import each other's network", "made");

	probe_call("the bandwidth of RED's network from 1000 to 3000");
	attr_writes = 0;
	bandwidth_given(red, red_net, 3000);
	probe_due("after it", "the queues run", run_queues_at_most(RUNS_LIMIT), 3);
	probe_due("after it", "the writes of an attribute", attr_writes, 2);
	probe_due("after it", "RED's network selected", is_selected(red_net), true);
	probe_due("after it", "BLUE's network selected", is_selected(blue_net), true);
	probe_due("after it", "the bandwidth of the copy of RED's network",
		  copy_bandwidth(red_net), 3000);
	probe_end_case("two VRFs that import each other's network", "a bandwidth changed");

	probe_call("RED's network exported and selected again");
	attr_writes = 0;
	vpn_leak_from_vrf_update(def, red, red_net);
	bgp_process(red, red_net->net, red_net, AFI_IP, SAFI_UNICAST);
	probe_due("after it", "the queues run", run_queues_at_most(RUNS_LIMIT), 2);
	probe_due("after it", "the writes of an attribute", attr_writes, 0);
	probe_end_case("two VRFs that import each other's network", "nothing changed");

	reciprocal_end();
}

/*
 * A limit, not what is wanted: two import maps that contradict each other
 * on what the selection of the exporter decides have no stable state. Both
 * export maps set the bandwidth of the selected path. RED takes and prefers
 * BLUE's network only with a bandwidth, BLUE takes and prefers RED's only
 * without one (one extended community, the route target): each selection
 * changes what the other takes, and the processing goes on.
 */
static void contradicting_imports_case(void)
{
	static const char with[] = "IMPORT-WITH-BANDWIDTH", without[] = "IMPORT-WITHOUT-BANDWIDTH";

	policy_put(with, "reject max-extended-communities 1 accept set-weight 40000");
	policy_put(without, "accept max-extended-communities 1 set-weight 40000");
	selection_map_set("multipaths");

	probe_call("RED imports a network only with a bandwidth, BLUE only without");
	reciprocal_setup(selection_policy, with, without);
	vpn_leak_from_vrf_update(def, red, path_in(red, RECIPROCAL_PREFIX, BGP_ROUTE_STATIC));
	vpn_leak_from_vrf_update(def, blue, path_in(blue, RECIPROCAL_PREFIX, BGP_ROUTE_STATIC));
	probe_due("after it", "the queues still busy",
		  run_queues_at_most(RUNS_LIMIT) == RUNS_LIMIT, true);
	probe_end_case("a limit", "two import maps that contradict each other do not settle");

	selection_map_end();
	reciprocal_end();
}

/*
 * A graceful restart defers the selection of a destination: its copies keep
 * what the receipt read, the deferred selection passes the paths.
 */
#define DEFERRED_NETWORK NETWORKS(NETWORK("10.26.3.0/24"))

static void export_selection_deferred_case(void)
{
	struct bgp_table *table;
	struct bgp_path_info *network, *redist;

	leak[I_RED] = RED_LEAKS;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	table = red->rib[AFI_IP][SAFI_UNICAST];
	selection_map_set("multipaths");
	redist = red_redistributed("10.26.3.0/24");
	run_queues();
	assert(is_selected(redist));

	probe_call("RED's network of a selected route's prefix, the selection deferred");
	SET_FLAG(redist->net->flags, BGP_NODE_SELECT_DEFER);
	red->gr_info[AFI_IP][SAFI_UNICAST].gr_deferred++;
	red_unicast_commit(DEFERRED_NETWORK);
	network = red_path("10.26.3.0/24", BGP_ROUTE_STATIC);
	run_selections();
	probe_due("after it", "the redistributed route selected", is_selected(redist), true);
	probe_due("after it", "the bandwidth of the network's copy", copy_bandwidth(network), 0);
	probe_due("after it", "the passes of every source", passed_total, 0);
	probe_end_case("a deferred selection", "still deferred");

	probe_call("the deferred selection");
	passed_total = 0;
	bgp_deferred_path_selection(red, AFI_IP, SAFI_UNICAST, table, 0, NULL, false);
	probe_due("after it", "the network selected", is_selected(network), true);
	probe_due("after it", "the bandwidth of the network's copy", copy_bandwidth(network),
		  ONE_PATH_BW);
	probe_due("after it", "the bandwidth of the other's copy", copy_bandwidth(redist), 0);
	probe_due("after it", "the passes of the network", passes_of(network), 1);
	probe_due("after it", "the passes of the other", passes_of(redist), 1);
	probe_end_case("a deferred selection", "run");

	red_redistributed_end(redist);
	selection_map_end();
	red_end();
}

/*
 * The selected path of a neighbor whose session is down, without retention:
 * the selection sets it aside, its clearing withdraws its copy, so the
 * selection does not pass it. One a graceful restart retains is passed.
 */
static void export_selection_cleared_case(void)
{
	struct bgp_path_info *network, *pi;

	red_with_neighbor();
	selection_map_set("multipaths");
	session_up(red_peer, true);
	pi = red_receive("10.26.4.0/24", NULL, NULL);
	run_queues();
	assert(is_selected(pi));

	probe_call("RED's network of the selected path's prefix, the path's session down");
	session_up(red_peer, false);
	red_unicast_commit(NETWORKS(NETWORK("10.26.4.0/24")));
	network = red_path("10.26.4.0/24", BGP_ROUTE_STATIC);
	run_selections();
	probe_due("after it", "the network selected", is_selected(network), true);
	probe_due("after it", "the passes of the network", passes_of(network), 1);
	probe_due("after it", "the passes of the neighbor's path", passes_of(pi), 0);
	probe_due("after it", "the passes of every source", passed_total, 1);
	probe_end_case("the selected path of a session that is down", "without retention");

	red_unicast_commit("");
	session_up(red_peer, true);
	run_queues();
	assert(is_selected(pi));

	probe_call("RED's network of the selected path's prefix, the path retained");
	SET_FLAG(red_peer->sflags, PEER_STATUS_NSF_WAIT);
	session_up(red_peer, false);
	red_unicast_commit(NETWORKS(NETWORK("10.26.4.0/24")));
	network = red_path("10.26.4.0/24", BGP_ROUTE_STATIC);
	run_selections();
	probe_due("after it", "the network selected", is_selected(network), true);
	probe_due("after it", "the passes of the network", passes_of(network), 1);
	probe_due("after it", "the passes of the neighbor's path", passes_of(pi), 1);
	probe_due("after it", "the bandwidth of the neighbor's copy", copy_bandwidth(pi), 0);
	probe_end_case("the selected path of a session that is down", "retained");

	UNSET_FLAG(red_peer->sflags, PEER_STATUS_NSF_WAIT);
	red_withdraw("10.26.4.0/24");
	selection_map_end();
	red_end();
}

/* A UPA path is no source of the export, also where the selection selects it. */
static void export_selection_upa_case(void)
{
	struct bgp_path_info *pi;

	red_with_neighbor();
	selection_map_set("multipaths");
	session_up(red_peer, true);

	probe_call("a UPA path selected");
	pi = red_receive("10.26.5.0/24", NULL, upa_extcommunity());
	run_selections();
	probe_due("after it", "the path selected", is_selected(pi), true);
	probe_due("after it", "the path's copies", red_copies(pi), 0);
	probe_end_case("a UPA path", "selected");

	red_withdraw("10.26.5.0/24");
	run_queues();
	session_up(red_peer, false);
	selection_map_end();
	red_end();
}

/* The pass of a selection moves no copy: it stays on the next hop entry it is on. */
static void export_selection_entry_case(void)
{
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *pi;

	red_with_neighbor();
	selection_map_set("multipaths");
	session_up(red_peer, true);
	red_unicast_commit(NETWORKS(NETWORK("10.26.6.0/24")));
	pi = red_receive("10.26.6.0/24", NULL, NULL);
	assert(pi && pi->nexthop);
	bnc = pi->nexthop;
	next_hop_answer(bnc, 10, BGP_NEXTHOP_METRIC_CHANGED);
	run_queues();

	probe_call("RED's network withdrawn, the neighbor's path selected");
	probe_due("before it", "the path selected", is_selected(pi), false);
	probe_due("before it", "the path's metric", bgp_path_igp_metric(pi), 10);
	probe_due("before it", "the copy on the path's next hop entry",
		  the_copy(pi) && the_copy(pi)->nexthop == bnc, true);
	red_unicast_commit("");
	run_selections();
	probe_due("after it", "the path selected", is_selected(pi), true);
	probe_due("after it", "the bandwidth of its copy", copy_bandwidth(pi), ONE_PATH_BW);
	probe_due("after it", "the path's metric", bgp_path_igp_metric(pi), 10);
	probe_due("after it", "the copy on the path's next hop entry",
		  the_copy(pi) && the_copy(pi)->nexthop == bnc, true);
	probe_end_case("the selection of an exported prefix", "the entry kept");

	red_withdraw("10.26.6.0/24");
	run_queues();
	session_up(red_peer, false);
	selection_map_end();
	red_end();
}

/* The acts on the imports of source are counted from now on, NULL: no more. */
static void acts_watch(const struct bgp_path_info *source)
{
	memset(acts, 0, sizeof(acts));
	acts_source = source;
}

/* RED and BLUE import 65001:1 under known VRFs, own_p is a prefix of its own. */
static void two_importers(const char *prefix)
{
	leak[I_RED] = leak[I_BLUE] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	import_walks = true;
	red->vrf_id = FAKE_VRF_ID;
	blue->vrf_id = FAKE_VRF_ID + 1;
	tree_setup();
	assert(str2prefix_rd("65001:1", &own_rd) && str2prefix(prefix, &own_p));
}

static void two_importers_end(void)
{
	withdraw_vpn(peer2, 0);
	withdraw_vpn(peer2, 1);
	withdraw_vpn(peer3, 0);
	run_queues();
	tree_reset();
	run_queues();
	import_walks = false;
	red->vrf_id = blue->vrf_id = VRF_UNKNOWN;
}

/*
 * A VPN path that changes its extended communities, and stays wanted, keeps
 * its import: nothing flags it, nothing withdraws its IP prefix route (RED
 * advertises those with the gateway IP). Its import is withdrawn where the
 * path is wanted no more.
 */
static void receive_rts(struct peer *from, const char *rts)
{
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	vpn_next_hop(&attr, 0xc000020a);
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(
					ecommunity_str2com(rts, ECOMMUNITY_ROUTE_TARGET, 0)));
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(from, &own_p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &own_rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

static void import_kept_case(void)
{
	struct bgp_path_info *pi, *import;
	uint32_t evpn_flags = red->af_flags[AFI_L2VPN][SAFI_EVPN];
	vni_t l3vni = red->l3vni;

	two_importers("10.22.1.0/24");
	red->l3vni = 4000;
	SET_FLAG(red->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP);

	probe_call("a VPN path imported by RED and BLUE, then with one more route target");
	receive_rts(peer2, "65001:1");
	pi = vpn_path(peer2, 0);
	assert(pi);
	import = import_of(red, pi);
	probe_due("before it", "RED's import", !!import, true);
	acts_watch(pi);
	receive_rts(peer2, "65001:1 65001:2");
	probe_due("after it", "RED's import the same path", import && import_of(red, pi) == import,
		  true);
	probe_due("after it", "RED's import flagged removed", acts[1].flagged, 0);
	probe_due("after it", "RED's import taken back", acts[1].restored, 0);
	probe_due("after it", "BLUE's import flagged removed", acts[2].flagged, 0);
	probe_end_case("an import that stays wanted", "another route target beside");

	probe_call("the path again without 65001:1, then with it before its import is reaped");
	receive_rts(peer2, "65001:2");
	probe_due("without it", "RED's live import", !!import_of(red, pi), false);
	probe_due("without it", "RED's import flagged removed", acts[1].flagged, 1);
	probe_due("without it", "BLUE's import flagged removed", acts[2].flagged, 1);
	receive_rts(peer2, "65001:1");
	probe_due("with it again", "RED's import the same path",
		  import && import_of(red, pi) == import, true);
	probe_due("with it again", "RED's import taken back", acts[1].restored, 1);
	acts_watch(NULL);
	probe_end_case("an import that stays wanted", "the counters: one wanted no more");

	probe_call("a hold in which the path loses 65001:1, then its release");
	run_queues();
	vpn_leak_hold_take();
	receive_rts(peer2, "65001:2");
	probe_due("in the hold", "RED's live import, of the version before", !!import_of(red, pi),
		  true);
	vpn_leak_hold_release();
	probe_due("after the release", "RED's live import", !!import_of(red, pi), false);
	probe_due("after the release", "BLUE's live import", !!import_of(blue, pi), false);
	probe_end_case("an import that stays wanted", "a receipt in a hold");

	red->l3vni = l3vni;
	red->af_flags[AFI_L2VPN][SAFI_EVPN] = evpn_flags;
	two_importers_end();
}

/*
 * The reap of a VPN path withdraws the imports it still has, whatever the
 * site that flagged it did. Each kind of reap is run on a path with two live
 * imports, in RED and BLUE, whose withdrawal (the call before the flag) is
 * swallowed. The state in which the reap finds the path is recorded, so the
 * kind named is the kind run.
 */
static struct reap_seen {
	const struct bgp_path_info *path;
	unsigned int reaps;
	/* on its destination's list, on the head that is not sorted yet */
	bool linked;
	bool unsorted;
	/* its instance has a process queue */
	bool queue;
	/* its live imports before and after the reap's step of the copies */
	int before;
	int after;
} reap_seen;

/* The live imports of path on its record. */
static int live_on_record(const struct bgp_path_info *path)
{
	const struct bgp_copy_link *link;
	int n = 0;

	if (path->copies)
		frr_each (bgp_copy_links_const, &path->copies->links, link)
			n += link->kind == BGP_COPY_VRF_IMPORT &&
			     !CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED);
	return n;
}

void __wrap_bgp_copy_reap(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_path_info *other;

	if (pi != reap_seen.path) {
		__real_bgp_copy_reap(dest, pi);
		return;
	}
	reap_seen.reaps++;
	for (other = bgp_dest_get_bgp_path_info(dest); other; other = other->next)
		reap_seen.linked |= other == pi;
	reap_seen.unsorted = CHECK_FLAG(pi->flags, BGP_PATH_UNSORTED);
	reap_seen.queue = !!bgp_dest_table(dest)->bgp->process_queue;
	reap_seen.before = live_on_record(pi);
	__real_bgp_copy_reap(dest, pi);
	reap_seen.after = live_on_record(pi);
}

/* The path of peer2 with two live imports, its reap watched, its withdrawal swallowed. */
static struct bgp_path_info *reap_watched(void)
{
	struct bgp_path_info *pi = vpn_path(peer2, 0);

	assert(pi);
	probe_due("before it", "the live imports of the path", live_on_record(pi), 2);
	memset(&reap_seen, 0, sizeof(reap_seen));
	reap_seen.path = pi;
	outs = 0;
	outs_swallowed = true;
	return pi;
}

/* After the reap of the watched path: two live imports before it, none after. */
static void reap_due(const char *how)
{
	struct bgp_copy_audit audit;

	outs_swallowed = false;
	probe_due("at the reap", "the path reaped", reap_seen.reaps, 1);
	probe_due("at the reap", "its live imports", reap_seen.before, 2);
	probe_due("after the reap", "its live imports", reap_seen.after, 0);
	reap_seen.path = NULL;
	run_queues();
	probe_due("after the processing", "RED's live imports",
		  imports_of(red, NULL, false, ANY_TRANSPORT) - !!vpn_path(peer3, 0) -
			  !!vpn_path(peer2, 1),
		  0);
	bgp_copy_audit(&audit, NULL, NULL);
	probe_due("after the processing", "the errors of the audit", bgp_copy_audit_errors(&audit),
		  0);
	probe_due("after the processing", "the links whose copy is in no table walked",
		  audit.links_not_found, 0);
	probe_end_case("the reap of a VPN path with imports", how);
}

static void reap_selection_cases(void)
{
	struct bgp_path_info *pi;

	/* the selection sets the paths of a session that is down aside */
	session_up(peer2, true);
	session_up(peer3, true);

	two_importers("10.22.2.0/24");
	probe_call("a path that is not the best one, withdrawn, then the selection");
	receive_vpn(peer2, 0, false, 100, 20, NULL);
	receive_vpn(peer3, 0, false, 100, 10, NULL);
	run_queues();
	pi = reap_watched();
	probe_due("before it", "the path selected", is_selected(pi), false);
	withdraw_vpn(peer2, 0);
	probe_due("before the reap", "the withdrawal swallowed", outs, 1);
	run_queues();
	probe_due("at the reap", "the path on its destination's list", reap_seen.linked, false);
	reap_due("off its list, by the selection");
	two_importers_end();

	/*
	 * A path flagged removed moves to the head that is not sorted, so the
	 * state is built: the flag is written where the path is.
	 */
	two_importers("10.22.3.0/24");
	probe_call("a sorted path flagged removed, a new path compared with it");
	receive_vpn(peer2, 0, false, 100, 20, NULL);
	receive_vpn(peer3, 0, false, 100, 10, NULL);
	run_queues();
	pi = reap_watched();
	probe_due("before it", "the path selected", is_selected(pi), false);
	pi->flags_w |= BGP_PATH_REMOVED;
	receive_vpn(peer2, 1, false, 100, 30, NULL);
	run_queues();
	probe_due("at the reap", "the path on its destination's list", reap_seen.linked, true);
	probe_due("at the reap", "the path not sorted yet", reap_seen.unsorted, false);
	reap_due("on its sorted list, by the selection");
	two_importers_end();

	two_importers("10.22.4.0/24");
	probe_call("the only path, selected, withdrawn, then the selection");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	pi = reap_watched();
	probe_due("before it", "the path selected", is_selected(pi), true);
	withdraw_vpn(peer2, 0);
	probe_due("before the reap", "the withdrawal swallowed", outs, 1);
	run_queues();
	probe_due("at the reap", "the path on its destination's list", reap_seen.linked, true);
	reap_due("the winner before, by the selection");
	two_importers_end();

	session_up(peer2, false);
	session_up(peer3, false);
}

/* The forced clearings, in states built by hand: no selection runs them. */
static void reap_clearing_cases(void)
{
	struct work_queue *queue = def->process_queue;
	struct bgp_clearing_info *cinfo;

	two_importers("10.22.5.0/24");
	probe_call("the clearing of 192.0.2.2 while bgpd ends");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	reap_watched();
	bm->terminating = true;
	bgp_clear_route(peer2, AFI_IP, SAFI_MPLS_VPN);
	bm->terminating = false;
	probe_due("before the reap", "a withdrawal", outs, 0);
	reap_due("the clearing of one peer, bgpd ending");
	two_importers_end();

	two_importers("10.22.6.0/24");
	probe_call("a batch that clears 192.0.2.2, the base without a process queue");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	reap_watched();
	bgp_clearing_batch_begin(def);
	assert(bgp_clearing_batch_add_peer(def, peer2));
	cinfo = bgp_clearing_info_first(&def->clearing_list);
	assert(cinfo);
	def->process_queue = NULL;
	bgp_clear_route_batch(cinfo);
	def->process_queue = queue;
	probe_due("at the reap", "the queue of the path's instance", reap_seen.queue, false);
	probe_due("before the reap", "a withdrawal", outs, 0);
	reap_due("a batch, no process queue");
	two_importers_end();
}

/* Last of all: the tables of the base are cleaned while RED and BLUE import. */
static void reap_base_end_case(void)
{
	two_importers("10.22.7.0/24");
	probe_call("the tables of the base cleaned while RED and BLUE import");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	reap_watched();
	SET_FLAG(def->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_cleanup_routes(def);
	UNSET_FLAG(def->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	probe_due("before the reap", "a withdrawal", outs, 0);
	reap_due("the end of the base");
	tree_reset();
	run_queues();
	import_walks = false;
	red->vrf_id = blue->vrf_id = VRF_UNKNOWN;
}

/*
 * An import made by hand beside the one of the path: the next update of the
 * path keeps the first and withdraws the other, and the audit counts them.
 */
static void second_import_case(void)
{
	struct bgp_path_info *pi, *import, *second;
	struct bgp_copy_audit audit;
	struct bgp_dest *dest;

	two_importers("10.22.8.0/24");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	pi = vpn_path(peer2, 0);
	import = pi ? import_of(red, pi) : NULL;
	assert(import);
	dest = import->net;
	second = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, red->peer_self,
			   bgp_attr_intern(import->attr), dest);
	bgp_path_info_extra_get(second);
	second->extra->vrfleak = XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
					 sizeof(*second->extra->vrfleak));
	bgp_path_info_leak_parent_set(second, pi, BGP_COPY_VRF_IMPORT, 0);
	second->extra->vrfleak->bgp_orig = bgp_lock(def);
	bgp_path_info_add(dest, second);

	probe_call("a second import of a path in RED, then the path decided again");
	bgp_copy_audit(&audit, NULL, NULL);
	probe_due("before it", "the errors of the audit", bgp_copy_audit_errors(&audit), 1);
	vpn_leak_to_vrf_update(def, pi, &own_rd, peer2);
	probe_due("after it", "RED's live imports of the path",
		  imports_of(red, pi, false, ANY_TRANSPORT), 1);
	probe_due("after it", "RED's import the first", import_of(red, pi) == import, true);
	bgp_copy_audit(&audit, NULL, NULL);
	probe_due("after it", "the errors of the audit", bgp_copy_audit_errors(&audit), 0);
	probe_end_case("a second import of one path", "repaired by the next update");
	two_importers_end();
}

/*
 * The peer the import policy sees of a static VPN route is the base's own,
 * at its first import as at every later one: PURPLE (AS 65002) sets a link
 * bandwidth, which carries the AS of that peer.
 */
static bool bandwidth_of_as(const struct bgp_path_info *pi, const char *as)
{
	struct ecommunity *ecom = pi ? bgp_attr_get_ecommunity(pi->attr) : NULL;

	return ecom && strstr(ecommunity_str(ecom), as);
}

static void static_route_peer_case(void)
{
	static const char policy[] = "PURPLE-BANDWIDTH";
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct bgp *purple;
	struct attr attr;
	struct bgp_attr_section section;

	policy_put(policy, "accept set-bandwidth 100");
	made[I_PURPLE] = true;
	inst_as[I_PURPLE] = 65002;
	leak[I_PURPLE] = IMPORT_RT(RT(1)) "," IMPORT_ON;
	tree_setup();
	purple = bgp_lookup_by_name("PURPLE");
	assert(purple);
	purple->vrf_id = FAKE_VRF_ID + 1;
	bgp_rmap_bind(&purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], policy);
	assert(str2prefix_rd("65001:1", &own_rd) && str2prefix("10.22.9.0/24", &own_p));

	probe_call("a static VPN route imported at its receipt, then by the walk of PURPLE");
	reflected_attr(&attr, false);
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	dest = bgp_afi_node_get(def->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN, &own_p,
				&own_rd);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, def->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	/* as bgp_static_update() hands it: no peer */
	vpn_leak_to_vrf_update(def, pi, &own_rd, NULL);
	probe_due("at its receipt", "the bandwidth of the base's AS",
		  bandwidth_of_as(import_of(purple, pi), "LB:65001:"), true);
	__real_vpn_leak_to_vrf_update_all(purple, def, AFI_IP);
	probe_due("after the walk", "the bandwidth of the base's AS",
		  bandwidth_of_as(import_of(purple, pi), "LB:65001:"), true);
	probe_end_case("the peer an import map sees", "a static VPN route");

	vpn_leak_to_vrf_withdraw(pi);
	bgp_path_info_mark_for_delete(dest, pi);
	bgp_process(def, dest, pi, AFI_IP, SAFI_MPLS_VPN);
	bgp_dest_unlock_node(dest);
	run_queues();
	bgp_rmap_bind(&purple->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	purple->vrf_id = VRF_UNKNOWN;
	tree_reset();
	run_queues();
}

/*
 * Two VRFs that import each other's routes, each with an aggregate: RED's
 * 10.30.0.0/15 is summary-only and needs one MED, BLUE's 10.30.0.0/16 lies in
 * it. What BLUE imports of RED makes or changes BLUE's summary, RED imports
 * that, and by its MED RED's aggregate suppresses or frees the very route that
 * BLUE imported: one import made or removed leads back to the imports of its
 * own path.
 */
#define RED_ONE_MED                                                                               \
	"\"aggregate\":[{\"prefix\":\"10.30.0.0/15\",\"summary-only\":true,"                      \
	"\"matching-med-only\":true}]"
#define BLUE_SUMMARY "\"aggregate\":[{\"prefix\":\"10.30.0.0/16\"}]"
#define BLUE_SUMMARY_ONE_MED                                                                      \
	"\"aggregate\":[{\"prefix\":\"10.30.0.0/16\",\"matching-med-only\":true}]"
#define BLUE_LEAKS_NO_IMPORT                                                                      \
	RD(8) "," EXPORT_RT(RT(1)) ",\"export-label\":108," EXPORT_ON "," IMPORT_RT(RT(9))

static const char covering[] = "COVERING-DENY";

/* RED's import map denies what has the MED denied. NULL: no map. */
static void covering_setup(const char *blue_leaks, const char *blue_unicast, const char *denied)
{
	char text[32];

	import_walks = export_walks = true;
	leak[I_RED] = RED_LEAKS;
	leak[I_BLUE] = blue_leaks;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	blue->vrf_id = FAKE_VRF_ID + 1;
	if (denied) {
		snprintfrr(text, sizeof(text), "reject metric %s accept", denied);
		policy_put(covering, text);
		bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], covering);
	}
	unicast[I_RED] = RED_ONE_MED;
	unicast[I_BLUE] = blue_unicast;
	tree_setup();
	run_queues();
}

static void covering_end(void)
{
	acts_watch(NULL);
	run_queues();
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	unicast[I_RED] = unicast[I_BLUE] = "";
	tree_setup();
	run_queues();
	blue->vrf_id = VRF_UNKNOWN;
	red_end();
	import_walks = export_walks = false;
}

/* A route of a CE of bgp. */
static struct bgp_path_info *ce_route(struct bgp *bgp, const char *prefix, uint32_t med)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = htonl(0xc0000209);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	/* the default attributes have the length of an IPv6 next hop */
	attr.mp_nexthop_len = 0;
	bgp_attr_set_med(&attr, med);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	vpn_leak_from_vrf_update(def, bgp, pi);
	bgp_process(bgp, dest, pi, AFI_IP, SAFI_UNICAST);
	return pi;
}

/* The route goes as the clearing of its session takes it. */
static void ce_route_lost(struct bgp *bgp, struct bgp_path_info *pi)
{
	vpn_leak_from_vrf_withdraw(def, bgp, pi);
	bgp_path_info_mark_for_delete(pi->net, pi);
	bgp_process(bgp, pi->net, pi, AFI_IP, SAFI_UNICAST);
}

/* What the aggregate of bgp counts, less the live paths it covers. */
static long aggregate_miscounted(struct bgp *bgp, const char *prefix)
{
	struct bgp_table *table = bgp->rib[AFI_IP][SAFI_UNICAST];
	struct bgp_dest *top, *dest;
	struct bgp_path_info *pi;
	struct prefix p;
	long n;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	n = bgp_dest_get_bgp_aggregate_info(dest)->count;
	bgp_dest_unlock_node(dest);
	top = bgp_node_get(table, &p);
	for (dest = bgp_node_get(table, &p); dest; dest = bgp_route_next_until(dest, top)) {
		if (dest == top)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n -= !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	}
	bgp_dest_unlock_node(top);
	return n;
}

/* The live imports in BLUE whose VPN path is gone. */
static unsigned int blue_left(void)
{
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_table_top(blue->rib[AFI_IP][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n += !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && imp_vpn_parent(pi) &&
			     CHECK_FLAG(imp_vpn_parent(pi)->flags, BGP_PATH_REMOVED);
	return n;
}

static void covering_checked(void)
{
	probe_due("after it", "BLUE's imports of a path that is gone", blue_left(), 0);
	probe_due("after it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	probe_due("after it", "BLUE's routes counted by its aggregate, too many",
		  aggregate_miscounted(blue, "10.30.0.0/16"), 0);
}

static void covering_aggregates_case(void)
{
	struct bgp_path_info *other, *route;

	covering_setup(BLUE_LEAKS, BLUE_SUMMARY, NULL);
	other = ce_route(red, "10.30.1.0/24", 100);
	route = ce_route(red, "10.30.2.0/24", 0);
	run_queues();
	probe_call("the session of RED's CE lost, its two routes of two MEDs go one by one");
	probe_due("before it", "BLUE's live imports", imp_live(blue, NULL), 2);
	acts_watch(vpn_child_of(route));
	ce_route_lost(red, other);
	ce_route_lost(red, route);
	probe_due("after it", "BLUE's import of the last route flagged removed", acts[2].flagged,
		  1);
	probe_due("after it", "BLUE's live imports", imp_live(blue, NULL), 0);
	covering_checked();
	probe_end_case("an import that leads back to its own path", "a session lost");
	covering_end();

	covering_setup(BLUE_LEAKS_NO_IMPORT, BLUE_SUMMARY, NULL);
	other = ce_route(red, "10.30.1.0/24", 100);
	route = ce_route(red, "10.30.2.0/24", 0);
	run_queues();
	ce_route_lost(red, other);
	run_queues();
	probe_call("BLUE imports from the VPN, one of RED's two routes gone before");
	leak[I_BLUE] = BLUE_LEAKS;
	tree_setup();
	covering_checked();
	probe_end_case("an import that leads back to its own path", "the first import");
	ce_route_lost(red, route);
	covering_end();

	covering_setup(BLUE_LEAKS, BLUE_SUMMARY, NULL);
	other = ce_route(red, "10.30.1.0/24", 100);
	route = ce_route(red, "10.30.2.0/24", 0);
	run_queues();
	ce_route_lost(red, other);
	run_queues();
	probe_call("BLUE imports from the VPN no more, one of RED's two routes gone before");
	acts_watch(vpn_child_of(route));
	leak[I_BLUE] = BLUE_LEAKS_NO_IMPORT;
	tree_setup();
	probe_due("after it", "BLUE's import flagged removed twice", acts[2].flagged > 1, false);
	probe_due("after it", "BLUE's live imports", imp_live(blue, NULL), 0);
	covering_checked();
	probe_end_case("an import that leads back to its own path", "the target drained");
	ce_route_lost(red, route);
	covering_end();

	/*
	 * No outcome holds where each aggregate tests the MEDs of what is left at
	 * once: BLUE's summary of MED 0 exposes RED's route of MED 10, whose
	 * import beside BLUE's of MED 5 takes that summary away, and without it
	 * RED's route is suppressed. An import, and all that follows it, ends.
	 */
	covering_setup(BLUE_LEAKS_NO_IMPORT, BLUE_SUMMARY_ONE_MED, "5");
	other = ce_route(blue, "10.30.9.0/24", 5);
	route = ce_route(red, "10.30.2.0/24", 10);
	run_queues();
	probe_call("BLUE imports from the VPN, each aggregate contradicts the other");
	probe_due("before it", "the VPN copy of RED's route", !!vpn_child_of(route), true);
	leak[I_BLUE] = BLUE_LEAKS;
	tree_setup();
	covering_checked();
	probe_end_case("an import that leads back to its own path", "two that contradict");

	run_queues();
	probe_call("the contradiction gone with BLUE's route, and back");
	ce_route_lost(blue, other);
	run_queues();
	covering_checked();
	other = ce_route(blue, "10.30.9.0/24", 5);
	run_queues();
	covering_checked();
	probe_end_case("an import that leads back to its own path",
		       "two that contradict, BLUE's route last");

	probe_call("RED's route withdrawn, and back");
	ce_route_lost(red, route);
	run_queues();
	covering_checked();
	route = ce_route(red, "10.30.2.0/24", 10);
	run_queues();
	covering_checked();
	probe_end_case("an import that leads back to its own path",
		       "two that contradict, RED's route last");
	ce_route_lost(red, route);
	ce_route_lost(blue, other);
	covering_end();
}

/* RED's summary-only aggregate 10.30.0.0/15 of one MED. */
static struct bgp_path_info *red_summary(void)
{
	return path_in(red, "10.30.0.0/15", BGP_ROUTE_AGGREGATE);
}

/* A new attribute of the MED med for the route. */
static void ce_route_med(struct bgp *bgp, struct bgp_path_info *pi, uint32_t med)
{
	struct attr attr = *pi->attr;

	bgp_attr_set_med(&attr, med);
	bgp_path_attr_set(pi->net, pi, bgp_attr_intern(&attr), 0);
	vpn_leak_from_vrf_update(def, bgp, pi);
	bgp_process(bgp, pi->net, pi, AFI_IP, SAFI_UNICAST);
}

/*
 * An aggregate that needs one MED has its summary where the routes it covers
 * have one, those that are left after an event: a route that leaves does not
 * count, nor does a route this node announces as unreachable.
 */
#define RED_ONE_MED_UPA                                                                           \
	"\"aggregate\":[{\"prefix\":\"10.30.0.0/15\",\"summary-only\":true,"                      \
	"\"matching-med-only\":true,"                                                             \
	"\"unreachable-prefix-announcement\":{\"enabled\":true}}]"

static void one_med_case(void)
{
	struct bgp_path_info *other, *route, *third;

	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	other = ce_route(red, "10.30.1.0/24", 100);
	route = ce_route(red, "10.30.2.0/24", 0);
	run_queues();
	probe_call("RED's two routes of the MEDs 100 and 0, the first one withdrawn");
	probe_due("before it", "the summary", !!red_summary(), false);
	probe_due("before it", "the other route suppressed", bgp_path_suppressed(route), false);
	ce_route_lost(red, other);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_due("after it", "the other route suppressed", bgp_path_suppressed(route), true);
	probe_due("after it", "the other route's VPN copy", !!vpn_child_of(route), false);
	probe_due("after it", "the withdrawn route suppressed", bgp_path_suppressed(other), false);
	probe_end_case("an aggregate of one MED", "the last route of another MED withdrawn");

	run_queues();
	probe_call("RED's one route, its MED from 0 to 100");
	ce_route_med(red, route, 100);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_due("after it", "the route suppressed", bgp_path_suppressed(route), true);
	probe_end_case("an aggregate of one MED", "its only route with another MED");

	run_queues();
	probe_call("RED's one route withdrawn, then one of the MED 50");
	ce_route_lost(red, route);
	probe_due("after the withdrawal", "the summary", !!red_summary(), false);
	route = ce_route(red, "10.30.3.0/24", 50);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_due("after it", "the route suppressed", bgp_path_suppressed(route), true);
	probe_end_case("an aggregate of one MED", "empty in between");
	ce_route_lost(red, route);
	covering_end();

	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	unicast[I_RED] = RED_ONE_MED_UPA;
	tree_setup();
	other = ce_route(red, "10.30.1.0/24", 50);
	route = ce_route(red, "10.30.2.0/24", 100);
	third = ce_route(red, "10.30.3.0/24", 100);
	run_queues();
	probe_call(
		"RED's routes of the MEDs 50, 100 and 100, two withdrawn and announced as unreachable");
	ce_route_lost(red, third);
	ce_route_lost(red, other);
	probe_due("after it", "the unreachable routes",
		  !!red_path_of("10.30.1.0/24", red->peer_self, BGP_PATH_UPA) +
			  !!red_path_of("10.30.3.0/24", red->peer_self, BGP_PATH_UPA),
		  2);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_due("after it", "the route left suppressed", bgp_path_suppressed(route), true);
	probe_due("after it", "an unreachable route suppressed",
		  bgp_path_suppressed(red_path_of("10.30.1.0/24", red->peer_self, BGP_PATH_UPA)),
		  false);
	probe_end_case("an aggregate of one MED", "two routes announced as unreachable");
	ce_route_lost(red, route);
	covering_end();
}

/*
 * RED takes an aggregate over what it has, and its first contributors that it
 * suppresses change the rest while it goes through them. X, 10.30.1.0/24, is
 * RED's own, and so is Y, 10.30.130.0/24, of the MED 10. BLUE has Z of the
 * MED 20. Each imports the other's route: BLUE's aggregate 10.30.128.0/17, which
 * needs one MED, suppresses neither. Once RED suppresses Y, BLUE loses its
 * import, suppresses Z, and RED loses the import of Z. RED's import map denies
 * BLUE's own summary, which has no MED. X and Z carry the same AS path and
 * communities, Y has others, and Z alone has the origin incomplete.
 */
#define SUMMED_X      "10.30.1.0/24"
#define SUMMED_Y      "10.30.130.0/24"
#define SUMMED_APART  "10.30.140.0/24"
#define SUMMED_BEFORE "10.30.129.0/24"
#define BLUE_SUMMARY_HALF                                                                         \
	"\"aggregate\":[{\"prefix\":\"10.30.128.0/17\",\"summary-only\":true,"                    \
	"\"matching-med-only\":true}]"
#define RED_SUMMARY_ONLY "\"aggregate\":[{\"prefix\":\"10.30.0.0/15\",\"summary-only\":true}]"
#define RED_SUMMARY_SET                                                                           \
	"\"aggregate\":[{\"prefix\":\"10.30.0.0/15\",\"summary-only\":true,\"as-set\":true}]"
#define RED_SUMMARY_UPA                                                                           \
	"\"aggregate\":[{\"prefix\":\"10.30.0.0/15\",\"summary-only\":true,"                      \
	"\"unreachable-prefix-announcement\":{\"enabled\":true}}]"

static struct bgp_path_info *summed_x, *summed_y, *summed_z;

enum summed_marks {
	SUMMED_ASPATH = 1 << 0,
	SUMMED_COMMUNITY = 1 << 1,
	SUMMED_LCOMMUNITY = 1 << 2,
	SUMMED_ECOMMUNITY = 1 << 3,
	SUMMED_ALL = (1 << 4) - 1,
};

/* A route of a CE of bgp, with the AS path and communities of X, or of Y. */
static struct bgp_path_info *summed_route(struct bgp *bgp, const char *prefix, uint32_t med,
					  uint8_t origin, bool as_x)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	bgp_attr_default_set(&attr, bgp, origin);
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_str2aspath(as_x ? "65011" : "65012", ASNOTATION_PLAIN);
	attr.nexthop.s_addr = htonl(0xc0000209);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	bgp_attr_set_med(&attr, med);
	bgp_attr_set_community(&attr, community_str2com(as_x ? "65011:7" : "65012:7"));
	bgp_attr_set_lcommunity(&attr, lcommunity_str2com(as_x ? "65011:7:7" : "65012:7:7"));
	bgp_attr_set_ecommunity(&attr, ecommunity_str2com(as_x ? "65011:7" : "65012:7",
							  ECOMMUNITY_SITE_ORIGIN, 0));
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	vpn_leak_from_vrf_update(def, bgp, pi);
	bgp_process(bgp, dest, pi, AFI_IP, SAFI_UNICAST);
	return pi;
}

/* What the summary has of X's AS path and communities. */
static unsigned int summed_marks(void)
{
	struct bgp_path_info *pi = red_summary();
	unsigned int marks = 0;

	if (!pi)
		return 0;
	if (strstr(aspath_print(pi->attr->aspath), "65011"))
		marks |= SUMMED_ASPATH;
	if (bgp_attr_get_community(pi->attr) &&
	    strstr(community_str(bgp_attr_get_community(pi->attr), false), "65011:7"))
		marks |= SUMMED_COMMUNITY;
	if (bgp_attr_get_lcommunity(pi->attr) &&
	    strstr(lcommunity_str(bgp_attr_get_lcommunity(pi->attr), false), "65011:7:7"))
		marks |= SUMMED_LCOMMUNITY;
	if (bgp_attr_get_ecommunity(pi->attr) &&
	    strstr(ecommunity_str(bgp_attr_get_ecommunity(pi->attr)), "65011:7"))
		marks |= SUMMED_ECOMMUNITY;
	return marks;
}

/* RED's aggregate 10.30.0.0/15. */
static struct bgp_aggregate *red_aggregate(struct prefix *p)
{
	struct bgp_aggregate *aggregate;
	struct bgp_dest *dest;

	assert(str2prefix("10.30.0.0/15", p));
	dest = bgp_node_lookup(red->aggregate[AFI_IP][SAFI_UNICAST], p);
	assert(dest);
	aggregate = bgp_dest_get_bgp_aggregate_info(dest);
	bgp_dest_unlock_node(dest);
	return aggregate;
}

/* The import of Z in RED. */
static struct bgp_path_info *summed_import(const char *z_prefix)
{
	return path_in(red, z_prefix, BGP_ROUTE_IMPORTED);
}

/* RED has X, Y and the import of Z, in this order of its walk, and no aggregate. */
static void summed_setup(const char *z_prefix)
{
	covering_setup(BLUE_LEAKS, BLUE_SUMMARY_HALF, "0");
	unicast[I_RED] = "";
	tree_setup();
	summed_x = summed_route(red, SUMMED_X, 10, BGP_ORIGIN_IGP, true);
	summed_y = summed_route(red, SUMMED_Y, 10, BGP_ORIGIN_IGP, false);
	summed_z = summed_route(blue, z_prefix, 20, BGP_ORIGIN_INCOMPLETE, true);
	run_queues();
}

static void summed_before(const char *z_prefix)
{
	probe_due("before it", "the import of Z", !!summed_import(z_prefix), true);
	probe_due("before it", "Y before the import of Z",
		  bgp_dest_get_bgp_path_info(summed_y->net) == summed_y, true);
	probe_due("before it", "Z suppressed", bgp_path_suppressed(summed_z), false);
}

static void summed_aggregate(const char *red_unicast)
{
	unicast[I_RED] = red_unicast;
	tree_setup();
}

/* X and Y are what RED's aggregate has left, then X goes. */
static void summed_checked(const char *z_prefix)
{
	probe_due("after it", "the import of Z", !!summed_import(z_prefix), false);
	probe_due("after it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_due("after it", "the origin of the summary",
		  red_summary() ? red_summary()->attr->origin : BGP_ORIGIN_UNSPECIFIED,
		  BGP_ORIGIN_IGP);
	run_queues();
	ce_route_lost(red, summed_x);
	run_queues();
	probe_due("without X", "Y suppressed", bgp_path_suppressed(summed_y), true);
	probe_due("without X", "the summary", !!red_summary(), true);
	probe_due("without X", "what the summary has of X", summed_marks(), 0);
}

static void summed_end(void)
{
	run_queues();
	ce_route_lost(red, summed_y);
	ce_route_lost(blue, summed_z);
	covering_end();
}

static void summed_case(const char *z_prefix, const char *red_unicast, const char *name)
{
	summed_setup(z_prefix);
	probe_call(name);
	summed_before(z_prefix);
	summed_aggregate(red_unicast);
	if (strstr(red_unicast, "as-set"))
		probe_due("after it", "what the summary has of X", summed_marks(), SUMMED_ALL);
	summed_checked(z_prefix);
	probe_end_case("an aggregate over routes that go meanwhile", name);
	summed_end();
}

/*
 * RED's import map gives every route the MED 10: RED's aggregate, which needs
 * one MED, has it. A route of another MED then ends the summary.
 */
static void summed_med_case(void)
{
	struct bgp_path_info *other;

	summed_setup(SUMMED_Y);
	policy_put(covering, "reject metric 0 accept set-metric 10");
	ce_route_med(blue, summed_z, 30);
	run_queues();
	probe_call("one MED");
	summed_before(SUMMED_Y);
	probe_due("before it", "the MED of the import of Z",
		  summed_import(SUMMED_Y) ? summed_import(SUMMED_Y)->attr->med : 0, 10);
	summed_aggregate(RED_ONE_MED);
	probe_due("after it", "the import of Z", !!summed_import(SUMMED_Y), false);
	probe_due("after it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	probe_due("after it", "the summary", !!red_summary(), true);
	run_queues();
	other = ce_route(red, "10.30.2.0/24", 50);
	probe_due("with a route of another MED", "the summary", !!red_summary(), false);
	probe_due("with a route of another MED", "Y suppressed", bgp_path_suppressed(summed_y),
		  false);
	probe_due("with a route of another MED", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	probe_end_case("an aggregate over routes that go meanwhile", "one MED");
	run_queues();
	ce_route_lost(red, other);
	ce_route_lost(red, summed_x);
	summed_end();
}

/* RED announces what its aggregate loses as unreachable, Z among it. */
static void summed_upa_case(void)
{
	struct prefix p;

	summed_setup(SUMMED_APART);
	probe_call("announced as unreachable");
	summed_before(SUMMED_APART);
	summed_aggregate(RED_SUMMARY_UPA);
	probe_due("after it", "Z announced as unreachable",
		  !!red_path_of(SUMMED_APART, red->peer_self, BGP_PATH_UPA), true);
	probe_due("after it", "the routes counted", red_aggregate(&p)->count, 2);
	ce_route_lost(red, summed_x);
	run_queues();
	probe_due("without X", "X announced as unreachable",
		  !!red_path_of(SUMMED_X, red->peer_self, BGP_PATH_UPA), true);
	probe_due("without X", "the routes counted", red_aggregate(&p)->count, 1);
	probe_due("without X", "the summary", !!red_summary(), true);
	probe_end_case("an aggregate over routes that go meanwhile", "announced as unreachable");
	summed_end();
}

/*
 * The aggregate goes, which frees Y: BLUE imports it again and frees Z, RED
 * imports that. An aggregate that goes takes no route in.
 */
static void summed_gone_case(void)
{
	struct bgp_path_info *pi;

	summed_setup(SUMMED_BEFORE);
	summed_aggregate(RED_SUMMARY_ONLY);
	run_queues();
	probe_call("RED's aggregate goes");
	probe_due("before it", "the import of Z", !!summed_import(SUMMED_BEFORE), false);
	probe_due("before it", "Y suppressed", bgp_path_suppressed(summed_y), true);
	summed_aggregate("");
	run_queues();
	pi = summed_import(SUMMED_BEFORE);
	probe_due("after it", "the import of Z", !!pi, true);
	probe_due("after it", "the import of Z suppressed", pi && bgp_path_suppressed(pi), false);
	probe_due("after it", "Y suppressed", bgp_path_suppressed(summed_y), false);
	probe_end_case("an aggregate over routes that go meanwhile", "the aggregate goes");
	ce_route_lost(red, summed_x);
	summed_end();
}

/* RED's aggregate goes over its routes once more, as an edit of its route-map does. */
static void summed_again_case(void)
{
	struct bgp_aggregate *aggregate;
	struct prefix p;

	summed_setup(SUMMED_Y);
	summed_aggregate(RED_SUMMARY_SET);
	run_queues();
	probe_call("the same aggregate again");
	aggregate = red_aggregate(&p);
	bgp_aggregate_route(red, &p, AFI_IP, SAFI_UNICAST, aggregate);
	probe_due("after it", "what the summary has of X", summed_marks(), SUMMED_ALL);
	summed_checked(SUMMED_Y);
	probe_end_case("an aggregate over routes that go meanwhile", "the same aggregate again");
	summed_end();
}

/*
 * The route-map of RED's aggregate denies a summary of the origin incomplete,
 * which one contributor has. Without that one it permits the summary.
 */
static void summed_denied_case(void)
{
	static const char policy[] = "SUMMARY-IGP";
	struct bgp_path_info *incomplete;
	struct bgp_aggregate *aggregate;
	struct prefix p;

	policy_put(policy, "accept origin igp");
	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	summed_aggregate("\"aggregate\":[{\"prefix\":\"10.30.0.0/15\"}]");
	aggregate = red_aggregate(&p);
	bgp_rmap_bind(&aggregate->rmap, policy);
	summed_x = summed_route(red, SUMMED_X, 10, BGP_ORIGIN_IGP, true);
	incomplete = summed_route(red, SUMMED_Y, 10, BGP_ORIGIN_INCOMPLETE, false);
	run_queues();
	probe_call("a summary that its route-map denies for one route, that one withdrawn");
	probe_due("before it", "the summary", !!red_summary(), false);
	probe_due("before it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	ce_route_lost(red, incomplete);
	run_queues();
	probe_due("after it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	probe_due("after it", "the summary", !!red_summary(), true);
	probe_end_case("an aggregate over routes that go meanwhile", "denied by its route-map");
	ce_route_lost(red, summed_x);
	run_queues();
	covering_end();
}

/*
 * Z gets another MED. Its import leaves RED's aggregate, which has one MED
 * then and suppresses X and Y, BLUE suppresses Z, and all of that is taken
 * back as the import comes with its new MED.
 */
static void summed_changed_case(void)
{
	summed_setup(SUMMED_Y);
	summed_aggregate(RED_ONE_MED);
	run_queues();
	probe_call("a contributor with another MED");
	summed_before(SUMMED_Y);
	probe_due("before it", "the summary", !!red_summary(), false);
	ce_route_med(blue, summed_z, 30);
	probe_due("after it", "RED's routes counted by its aggregate, too many",
		  aggregate_miscounted(red, "10.30.0.0/15"), 0);
	run_queues();
	probe_due("after it", "the import of Z", !!summed_import(SUMMED_Y), true);
	probe_due("after it", "the summary", !!red_summary(), false);
	probe_due("after it", "Y suppressed", bgp_path_suppressed(summed_y), false);
	probe_end_case("an aggregate over routes that go meanwhile",
		       "a contributor with another MED");
	ce_route_lost(red, summed_x);
	summed_end();
}

static void summed_cases(void)
{
	summed_case(SUMMED_Y, RED_SUMMARY_ONLY, "one prefix");
	summed_case(SUMMED_APART, RED_SUMMARY_ONLY, "another prefix");
	summed_case(SUMMED_Y, RED_SUMMARY_SET, "one prefix, the AS set");
	summed_case(SUMMED_APART, RED_SUMMARY_SET, "another prefix, the AS set");
	summed_med_case();
	summed_changed_case();
	summed_upa_case();
	summed_gone_case();
	summed_again_case();
	summed_denied_case();
}

/*
 * RED stops importing own_p, of which it has four imports that its aggregate
 * covers: the best one has another MED and stops the summary. The first one
 * removed changes the aggregate, which suppresses the other ones: their order
 * must not decide which of them the walk over the prefix finds.
 */
static void drained_siblings_case(void)
{
	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	assert(str2prefix_rd("65001:1", &own_rd) && str2prefix("10.30.4.0/24", &own_p));
	/* a path is sorted only while its session is up */
	session_up(peer2, true);
	session_up(peer3, true);
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	receive_vpn(peer2, 1, false, 101, 100, NULL);
	receive_vpn(peer2, 2, false, 102, 100, NULL);
	receive_vpn(peer3, 0, false, 103, 100, NULL);
	run_queues();
	probe_call("RED, with four imports of one prefix, imports no more");
	probe_due("before it", "RED's valid imports", imports_of(red, NULL, true, ANY_TRANSPORT),
		  4);
	probe_due("before it", "the import without a MED is the first one",
		  bgp_dest_get_bgp_path_info(import_of(red, vpn_path(peer2, 0))->net) ==
			  import_of(red, vpn_path(peer2, 0)),
		  true);
	probe_due("before it", "the summary", !!red_summary(), false);
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(9)) "," LABEL "," EXPORT_ON "," IMPORT_RT(RT(1));
	tree_setup();
	probe_due("after it", "RED's imports", imports_of(red, NULL, false, ANY_TRANSPORT), 0);
	probe_due("after it", "the summary", !!red_summary(), false);
	run_queues();
	probe_end_case("the drain of a target", "four imports of one prefix that move");
	withdraw_vpn(peer2, 0);
	withdraw_vpn(peer2, 1);
	withdraw_vpn(peer2, 2);
	withdraw_vpn(peer3, 0);
	covering_end();
	session_up(peer2, false);
	session_up(peer3, false);
}

/* What else a path of red_receive_path() carries. */
struct red_path_extra {
	struct community *com;
	const char *originator_id;
	/* the next hop, NULL: the neighbor's address */
	const char *nexthop;
};

/* from, a neighbor of RED, sends a path of prefix, with the path id given. */
static void red_receive_path(struct peer *from, const char *prefix, uint32_t id, uint32_t med,
			     uint32_t local_pref, uint8_t origin, const char *aspath,
			     const struct red_path_extra *extra)
{
	struct in_addr originator_id;
	struct attr attr;
	struct bgp_attr_section section;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_attr_default_set(&attr, red, origin);
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath(aspath, ASNOTATION_PLAIN));
	attr.nexthop = from->connection->su.sin.sin_addr;
	if (extra && extra->nexthop)
		assert(inet_pton(AF_INET, extra->nexthop, &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	bgp_attr_set_med(&attr, med);
	attr.local_pref = local_pref;
	bgp_attr_set(&attr, BGP_ATTR_LOCAL_PREF);
	if (extra && extra->com)
		bgp_attr_set_community(&attr, community_intern(community_dup(extra->com)));
	if (extra && extra->originator_id) {
		assert(inet_pton(AF_INET, extra->originator_id, &originator_id) == 1);
		bgp_attr_set_originator_id(&attr, originator_id);
	}
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, &p, id, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

static void red_receive_id(const char *prefix, uint32_t id, uint32_t med, uint32_t local_pref,
			   uint8_t origin, const char *aspath)
{
	red_receive_path(red_peer, prefix, id, med, local_pref, origin, aspath, NULL);
}

static void red_withdraw_ids(const char *prefix, uint32_t first, uint32_t last)
{
	struct prefix p;
	uint32_t id;

	assert(str2prefix(prefix, &p));
	for (id = first; id <= last; id++)
		bgp_withdraw(red_peer, &p, id, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, NULL, NULL, 0);
}

enum walk_event {
	WALK_CLEARING,
	WALK_CLEAR_QUEUE,
	WALK_STALE,
	WALK_LLGR,
};

/* The live paths of the list of dest, those of them not long-lived stale for WALK_LLGR. */
static unsigned int walk_missed(struct bgp_dest *dest, enum walk_event event)
{
	struct bgp_path_info *pi;
	struct community *com;
	unsigned int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		com = bgp_attr_get_community(pi->attr);
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ||
		    (event == WALK_LLGR && com && community_include(com, COMMUNITY_LLGR_STALE)))
			continue;
		n++;
	}
	return n;
}

/* The queue of the destinations that a clear of the routes of from walks. */
static void run_clear_queue(struct peer *from)
{
	struct event ev = { .arg = from->clear_node_queue,
			    .master = bm->master,
			    .yield = ULONG_MAX };

	monotime(&ev.real);
	assert(!work_queue_empty(from->clear_node_queue));
	while (!work_queue_empty(from->clear_node_queue)) {
		event_cancel(&from->clear_node_queue->event);
		work_queue_run(&ev);
	}
}

/*
 * RED's neighbor sends n paths of a prefix, the first one with another MED,
 * and an event of its session walks them: the clearing of a session that
 * went, alone or in a batch, the end of its stale routes or the long-lived
 * stale mark. The first path the walk takes can
 * bring the summary, which suppresses the others. The walk takes them all.
 */
static void walked_siblings_case(enum walk_event event, unsigned int n, const char *aggregate,
				 const char *name)
{
	struct bgp_clearing_info *cinfo;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int i;

	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	unicast[I_RED] = aggregate;
	more[I_RED] = RED_NEIGHBOR;
	tree_setup();
	red_peer = lookup(red, "192.0.2.9");
	assert(red_peer);
	session_up(red_peer, true);
	for (i = 0; i < n; i++)
		red_receive_id("10.30.4.0/24", i, i ? 100 : 0, 100, BGP_ORIGIN_IGP, "65010");
	run_queues();
	pi = red_path_of("10.30.4.0/24", red_peer, 0);
	assert(pi);
	dest = pi->net;
	probe_call(name);
	probe_due("before it", "the paths", walk_missed(dest, event), n);
	probe_due("before it", "the MED of the first path",
		  bgp_dest_get_bgp_path_info(dest)->attr->med, 0);
	switch (event) {
	case WALK_CLEARING:
		bgp_clearing_batch_begin(red);
		assert(bgp_clearing_batch_add_peer(red, red_peer));
		cinfo = bgp_clearing_info_first(&red->clearing_list);
		assert(cinfo);
		bgp_clear_route_batch(cinfo);
		break;
	case WALK_CLEAR_QUEUE:
		bgp_clear_route_remove(red_peer, AFI_IP, SAFI_UNICAST);
		run_clear_queue(red_peer);
		break;
	case WALK_STALE:
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			bgp_path_info_set_flag(dest, pi, BGP_PATH_STALE);
		bgp_clear_stale_route(red_peer, AFI_IP, SAFI_UNICAST);
		break;
	case WALK_LLGR:
		bgp_set_llgr_stale(red_peer, AFI_IP, SAFI_UNICAST);
		break;
	}
	probe_due("after it", "the paths missed", walk_missed(dest, event), 0);
	probe_due("after it", "the summary", !!red_summary(),
		  event == WALK_LLGR && !strcmp(aggregate, RED_SUMMARY_ONLY));
	probe_end_case("a walk over the paths of a prefix", name);
	/* what the walk left */
	red_withdraw_ids("10.30.4.0/24", 0, n - 1);
	run_queues();
	session_up(red_peer, false);
	covering_end();
}

/* RED's route of prefix that the kernel has, redistributed. */
static void red_kernel_route(const char *prefix, uint32_t metric)
{
	union g_addr nexthop = { .ipv4.s_addr = htonl(0xc000020a) };
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_redistribute_add(red, &p, &nexthop, 0, NEXTHOP_TYPE_IPV4, 0, BLACKHOLE_UNSPEC, metric,
			     ZEBRA_ROUTE_KERNEL, 0, 0, 0, NULL);
}

/*
 * RED has a prefix as a network, from its neighbor and redistributed, in the
 * order of the list, the network with another MED, and its VRF goes down:
 * the walk that takes the first and the last one passes the second.
 */
static void walked_own_case(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int own = 0;

	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	unicast[I_RED] = RED_ONE_MED "," REDIST_KERNEL;
	more[I_RED] = RED_NEIGHBOR;
	tree_setup();
	red_peer = lookup(red, "192.0.2.9");
	assert(red_peer);
	session_up(red_peer, true);
	red_kernel_route("10.30.4.0/24", 100);
	red_receive_id("10.30.4.0/24", 0, 100, 100, BGP_ORIGIN_IGP, "65010");
	unicast[I_RED] = RED_ONE_MED "," REDIST_KERNEL "," NETWORKS(NETWORK("10.30.4.0/24"));
	tree_setup();
	pi = red_path_of("10.30.4.0/24", red_peer, 0);
	assert(pi);
	dest = pi->net;
	run_queues();
	/* the neighbor's path changes, then the network: both wait for the selection */
	red_receive_id("10.30.4.0/24", 0, 100, 50, BGP_ORIGIN_IGP, "65010");
	pi = red_path("10.30.4.0/24", BGP_ROUTE_STATIC);
	assert(pi);
	bgp_process(red, dest, pi, AFI_IP, SAFI_UNICAST);
	probe_call("RED's VRF goes down");
	pi = bgp_dest_get_bgp_path_info(dest);
	probe_due("before it", "the network is first", pi->sub_type == BGP_ROUTE_STATIC, true);
	probe_due("before it", "the neighbor's path is next",
		  pi->next && pi->next->peer == red_peer, true);
	bgp_purge_static_redist_routes(red);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		own += pi->peer == red->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	probe_due("after it", "RED's own paths", own, 0);
	probe_end_case("a walk over the paths of a prefix", "RED's own ones, its VRF down");
	red_withdraw_ids("10.30.4.0/24", 0, 0);
	run_queues();
	session_up(red_peer, false);
	covering_end();
}

static void walked_siblings_cases(void)
{
	walked_siblings_case(WALK_CLEARING, 3, RED_ONE_MED, "a clearing, 3 paths, one MED");
	walked_siblings_case(WALK_CLEARING, 4, RED_ONE_MED, "a clearing, 4 paths, one MED");
	walked_siblings_case(WALK_CLEARING, 3, RED_SUMMARY_ONLY, "a clearing, 3 paths, any MED");
	walked_siblings_case(WALK_CLEARING, 4, RED_SUMMARY_ONLY, "a clearing, 4 paths, any MED");
	walked_siblings_case(WALK_CLEAR_QUEUE, 3, RED_ONE_MED, "a queued clear, 3 paths");
	walked_siblings_case(WALK_CLEAR_QUEUE, 4, RED_ONE_MED, "a queued clear, 4 paths");
	walked_siblings_case(WALK_STALE, 4, RED_ONE_MED, "the end of stale routes, 4 paths");
	walked_siblings_case(WALK_LLGR, 4, RED_ONE_MED, "the long-lived stale mark, 4 paths");
	walked_own_case();
}

/* The path ids of dest in the order of its list, a digit each. */
static unsigned int id_order(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	unsigned int order = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		order = order * 10 + pi->addpath_rx_id;
	return order;
}

#define TIED_PREFIX "10.30.6.0/24"
#define RED_EBGP_NEIGHBORS                                                                        \
	"\"router-id\":\"192.0.2.7\",\"ebgp-requires-policy\":false,\"neighbor\":["               \
	"{\"address\":\"192.0.2.9\",\"remote-as\":65009},"                                        \
	"{\"address\":\"192.0.2.10\",\"remote-as\":65009},"                                       \
	"{\"address\":\"192.0.2.11\",\"remote-as\":65009}]"
#define RED_TWO_PATHS "\"maximum-paths\":{\"ebgp\":2}"

/* The neighbors of RED that send the paths of TIED_PREFIX, their sessions up. */
static struct peer *tied_from[3];

/* The neighbor has the router ID and is known by the address of its session. */
static void tied_neighbor(unsigned int i, const char *address, const char *router_id)
{
	struct peer *from = lookup(red, address);

	assert(from && !from->connection->su_remote);
	assert(inet_pton(AF_INET, router_id, &from->remote_id) == 1);
	from->connection->su_remote = sockunion_dup(&from->connection->su);
	session_up(from, true);
	tied_from[i] = from;
}

/* RED has the neighbors and, in red_unicast, its aggregate over TIED_PREFIX. */
static void tied_setup(const char *neighbors, const char *red_unicast)
{
	covering_setup(BLUE_LEAKS_NO_IMPORT, "", NULL);
	unicast[I_RED] = red_unicast;
	more[I_RED] = neighbors;
	tree_setup();
	memset(tied_from, 0, sizeof(tied_from));
}

static void tied_receive(unsigned int i, uint32_t id, uint8_t origin, const char *aspath,
			 const struct red_path_extra *extra)
{
	red_receive_path(tied_from[i], TIED_PREFIX, id, 100, 100, origin, aspath, extra);
}

static void tied_withdraw(unsigned int i, uint32_t id)
{
	struct prefix p;

	assert(str2prefix(TIED_PREFIX, &p));
	bgp_withdraw(tied_from[i], &p, id, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     NULL, NULL, 0);
}

/* The destination of TIED_PREFIX, NULL where it has none. */
static struct bgp_dest *tied_dest(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(TIED_PREFIX, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	if (dest)
		bgp_dest_unlock_node(dest);
	return dest;
}

static struct bgp_path_info *tied_path(struct bgp_dest *dest, uint32_t id)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->addpath_rx_id == id)
			return pi;
	assert(!"a path with this id");
	return NULL;
}

static void tied_mark(struct bgp_dest *dest, uint32_t id)
{
	bgp_process(red, dest, tied_path(dest, id), AFI_IP, SAFI_UNICAST);
}

static uint32_t best_id(struct bgp_dest *dest)
{
	return bgp_dest_selected(dest) ? bgp_dest_selected(dest)->addpath_rx_id : 0;
}

static unsigned int suppressed_of(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n += bgp_path_suppressed(pi);
	return n;
}

/* The paths of dest that have a history of flaps. */
static unsigned int flaps_known(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n += pi->extra && pi->extra->damp_info;
	return n;
}

static unsigned int damped_of(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n += suppressed(pi);
	return n;
}

/*
 * The base has n paths of a prefix that all flapped, in the order of their
 * ids in the list, the first one with another MED, and an operator clears the
 * dampening of the prefix. Two flaps suppress a path, one is only remembered.
 * The first path has two and the others have rest_flaps. What the clear makes
 * usable goes into the aggregate at once, which frees the others where the
 * MEDs differ. The clear forgets the flaps of every path.
 */
#define DAMPING_TWO_FLAPS                                                                         \
	"\"dampening\":{\"enabled\":true,\"half-life\":1,\"reuse-threshold\":750,"                \
	"\"suppress-threshold\":1200,\"max-suppress-time\":1}"

static void walked_dampening_case(unsigned int n, unsigned int rest_flaps, const char *name)
{
	struct bgp_path_info *pi, *next;
	unsigned int i, flap;
	struct bgp_dest *dest;
	struct prefix p;
	struct vty *vty;

	def_unicast = RED_ONE_MED "," DAMPING_TWO_FLAPS;
	tree_setup();
	session_up(peer2, true);
	for (i = 0; i < n; i++)
		red_receive_path(peer2, "10.30.5.0/24", i, i ? 100 : 0, 100, BGP_ORIGIN_IGP,
				 "65010", NULL);
	run_queues();
	assert(str2prefix("10.30.5.0/24", &p));
	dest = bgp_node_lookup(def->rib[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	for (i = 0; i < n; i++) {
		pi = tied_path(dest, i);
		for (flap = 0; flap < (i ? rest_flaps : 2); flap++) {
			bgp_damp_withdraw(pi, dest, AFI_IP, SAFI_UNICAST, 0);
			bgp_damp_update(pi, dest, AFI_IP, SAFI_UNICAST);
		}
	}
	run_queues();
	for (i = n; i > 0; i--)
		bgp_process(def, dest, tied_path(dest, i - 1), AFI_IP, SAFI_UNICAST);

	probe_call(name);
	for (pi = bgp_dest_get_bgp_path_info(dest), i = 0; pi; pi = pi->next, i++)
		probe_due("before it", "the path at its place", pi->addpath_rx_id, i);
	probe_due("before it", "the paths", i, n);
	probe_due("before it", "the paths whose flaps are known", flaps_known(dest), n);
	probe_due("before it", "the paths the dampening suppresses", damped_of(dest),
		  rest_flaps == 2 ? n : 1);
	probe_due("before it", "the paths the summary suppresses", suppressed_of(dest),
		  rest_flaps == 2 ? 0 : n - 1);
	vty = vty_new();
	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	probe_due("the clear", "its answer",
		  cmd_execute(vty, "clear ip bgp dampening 10.30.5.0/24", NULL, 0), CMD_SUCCESS);
	vty_close(vty);
	probe_due("after it", "the paths whose flaps are known", flaps_known(dest), 0);
	probe_due("after it", "the paths the dampening suppresses", damped_of(dest), 0);
	probe_due("after it", "the paths the summary suppresses", suppressed_of(dest), 0);
	probe_end_case("a walk over the paths of a prefix", name);

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = next) {
		next = pi->next;
		if (pi->extra && pi->extra->damp_info)
			bgp_damp_info_free(pi->extra->damp_info, NULL, 0);
		bgp_withdraw(peer2, &p, pi->addpath_rx_id, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, NULL, NULL, 0);
	}
	bgp_dest_unlock_node(dest);
	run_queues();
	session_up(peer2, false);
	tree_reset();
	run_queues();
}

static void walked_dampening_cases(void)
{
	walked_dampening_case(3, 1, "the clear of its dampening, one of 3 paths suppressed");
	walked_dampening_case(4, 1, "the clear of its dampening, one of 4 paths suppressed");
	walked_dampening_case(3, 2, "the clear of its dampening, all 3 paths suppressed");
}

/* The aggregate goes: every path of TIED_PREFIX is free again, and selected. */
static void tied_aggregate_gone(const char *red_unicast)
{
	unicast[I_RED] = red_unicast;
	tree_setup();
	run_queues();
	probe_due("after it", "the suppressed paths", suppressed_of(tied_dest()), 0);
}

static void tied_end(void)
{
	struct bgp_dest *dest = tied_dest();
	struct bgp_path_info *pi, *next;
	unsigned int i;

	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = next) {
		next = pi->next;
		bgp_withdraw(pi->peer, bgp_dest_get_prefix(dest), pi->addpath_rx_id, AFI_IP,
			     SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL, NULL, 0);
	}
	run_queues();
	for (i = 0; i < array_size(tied_from) && tied_from[i]; i++) {
		session_up(tied_from[i], false);
		sockunion_free(tied_from[i]->connection->su_remote);
		tied_from[i]->connection->su_remote = NULL;
	}
	covering_end();
}

/*
 * Three external paths of one AS, 2 selected first, 3 with a lower router ID
 * after it, then 1 by its origin, which it loses again: 1 stays as the oldest,
 * 2 and 3 were last compared while 2 was selected. The end of the summary
 * sorts all three again: 3 goes before 2, in the multipath, under a limit of
 * announced paths, which is taken in the order of the list, and as the next
 * best path.
 */
static void freed_oldest_case(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	uint32_t multipath = 0;

	tied_setup(RED_EBGP_NEIGHBORS, RED_SUMMARY_ONLY "," RED_TWO_PATHS);
	tied_neighbor(0, "192.0.2.9", "192.0.2.30");
	tied_neighbor(1, "192.0.2.10", "192.0.2.20");
	tied_neighbor(2, "192.0.2.11", "192.0.2.10");
	tied_receive(1, 2, BGP_ORIGIN_INCOMPLETE, "65009", NULL);
	run_queues();
	tied_receive(2, 3, BGP_ORIGIN_INCOMPLETE, "65009", NULL);
	run_queues();
	tied_receive(0, 1, BGP_ORIGIN_IGP, "65009", NULL);
	run_queues();
	tied_receive(0, 1, BGP_ORIGIN_INCOMPLETE, "65009", NULL);
	run_queues();
	dest = tied_dest();
	probe_call("the summary goes, three external paths of one AS");
	probe_due("before it", "the suppressed paths", suppressed_of(dest), 3);
	probe_due("before it", "the order of the paths", id_order(dest), 123);
	probe_due("before it", "the path id of the best path", best_id(dest), 1);
	tied_aggregate_gone(RED_TWO_PATHS);
	probe_due("after it", "the order of the paths", id_order(dest), 132);
	probe_due("after it", "the path id of the best path", best_id(dest), 1);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH) && !bgp_path_is_selected(pi))
			multipath = multipath * 10 + pi->addpath_rx_id;
	probe_due("after it", "the path id of the other multipath", multipath, 3);
	probe_call("the best path is withdrawn");
	tied_withdraw(0, 1);
	run_queues();
	probe_due("after it", "the path id of the best path", best_id(dest), 3);
	probe_end_case("the order of the paths of a prefix", "freed, the oldest external path");
	tied_end();
}

/*
 * Two paths of one neighbor with nothing between them, 1 not to be announced
 * outside of the AS. The end of the summary sorts both again: the comparison
 * within their AS and the one of the prefix choose the same path, and the
 * best path per AS leaves nothing to announce to an external neighbor.
 */
static void freed_best_per_as_case(void)
{
	struct community *no_export = community_str2com("no-export");
	struct red_path_extra extra = { .com = no_export };
	unsigned int eligible = 0, outside = 0;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	assert(no_export);
	tied_setup(RED_NEIGHBOR ",\"best-path\":{\"med\":{\"deterministic\":true}}",
		   RED_SUMMARY_ONLY);
	assert(CHECK_FLAG(red->flags, BGP_FLAG_DETERMINISTIC_MED));
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	tied_receive(0, 2, BGP_ORIGIN_IGP, "65010", NULL);
	run_queues();
	tied_receive(0, 1, BGP_ORIGIN_IGP, "65010", &extra);
	run_queues();
	dest = tied_dest();
	probe_call("the summary goes, two equal paths of one neighbor");
	probe_due("before it", "the suppressed paths", suppressed_of(dest), 2);
	probe_due("before it", "the order of the paths", id_order(dest), 12);
	tied_aggregate_gone("");
	probe_due("after it", "the path id of the best path", best_id(dest), 1);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (!bgp_addpath_tx_path(BGP_ADDPATH_BEST_PER_AS, pi))
			continue;
		eligible = eligible * 10 + pi->addpath_rx_id;
		outside += !bgp_attr_get_community(pi->attr);
	}
	probe_due("after it", "the path id of the best path of the AS", eligible, 1);
	probe_due("after it", "the paths for an external neighbor", outside, 0);
	probe_end_case("the order of the paths of a prefix", "freed, the best path per AS");
	community_free(&no_export);
	tied_end();
}

/*
 * Two reflected paths of one originator, 1 selected by the address of its
 * neighbor, which then starts to refresh its routes: 1 is stale, which sorts
 * nothing by itself. The end of the summary sorts both again, the fresh path
 * is selected.
 */
static void freed_stale_case(void)
{
	struct red_path_extra extra = { .originator_id = "192.0.2.99" };
	struct bgp_dest *dest;

	tied_setup(RED_NEIGHBORS, RED_SUMMARY_ONLY);
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	tied_neighbor(1, "192.0.2.10", "192.0.2.10");
	tied_receive(0, 1, BGP_ORIGIN_IGP, "65010", &extra);
	tied_receive(1, 2, BGP_ORIGIN_IGP, "65010", &extra);
	run_queues();
	dest = tied_dest();
	probe_call("the summary goes while a neighbor refreshes its routes");
	probe_due("before it", "the suppressed paths", suppressed_of(dest), 2);
	bgp_path_info_set_flag(dest, tied_path(dest, 1), BGP_PATH_STALE);
	run_queues();
	probe_due("before it", "the path id of the best path", best_id(dest), 1);
	tied_aggregate_gone("");
	probe_due("after it", "the path id of the best path", best_id(dest), 2);
	probe_end_case("the order of the paths of a prefix", "freed, a stale best path");
	tied_end();
}

/*
 * Two paths of one neighbor with nothing between them but their path
 * identifiers: the lower one is selected, whichever of them changed last.
 */
static void tied_changes_case(void)
{
	static const struct {
		const char *name;
		uint32_t changed[3];
	} changes[] = {
		{ "1, then 2", { 1, 2 } },
		{ "2, then 1", { 2, 1 } },
		{ "1, then 2, then 1", { 1, 2, 1 } },
		{ "2, then 1, then 2", { 2, 1, 2 } },
	};
	struct bgp_dest *dest;
	unsigned int i, j;

	tied_setup(RED_NEIGHBOR, "");
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	probe_call("two equal paths of one neighbor arrive before one selection");
	tied_receive(0, 1, BGP_ORIGIN_IGP, "65010", NULL);
	tied_receive(0, 2, BGP_ORIGIN_IGP, "65010", NULL);
	run_queues();
	dest = tied_dest();
	probe_due("after it", "the path id of the best path", best_id(dest), 1);
	for (i = 0; i < array_size(changes); i++) {
		for (j = 0; j < array_size(changes[i].changed) && changes[i].changed[j]; j++)
			tied_mark(dest, changes[i].changed[j]);
		run_queues();
		probe_due(changes[i].name, "the path id of the best path", best_id(dest), 1);
	}
	probe_end_case("the order of the paths of a prefix", "equal paths, changed in turn");
	tied_end();
}

/* The path id of the source whose copy is the best one of its destination, 0: none. */
static uint32_t best_copied_id(const struct bgp_path_info *source)
{
	struct bgp_path_info *copy = the_copy(source);
	const struct bgp_path_info *best = copy ? bgp_dest_selected(copy->net) : NULL;

	return best ? ((struct bgp_path_info *)best->extra->vrfleak->parent)->addpath_rx_id : 0;
}

/*
 * Two paths of one neighbor, exported with one next hop: their copies differ
 * in nothing but their sources, so the next hops of those order them.
 */
static void copies_order_case(void)
{
	const struct red_path_extra low = { .nexthop = "192.0.2.10" };
	const struct red_path_extra middle = { .nexthop = "192.0.2.20" };
	const struct red_path_extra high = { .nexthop = "192.0.2.30" };
	struct bgp_path_info *one, *two, *copy;
	const struct attr *exported;
	struct bgp_dest *dest;

	leak[I_RED] = RED_LEAKS ",\"export-next-hop\":\"192.0.2.1\"";
	more[I_RED] = RED_NEIGHBOR;
	tree_setup();
	red->vrf_id = FAKE_VRF_ID;
	red_peer = lookup(red, "192.0.2.9");
	session_up(red_peer, true);
	probe_call("two paths of one neighbor, exported with one next hop");
	red_receive_path(red_peer, TIED_PREFIX, 1, 100, 100, BGP_ORIGIN_IGP, "", &low);
	red_receive_path(red_peer, TIED_PREFIX, 2, 100, 100, BGP_ORIGIN_IGP, "", &middle);
	run_queues();
	dest = tied_dest();
	one = tied_path(dest, 1);
	two = tied_path(dest, 2);
	copy = the_copy(one);
	assert(copy && the_copy(two));
	exported = copy->attr;
	probe_due("before it", "the path selected in RED", best_id(dest), 1);
	probe_due("before it", "the path whose copy is selected", best_copied_id(one), 1);

	probe_call("the next hop of the better one behind that of the other");
	red_receive_path(red_peer, TIED_PREFIX, 1, 100, 100, BGP_ORIGIN_IGP, "", &high);
	run_queues();
	probe_due("after it", "the attribute of its copy is the same",
		  the_copy(one) == copy && copy->attr == exported, true);
	probe_due("after it", "the path selected in RED", best_id(dest), 2);
	probe_due("after it", "the path whose copy is selected", best_copied_id(one), 2);

	probe_call("the same path again");
	red_receive_path(red_peer, TIED_PREFIX, 1, 100, 100, BGP_ORIGIN_IGP, "", &high);
	probe_due("after it", "the queues run", run_queues_at_most(10), 0);
	probe_end_case("the order of the paths of a prefix", "copies with one next hop");

	red_withdraw_ids(TIED_PREFIX, 1, 2);
	run_queues();
	session_up(red_peer, false);
	red_end();
}

/* The steps of a walk over the paths of a destination, each marks or reaps another path. */
enum walk_step {
	STEP_NEXT,
	STEP_FIRST,
	STEP_LAST,
	STEP_ALL,
	STEP_REAP_NEXT,
	STEP_ADD,
	STEP_LEAVE
};

static const struct {
	const char *name;
	enum walk_step step;
	/* the path ids the walk gives */
	unsigned int gives;
} walk_steps[] = {
	{ "marks the next path", STEP_NEXT, 12345 },
	{ "marks the first path", STEP_FIRST, 12345 },
	{ "marks the last path", STEP_LAST, 12345 },
	{ "marks every path", STEP_ALL, 12345 },
	{ "removes and reaps the next path", STEP_REAP_NEXT, 135 },
	{ "adds a path", STEP_ADD, 12345 },
	{ "leaves the walk at the third path", STEP_LEAVE, 123 },
};

static void walk_step(struct bgp_dest *dest, struct bgp_path_info *pi, enum walk_step step)
{
	uint32_t id = pi->addpath_rx_id, other;

	switch (step) {
	case STEP_NEXT:
		if (id < 5)
			tied_mark(dest, id + 1);
		break;
	case STEP_FIRST:
		tied_mark(dest, 1);
		break;
	case STEP_LAST:
		tied_mark(dest, 5);
		break;
	case STEP_ALL:
		for (other = 1; other <= 5; other++)
			tied_mark(dest, other);
		break;
	case STEP_REAP_NEXT:
		if (id == 5)
			break;
		pi = tied_path(dest, id + 1);
		bgp_path_info_mark_for_delete(dest, pi);
		bgp_path_info_reap(dest, pi);
		break;
	case STEP_ADD:
		if (id == 1)
			tied_receive(0, 6, BGP_ORIGIN_IGP, "65010", NULL);
		break;
	case STEP_LEAVE:
		break;
	}
}

#define MANY_PATHS 4000

/* The paths of dest that are not locked held times. */
static unsigned int locked_otherwise(struct bgp_dest *dest, unsigned int held)
{
	struct bgp_path_info *pi;
	unsigned int n = 0;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		n += (unsigned int)pi->lock != held;
	return n;
}

/*
 * A walk each step of which changes another path gives every path once, in
 * the order of the list at its start, but one that was reaped, and holds no
 * path after it.
 */
static void path_walk_case(void)
{
	struct bgp_path_info *pi, *last, *last_before;
	struct bgp_path_walk walk;
	struct bgp_dest *dest;
	unsigned int i, order, held, other;
	uint32_t id;

	for (i = 0; i < array_size(walk_steps); i++) {
		tied_setup(RED_NEIGHBOR, "");
		tied_neighbor(0, "192.0.2.9", "192.0.2.9");
		for (id = 5; id; id--) {
			tied_receive(0, id, BGP_ORIGIN_IGP, "65010", NULL);
			run_queues();
		}
		dest = tied_dest();
		probe_call(walk_steps[i].name);
		probe_due("before it", "the order of the paths", id_order(dest), 12345);
		held = bgp_dest_get_bgp_path_info(dest)->lock;
		probe_due("before it", "the paths with another lock", locked_otherwise(dest, held),
			  0);
		order = 0;
		bgp_path_walk_start(&walk, dest);
		while ((pi = bgp_path_walk_next(&walk))) {
			order = order * 10 + pi->addpath_rx_id;
			walk_step(dest, pi, walk_steps[i].step);
			if (walk_steps[i].step == STEP_LEAVE && pi->addpath_rx_id == 3)
				break;
		}
		bgp_path_walk_end(&walk);
		probe_due("after it", "the paths it gave", order, walk_steps[i].gives);
		probe_due("after it", "the paths with another lock", locked_otherwise(dest, held),
			  0);
		run_queues();
		tied_end();
	}
	probe_end_case("a walk over the paths of a prefix", "each step changes another one");

	tied_setup(RED_NEIGHBOR, "");
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	for (id = 0; id < MANY_PATHS; id++)
		tied_receive(0, id, BGP_ORIGIN_IGP, "65010", NULL);
	dest = tied_dest();
	probe_call("many paths, each step marks the last one of the list");
	held = bgp_dest_get_bgp_path_info(dest)->lock;
	for (last = bgp_dest_get_bgp_path_info(dest); last->next; last = last->next)
		;
	order = other = 0;
	id = MANY_PATHS;
	bgp_path_walk_start(&walk, dest);
	while ((pi = bgp_path_walk_next(&walk))) {
		other += pi->addpath_rx_id != --id;
		order++;
		last_before = last->prev ? last->prev : last;
		bgp_path_dest_mark(dest, last);
		last = last_before;
	}
	probe_due("after it", "the paths it gave", order, MANY_PATHS);
	probe_due("after it", "the paths out of their turn", other, 0);
	probe_due("after it", "the paths with another lock", locked_otherwise(dest, held), 0);
	probe_end_case("a walk over the paths of a prefix", "many paths");
	tied_end();
}

/* The locks taken on the paths of dest while a peer is watched: its paths, those of others. */
static struct {
	const struct bgp_dest *dest;
	const struct peer *peer;
	unsigned int own;
	unsigned int others;
} locks;

struct bgp_path_info *__wrap_bgp_path_info_lock(struct bgp_path_info *path)
{
	if (locks.peer && path->net == locks.dest) {
		if (path->peer == locks.peer)
			locks.own++;
		else
			locks.others++;
	}
	return __real_bgp_path_info_lock(path);
}

/*
 * A prefix has a path of each of many neighbors, and each neighbor's session
 * goes: a walk for one of them runs once per neighbor over the whole table.
 * It holds the paths of its neighbor and none of the others, and the search
 * for the prefixes to clear, which changes no path, holds none at all.
 */
static void walked_peer_case(void)
{
	static const enum walk_event events[] = { WALK_CLEAR_QUEUE, WALK_STALE, WALK_LLGR };
	static const char *const told[] = { "a queued clear", "the end of stale routes",
					    "the long-lived stale mark" };
	unsigned int i, id;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (i = 0; i < array_size(events); i++) {
		tied_setup(RED_EBGP_NEIGHBORS, "");
		tied_neighbor(0, "192.0.2.9", "192.0.2.9");
		tied_neighbor(1, "192.0.2.10", "192.0.2.10");
		tied_neighbor(2, "192.0.2.11", "192.0.2.11");
		for (id = 0; id < 3; id++)
			tied_receive(id, id + 1, BGP_ORIGIN_IGP, "65009", NULL);
		run_queues();
		dest = tied_dest();
		probe_call(told[i]);
		probe_due("before it", "the paths", walk_missed(dest, events[i]), 3);
		memset(&locks, 0, sizeof(locks));
		locks.dest = dest;
		locks.peer = tied_from[1];
		if (events[i] == WALK_CLEAR_QUEUE) {
			bgp_clear_route_remove(tied_from[1], AFI_IP, SAFI_UNICAST);
			probe_due("after the search", "the locks taken", locks.own + locks.others,
				  0);
			run_clear_queue(tied_from[1]);
		} else if (events[i] == WALK_STALE) {
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				bgp_path_info_set_flag(dest, pi, BGP_PATH_STALE);
			bgp_clear_stale_route(tied_from[1], AFI_IP, SAFI_UNICAST);
		} else {
			bgp_set_llgr_stale(tied_from[1], AFI_IP, SAFI_UNICAST);
		}
		locks.peer = NULL;
		probe_due("after it", "a lock of the neighbor's path", locks.own > 0, true);
		probe_due("after it", "the locks of the others' paths", locks.others, 0);
		probe_due("after it", "the paths left as they were", walk_missed(dest, events[i]),
			  2);
		run_queues();
		tied_end();
	}
	probe_end_case("a walk over the paths of a prefix", "for one neighbor of three");
}

/*
 * The order in which a selection takes the paths of a destination: a path
 * that is added goes to the head of the list, and so does a path that is
 * marked, at each mark. This is that rule, kept beside the list of one
 * destination.
 */
#define RULE_PATHS 9

static struct {
	const struct bgp_dest *dest;
	const struct bgp_path_info *path[RULE_PATHS];
	unsigned int n;
	unsigned int moves;
} rule;

static void rule_leaves(const struct bgp_path_info *pi)
{
	unsigned int i;

	for (i = 0; i < rule.n && rule.path[i] != pi; i++)
		;
	if (i == rule.n)
		return;
	rule.n--;
	memmove(&rule.path[i], &rule.path[i + 1], (rule.n - i) * sizeof(rule.path[0]));
}

static void rule_to_head(const struct bgp_dest *dest, const struct bgp_path_info *pi)
{
	if (!rule.dest || dest != rule.dest)
		return;
	rule_leaves(pi);
	assert(rule.n < RULE_PATHS);
	memmove(&rule.path[1], &rule.path[0], rule.n * sizeof(rule.path[0]));
	rule.path[0] = pi;
	rule.n++;
	rule.moves++;
}

void __wrap_bgp_path_info_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	rule_to_head(dest, pi);
	__real_bgp_path_info_unsorted(dest, pi);
}

void __wrap_bgp_path_info_add_with_caller(const char *name, struct bgp_dest *dest,
					  struct bgp_path_info *pi)
{
	rule_to_head(dest, pi);
	__real_bgp_path_info_add_with_caller(name, dest, pi);
}

/* The list as it stands is what the rule goes on from. */
static void rule_from_list(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	memset(&rule, 0, sizeof(rule));
	rule.dest = dest;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		assert(rule.n < RULE_PATHS);
		rule.path[rule.n++] = pi;
	}
}

/*
 * The selection takes dest while the session is down: it compares nothing
 * and puts each path aside as it takes it, the last one first. Whether the
 * list is then the one of the rule, less the paths withdrawn, in reverse.
 */
static bool rule_holds(struct bgp_dest *dest)
{
	const struct bgp_path_info *pi;
	unsigned int i;

	for (i = rule.n; i; i--)
		if (CHECK_FLAG(rule.path[i - 1]->flags, BGP_PATH_REMOVED))
			rule_leaves(rule.path[i - 1]);
	session_up(tied_from[0], false);
	run_queues();
	session_up(tied_from[0], true);
	i = rule.n;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi && i; pi = pi->next)
		if (pi != rule.path[--i])
			return false;
	return !pi && !i;
}

/* The next of a fixed row of numbers, below n. */
static unsigned int row_next(uint32_t *row, unsigned int n)
{
	*row = *row * 1103515245U + 12345U;
	return (*row >> 16) % n;
}

/*
 * Paths of a prefix arrive, change, change again, go and come back, and the
 * summary suppresses and frees them, in many orders, several events for each
 * selection.
 */
static void taken_order_case(void)
{
	unsigned int round, events, compared = 0, wrong = 0, moves = 0;
	bool known[RULE_PATHS] = { true };
	uint8_t origin[RULE_PATHS] = {};
	struct bgp_path_info *other = NULL;
	struct bgp_dest *dest;
	uint32_t id, row = 1;

	tied_setup(RED_NEIGHBOR, RED_ONE_MED);
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	/* path 0 never goes, so the destination stays */
	tied_receive(0, 0, BGP_ORIGIN_IGP, "65010", NULL);
	run_queues();
	dest = tied_dest();
	rule_from_list(dest);
	probe_call("many orders of events");
	for (round = 0; round < 500; round++) {
		for (events = 1 + row_next(&row, 8); events; events--) {
			id = row_next(&row, RULE_PATHS);
			switch (row_next(&row, 6)) {
			case 0:
				/* a route of another MED ends the summary */
				if (other)
					ce_route_lost(red, other);
				other = other ? NULL : ce_route(red, "10.30.1.0/24", 5);
				break;
			case 1:
				if (id && known[id])
					tied_withdraw(0, id);
				known[id] = !id;
				break;
			case 2:
				if (known[id])
					tied_mark(dest, id);
				break;
			default:
				/* a path that is new, comes back or has another origin */
				origin[id] = (origin[id] + 1) % 3;
				tied_receive(0, id, origin[id], "65010", NULL);
				known[id] = true;
				break;
			}
		}
		/* a round without an event for the prefix has no selection */
		if (!rule.moves)
			tied_mark(dest, 0);
		moves += rule.moves;
		compared++;
		wrong += !rule_holds(dest);
		/* every other time the next events meet a sorted list */
		if (round % 2) {
			for (id = 0; id < RULE_PATHS; id++)
				if (known[id])
					tied_mark(dest, id);
			run_queues();
		}
		rule_from_list(dest);
	}
	probe_due("over all", "the lists compared", compared, 500);
	probe_due("over all", "many paths moved", moves > 1000, true);
	probe_due("over all", "the lists in another order", wrong, 0);
	probe_end_case("the order of the paths of a prefix", "many orders of events");
	memset(&rule, 0, sizeof(rule));
	if (other)
		ce_route_lost(red, other);
	tied_end();
}

/*
 * The clear of a prefix gives its selection a path to sort: the one that
 * waits for it, where one does, else the first one of the list.
 */
static void cleared_prefix_case(void)
{
	struct bgp_dest *dest;

	tied_setup(RED_NEIGHBOR, "");
	tied_neighbor(0, "192.0.2.9", "192.0.2.9");
	tied_receive(0, 2, BGP_ORIGIN_INCOMPLETE, "65010", NULL);
	run_queues();
	tied_receive(0, 1, BGP_ORIGIN_IGP, "65010", NULL);
	run_queues();
	dest = tied_dest();
	probe_call("the clear of a prefix");
	probe_due("before it", "the order of the paths", id_order(dest), 12);
	rule_from_list(dest);
	assert(probe_command(NULL, "do clear ip bgp vrf RED prefix " TIED_PREFIX) == CMD_SUCCESS);
	probe_due("no path waits", "the paths marked", rule.moves, 1);
	probe_due("no path waits", "the path id of the one marked", rule.path[0]->addpath_rx_id, 1);
	run_queues();
	tied_mark(dest, 2);
	rule_from_list(dest);
	assert(probe_command(NULL, "do clear ip bgp vrf RED prefix " TIED_PREFIX) == CMD_SUCCESS);
	probe_due("path 2 waits", "the paths marked", rule.moves, 1);
	probe_due("path 2 waits", "the path id of the one marked", rule.path[0]->addpath_rx_id, 2);
	run_queues();
	probe_due("after it", "the path id of the best path", best_id(dest), 1);
	probe_end_case("the order of the paths of a prefix", "the clear of the prefix");
	memset(&rule, 0, sizeof(rule));
	tied_end();
}

/*
 * The end of an instance that imports: from the start of its end on it has
 * no import, also when its RD goes, which decides the accept-own routes
 * under that RD again, and when something writes an import policy into it.
 * The tenant ends by a commit of the model, which switched its import off
 * before, or by a call, with its import on.
 */
static struct bgp *ending;
static struct ending_seen {
	/* the live imports of the instance after each step of its end */
	unsigned int unimported;
	unsigned int policy_written;
	unsigned int rd_gone;
	unsigned int steps;
} ending_seen;

void __wrap_bgp_vpn_leak_unimport(struct bgp *bgp)
{
	struct vpn_policy *policy = &bgp->vpn_policy[AFI_IP];

	__real_bgp_vpn_leak_unimport(bgp);
	if (bgp != ending)
		return;
	ending_seen.steps++;
	ending_seen.unimported = imp_live(bgp, NULL);
	/* a policy as a writer of it leaves it */
	if (!policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN])
		policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN] =
			ecommunity_str2com("65001:1", ECOMMUNITY_ROUTE_TARGET, 0);
	SET_FLAG(bgp->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, bgp);
	ending_seen.policy_written = imp_live(bgp, NULL);
}

void __wrap_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *old_rd,
				const struct prefix_rd *new_rd)
{
	__real_vpn_leak_rd_changed(afi, old_rd, new_rd);
	if (!ending || afi != AFI_IP)
		return;
	ending_seen.steps++;
	ending_seen.rd_gone = imp_live(ending, NULL);
}

static void importer_ends_case(void)
{
	struct bgp *made_by_call = NULL;
	struct vpn_policy *policy;
	as_t as = 65001;
	int count;

	/* by a commit */
	two_importers("10.22.10.0/24");
	receive_vpn(peer2, 0, false, 100, 0, NULL);
	run_queues();
	probe_call("vrf BLUE, which imports, removed by a commit");
	probe_due("before it", "BLUE's live imports", imp_live(blue, NULL), 1);
	memset(&ending_seen, 0, sizeof(ending_seen));
	ending = blue;
	made[I_BLUE] = false;
	leak[I_BLUE] = "";
	tree_setup();
	ending = NULL;
	probe_due("in its end", "the steps seen", ending_seen.steps, 1);
	probe_due("in its end", "the live imports, unimported", ending_seen.unimported, 0);
	probe_due("in its end", "the live imports, a policy written", ending_seen.policy_written,
		  0);
	probe_due("after it", "RED's live import", imp_live(red, NULL), 1);
	probe_end_case("the end of an instance that imports", "by a commit");
	made[I_BLUE] = true;
	tree_setup();
	blue = bgp_lookup_by_name("BLUE");
	assert(blue);
	blue->vrf_id = FAKE_VRF_ID + 1;
	two_importers_end();

	/*
	 * by a call, as an instance that bgpd made itself ends: under its RD
	 * 65001:8 there is an accept-own route, which it refuses while it has
	 * the RD. RED exports 65001:9, which admits the route.
	 */
	leak[I_RED] = RD(7) "," EXPORT_RT(RT(1)) "," LABEL "," EXPORT_ON;
	import_walks = true;
	tree_setup();
	assert(bgp_get(&made_by_call, &as, "BY-CALL", BGP_INSTANCE_TYPE_VRF, NULL,
		       ASNOTATION_PLAIN) >= 0 &&
	       made_by_call);
	made_by_call->vrf_id = FAKE_VRF_ID + 2;
	policy = &made_by_call->vpn_policy[AFI_IP];
	assert(str2prefix_rd("65001:8", &policy->tovpn_rd));
	SET_FLAG(policy->flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	policy->rtlist[BGP_VPN_POLICY_DIR_FROMVPN] =
		ecommunity_str2com("65001:1", ECOMMUNITY_ROUTE_TARGET, 0);
	SET_FLAG(made_by_call->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	assert(str2prefix_rd("65001:1", &own_rd) && str2prefix("10.22.11.0/24", &own_p));
	receive_vpn(peer3, 0, false, 100, 0, NULL);
	assert(str2prefix_rd("65001:8", &own_rd) && str2prefix("10.22.12.0/24", &own_p));
	receive(true);
	assert(stored(&count) && count == 1);
	run_queues();
	probe_call("an instance that bgpd made, which imports, deleted by a call");
	probe_due("before it", "its live imports", imp_live(made_by_call, NULL), 1);
	memset(&ending_seen, 0, sizeof(ending_seen));
	ending = made_by_call;
	bgp_delete(made_by_call);
	ending = NULL;
	probe_due("in its end", "the steps seen", ending_seen.steps, 2);
	probe_due("in its end", "the live imports, unimported", ending_seen.unimported, 0);
	probe_due("in its end", "the live imports, a policy written", ending_seen.policy_written,
		  0);
	probe_due("in its end", "the live imports, its RD gone", ending_seen.rd_gone, 0);
	probe_end_case("the end of an instance that imports", "by a call");
	withdraw();
	assert(str2prefix_rd("65001:1", &own_rd) && str2prefix("10.22.11.0/24", &own_p));
	withdraw_vpn(peer3, 0);
	run_queues();
	import_walks = false;
	tree_reset();
	run_queues();
}

int main(void)
{
	model_process_startup();
	tree_reset();

	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	green = bgp_lookup_by_name("GREEN");
	orange = bgp_lookup_by_name("ORANGE");
	assert(def && red && blue && green && orange);
	assert(def->router_id.s_addr == htonl(0xc0000201));
	peer2 = lookup(def, "192.0.2.2");
	peer3 = lookup(def, "192.0.2.3");
	assert(peer3 && peer3->afc[AFI_IP][SAFI_MPLS_VPN]);
	assert(peer2 && CHECK_FLAG(peer2->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN));
	assert(CHECK_FLAG(def->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL));

	rd_removed_case();
	copy_audit("the RD by its bytes");
	rd_importer_case();
	copy_audit("the RD of an importer");
	prune_last_source_case();
	copy_audit("the prune of the last import vrf");
	prune_one_source_case();
	copy_audit("the prune of one of two import vrf");
	prune_import_map_case();
	copy_audit("the prune of an import map");
	hold_route_case();
	copy_audit("the leak hold");
	one_replay_case();
	copy_audit("one replay");
	interest_kept_case();
	copy_audit("the interest kept");
	accept_own_case();
	copy_audit("accept-own");
	subtype_change_case();
	copy_audit("a changed subtype");
	last_extcommunity_case();
	copy_audit("an UPDATE without its last extended community");
	rd_owner_case();
	copy_audit("an RD edit elsewhere");
	rt_of_rd_case();
	copy_audit("the route target of an RD");
	two_transports_case();
	copy_audit("two VPN paths of two transports");
	aggregate_contributor_case();
	copy_audit("a contributor of a summary-only aggregate");
	history_path_case();
	copy_audit("a path kept as history");
	source_wait_case();
	copy_audit("two sources of one prefix");
	export_removed_case();
	export_two_transports_case();
	export_inactive_case();
	export_summary_replaced_case();
	export_rd_changed_case();
	export_wait_no_default_case();
	export_transport_kept_case();
	export_sid_told_case();
	export_history_label_case();
	export_inherited_service_case();
	export_refused_takeover_case();
	export_damped_case();
	export_damped_label_case();
	copy_audit("a source and its copies");
	damping_end_case();
	damping_end_deleted_case();
	copy_audit("the end of a dampening");
	export_map_rt_case();
	export_map_none_case();
	copy_audit("the extended communities of an export");
	oracle_sequences();
	import_sequences();
	refused_import_case();
	copy_audit("an import refused");
	import_aspath_case();
	copy_audit("the AS path of an import");
	projection_case();
	projection_beside_accept_own_case();
	copy_audit("a projection of an EVPN route");
	late_owner_vrf_case();
	copy_audit("the VRF of an RD's owner");
	/* last: BLUE ends and is made again */
	importer_end_case();
	copy_audit("the end of an importer");
	/* no case from here on needs GREEN or ORANGE, and each instance costs in every commit */
	four_vrfs = false;
	tree_reset();

	upa_received_case();
	upa_replaced_case();
	upa_drop_case();
	upa_aggregate_case();
	copy_audit("a UPA path");
	llgr_stale_case();
	copy_audit("the long-lived stale mark");
	redistribute_metric_case();
	copy_audit("a redistribution metric");
	copy_moves_case();
	copy_audit("a copy with a next hop for others");
	router_id_case();
	copy_audit("the base's router ID");
	export_invalid_case();
	export_invalid_label_case();
	export_invalid_evpn_case();
	copy_audit("a source without a valid next hop");
	leaked_gateway_case();
	copy_audit("a gateway IP");
	next_hop_metric_case();
	next_hop_metric_network_case();
	copy_audit("the metric of a next hop");
	next_hop_answered_away_case();
	copy_audit("a path back from its withdrawal");
	next_hop_entries_case();
	next_hop_writers_case();
	copy_audit("the next-hop entry of a copy");
	rpki_answer_case();
	copy_audit("an RPKI answer");
	neighbors_there(false);
	export_selection_case();
	export_selection_multipath_case();
	export_selection_unchanged_case();
	reciprocal_imports_case();
	contradicting_imports_case();
	copy_audit("two VRFs that import each other's network");
	compared_sources_case();
	copy_audit("a source and the comparison of its copy");
	export_selection_deferred_case();
	neighbors_there(true);
	export_selection_cleared_case();
	export_selection_upa_case();
	export_selection_entry_case();
	copy_audit("the selection of an exported prefix");

	import_kept_case();
	second_import_case();
	neighbors_there(false);
	static_route_peer_case();
	copy_audit("an import kept or withdrawn");
	covering_aggregates_case();
	copy_audit("an import that leads back to its own path");
	one_med_case();
	copy_audit("an aggregate of one MED");
	summed_cases();
	neighbors_there(true);
	copy_audit("an aggregate over routes that go meanwhile");
	drained_siblings_case();
	copy_audit("the drain of a target");
	walked_siblings_cases();
	walked_dampening_cases();
	copy_audit("a walk over the paths of a prefix");
	neighbors_there(false);
	path_walk_case();
	walked_peer_case();
	freed_oldest_case();
	freed_best_per_as_case();
	freed_stale_case();
	tied_changes_case();
	copies_order_case();
	taken_order_case();
	cleared_prefix_case();
	neighbors_there(true);
	copy_audit("the order of the paths of a prefix");
	reap_selection_cases();
	reap_clearing_cases();
	copy_audit("the reap of a VPN path");
	importer_ends_case();
	copy_audit("the end of an instance that imports");
	/* the last one: it leaves the base without tables */
	reap_base_end_case();

	model_process_shutdown();
	return probe_failed();
}
