// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The import of a VPN route into a VRF is what its inputs give, also
 * after one of them changed while the route stayed as it was: the RPKI
 * answers, the loopback, and the selection of the VPN table, which nobody
 * follows. And the label of the exports, which such a change leaves alone.
 *
 * The fixture is a model bgpd: vrf default with BGP 65001 and the
 * neighbors 192.0.2.2 and 192.0.2.3 of IPv4 VPN, both AS 65002, and the
 * tenants PLAIN and READS, which import 65002:10, and RED, which exports
 * its network with that route-target. Their VRFs do not exist: they get a
 * VRF ID by hand and a device from the stand-in. PLAIN has no import map or
 * one that reads no such input, READS and RED have the maps of the case.
 * The neighbors have no session, so nothing but the event itself asks for
 * the imports.
 *
 * The matrix: every event, and every ordered pair of them, for each state
 * of the import map of READS and of the export map of RED, one after the
 * other and both in one leak hold. After each event the exports of RED are
 * compared with what the program set, then the imports: at once, before
 * any queue, again after the queues, and after a rebuild. The faults run
 * the same matrix with one call swallowed or one answer wrong: it has to
 * find each.
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_revalidate.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vrf_import.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_vpn_import_inputs.h"

#define PEER2 "192.0.2.2"
#define PEER3 "192.0.2.3"

enum target { PLAIN, READS, TARGETS };

static const char *const names[TARGETS] = { "PLAIN", "READS" };
static struct bgp *def, *red, *target[TARGETS];
static struct prefix_rd rd, rd2, red_rd;
static struct prefix p, longer, outside, network;
static struct route_map *other;
static int failed, bad;

/* What the tree of the fixture has beside its fixed part. */
static const char *group2 = "";
static uint32_t local_pref;
static bool def_exports, def_imports;
static unsigned int red_admin = 7;

#define VRF_ID_FIRST 4242
static struct interface vrf_device;

/* What a run counts: walks of a whole import, questions to a target. */
static unsigned int walks, questions;

/* The messages of a VRF label to zebra, and the last label. */
static unsigned int label_messages;
static mpls_label_t label_sent;

/* The part that a planted fault leaves out or answers wrong. */
static enum fault {
	NO_FAULT,
	FAULT_PREFIX_IMPORTS,
	FAULT_PREFIX_EXPORTS,
	FAULT_ALL_IMPORTS,
	FAULT_ALL_EXPORTS,
	FAULT_CALLED_MAP,
	FAULT_PATHS_OWN_PEER,
	FAULT_ASKED_BEFORE,
	FAULTS,
} fault;

/* The stand-ins, test_bgp_vpn_import_inputs.h says what each does. */

void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	walks++;
	if (fault != FAULT_ALL_IMPORTS)
		__real_vpn_leak_to_vrf_update_all(to_bgp, from_bgp, afi);
}

void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (fault != FAULT_ALL_EXPORTS)
		__real_vpn_leak_from_vrf_update_all(to_bgp, from_bgp, afi);
}

void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
				     struct bgp_path_info *path_vrf)
{
	if (fault != FAULT_PREFIX_EXPORTS)
		__real_vpn_leak_from_vrf_update(to_bgp, from_bgp, path_vrf);
}

void __wrap_vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn, enum bgp_vpn_map_input input)
{
	if (fault != FAULT_PREFIX_IMPORTS)
		__real_vpn_leak_path_ask_readers(path_vpn, input);
}

bool __wrap_vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input)
{
	const struct route_map *map = bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN];

	if (fault == FAULT_CALLED_MAP && map && map->head && map->head->nextrm)
		return false;
	return __real_vpn_leak_import_reads(bgp, afi, input);
}

struct peer *__wrap_vpn_leak_policy_peer(const struct bgp_path_info *path_vpn)
{
	return fault == FAULT_PATHS_OWN_PEER ? path_vpn->peer
					     : __real_vpn_leak_policy_peer(path_vpn);
}

unsigned int __wrap_vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
				    enum vrf_import_answer answer,
				    const struct vrf_import_have *have, unsigned int n,
				    struct vrf_import_plan_op *ops)
{
	questions++;
	return __real_vrf_import_plan(gate, in_scope, answer, have, n, ops);
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	if (vrf_id >= VRF_ID_FIRST && vrf_id <= VRF_ID_FIRST + TARGETS)
		return &vrf_device;
	return __real_if_get_vrf_loopback(vrf_id);
}

enum zclient_send_status __wrap_zclient_send_vrf_label(struct zclient *zclient, vrf_id_t vrf_id,
						       afi_t afi, mpls_label_t label,
						       enum lsp_types_t ltype)
{
	if (vrf_id == VRF_DEFAULT && afi == AFI_IP) {
		label_messages++;
		label_sent = label;
	}
	return ZCLIENT_SEND_SUCCESS;
}

static void check(bool ok, const char *what)
{
	if (ok)
		return;
	printf("  not so: %s\n", what);
	bad++;
}

static void end_case(const char *name)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	if (bad)
		failed++;
	bad = 0;
}

/* An IPv4 VPN neighbor of vrf default, with more before its AS. */
static void add_neighbor(struct fbuf *text, const char *address, const char *more)
{
	bprintfrr(text, "{\"address\":\"%s\",%s\"remote-as\":65002,", address, more);
	bprintfrr(text, "\"address-family\":{\"ipv4-vpn\":{\"admin-state\":\"enable\",");
	bprintfrr(text, "\"accept-own\":true}}}");
}

/* An instance that imports 65002:10. */
static void add_tenant(struct fbuf *text, const char *name)
{
	bprintfrr(text, ",{\"name\":\"%s\",\"type\":\"tenant\",\"frr-bgp:bgp\":{", name);
	bprintfrr(text, "\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"vpn-leaking\":{\"import-from-vpn\":true,\"import-route-target\":");
	bprintfrr(text, "{\"as2\":[{\"global-admin\":65002,\"local-admin\":10}]}}}}}}");
}

/* The instance that exports 10.1.6.0/24 to the tenants. */
static void add_red(struct fbuf *text)
{
	bprintfrr(text, ",{\"name\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{");
	bprintfrr(text, "\"autonomous-system\":65001,\"network-requires-rib-route\":false,");
	bprintfrr(text, "\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"network\":[{\"prefix\":\"10.1.6.0/24\"}],");
	bprintfrr(text, "\"vpn-leaking\":{\"export-to-vpn\":true,\"export-label\":107,");
	bprintfrr(text, "\"export-route-distinguisher\":{\"as2\":{");
	bprintfrr(text, "\"administrator\":65001,\"assigned-number\":%u}},", red_admin);
	bprintfrr(text, "\"export-route-target\":{\"as2\":[{");
	bprintfrr(text, "\"global-admin\":65002,\"local-admin\":10}]}}}}}}");
}

/* The network of vrf default, exported with the route-target of the tenants. */
static void add_network(struct fbuf *text)
{
	bprintfrr(text, ",\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"network\":[{\"prefix\":\"10.5.0.0/24\"}],");
	bprintfrr(text, "\"vpn-leaking\":{\"export-to-vpn\":true,\"export-label\":105,");
	if (def_imports) {
		bprintfrr(text, "\"import-from-vpn\":true,\"import-route-target\":");
		bprintfrr(text, "{\"as2\":[{\"global-admin\":65002,\"local-admin\":10}]},");
	}
	bprintfrr(text, "\"export-route-distinguisher\":{\"as2\":{");
	bprintfrr(text, "\"administrator\":65001,\"assigned-number\":5}},");
	bprintfrr(text, "\"export-route-target\":{\"as2\":[{");
	bprintfrr(text, "\"global-admin\":65002,\"local-admin\":10}]}}}}");
}

/* Commit the tree of the fixture: it must be taken. */
static void tree_apply(void)
{
	char buf[4096];
	struct fbuf text = { .buf = buf, .pos = buf, .len = sizeof(buf) - 1 };
	int i;

	bprintfrr(&text, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",");
	bprintfrr(&text, "\"frr-bgp:bgp\":{\"autonomous-system\":65001,");
	bprintfrr(&text, "\"router-id\":\"192.0.2.1\",\"network-requires-rib-route\":false,");
	bprintfrr(&text, "\"ebgp-requires-policy\":false,");
	if (local_pref)
		bprintfrr(&text, "\"default-local-preference\":%u,", local_pref);
	bprintfrr(&text, "\"group\":[{\"name\":\"GOLD\"},{\"name\":\"SILVER\"}],\"neighbor\":[");
	add_neighbor(&text, PEER2, group2);
	bprintfrr(&text, ",");
	add_neighbor(&text, PEER3, "");
	bprintfrr(&text, "]");
	if (def_exports)
		add_network(&text);
	bprintfrr(&text, "}}");
	for (i = 0; i < TARGETS; i++)
		add_tenant(&text, names[i]);
	add_red(&text);
	bprintfrr(&text, "]}");
	*text.pos = '\0';
	if (!model_committed(buf)) {
		printf("the tree is refused: %s\n", model_refusal());
		exit(2);
	}
}

static struct peer *peer_of(const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(def, &su);
}

/*
 * from sends prefix under its with the next hop 192.0.2.10, no local
 * preference and the MED med. own: with ACCEPT_OWN.
 */
static void receive_as(struct peer *from, struct prefix_rd *its, const struct prefix *prefix,
		       uint32_t med, bool own)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;

	/* as from the wire: no local preference of its own */
	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	bgp_attr_unset(&attr, BGP_ATTR_LOCAL_PREF);
	attr.local_pref = 0;
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath("65002", ASNOTATION_PLAIN));
	attr.mp_nexthop_global_in.s_addr = htonl(0xc000020a);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	attr.nexthop = attr.mp_nexthop_global_in;
	attr.med = med;
	bgp_attr_set(&attr, BGP_ATTR_MULTI_EXIT_DISC);
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(ecommunity_str2com("65002:10",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	if (own) {
		struct community *com = community_new();

		community_add_val(com, COMMUNITY_ACCEPT_OWN);
		bgp_attr_set_community(&attr, community_intern(com));
		attr.originator_id = def->router_id;
		bgp_attr_set(&attr, BGP_ATTR_ORIGINATOR_ID);
	}
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(from, prefix, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, its, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);

	/* nobody answers for its next hop: it is reachable */
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, prefix, its);
	assert(dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from)
			bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_dest_unlock_node(dest);
}

static void receive(struct peer *from, uint32_t med)
{
	receive_as(from, &rd, &p, med, false);
}

static void withdraw_as(struct peer *from, struct prefix_rd *its, const struct prefix *prefix)
{
	mpls_label_t label;

	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_withdraw(from, prefix, 0, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     its, &label, 1);
}

static void withdraw(struct peer *from)
{
	withdraw_as(from, &rd, &p);
}

/* The processing of every instance, until no destination waits. */
static void run_queues(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	struct listnode *node;
	struct bgp *bgp;
	bool ran = true;

	monotime(&ev.real);
	while (ran) {
		ran = false;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			if (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
				ev.arg = bgp->process_queue;
				work_queue_run(&ev);
				ran = true;
			}
	}
}

/* The import of prefix in bgp whose source came from the neighbor from. */
static struct bgp_path_info *import_of(struct bgp *bgp, const struct prefix *prefix,
				       const struct peer *from)
{
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], prefix);
	struct bgp_path_info *pi, *source;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (pi->sub_type != BGP_ROUTE_IMPORTED ||
		    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) || !pi->extra || !pi->extra->vrfleak)
			continue;
		source = pi->extra->vrfleak->parent;
		if (source && source->peer == from)
			break;
	}
	bgp_dest_unlock_node(dest);
	return pi;
}

static struct bgp_path_info *import(enum target to, const struct peer *from)
{
	return import_of(target[to], &p, from);
}

/* The link bandwidth of an import, 0 for none. */
static uint64_t bandwidth(const struct bgp_path_info *pi)
{
	uint64_t bw = 0;

	if (pi && bgp_attr_get_ecommunity(pi->attr))
		ecommunity_linkbw_present(bgp_attr_get_ecommunity(pi->attr), &bw);
	return bw;
}

static struct route_map *map_new(const char *name, const char *match, const char *match_arg,
				 const char *set, const char *set_arg)
{
	struct route_map *map = route_map_get(name);
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);

	if (match)
		assert(route_map_add_match(index, match, match_arg, RMAP_EVENT_MATCH_ADDED) ==
		       RMAP_COMPILE_SUCCESS);
	if (set)
		assert(route_map_add_set(index, set, set_arg) == RMAP_COMPILE_SUCCESS);
	return map;
}

static void policy(enum target to, struct route_map *map)
{
	target[to]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] = map;
}

/* The state every case starts in and leaves. */
static void restart(void)
{
	withdraw(peer_of(PEER2));
	withdraw(peer_of(PEER3));
	run_queues();
	group2 = "";
	local_pref = 0;
	def_exports = def_imports = false;
	red_admin = 7;
	tree_apply();
	run_queues();
	policy(PLAIN, NULL);
	policy(READS, NULL);
}

/* prefixes of the validators' records: what they say invalid of is below it */
static struct prefix covers;

enum validator { OF_DEFAULT, OF_RED, VALIDATORS };

static bool invalid[VALIDATORS];

/* The match of the rpki module, for the validators above. */
static enum route_map_cmd_result_t rpki_match(void *rule, const struct prefix *prefix, void *object)
{
	const struct bgp *bgp = bgp_path_rpki_bgp(object);

	return prefix_match(&covers, prefix) && ((bgp == def && invalid[OF_DEFAULT]) ||
						 (bgp == red && invalid[OF_RED]))
		       ? RMAP_MATCH
		       : RMAP_NOMATCH;
}

static void *rpki_match_compile(const char *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

static void rpki_match_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

static const struct route_map_rule_cmd rpki_match_cmd = { "rpki", rpki_match, rpki_match_compile,
							  rpki_match_free };

/* The state of a policy's map: does it read the RPKI answer, and where. */
enum map_state { NO_MAP, READS_NOTHING, READS_IT, CALLS_IT, MAP_STATES };

static const char *const map_state_names[MAP_STATES] = { "no map", "a map without the clause",
							 "a map with it", "a map that calls one" };
static struct route_map *map_of[MAP_STATES];

static bool denies(enum map_state map, enum validator by)
{
	return map >= READS_IT && invalid[by];
}

/* The routes of the matrix that a neighbor sends. */
static const struct {
	const char *from;
	struct prefix_rd *rd;
	struct prefix *prefix;
} received[] = {
	/* one of the two is not selected */
	{ PEER2, &rd, &p },
	{ PEER3, &rd, &p },
	{ PEER2, &rd2, &longer },
	{ PEER3, &rd, &outside },
};

static struct bgp_path_info *vpn_path(struct prefix_rd *its, const struct prefix *prefix,
				      const struct peer *from)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, prefix, its);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == from && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* The export of prefix by from: the path of the VPN table with that source instance. */
static struct bgp_path_info *export_of(const struct bgp *from, struct prefix_rd *its,
				       const struct prefix *prefix)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN],
						     SAFI_MPLS_VPN, prefix, its);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->bgp_orig == from &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* The import in bgp of the path source of the VPN table. */
static struct bgp_path_info *import_from(struct bgp *bgp, const struct bgp_path_info *source)
{
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST],
						bgp_dest_get_prefix(source->net));
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->parent == source &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

static unsigned int live_paths(struct bgp_table *table)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n += !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	return n;
}

static bool is_valid(const struct bgp_path_info *pi)
{
	return pi && CHECK_FLAG(pi->flags, BGP_PATH_VALID);
}

static uint32_t label_of(const struct bgp_path_info *pi)
{
	return BGP_PATH_INFO_NUM_LABELS(pi) ? decode_label(&pi->extra->labels->label[0]) : 0;
}

/* The run of the matrix that is on. */
static enum map_state import_map, export_map;
static bool quiet;
static unsigned int wrong;

static void expect(bool ok, const char *when, const char *what)
{
	if (ok)
		return;
	/* a run that goes wrong goes wrong often: the first ones say it */
	if (wrong++ < 20 && !quiet)
		printf("  %s, import %s, export %s: %s\n", when, map_state_names[import_map],
		       map_state_names[export_map], what);
}

/* RED's network is in the VPN table where its export map lets it, and as it says. */
static void expect_exports(const char *when)
{
	struct bgp_path_info *pi = export_of(red, &red_rd, &network);
	unsigned int due = !denies(export_map, OF_RED), n = 0;
	struct bgp_table *table;
	struct bgp_rd_iter it;

	expect(!!pi == due, when, pi ? "an export that is denied" : "an export is missing");
	if (pi) {
		expect(is_valid(pi), when, "the export is not valid");
		expect(label_of(pi) == 107, when, "the export has another label");
		expect(!bgp_attr_exists(pi->attr, BGP_ATTR_LOCAL_PREF) ||
			       pi->attr->local_pref == 100,
		       when, "the export has another local preference");
		expect(ecommunity_include(target[PLAIN]
						  ->vpn_policy[AFI_IP]
						  .rtlist[BGP_VPN_POLICY_DIR_FROMVPN],
					  bgp_attr_get_ecommunity(pi->attr)),
		       when, "the export has another route-target");
	}
	for (table = bgp_rd_first(&it, def->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&it))
		n += live_paths(table);
	expect(n == array_size(received) + due, when, "the VPN table has another number of paths");
}

static void expect_import(enum target to, const struct bgp_path_info *source, bool due,
			  const char *when)
{
	struct bgp_path_info *pi = import_from(target[to], source);
	bool exported = source->peer != peer_of(PEER2) && source->peer != peer_of(PEER3);
	bool weighed = (to == READS && import_map == READS_NOTHING) ||
		       (exported && export_map == READS_NOTHING);

	expect(!!pi == due, when, pi ? "an import that is denied" : "an import is missing");
	if (!pi)
		return;
	expect(is_valid(pi), when, "an import is not valid");
	expect(pi->attr->weight == (weighed ? 7 : BGP_ATTR_DEFAULT_WEIGHT), when,
	       "an import has another weight");
	expect(!bgp_attr_exists(pi->attr, BGP_ATTR_LOCAL_PREF) || pi->attr->local_pref == 100,
	       when, "an import has another local preference");
}

static void expect_all(const char *when)
{
	unsigned int due[TARGETS] = {};
	struct bgp_path_info *source;
	enum validator by;
	size_t r;
	int to;

	expect_exports(when);
	for (to = 0; to < TARGETS; to++) {
		for (r = 0; r <= array_size(received); r++) {
			bool wants;

			if (r == array_size(received)) {
				source = export_of(red, &red_rd, &network);
				by = OF_RED;
			} else {
				source = vpn_path(received[r].rd, received[r].prefix,
						  peer_of(received[r].from));
				by = OF_DEFAULT;
			}
			if (!source)
				continue;
			wants = to == PLAIN || !denies(import_map, by) ||
				!prefix_match(&covers, bgp_dest_get_prefix(source->net));
			due[to] += wants;
			expect_import(to, source, wants, when);
		}
		expect(live_paths(target[to]->rib[AFI_IP][SAFI_UNICAST]) == due[to], when,
		       "another number of imports");
	}
}

static void import_all_again(void)
{
	int to;

	for (to = 0; to < TARGETS; to++)
		vpn_leak_to_vrf_withdraw_all(target[to], AFI_IP);
	run_queues();
	for (to = 0; to < TARGETS; to++)
		__real_vpn_leak_to_vrf_update_all(target[to], def, AFI_IP);
	run_queues();
}

/* An event: what one validator says of what covers has, and how it is delivered. */
struct event_kind {
	enum validator by;
	bool all;
};
static const struct event_kind events[] = {
	{ OF_DEFAULT, false },
	{ OF_DEFAULT, true },
	{ OF_RED, false },
	{ OF_RED, true },
};

static void event_run(const struct event_kind *ev)
{
	if (fault != FAULT_ASKED_BEFORE)
		invalid[ev->by] = !invalid[ev->by];
	if (ev->all)
		vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	else
		bgp_revalidate_vpn_policies(ev->by == OF_RED ? red : def, AFI_IP, &covers);
	if (fault == FAULT_ASKED_BEFORE)
		invalid[ev->by] = !invalid[ev->by];
}

static void compare_now(const char *when, const char *after_queues)
{
	expect_all(when);
	run_queues();
	expect_all(after_queues);
}

static void matrix_run(const struct event_kind *first, const struct event_kind *second, bool held,
		       bool from)
{
	enum fault planted = fault;

	fault = NO_FAULT;
	invalid[OF_DEFAULT] = invalid[OF_RED] = from;
	policy(READS, map_of[import_map]);
	red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN] = map_of[export_map];
	vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	import_all_again();
	expect_all("before");
	fault = planted;

	walks = questions = 0;
	if (held)
		vpn_leak_hold_take();
	event_run(first);
	if (!held)
		compare_now("after the first event", "after the first event and the queues");
	event_run(second);
	if (held)
		vpn_leak_hold_release();
	if (import_map < READS_IT && export_map < READS_IT)
		expect(walks == 0 && questions == 0, held ? "in a hold" : "outside a hold",
		       "a target was asked whose map reads nothing");
	compare_now(held ? "after both events" : "after the second event",
		    held ? "after both events and the queues"
			 : "after the second event and the queues");
	import_all_again();
	expect_all("after a rebuild");
}

/* Every run, or with a fault every run up to the first that finds it. */
static unsigned int matrix(void)
{
	const unsigned int kinds = array_size(events), pairs = kinds * kinds;
	const unsigned int runs = MAP_STATES * MAP_STATES * pairs * 4;
	unsigned int run, pair;

	wrong = 0;
	for (run = 0; run < runs; run++) {
		/* the maps change slowest, then the pair, then the hold and the start */
		pair = run / 4 % pairs;
		export_map = run / 4 / pairs % MAP_STATES;
		import_map = run / 4 / pairs / MAP_STATES;
		matrix_run(&events[pair / kinds], &events[pair % kinds], run / 2 % 2, run % 2);
		if (fault != NO_FAULT && wrong)
			return run + 1;
	}
	return runs;
}

/* What zebra would have answered for an export label: it is reserved. */
static void label_reserved(struct bgp *bgp)
{
	SET_FLAG(bgp->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
}

static void matrix_cases(void)
{
	static const char *const fault_names[FAULTS] = {
		[FAULT_PREFIX_IMPORTS] = "a prefix, the imports not asked",
		[FAULT_PREFIX_EXPORTS] = "a prefix, the exports not asked",
		[FAULT_ALL_IMPORTS] = "all answers, the imports not asked",
		[FAULT_ALL_EXPORTS] = "all answers, the exports not asked",
		[FAULT_CALLED_MAP] = "a called map reads nothing",
		[FAULT_PATHS_OWN_PEER] = "the validator of the path's own peer",
		[FAULT_ASKED_BEFORE] = "asked before the answer changed",
	};
	struct route_map_index *index;
	unsigned int runs, found = 0;
	size_t r;
	int f;

	route_map_install_match(&rpki_match_cmd);
	map_of[READS_NOTHING] = other;
	map_of[READS_IT] = route_map_get("NOT-INVALID");
	index = route_map_index_get(map_of[READS_IT], RMAP_DENY, 10);
	assert(route_map_add_match(index, "rpki", "invalid", RMAP_EVENT_MATCH_ADDED) ==
	       RMAP_COMPILE_SUCCESS);
	route_map_index_get(map_of[READS_IT], RMAP_PERMIT, 20);
	map_of[CALLS_IT] = route_map_get("CALLS");
	index = route_map_index_get(map_of[CALLS_IT], RMAP_PERMIT, 10);
	index->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, "NOT-INVALID");

	label_reserved(red);
	for (r = 0; r < array_size(received); r++)
		receive_as(peer_of(received[r].from), received[r].rd, received[r].prefix, 0, false);
	run_queues();

	runs = matrix();
	printf("  %u runs of the matrix, %u comparisons wrong\n", runs, wrong);
	check(wrong == 0, "the imports and exports are what the answers say");
	end_case("RPKI answers, each pair of events, each state of the maps");

	quiet = true;
	for (f = NO_FAULT + 1; f < FAULTS; f++) {
		fault = f;
		runs = matrix();
		printf("  fault: %s: %s in run %u\n", fault_names[f],
		       wrong ? "found" : "NOT found", runs);
		found += !!wrong;
	}
	fault = NO_FAULT;
	quiet = false;
	check(found == FAULTS - 1, "every planted fault is found");
	end_case("RPKI answers, the planted faults");

	invalid[OF_DEFAULT] = invalid[OF_RED] = false;
	red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN] = NULL;
	for (r = 0; r < array_size(received); r++)
		withdraw_as(peer_of(received[r].from), received[r].rd, received[r].prefix);
	vpn_leak_from_vrf_withdraw_all(def, red, AFI_IP);
	restart();
}

/*
 * The selection of the VPN table asks no import again: a map that reads it
 * has what it was at the last question, and two maps that contradict each
 * other start no chase. The bandwidth of the multipaths is for the selected
 * path. peer3 has the better MED.
 */
static void selection_case(void)
{
	struct route_map *map = map_new("SHARE", NULL, NULL, "extcommunity bandwidth",
					"num-multipaths");
	struct peer *peer2 = peer_of(PEER2), *peer3 = peer_of(PEER3);

	/* a path is selected only while its neighbor has a session */
	peer2->connection->status = Established;
	peer3->connection->status = Established;
	policy(READS, map);
	receive(peer2, 20);
	check(import(READS, peer2) && !bandwidth(import(READS, peer2)),
	      "a route that is not selected has no bandwidth");
	questions = 0;
	run_queues();
	check(questions == 0, "the selection asks nobody");
	check(import(READS, peer2) && !bandwidth(import(READS, peer2)),
	      "the import is as before the selection");
	/* asked by hand */
	vpn_leak_to_vrf_update_all(target[READS], def, AFI_IP);
	check(bandwidth(import(READS, peer2)) != 0, "a question gives it to the selected route");

	receive(peer3, 10);
	questions = 0;
	run_queues();
	check(questions == 0, "a new selection asks nobody");
	check(bandwidth(import(READS, peer2)) != 0 && !bandwidth(import(READS, peer3)),
	      "the imports are as before the new selection");
	vpn_leak_to_vrf_update_all(target[READS], def, AFI_IP);
	check(!bandwidth(import(READS, peer2)) && bandwidth(import(READS, peer3)) != 0,
	      "a question gives it to the better route");
	end_case("the selection of the VPN table asks no import");
	peer2->connection->status = Idle;
	peer3->connection->status = Idle;
	restart();
	route_map_delete(map);
}

/* vrf default exports its network. zebra is not there to take its label. */
static void export_default(void)
{
	def_exports = true;
	tree_apply();
	label_reserved(def);
	vpn_leak_from_vrf_update_all(def, def, AFI_IP);
	run_queues();
}

static void loopback(bool up)
{
	struct interface *lo = if_get_by_name("lo", VRF_DEFAULT, VRF_DEFAULT_NAME);

	if (lo->ifindex == IFINDEX_INTERNAL)
		if_set_index(lo, 1);
	SET_FLAG(lo->flags, IFF_LOOPBACK);
	if (up)
		SET_FLAG(lo->flags, IFF_UP | IFF_RUNNING);
	else
		UNSET_FLAG(lo->flags, IFF_UP | IFF_RUNNING);
	assert(if_get_vrf_loopback(VRF_DEFAULT) == lo);
}

/* The loopback of the default VRF is down: which copies need it. */
static void loopback_case(void)
{
	struct peer *peer2 = peer_of(PEER2);
	struct bgp_path_info *pi;
	struct prefix_rd own_rd;
	struct prefix own;

	assert(str2prefix("10.5.0.0/24", &own));
	assert(str2prefix_rd("65001:5", &own_rd));
	loopback(false);
	receive(peer2, 0);
	check(is_valid(import(PLAIN, peer2)), "the import is valid");
	end_case("a route of a neighbor while the loopback is down");
	withdraw(peer2);

	/* RED has the RD of the route, then another one, then this one again */
	receive_as(peer2, &red_rd, &outside, 0, true);
	pi = import_of(target[PLAIN], &outside, peer2);
	check(is_valid(pi) && pi->extra->vrfleak->bgp_orig == red,
	      "imported with RED as its source");
	red_admin = 8;
	tree_apply();
	pi = import_of(target[PLAIN], &outside, peer2);
	check(is_valid(pi) && pi->extra->vrfleak->bgp_orig == def,
	      "valid with vrf default as its source");
	red_admin = 7;
	tree_apply();
	pi = import_of(target[PLAIN], &outside, peer2);
	check(is_valid(pi) && pi->extra->vrfleak->bgp_orig == red, "RED is its source again");
	end_case("an accept-own route loses its instance while the loopback is down");
	withdraw_as(peer2, &red_rd, &outside);

	loopback(true);
	export_default();
	check(is_valid(export_of(def, &own_rd, &own)), "before: the export is valid");
	check(is_valid(import_of(target[PLAIN], &own, def->peer_self)), "before: so is its import");
	def_exports = false;
	tree_apply();
	run_queues();
	loopback(false);
	export_default();
	pi = export_of(def, &own_rd, &own);
	check(pi && !is_valid(pi), "exported, not valid");
	pi = import_of(target[PLAIN], &own, def->peer_self);
	check(pi && !is_valid(pi), "imported, not valid");
	end_case("a route of vrf default while the loopback is down");
	loopback(true);
	restart();
}

/*
 * vrf default exports with a label and imports, and its loopback goes down.
 * An import that is decided again leaves the exports and their label, an
 * export that is installed again takes both.
 */
static void label_case(void)
{
	struct bgp_path_info *pi;
	struct prefix_rd own_rd;
	struct prefix own;

	assert(str2prefix("10.5.0.0/24", &own));
	assert(str2prefix_rd("65001:5", &own_rd));
	loopback(true);
	def_imports = true;
	export_default();
	def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] = map_of[READS_IT];
	vpn_leak_hold_take();
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, def);
	vpn_leak_hold_release();
	check(label_sent == 105, "before: zebra has the label");
	check(is_valid(export_of(def, &own_rd, &own)), "before: the export is valid");

	loopback(false);
	label_messages = walks = 0;
	vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	check(walks == 1, "the import is asked");
	check(label_messages == 0, "an RPKI answer for the import sends no label");
	vrf_import_forwarding_changed(def, AFI_IP);
	check(walks == 2 && label_messages == 0, "a change of the import policy sends none");
	check(is_valid(export_of(def, &own_rd, &own)), "the export stays valid");
	end_case("the label of an export while only the import is asked");

	vpn_leak_hold_take();
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, def);
	vpn_leak_hold_release();
	check(label_messages == 1 && label_sent == MPLS_LABEL_NONE, "zebra has no label");
	pi = export_of(def, &own_rd, &own);
	check(pi && !is_valid(pi), "the export is not valid");
	end_case("the label of an export that is installed again");
	def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] = NULL;
	loopback(true);
	restart();
}

int main(void)
{
	int i;

	model_process_startup();
	tree_apply();
	def = bgp_get_default();
	assert(def);
	for (i = 0; i < TARGETS; i++) {
		target[i] = bgp_lookup_by_name(names[i]);
		assert(target[i]);
		target[i]->vrf_id = VRF_ID_FIRST + i;
	}
	red = bgp_lookup_by_name("RED");
	assert(red);
	red->vrf_id = VRF_ID_FIRST + TARGETS;
	SET_FLAG(vrf_device.flags, IFF_UP | IFF_RUNNING);
	assert(str2prefix_rd("65002:10", &rd));
	assert(str2prefix_rd("65002:20", &rd2));
	assert(str2prefix_rd("65001:7", &red_rd));
	assert(str2prefix("10.1.0.0/16", &covers));
	assert(str2prefix("10.1.0.0/24", &p));
	assert(str2prefix("10.1.0.128/25", &longer));
	assert(str2prefix("10.1.6.0/24", &network));
	assert(str2prefix("10.2.0.0/24", &outside));
	other = map_new("OTHER", NULL, NULL, "weight", "7");

	matrix_cases();
	selection_case();
	loopback_case();
	label_case();

	for (i = 0; i < TARGETS; i++)
		target[i]->vrf_id = VRF_UNKNOWN;
	red->vrf_id = VRF_UNKNOWN;
	model_process_shutdown();
	return failed ? 1 : 0;
}
