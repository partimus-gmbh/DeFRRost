// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The import of a VPN route into a VRF is what its inputs give, also
 * after one of them changed while the route stayed as it was: the RPKI
 * answers, the long-lived stale mark, a neighbor's group, the default local
 * preference, the VRF of an accept-own source, the loopback, and the
 * selection of the VPN table, which nobody follows. And the label of the
 * exports, which such a change leaves alone.
 *
 * The fixture is a model bgpd: vrf default with BGP 65001 and the
 * neighbors 192.0.2.2 and 192.0.2.3 of IPv4 VPN, both AS 65002, and the
 * tenants PLAIN and READS, which import 65002:10, and RED, which exports
 * its network and the route of its neighbor 192.0.2.9 (AS 65002) with that
 * route-target. Their VRFs do not exist: they get a
 * VRF ID by hand and a device from the stand-in. PLAIN has no import map or
 * one that reads no such input, READS and RED have the maps of the case.
 * The neighbors have no session, so nothing but the event itself asks for
 * the imports.
 *
 * The matrix: every event, and every ordered pair of them, for each state
 * of the import map of READS and of the export maps of RED and of vrf
 * default, one after the other and both in one leak hold. After each event
 * the exports are compared with what the program set and with the labels
 * that zebra has, then the imports: at once, before any queue, again after
 * the queues, and after a rebuild. An event calls the writer of its input,
 * without a commit: the cases have the commits.
 * The faults run the same matrix with one call swallowed or one answer
 * wrong: it has to find each.
 */

#include <zebra.h>

#include "if.h"
#include "jhash.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_revalidate.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vrf_import.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_vpn_import_inputs.h"

#define PEER2	 "192.0.2.2"
#define PEER3	 "192.0.2.3"
#define RED_PEER "192.0.2.9"
#define DEF_PEER "192.0.2.4"

enum target { PLAIN, READS, TARGETS };

static const char *const names[TARGETS] = { "PLAIN", "READS" };
static struct bgp *def, *red, *target[TARGETS];
static struct prefix_rd rd, rd2, red_rd, def_rd;
static struct prefix p, longer, outside, returned, network, red_route, def_net, def_route;
static struct peer *red_peer;
static const char other[] = "OTHER";
static int failed, bad;

/* What the tree of the fixture has beside its fixed part. */
static const char *group2 = "";
static uint32_t local_pref;
static bool def_exports, def_imports;
/* RED imports what the tenants import, and exports with this route-target */
static bool red_imports;
static unsigned int red_target = 10;
/* the network that vrf default exports is there */
static bool def_network = true;
static unsigned int red_admin = 7;

#define VRF_ID_FIRST 4242
static struct interface vrf_device, red_device;

/* What a run counts: walks of a whole import, questions to a target. */
static unsigned int walks, questions;

/*
 * RED while its device goes down or comes up, and the walks then: over the whole VPN
 * table, or over the routes of another instance.
 */
static const struct bgp *device_of;
static unsigned int walks_of_others;

/* The messages of a VRF label to zebra, and the last label. */
static unsigned int label_messages;
static mpls_label_t label_sent;

/*
 * A planted fault: what is left out or answered wrong, for the parts that
 * several inputs have of which input.
 */
struct fault {
	enum fault_kind {
		PREFIX_IMPORTS,
		PREFIX_EXPORTS,
		CALLED_MAP,
		PATHS_OWN_PEER,
		MARK_IMPORTS,
		SOURCE_VRF,
		/*
		 * a device that went or came, the accept-own routes whose source it
		 * is of, and what an answer of a next hop asks
		 */
		DEVICE,
		SOURCE_DEVICE,
		ANSWER,
		/* the whole question, its imports, its exports, before the write */
		NOT_ASKED,
		WHOLE_IMPORTS,
		WHOLE_EXPORTS,
		ASKED_BEFORE,
	} kind;
	enum bgp_vpn_map_input input;
	const char *name;
};
static const struct fault *fault;

/* The inputs that were asked for as a whole since the last comparison, a bit each. */
static unsigned int asked;

static bool planted(enum fault_kind kind)
{
	return fault && fault->kind == kind;
}

/* The same for a part of the question that input asked. */
static bool planted_for(enum fault_kind kind, enum bgp_vpn_map_input input)
{
	return planted(kind) && fault->input == input;
}

static bool planted_in_walk(enum fault_kind kind)
{
	return planted(kind) && CHECK_FLAG(asked, 1U << fault->input);
}

/* The state of a policy's map: does it read the inputs, and where. */
enum map_state { NO_MAP, READS_NOTHING, READS_IT, CALLS_IT, MAP_STATES };

static const char *const map_state_names[MAP_STATES] = { "no map", "a map without the clauses",
							 "a map with them",
							 "a map that calls one" };
static const char *const map_of[MAP_STATES] = { NULL, other, "READS-ALL", "CALLS" };

/* What an event is writing, and what was there: for the question before the write. */
static struct {
	struct peer *peer;
	struct bgp_membership *group;
	struct bgp *bgp;
	uint32_t local_pref;
	bool mark;
} writing;

/* The stand-ins, test_bgp_vpn_import_inputs.h says what each does. */

void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	walks++;
	if (!planted_in_walk(WHOLE_IMPORTS))
		__real_vpn_leak_to_vrf_update_all(to_bgp, from_bgp, afi);
}

void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi)
{
	if (!planted_in_walk(WHOLE_EXPORTS))
		__real_vpn_leak_from_vrf_update_all(to_bgp, from_bgp, afi);
}

void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
				     struct bgp_path_info *path_vrf)
{
	if (!planted(PREFIX_EXPORTS))
		__real_vpn_leak_from_vrf_update(to_bgp, from_bgp, path_vrf);
}

void __wrap_vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn, enum bgp_vpn_map_input input)
{
	if (!planted(PREFIX_IMPORTS))
		__real_vpn_leak_path_ask_readers(path_vpn, input);
}

void __wrap_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
				   struct prefix_rd *prd, struct peer *peer)
{
	if (!planted(MARK_IMPORTS) || !writing.mark)
		__real_vpn_leak_to_vrf_update(from_bgp, path_vpn, prd, peer);
}

void __wrap_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *before,
				const struct prefix_rd *after)
{
	if (!planted(SOURCE_VRF))
		__real_vpn_leak_rd_changed(afi, before, after);
}

void __wrap_vpn_leak_map_input_changed(enum bgp_vpn_map_input input)
{
	struct bgp_membership *group = writing.peer ? writing.peer->membership : NULL;
	uint32_t pref = writing.bgp ? writing.bgp->default_local_pref : 0;
	bool before = planted_for(ASKED_BEFORE, input);

	if (planted_for(NOT_ASKED, input))
		return;
	SET_FLAG(asked, 1U << input);
	if (before && writing.peer)
		writing.peer->membership = writing.group;
	if (before && writing.bgp)
		writing.bgp->default_local_pref = writing.local_pref;
	__real_vpn_leak_map_input_changed(input);
	if (before && writing.peer)
		writing.peer->membership = group;
	if (before && writing.bgp)
		writing.bgp->default_local_pref = pref;
}

bool __wrap_vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input)
{
	const char *name = bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN].name;

	if (planted(CALLED_MAP) && name && strmatch(name, map_of[CALLS_IT]))
		return false;
	return __real_vpn_leak_import_reads(bgp, afi, input);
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

bool __wrap_vpn_leak_copy_forwards(struct bgp_path_info *copy)
{
	return planted(ANSWER) || __real_vpn_leak_copy_forwards(copy);
}

struct peer *__wrap_vpn_leak_policy_peer(const struct bgp_path_info *path_vpn)
{
	return planted(PATHS_OWN_PEER) ? path_vpn->peer : __real_vpn_leak_policy_peer(path_vpn);
}

unsigned int __wrap_vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
				    enum vrf_import_answer answer,
				    const struct vrf_import_have *have, unsigned int n,
				    struct vrf_import_plan_op *ops)
{
	questions++;
	return __real_vrf_import_plan(gate, in_scope, answer, have, n, ops);
}

struct bgp_table *__wrap_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root)
{
	walks_of_others += device_of && root == def->rib[AFI_IP][SAFI_MPLS_VPN];
	return __real_bgp_rd_first(it, root);
}

struct bgp_table *__wrap_bgp_rd_table_lookup(struct bgp_table *root, const struct prefix_rd *its)
{
	if (planted(SOURCE_DEVICE) && device_of)
		return NULL;
	return __real_bgp_rd_table_lookup(root, its);
}

void __wrap_bgp_vpn_label_zebra_reconcile(struct bgp *bgp, afi_t afi)
{
	walks_of_others += device_of && device_of != bgp;
	__real_bgp_vpn_label_zebra_reconcile(bgp, afi);
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	if (vrf_id == VRF_ID_FIRST + TARGETS)
		return &red_device;
	if (vrf_id >= VRF_ID_FIRST && vrf_id < VRF_ID_FIRST + TARGETS)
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

/* The instance that exports 10.1.6.0/24 and its neighbor's route to the tenants. */
static void add_red(struct fbuf *text)
{
	bprintfrr(text, ",{\"name\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{");
	bprintfrr(text, "\"autonomous-system\":65001,\"network-requires-rib-route\":false,");
	bprintfrr(text, "\"router-id\":\"192.0.2.7\",\"ebgp-requires-policy\":false,");
	bprintfrr(text, "\"group\":[{\"name\":\"GOLD\"},{\"name\":\"SILVER\"}],\"neighbor\":[");
	bprintfrr(text, "{\"address\":\"%s\",\"remote-as\":65002}],", RED_PEER);
	bprintfrr(text, "\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"network\":[{\"prefix\":\"10.1.6.0/24\"}],");
	bprintfrr(text, "\"vpn-leaking\":{\"export-to-vpn\":true,\"export-label\":107,");
	bprintfrr(text, "\"export-route-distinguisher\":{\"as2\":{");
	bprintfrr(text, "\"administrator\":65001,\"assigned-number\":%u}},", red_admin);
	if (red_imports) {
		bprintfrr(text, "\"import-from-vpn\":true,\"import-route-target\":");
		bprintfrr(text, "{\"as2\":[{\"global-admin\":65002,\"local-admin\":10}]},");
	}
	bprintfrr(text, "\"export-route-target\":{\"as2\":[{");
	bprintfrr(text, "\"global-admin\":65002,\"local-admin\":%u}]}}}}}}", red_target);
}

/* The network of vrf default and its export, with the route-target of the tenants. */
static void add_network(struct fbuf *text)
{
	bprintfrr(text, ",\"address-family\":{\"ipv4-unicast\":{");
	if (def_network)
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
	bprintfrr(&text, ",{\"address\":\"%s\",\"remote-as\":65002}]", DEF_PEER);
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

static struct peer *peer_in(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

static struct peer *peer_of(const char *address)
{
	return peer_in(def, address);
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

/* from sends prefix, itself the next hop, without a local preference. */
static void receive_unicast(struct peer *from, const struct prefix *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;
	struct bgp_attr_section section;

	bgp_attr_default_set(&attr, from->bgp, BGP_ORIGIN_IGP);
	attr.local_pref = 0;
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath("65002", ASNOTATION_PLAIN));
	attr.nexthop = from->connection->su.sin.sin_addr;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	bgp_attr_section_begin(&section, &attr);
	bgp_update(from, prefix, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);

	/* nobody answers for its next hop: it is reachable */
	dest = bgp_node_lookup(from->bgp->rib[AFI_IP][SAFI_UNICAST], prefix);
	assert(dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	bgp_dest_unlock_node(dest);
}

static void withdraw_unicast(struct peer *from, const struct prefix *prefix)
{
	bgp_withdraw(from, prefix, 0, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     NULL, NULL, 0);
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

static void policy(enum target to, const char *name)
{
	bgp_rmap_bind(&target[to]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], name);
}

/* The state every case starts in and leaves. */
static void restart(void)
{
	withdraw(peer_of(PEER2));
	withdraw(peer_of(PEER3));
	run_queues();
	group2 = "";
	local_pref = 0;
	def_exports = def_imports = red_imports = false;
	def_network = true;
	red_admin = 7;
	red_target = 10;
	tree_apply();
	run_queues();
	policy(PLAIN, NULL);
	policy(READS, NULL);
}

/* prefixes of the validators' records: what they say invalid of is below it */
static struct prefix covers;

enum validator { OF_DEFAULT, OF_RED, VALIDATORS };

static bool invalid[VALIDATORS];

/* The answer of the rpki module, by the validators above. */
static int rpki_answer(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	const struct bgp *bgp = peer->bgp;

	return prefix_match(&covers, prefix) && ((bgp == def && invalid[OF_DEFAULT]) ||
						 (bgp == red && invalid[OF_RED]))
		       ? RPKI_INVALID
		       : RPKI_NOTFOUND;
}

/* What the program set, of vrf default and of RED: the inputs, by the policy peer's instance. */
static struct {
	/* the group of 192.0.2.2 and of RED's neighbor, NULL for none */
	const char *group[VALIDATORS];
	uint32_t local_pref[VALIDATORS];
	/* the routes of 192.0.2.2 are long-lived stale */
	bool stale;
	/* RED has its VRF */
	bool red_known;
	/* the loopback, and the device of RED's VRF, is up */
	bool device_up[VALIDATORS];
} now;

/*
 * The map with the clauses refuses what is invalid and what a neighbor of
 * GOLD sent, and adds 10 to the local preference of the rest: to pref, or
 * where the route has none (0) to from, the default.
 */
static bool denies(enum map_state map, enum validator by, const char *group,
		   const struct prefix *prefix)
{
	return map >= READS_IT && ((invalid[by] && prefix_match(&covers, prefix)) ||
				   (group && strmatch(group, "GOLD")));
}

static uint32_t preferred(enum map_state map, uint32_t from, uint32_t pref)
{
	return map >= READS_IT ? (pref ?: from) + 10 : pref;
}

/*
 * The default that a relative preference starts from, for a route that a
 * neighbor of the instance sent or not. A network carries the default of
 * the time it was made, without the attribute, and no change makes it again.
 */
static uint32_t default_of(enum validator of, bool sent)
{
	return sent ? now.local_pref[of] : BGP_DEFAULT_LOCAL_PREF;
}

/* As the comparison reads it: 0 for none. */
static uint32_t local_pref_of(const struct bgp_path_info *pi)
{
	return bgp_attr_exists(pi->attr, BGP_ATTR_LOCAL_PREF) ? pi->attr->local_pref : 0;
}

/* The routes of the matrix that a neighbor sends. */
static const struct {
	const char *from;
	struct prefix_rd *rd;
	struct prefix *prefix;
	/* with ACCEPT_OWN: RED is its source */
	bool own;
} received[] = {
	/* one of the two is not selected */
	{ PEER2, &rd, &p, false },	     { PEER3, &rd, &p, false },
	{ PEER2, &rd2, &longer, false },     { PEER3, &rd, &outside, false },
	{ PEER2, &red_rd, &returned, true },
};

/* The routes that vrf default and RED export, and whether a neighbor sent them. */
static const struct {
	enum validator of;
	struct prefix *prefix;
	bool sent;
} exported[] = {
	{ OF_RED, &network, false },
	{ OF_RED, &red_route, true },
	{ OF_DEFAULT, &def_net, false },
	{ OF_DEFAULT, &def_route, true },
};

static struct bgp *instance(enum validator of)
{
	return of == OF_RED ? red : def;
}

/* The group of the neighbor that sent the route e: vrf default's has none. */
static const char *group_of(size_t e)
{
	return exported[e].of == OF_RED && exported[e].sent ? now.group[OF_RED] : NULL;
}

/* The label of bgp's IPv4 exports that zebra has, as far as bgpd told it. */
static mpls_label_t zebra_label(const struct bgp *bgp)
{
	return bgp->vpn_policy[AFI_IP].tovpn_zebra_vrf_label_last_sent;
}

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

static struct bgp_path_info *the_export(size_t e)
{
	return export_of(instance(exported[e].of), exported[e].of == OF_RED ? &red_rd : &def_rd,
			 exported[e].prefix);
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

static bool is_marked(const struct bgp_path_info *pi)
{
	struct community *com = pi ? bgp_attr_get_community(pi->attr) : NULL;

	return com && community_include(com, COMMUNITY_LLGR_STALE);
}

/*
 * The route e is in the VPN table where its export map lets it, and as it
 * says. It is valid while the device is up, and then alone: exactly while
 * zebra has its label.
 */
static bool expect_export(size_t e, const char *when)
{
	const enum validator of = exported[e].of;
	struct bgp_path_info *pi = the_export(e);
	bool due = (of == OF_DEFAULT || now.red_known) &&
		   !denies(export_map, of, group_of(e), exported[e].prefix);

	expect(!!pi == due, when, pi ? "an export that is denied" : "an export is missing");
	if (!pi)
		return due;
	expect(is_valid(pi) == now.device_up[of], when,
	       is_valid(pi) ? "the export is valid without its device" : "the export is not valid");
	expect(is_valid(pi) == (zebra_label(instance(of)) == label_of(pi)), when,
	       is_valid(pi) ? "zebra has not the label of a valid export"
			    : "zebra has the label of an export that is not valid");
	expect(label_of(pi) == (of == OF_RED ? 107 : 105), when, "the export has another label");
	expect(local_pref_of(pi) == preferred(export_map, default_of(of, exported[e].sent), 0),
	       when, "the export has another local preference");
	expect(ecommunity_include(target[PLAIN]->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_FROMVPN],
				  bgp_attr_get_ecommunity(pi->attr)),
	       when, "the export has another route-target");
	return due;
}

static void expect_exports(const char *when)
{
	unsigned int due = array_size(received), n = 0;
	struct bgp_table *table;
	struct bgp_rd_iter it;
	size_t e;

	for (e = 0; e < array_size(exported); e++)
		due += expect_export(e, when);
	for (table = bgp_rd_first(&it, def->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&it))
		n += live_paths(table);
	expect(n == due, when, "the VPN table has another number of paths");
}

/* What the import of a path of the VPN table is due to be. */
struct due_import {
	bool there;
	/* what it forwards through is there */
	bool valid;
	bool weighed;
	bool marked;
	uint32_t local_pref;
};

static void expect_import(enum target to, const struct bgp_path_info *source,
			  const struct due_import *due, const char *when)
{
	struct bgp_path_info *pi = import_from(target[to], source);

	expect(!!pi == due->there, when, pi ? "an import that is denied" : "an import is missing");
	if (!pi)
		return;
	expect(is_valid(pi) == due->valid, when,
	       due->valid ? "an import is not valid" : "an import is valid without its device");
	expect(pi->attr->weight == (due->weighed ? 7 : BGP_ATTR_DEFAULT_WEIGHT), when,
	       "an import has another weight");
	expect(local_pref_of(pi) == due->local_pref, when,
	       "an import has another local preference");
	expect(is_marked(pi) == due->marked, when,
	       due->marked ? "an import is not marked as stale" : "an import is marked as stale");
}

static bool expect_received(enum target to, size_t r, const char *when)
{
	const enum map_state map = to == READS ? import_map : NO_MAP;
	bool of_peer2 = strmatch(received[r].from, PEER2);
	struct due_import due = {
		.there = (now.red_known || !received[r].own) &&
			 !denies(map, OF_DEFAULT, of_peer2 ? now.group[OF_DEFAULT] : NULL,
				 received[r].prefix),
		.valid = !received[r].own || now.device_up[OF_RED],
		.weighed = map == READS_NOTHING,
		.marked = of_peer2 && now.stale,
		.local_pref = preferred(map, now.local_pref[OF_DEFAULT], 0),
	};
	struct bgp_path_info *source = vpn_path(received[r].rd, received[r].prefix,
						peer_of(received[r].from));

	expect(!!source, when, "a received route is missing");
	if (source)
		expect_import(to, source, &due, when);
	return due.there;
}

static bool expect_exported(enum target to, size_t e, const char *when)
{
	const enum map_state map = to == READS ? import_map : NO_MAP;
	const enum validator of = exported[e].of;
	uint32_t from = default_of(of, exported[e].sent);
	struct due_import due = {
		.there = !denies(map, of, group_of(e), exported[e].prefix),
		.valid = now.device_up[of],
		.weighed = map == READS_NOTHING || export_map == READS_NOTHING,
		.local_pref = preferred(map, from, preferred(export_map, from, 0)),
	};
	struct bgp_path_info *source = the_export(e);

	if (source)
		expect_import(to, source, &due, when);
	return source && due.there;
}

static void expect_all(const char *when)
{
	unsigned int due;
	size_t i;
	int to;

	expect_exports(when);
	for (to = 0; to < TARGETS; to++) {
		due = 0;
		for (i = 0; i < array_size(received); i++)
			due += expect_received(to, i, when);
		for (i = 0; i < array_size(exported); i++)
			due += expect_exported(to, i, when);
		expect(live_paths(target[to]->rib[AFI_IP][SAFI_UNICAST]) == due, when,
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

/* An event: an input takes its other value, or a group the one that is named. */
struct event_kind {
	enum {
		RPKI_PREFIX,
		RPKI_ALL,
		MARK,
		GROUP,
		LOCAL_PREF,
		SOURCE_LOSES_VRF,
		DEVICE_FLAPS,
		/* zebra answers for every next hop, as it did before */
		ANSWERS,
	} what;
	enum validator of;
	const char *group;
};
static const struct event_kind events[] = {
	{ RPKI_PREFIX, OF_DEFAULT, NULL },
	{ RPKI_ALL, OF_DEFAULT, NULL },
	{ RPKI_PREFIX, OF_RED, NULL },
	{ RPKI_ALL, OF_RED, NULL },
	{ MARK, OF_DEFAULT, NULL },
	{ GROUP, OF_DEFAULT, "GOLD" },
	{ GROUP, OF_DEFAULT, "SILVER" },
	{ GROUP, OF_DEFAULT, NULL },
	{ GROUP, OF_RED, "GOLD" },
	{ GROUP, OF_RED, "SILVER" },
	{ GROUP, OF_RED, NULL },
	{ LOCAL_PREF, OF_DEFAULT, NULL },
	{ LOCAL_PREF, OF_RED, NULL },
	{ SOURCE_LOSES_VRF, OF_RED, NULL },
	{ DEVICE_FLAPS, OF_DEFAULT, NULL },
	{ DEVICE_FLAPS, OF_RED, NULL },
	{ ANSWERS, OF_DEFAULT, NULL },
};

static void rpki_event(const struct event_kind *ev)
{
	bool before = planted_for(ASKED_BEFORE, BGP_VPN_MAP_RPKI);

	if (!before)
		invalid[ev->of] = !invalid[ev->of];
	if (ev->what == RPKI_ALL)
		vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	else
		bgp_revalidate_vpn_policies(instance(ev->of), AFI_IP, &covers);
	if (before)
		invalid[ev->of] = !invalid[ev->of];
}

/* The routes of 192.0.2.2 become long-lived stale, or it sends them again. */
static void mark_event(void)
{
	struct peer *peer2 = peer_of(PEER2);
	size_t r;

	now.stale = !now.stale;
	if (now.stale) {
		writing.mark = true;
		bgp_set_llgr_stale(peer2, AFI_IP, SAFI_MPLS_VPN);
		writing.mark = false;
		return;
	}
	for (r = 0; r < array_size(received); r++)
		if (strmatch(received[r].from, PEER2))
			receive_as(peer2, received[r].rd, received[r].prefix, 0, received[r].own);
}

static void group_event(enum validator of, const char *group)
{
	struct peer *peer = of == OF_RED ? red_peer : peer_of(PEER2);

	now.group[of] = group;
	writing.peer = peer;
	writing.group = peer->membership;
	peer_membership_set(peer, group ? bgp_membership_lookup(instance(of), group) : NULL);
	writing.peer = NULL;
}

static void local_pref_event(enum validator of, uint32_t pref)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	now.local_pref[of] = pref;
	writing.bgp = instance(of);
	writing.local_pref = writing.bgp->default_local_pref;
	if (pref == BGP_DEFAULT_LOCAL_PREF)
		bgp_instance_default_local_preference_unset(instance(of), &out);
	else
		bgp_instance_default_local_preference_set(instance(of), pref, &out);
	writing.bgp = NULL;
	bgp_cfg_out_fini(&out);
}

/* RED's VRF goes or comes, with what bgpd's callbacks for it do, in their order. */
static void vrf_event(void)
{
	now.red_known = !now.red_known;
	if (now.red_known) {
		red->vrf_id = VRF_ID_FIRST + TARGETS;
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, red);
	} else {
		bgp_vpn_label_zebra_withdraw(red, AFI_IP);
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, red);
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, def, red);
		red->vrf_id = VRF_UNKNOWN;
	}
	vpn_leak_rd_changed(AFI_IP, NULL, vpn_policy_rd(red, AFI_IP));
}

/* The device goes down or comes up, as zebra tells it: a VRF that is away has none. */
static void device_event(enum validator of)
{
	struct interface *device = of == OF_RED ? &red_device : if_get_vrf_loopback(VRF_DEFAULT);

	if (of == OF_RED && !now.red_known)
		return;
	now.device_up[of] = !now.device_up[of];
	if (now.device_up[of])
		SET_FLAG(device->flags, IFF_UP | IFF_RUNNING);
	else
		UNSET_FLAG(device->flags, IFF_UP | IFF_RUNNING);
	if (planted(DEVICE))
		return;
	walks_of_others = 0;
	device_of = of == OF_RED ? red : NULL;
	vpn_leak_vrf_device_changed(instance(of));
	device_of = NULL;
	expect(!walks_of_others, "RED's device changes", "a walk over the routes of others");
}

/* What the tables that hold exports and imports have: which path, how and of what use. */
static uint32_t leaks_now(void)
{
	struct bgp_table *tables[] = { def->rib[AFI_IP][SAFI_UNICAST],
				       red->rib[AFI_IP][SAFI_UNICAST],
				       target[PLAIN]->rib[AFI_IP][SAFI_UNICAST],
				       target[READS]->rib[AFI_IP][SAFI_UNICAST], NULL };
	const struct bgp_path_info *pi;
	struct bgp_table *table;
	struct bgp_rd_iter rds;
	struct bgp_dest *dest;
	uint32_t sum = 0;

	for (size_t i = 0; i < array_size(tables); i++) {
		table = tables[i] ? tables[i] : bgp_rd_first(&rds, def->rib[AFI_IP][SAFI_MPLS_VPN]);
		for (; table; table = tables[i] ? NULL : bgp_rd_next(&rds))
			for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
				for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
					const uintptr_t has[] = { (uintptr_t)pi,
								  (uintptr_t)pi->attr, pi->flags };

					sum = jhash(has, sizeof(has), sum);
				}
	}
	return sum;
}

/* Behind the device's event a walk over the exports and imports of all has nothing to do. */
static void expect_nothing_left(const char *when)
{
	const uint32_t before = leaks_now();
	const unsigned int messages = label_messages;

	vpn_leak_postchange_all();
	run_queues();
	expect(leaks_now() == before && label_messages == messages, when,
	       "a walk over all instances changed something");
}

/* zebra answers for every next hop of bgp, as it did before. */
static void nexthops_answered(struct bgp *bgp)
{
	struct bgp_nexthop_cache *bnc;

	frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[AFI_IP], bnc)
		evaluate_paths(bnc);
}

static void event_run(const struct event_kind *ev)
{
	switch (ev->what) {
	case RPKI_PREFIX:
	case RPKI_ALL:
		rpki_event(ev);
		break;
	case MARK:
		mark_event();
		break;
	case GROUP:
		group_event(ev->of, ev->group);
		break;
	case LOCAL_PREF:
		local_pref_event(ev->of, now.local_pref[ev->of] == 200 ? 100 : 200);
		break;
	case SOURCE_LOSES_VRF:
		vrf_event();
		break;
	case DEVICE_FLAPS:
		device_event(ev->of);
		break;
	case ANSWERS:
		nexthops_answered(def);
		nexthops_answered(red);
		break;
	}
}

/* An event whose writer asks by the maps. */
static bool asks_by_map(const struct event_kind *ev)
{
	return ev->what != MARK && ev->what < SOURCE_LOSES_VRF;
}

/*
 * Every input as a run starts with it: all as they are at first, or all
 * changed but the VRF and the devices.
 */
static void inputs_start(bool changed)
{
	int of;

	if (!now.red_known)
		vrf_event();
	if (now.stale != changed)
		mark_event();
	for (of = 0; of < VALIDATORS; of++) {
		if (!now.device_up[of])
			device_event(of);
		invalid[of] = changed;
		group_event(of, changed ? "GOLD" : NULL);
		local_pref_event(of, changed ? 200 : 100);
	}
}

static void compare_now(const char *when, const char *after_queues)
{
	asked = 0;
	expect_all(when);
	run_queues();
	expect_all(after_queues);
}

static void matrix_run(const struct event_kind *first, const struct event_kind *second, bool held,
		       bool from)
{
	const struct fault *of_run = fault;

	fault = NULL;
	inputs_start(from);
	policy(READS, map_of[import_map]);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], map_of[export_map]);
	bgp_rmap_bind(&def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], map_of[export_map]);
	vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	vpn_leak_from_vrf_update_all(def, def, AFI_IP);
	import_all_again();
	expect_all("before");
	fault = of_run;

	asked = walks = questions = 0;
	if (held)
		vpn_leak_hold_take();
	event_run(first);
	if (!held)
		compare_now("after the first event", "after the first event and the queues");
	if (!held && !fault && first->what == DEVICE_FLAPS)
		expect_nothing_left("after the first event and the queues");
	event_run(second);
	if (held)
		vpn_leak_hold_release();
	if (import_map < READS_IT && export_map < READS_IT && asks_by_map(first) &&
	    asks_by_map(second))
		expect(walks == 0 && questions == 0, held ? "in a hold" : "outside a hold",
		       "a target was asked whose map reads nothing");
	compare_now(held ? "after both events" : "after the second event",
		    held ? "after both events and the queues"
			 : "after the second event and the queues");
	if (!fault && second->what == DEVICE_FLAPS)
		expect_nothing_left("after the second event and the queues");
	import_all_again();
	expect_all("after a rebuild");
}

/*
 * Every run, or with a fault every run up to the first that finds it: those
 * begin with the maps that read every input, so that is soon.
 */
static unsigned int matrix(void)
{
	const unsigned int kinds = array_size(events), pairs = kinds * kinds;
	const unsigned int runs = MAP_STATES * MAP_STATES * pairs * 4;
	unsigned int run, pair, maps;

	wrong = 0;
	for (run = 0; run < runs; run++) {
		/* the maps change slowest, then the pair, then the hold and the start */
		pair = run / 4 % pairs;
		maps = run / 4 / pairs;
		if (fault)
			maps = MAP_STATES * MAP_STATES - 1 - maps;
		export_map = maps % MAP_STATES;
		import_map = maps / MAP_STATES;
		matrix_run(&events[pair / kinds], &events[pair % kinds], run / 2 % 2, run % 2);
		if (fault && wrong)
			return run + 1;
	}
	return runs;
}

/* What zebra would have answered for an export label: it is reserved. */
static void label_reserved(struct bgp *bgp)
{
	SET_FLAG(bgp->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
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

static void matrix_cases(void)
{
	static const struct fault faults[] = {
		{ PREFIX_IMPORTS, BGP_VPN_MAP_RPKI,
		  "an answer for a prefix, the imports not asked" },
		{ PREFIX_EXPORTS, BGP_VPN_MAP_RPKI,
		  "an answer for a prefix, the exports not asked" },
		{ NOT_ASKED, BGP_VPN_MAP_RPKI, "all answers, nobody asked" },
		{ WHOLE_IMPORTS, BGP_VPN_MAP_RPKI, "all answers, the imports not asked" },
		{ WHOLE_EXPORTS, BGP_VPN_MAP_RPKI, "all answers, the exports not asked" },
		{ ASKED_BEFORE, BGP_VPN_MAP_RPKI, "all answers, asked before the change" },
		{ NOT_ASKED, BGP_VPN_MAP_PEER_GROUP, "a group, nobody asked" },
		{ WHOLE_IMPORTS, BGP_VPN_MAP_PEER_GROUP, "a group, the imports not asked" },
		{ WHOLE_EXPORTS, BGP_VPN_MAP_PEER_GROUP, "a group, the exports not asked" },
		{ ASKED_BEFORE, BGP_VPN_MAP_PEER_GROUP, "a group, asked before the change" },
		{ NOT_ASKED, BGP_VPN_MAP_LOCAL_PREF, "a default local preference, nobody asked" },
		{ WHOLE_IMPORTS, BGP_VPN_MAP_LOCAL_PREF,
		  "a default local preference, the imports not asked" },
		{ WHOLE_EXPORTS, BGP_VPN_MAP_LOCAL_PREF,
		  "a default local preference, the exports not asked" },
		{ ASKED_BEFORE, BGP_VPN_MAP_LOCAL_PREF,
		  "a default local preference, asked before the change" },
		{ MARK_IMPORTS, 0, "the stale mark, the imports not asked" },
		{ SOURCE_VRF, 0, "the VRF of a source, its accept-own routes not asked" },
		{ DEVICE, 0, "a device of the exports, nobody asked" },
		{ SOURCE_DEVICE, 0, "a device of a source, its accept-own routes not asked" },
		{ ANSWER, 0, "a next hop is asked or answers, the device not asked" },
		{ CALLED_MAP, 0, "a called map reads nothing" },
		{ PATHS_OWN_PEER, 0, "the validator of the path's own peer" },
	};
	char rpki[80];
	unsigned int runs, found = 0;
	size_t r;

	hook_register(bgp_rpki_prefix_status, rpki_answer);
	snprintfrr(rpki, sizeof(rpki),
		   "reject rpki %d reject group GOLD accept add-local-preference 10", RPKI_INVALID);
	policy_put("READS-ALL", rpki);
	policy_put("CALLS", "accept call READS-ALL");

	label_reserved(red);
	loopback(true);
	export_default();
	receive_unicast(peer_of(DEF_PEER), &def_route);
	red_peer = peer_in(red, RED_PEER);
	for (r = 0; r < array_size(received); r++)
		receive_as(peer_of(received[r].from), received[r].rd, received[r].prefix, 0,
			   received[r].own);
	receive_unicast(red_peer, &red_route);
	run_queues();

	now.red_known = now.device_up[OF_DEFAULT] = now.device_up[OF_RED] = true;
	vpn_leak_vrf_device_changed(def);
	vpn_leak_vrf_device_changed(red);
	runs = matrix();
	printf("  %u runs of the matrix, %u comparisons wrong\n", runs, wrong);
	check(wrong == 0, "the imports and exports are what the inputs say");
	end_case("each pair of events, each state of the maps");

	quiet = true;
	for (r = 0; r < array_size(faults); r++) {
		fault = &faults[r];
		runs = matrix();
		printf("  fault: %s: %s in run %u\n", fault->name, wrong ? "found" : "NOT found",
		       runs);
		found += !!wrong;
	}
	fault = NULL;
	quiet = false;
	check(found == array_size(faults), "every planted fault is found");
	end_case("each planted fault is found");

	inputs_start(false);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	bgp_rmap_bind(&def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	for (r = 0; r < array_size(received); r++)
		withdraw_as(peer_of(received[r].from), received[r].rd, received[r].prefix);
	withdraw_unicast(red_peer, &red_route);
	withdraw_unicast(peer_of(DEF_PEER), &def_route);
	vpn_leak_from_vrf_withdraw_all(def, red, AFI_IP);
	restart();
}

static uint32_t preference(const struct bgp_path_info *pi)
{
	return pi ? local_pref_of(pi) : 0;
}

/* A map that wants the mark takes the route when it has it. */
/*
 * The routes of peer2 become long-lived stale. READS wants marked routes
 * alone: it takes the route that it refused.
 */
static void stale_case(void)
{
	struct peer *peer2 = peer_of(PEER2), *peer3 = peer_of(PEER3);

	policy_put_communities("MARKED", "llgr-stale");
	policy_put("ONLY-MARKED", "accept communities MARKED");
	policy(READS, "ONLY-MARKED");
	receive(peer2, 0);
	receive(peer3, 0);
	run_queues();
	check(import(PLAIN, peer2) && !is_marked(import(PLAIN, peer2)), "before: no mark");
	check(!import(READS, peer2), "before: refused where the mark is wanted");

	bgp_set_llgr_stale(peer2, AFI_IP, SAFI_MPLS_VPN);
	run_queues();
	check(is_marked(import(PLAIN, peer2)), "the import of the stale route is marked");
	check(is_marked(import(READS, peer2)), "it is imported where the mark is wanted");
	check(import(PLAIN, peer3) && !is_marked(import(PLAIN, peer3)),
	      "the import of the other neighbor's route is not marked");
	check(!import(READS, peer3), "nor is it where the mark is wanted");
	end_case("a neighbor's routes become long-lived stale");
	restart();
	policy_gone("ONLY-MARKED");
}

/* The group of peer2 before and after a commit, and whether ONLY-GOLD takes its route then. */
static void group_case(const char *name, const char *before, const char *after, bool want)
{
	struct peer *peer2 = peer_of(PEER2);

	policy_put("ONLY-GOLD", "accept group GOLD");
	policy(PLAIN, other);
	policy(READS, "ONLY-GOLD");
	group2 = before;
	tree_apply();
	receive(peer2, 0);
	run_queues();
	check(!import(READS, peer2) == want, "before: the map's answer for the group of then");

	group2 = after;
	tree_apply();
	run_queues();
	check(peer_of(PEER2) == peer2, "the neighbor stays");
	check(!!import(READS, peer2) == want, "the import follows the group");
	check(!!import(PLAIN, peer2), "an import whose map reads no group stays");
	end_case(name);
	restart();
	policy_gone("ONLY-GOLD");
}

/* The default local preference before and after a commit, 0 for not set. */
static void local_pref_case(const char *name, uint32_t before, uint32_t after)
{
	struct peer *peer2 = peer_of(PEER2);

	policy_put("PREFER", "accept add-local-preference 10");
	policy(READS, "PREFER");
	local_pref = before;
	tree_apply();
	receive(peer2, 0);
	run_queues();
	check(preference(import(READS, peer2)) == (before ?: 100) + 10,
	      "before: 10 more than the default");

	local_pref = after;
	tree_apply();
	run_queues();
	check(preference(import(READS, peer2)) == (after ?: 100) + 10,
	      "10 more than the default of now");
	check(!!import(PLAIN, peer2), "an import without a map stays");
	end_case(name);
	restart();
	policy_gone("PREFER");
}

/* Both inputs of one map change in one commit. */
static void one_commit_case(void)
{
	struct peer *peer2 = peer_of(PEER2);

	policy_put("GOLD-PREFER", "accept group GOLD add-local-preference 10");
	policy(READS, "GOLD-PREFER");
	receive(peer2, 0);
	run_queues();
	check(!import(READS, peer2), "before: no import");

	group2 = "\"group\":\"GOLD\",";
	local_pref = 200;
	tree_apply();
	run_queues();
	check(preference(import(READS, peer2)) == 210, "imported with both values of now");
	end_case("the group and the default local preference in one commit");
	restart();
	policy_gone("GOLD-PREFER");
}

/*
 * The selection of the VPN table asks no import again: a map that reads it
 * has what it was at the last question, and two maps that contradict each
 * other start no chase. The bandwidth of the multipaths is for the selected
 * path. peer3 has the better MED.
 */
static void selection_case(void)
{
	struct peer *peer2 = peer_of(PEER2), *peer3 = peer_of(PEER3);

	policy_put("SHARE", "accept set-bandwidth multipaths");
	/* a path is selected only while its neighbor has a session */
	peer2->connection->status = Established;
	peer3->connection->status = Established;
	policy(READS, "SHARE");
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
	policy_gone("SHARE");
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
 * A route that came back with ACCEPT_OWN, which the policy of its neighbor leaves on it
 * or takes off: what it was sent with says that it is one, for as long as it is there.
 */
static void accept_own_policy_case(bool taken_off)
{
	struct peer *peer2 = peer_of(PEER2);
	struct bgp_path_info *pi;

	red_imports = true;
	tree_apply();
	run_queues();
	/* by hand and behind the commit, which knows of no policy */
	policy_put("STRIP", "accept set-community 65001:77");
	bgp_rmap_bind(&peer2->filter[AFI_IP][SAFI_MPLS_VPN].map[RMAP_IN],
		      taken_off ? "STRIP" : NULL);

	receive_as(peer2, &red_rd, &outside, 0, true);
	pi = vpn_path(&red_rd, &outside, peer2);
	check(pi && community_include(bgp_attr_get_community(pi->attr), COMMUNITY_ACCEPT_OWN) ==
			      !taken_off,
	      "the policy decides whether the community stays");
	pi = import_of(target[PLAIN], &outside, peer2);
	check(pi && pi->extra->vrfleak->bgp_orig == red, "imported with RED as its source");
	check(!import_of(red, &outside, peer2), "not imported into its source");
	end_case(taken_off ? "ACCEPT_OWN taken off by the policy: the source"
			   : "ACCEPT_OWN left by the policy: the source");

	red_admin = 8;
	tree_apply();
	run_queues();
	pi = import_of(target[PLAIN], &outside, peer2);
	check(pi && pi->extra->vrfleak->bgp_orig == def, "vrf default is its source");
	check(import_of(red, &outside, peer2), "imported into RED, which has another RD");
	red_admin = 7;
	tree_apply();
	run_queues();
	pi = import_of(target[PLAIN], &outside, peer2);
	check(pi && pi->extra->vrfleak->bgp_orig == red, "RED is its source again");
	check(!import_of(red, &outside, peer2), "not imported into its source any more");
	end_case(taken_off ? "ACCEPT_OWN taken off by the policy: the RD changes"
			   : "ACCEPT_OWN left by the policy: the RD changes");

	/* a change of the export route-targets that leaves one for it, in vrf default */
	def_exports = true;
	tree_apply();
	run_queues();
	check(vpn_path(&red_rd, &outside, peer2), "there while RED exports its route-target");
	/* only VRF instances count for it */
	red_target = 11;
	tree_apply();
	run_queues();
	check(!vpn_path(&red_rd, &outside, peer2), "gone when no VRF exports its route-target");
	check(!import_of(target[PLAIN], &outside, peer2), "with its import");
	end_case(taken_off ? "ACCEPT_OWN taken off by the policy: the route-target"
			   : "ACCEPT_OWN left by the policy: the route-target");

	bgp_rmap_bind(&peer2->filter[AFI_IP][SAFI_MPLS_VPN].map[RMAP_IN], NULL);
	policy_gone("STRIP");
	restart();
}

/* A change of the encapsulation asks each route of the neighbor again whether it is valid. */
static void encapsulation_case(void)
{
	struct peer *peer2 = peer_of(PEER2);

	receive(peer2, 0);
	receive_as(peer2, &red_rd, &outside, 0, true);
	/* only a neighbor with a session is asked */
	peer2->connection->status = Established;
	peer_af_flag_set(peer2, AFI_IP, SAFI_MPLS_VPN, PEER_FLAG_CONFIG_ENCAPSULATION_MPLS);
	check(!CHECK_FLAG(vpn_path(&rd, &p, peer2)->flags, BGP_PATH_ACCEPT_OWN),
	      "another route is no accept-own route by it");
	check(CHECK_FLAG(vpn_path(&red_rd, &outside, peer2)->flags, BGP_PATH_ACCEPT_OWN),
	      "the accept-own route is one");
	end_case("the encapsulation of a neighbor with accept-own changes");
	peer_af_flag_unset(peer2, AFI_IP, SAFI_MPLS_VPN, PEER_FLAG_CONFIG_ENCAPSULATION_MPLS);
	peer2->connection->status = Idle;
	withdraw_as(peer2, &red_rd, &outside);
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
	bgp_rmap_bind(&def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], map_of[READS_IT]);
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
	bgp_rmap_bind(&def->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	loopback(true);
	restart();
}

/*
 * vrf default exports, but has no route while its loopback is down. The
 * loopback is up again and nobody told the exports. One route comes: the
 * export of it is announced with a label that zebra has.
 */
static void single_route_case(void)
{
	struct bgp_path_info *pi;
	struct prefix_rd own_rd;
	struct prefix own;

	assert(str2prefix("10.5.0.0/24", &own));
	assert(str2prefix_rd("65001:5", &own_rd));
	loopback(false);
	def_network = false;
	export_default();
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, def, def);
	check(zebra_label(def) == MPLS_LABEL_NONE, "before: zebra has no label");

	loopback(true);
	def_network = true;
	tree_apply();
	pi = export_of(def, &own_rd, &own);
	check(is_valid(pi) && label_of(pi) == 105, "the route is exported with the label");
	check(zebra_label(def) == 105, "zebra has the label");
	end_case("the label of a single route that is exported");
	restart();
}

/*
 * The device that the exports of from forward through goes down, the export
 * is installed again and loses its label. The next hop of the route answers
 * again: the export stays invalid, its label is not in zebra.
 */
static void answer_case(const char *name, struct bgp *from, struct peer *sender,
			struct prefix_rd *its, const struct prefix *prefix,
			struct interface *device)
{
	mpls_label_t label = from->vpn_policy[AFI_IP].tovpn_label;

	label_reserved(from);
	receive_unicast(sender, prefix);
	bgp_rmap_bind(&from->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], map_of[READS_IT]);
	vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	run_queues();
	check(is_valid(export_of(from, its, prefix)), "before: the export is valid");
	check(is_valid(import_from(target[PLAIN], export_of(from, its, prefix))),
	      "before: so is its import");
	check(zebra_label(from) == label, "before: zebra has the label");

	UNSET_FLAG(device->flags, IFF_UP | IFF_RUNNING);
	vpn_leak_map_input_changed(BGP_VPN_MAP_RPKI);
	run_queues();
	check(export_of(from, its, prefix) && !is_valid(export_of(from, its, prefix)),
	      "the export is not valid");
	check(zebra_label(from) == MPLS_LABEL_NONE, "zebra has no label");

	nexthops_answered(from);
	run_queues();
	check(!is_valid(export_of(from, its, prefix)), "the export stays invalid");
	check(!is_valid(import_from(target[PLAIN], export_of(from, its, prefix))),
	      "so does its import");
	end_case(name);
	SET_FLAG(device->flags, IFF_UP | IFF_RUNNING);
	bgp_rmap_bind(&from->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	withdraw_unicast(sender, prefix);
	restart();
}

static void answer_cases(void)
{
	struct prefix_rd own_rd;
	struct prefix learned;

	assert(str2prefix("10.5.1.0/24", &learned));
	assert(str2prefix_rd("65001:5", &own_rd));
	loopback(true);
	export_default();
	answer_case("a next hop answers while the loopback is down", def, peer_of(DEF_PEER),
		    &own_rd, &learned, if_get_vrf_loopback(VRF_DEFAULT));
	answer_case("a next hop answers while the device of the VRF is down", red, red_peer,
		    &red_rd, &red_route, &red_device);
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
	/* the commit came before its VRF */
	bgp_static_add(red);
	SET_FLAG(vrf_device.flags, IFF_UP | IFF_RUNNING);
	SET_FLAG(red_device.flags, IFF_UP | IFF_RUNNING);
	assert(str2prefix_rd("65002:10", &rd));
	assert(str2prefix_rd("65002:20", &rd2));
	assert(str2prefix_rd("65001:7", &red_rd));
	assert(str2prefix("10.1.0.0/16", &covers));
	assert(str2prefix("10.1.0.0/24", &p));
	assert(str2prefix("10.1.0.128/25", &longer));
	assert(str2prefix("10.1.6.0/24", &network));
	assert(str2prefix("10.1.7.0/24", &red_route));
	assert(str2prefix("10.3.0.0/24", &returned));
	assert(str2prefix_rd("65001:5", &def_rd));
	assert(str2prefix("10.5.0.0/24", &def_net));
	assert(str2prefix("10.1.8.0/24", &def_route));
	assert(str2prefix("10.2.0.0/24", &outside));
	policy_put(other, "accept set-weight 7");

	matrix_cases();
	stale_case();
	group_case("a neighbor joins the permitted group", "", "\"group\":\"GOLD\",", true);
	group_case("a neighbor leaves the permitted group", "\"group\":\"GOLD\",", "", false);
	group_case("a neighbor changes to another group", "\"group\":\"GOLD\",",
		   "\"group\":\"SILVER\",", false);
	local_pref_case("the default local preference is set", 0, 200);
	local_pref_case("the default local preference is unset", 200, 0);
	one_commit_case();
	selection_case();
	loopback_case();
	accept_own_policy_case(false);
	accept_own_policy_case(true);
	encapsulation_case();
	label_case();
	single_route_case();
	answer_cases();

	for (i = 0; i < TARGETS; i++)
		target[i]->vrf_id = VRF_UNKNOWN;
	red->vrf_id = VRF_UNKNOWN;
	model_process_shutdown();
	return failed ? 1 : 0;
}
