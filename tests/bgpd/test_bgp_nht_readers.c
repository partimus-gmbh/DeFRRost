// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Who has to learn of an answer about a next hop, or of what decides how it
 * is read, beside the path that is on the entry.
 *
 * - An import of a labelled VPN route of a single-hop external neighbor is
 *   valid while an interface that the next hop resolves over forwards MPLS
 *   for BGP. The setting reaches the import whether the next hop has one way
 *   or several.
 * - A route that a graceful restart kept goes when its next hop is lost, and
 *   what was made of it goes too: its BGP-LS prefix. So it does when dampening
 *   keeps a withdrawn route as history.
 * - An import map that writes the IGP metric into the route is run again
 *   when that metric changes, also because a setting moves the route to
 *   another entry of its next hop. So it is for a labeled EVPN prefix route,
 *   which is imported from its copy in the VPN table.
 * - An import that keeps its attribute while its route goes to another next hop
 *   is marked as changed.
 *
 * The process is a model bgpd without zebra (test_bgp_model_process.h) with
 * the stand-ins of test_bgp_nht_paths.h. Routes come through bgp_update(),
 * an answer through bgp_nexthop_update(), the queues run by hand.
 *
 * Not seen here: zebra's resolution (an answer is made by hand), the
 * sessions, what a peer is sent.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "mpls.h"
#include "routemap.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_paths.h"

#define RED_ID	 42
#define INTERNAL "198.51.100.2"
#define EXTERNAL "198.51.100.3"
#define HOP	 "10.9.9.9"
#define HOP_NEXT "10.9.9.8"
#define LABEL	 200

#define ROUTE "10.1.0.0/24"
#define OTHER "10.2.0.0/24"
#define THIRD "10.3.0.0/24"

/* two interfaces of the default VRF, and a gateway on each */
#define ON_X  5
#define ON_Y  6
#define VIA_X "10.0.1.1"
#define VIA_Y "10.0.2.1"

static int failed;
static const char *title;
static bool bad;

static struct bgp *def;
static struct bgp *red;

static void begin(const char *name)
{
	title = name;
	bad = false;
}

static void end(void)
{
	printf("%s: %s\n", title, bad ? "failed" : "OK");
	fflush(stdout);
	if (bad)
		failed = 1;
}

static void check(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	bad = true;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

bool __wrap_bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label, ifindex_t ifindex,
					 vrf_id_t vrf_id, enum lsp_types_t ltype, struct prefix *p,
					 uint8_t num_labels, mpls_label_t out_labels[])
{
	return true;
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	static struct interface device = { .name = "vrf-dev", .ifindex = 100, .flags = IFF_UP };

	return vrf_id == RED_ID ? &device : __real_if_get_vrf_loopback(vrf_id);
}

/* the selections, until nothing waits */
static void settle(void)
{
	struct listnode *node;
	struct bgp *bgp;
	bool more = true;

	while (more) {
		more = false;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
			struct work_queue *wq = bgp->process_queue;
			struct event ev = { .master = bm->master, .yield = ULONG_MAX, .arg = wq };

			if (!wq || work_queue_empty(wq))
				continue;
			monotime(&ev.real);
			while (!work_queue_empty(wq))
				work_queue_run(&ev);
			more = true;
		}
	}
}

/* the ways a next hop resolves by, a bit each */
#define WAY_X	 (1 << 0)
#define WAY_Y	 (1 << 1)
#define LABELLED (1 << 2)

/* zebra's answer to the default instance's question about hop: no way for no route */
static void answer_about(const char *about, bool connected, unsigned int ways, uint32_t metric)
{
	static uint32_t change;
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB, .change = ++change };
	struct zapi_route nhr = { .safi = SAFI_UNICAST, .metric = metric };
	static const struct {
		unsigned int way;
		const char *gate;
		ifindex_t ifindex;
	} table[] = { { WAY_X, VIA_X, ON_X }, { WAY_Y, VIA_Y, ON_Y } };
	struct prefix match;

	assert(str2prefix(about, &match));
	nhr.prefix = match;
	nhr.type = ZEBRA_ROUTE_STATIC;
	if (connected)
		header.flags = ZAPI_NHT_CONNECTED;
	for (unsigned int i = 0; i < array_size(table); i++) {
		struct zapi_nexthop *hop = &nhr.nexthops[nhr.nexthop_num];

		if (!(ways & table[i].way))
			continue;
		hop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		assert(inet_pton(AF_INET, table[i].gate, &hop->gate.ipv4) == 1);
		hop->ifindex = table[i].ifindex;
		if (ways & LABELLED) {
			SET_FLAG(hop->flags, ZAPI_NEXTHOP_FLAG_LABEL);
			hop->label_num = 1;
			hop->labels[0] = 300;
		}
		nhr.nexthop_num++;
	}
	bgp_nexthop_update(vrf_lookup_by_id(VRF_DEFAULT), &match, &nhr, &header);
	settle();
}

static void answer(bool connected, unsigned int ways, uint32_t metric)
{
	answer_about(HOP, connected, ways, metric);
}

/* ------------------------------------------------------------------ */
/* the tree and the routes                                            */
/* ------------------------------------------------------------------ */

#define PEER(address, as)                                                                         \
	"{\"address\":\"" address "\",\"remote-as\":" #as                                         \
	",\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"},"                     \
	"\"ipv4-vpn\":{\"admin-state\":\"enable\"},"                                              \
	"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}"

/* RED imports the routes of 65001:1 */
#define TREE                                                                                                     \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"                          \
	"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"ebgp-requires-policy\":false,"                \
	"\"neighbor\":[" PEER(INTERNAL, 65001) "," PEER(                                                         \
		EXTERNAL,                                                                                        \
		65002) "],"                                                                                      \
		       "\"address-family\":{\"link-state\":{\"distribute-fabric-topology\":{\"enabled\":true}}}" \
		       "}},"                                                                                     \
		       "{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{"           \
		       "\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{"     \
		       "\"import-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":1}]},"         \
		       "\"import-from-vpn\":true}}}}}]}"

static struct peer *neighbor(const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(address, &su) == 0);
	peer = peer_lookup(def, &su);
	assert(peer);
	return peer;
}

static void session(const char *address, bool up)
{
	neighbor(address)->connection->status = up ? Established : Idle;
}

static void tree_made(void)
{
	bool taken = model_committed(TREE);

	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	assert(taken);
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red && red->vrf_id == RED_ID);
	session(INTERNAL, true);
	session(EXTERNAL, true);
	settle();
}

/* The key of the route prefix in the family */
static struct prefix key_of(const char *prefix, safi_t safi)
{
	struct prefix_evpn evp;
	struct prefix p, key = {};

	assert(str2prefix(prefix, &p));
	if (safi != SAFI_EVPN)
		return p;
	build_type5_prefix_from_ip_prefix(&evp, &p);
	memcpy(&key, &evp, sizeof(evp));
	return key;
}

/*
 * The route prefix of a neighbor through hop, in the VPN and the EVPN table with the
 * label LABEL. The selections wait.
 */
static void received(const char *from, const char *prefix, safi_t safi, const char *hop)
{
	const afi_t afi = safi == SAFI_EVPN ? AFI_L2VPN : AFI_IP;
	const struct prefix p = key_of(prefix, safi);
	const bool vpn = safi != SAFI_UNICAST;
	struct bgp_attr_section section;
	struct ecommunity *ecom;
	struct prefix_rd rd;
	struct attr attr;
	mpls_label_t label;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, hop, &attr.nexthop) == 1);
	attr.mp_nexthop_len = 0;
	if (vpn) {
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = safi == SAFI_EVPN ? BGP_ATTR_NHLEN_IPV4
							: BGP_ATTR_NHLEN_VPNV4;
	} else {
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	}
	assert(str2prefix_rd("65002:1", &rd));
	ecom = ecommunity_str2com("65001:1", ECOMMUNITY_ROUTE_TARGET, 0);
	bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
	encode_label(LABEL, &label);
	bgp_set_valid_label(&label);
	bgp_attr_section_begin(&section, &attr);
	/* the parser of an EVPN route makes the overlay, bgp_update() takes it */
	bgp_update(neighbor(from), &p, 0, &attr, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   vpn ? &rd : NULL, vpn ? &label : NULL, vpn, 0,
		   safi == SAFI_EVPN
			   ? XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(struct bgp_route_evpn))
			   : NULL,
		   NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

static void sent(const char *from, const char *prefix, safi_t safi)
{
	received(from, prefix, safi, HOP);
	settle();
}

/* The same without the selections: the path is removed, and waits for its reap */
static void taken_back(const char *from, const char *prefix, safi_t safi)
{
	const struct prefix p = key_of(prefix, safi);
	struct prefix_rd rd;

	assert(str2prefix_rd("65002:1", &rd));
	bgp_withdraw(neighbor(from), &p, 0, safi == SAFI_EVPN ? AFI_L2VPN : AFI_IP, safi,
		     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, safi == SAFI_UNICAST ? NULL : &rd, NULL, 0);
}

static void withdrawn(const char *from, const char *prefix, safi_t safi)
{
	taken_back(from, prefix, safi);
	settle();
}

/* the first path of prefix in the unicast table of bgp that is not removed */
static struct bgp_path_info *path_in(struct bgp *bgp, const char *prefix)
{
	struct bgp_path_info *pi = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

static bool import_valid(void)
{
	const struct bgp_path_info *import = path_in(red, ROUTE);

	return import && CHECK_FLAG(import->flags, BGP_PATH_VALID);
}

/* ------------------------------------------------------------------ */
/* the MPLS forwarding of an interface                                */
/* ------------------------------------------------------------------ */

static void interface_made(const char *name, ifindex_t ifindex)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);

	assert(ifp->info);
	if_set_index(ifp, ifindex);
	ifp->flags = IFF_UP | IFF_RUNNING;
	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);
	assert(if_is_operative(ifp));
}

static void forwards_mpls(const char *name, bool on)
{
	bgp_interface_name_flags_set(name, on ? BGP_INTERFACE_MPLS_BGP_FORWARDING : 0);
	settle();
}

static void mpls_forwarding_case(unsigned int ways, const char *name)
{
	begin(name);
	sent(EXTERNAL, ROUTE, SAFI_MPLS_VPN);
	answer(true, ways, 0);
	check("not valid, no interface forwards MPLS", !import_valid());
	forwards_mpls("to-y", true);
	check("valid once the second way's interface does", import_valid());
	answer(true, ways, 0);
	check("valid with the next answer", import_valid());
	forwards_mpls("to-y", false);
	check("not valid once the interface does no longer", !import_valid());
	answer(true, ways, 0);
	check("not valid with the next answer", !import_valid());
	withdrawn(EXTERNAL, ROUTE, SAFI_MPLS_VPN);
	check("nothing is left", !path_in(red, ROUTE));
	end();
}

/* ------------------------------------------------------------------ */
/* a route that a restart kept                                        */
/* ------------------------------------------------------------------ */

/* the routes this node has in the BGP-LS table */
static unsigned int ls_routes(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_table_top(def->rib[AFI_BGP_LS][SAFI_BGP_LS]); dest;
	     dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				n++;
	return n;
}

/* The session of the neighbor ends and a restart keeps its route: what the clearing does */
static void kept(const char *from, const char *prefix, bool on)
{
	struct bgp_path_info *pi = path_in(def, prefix);
	struct peer *peer = neighbor(from);

	peer->nsf[AFI_IP][SAFI_UNICAST] = on;
	COND_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT, on);
	session(from, !on);
	if (!on)
		return;
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_STALE);
	bgp_path_info_note_set(pi, BGP_PATH_RESTART_KEPT);
}

static void kept_link_state_case(void)
{
	unsigned int before = ls_routes();

	begin("the BGP-LS prefix of a kept route whose next hop is lost");
	sent(INTERNAL, OTHER, SAFI_UNICAST);
	answer(false, WAY_X, 0);
	check("the route has a prefix in BGP-LS", ls_routes() == before + 1);
	withdrawn(INTERNAL, OTHER, SAFI_UNICAST);
	check("which goes with a withdrawal", ls_routes() == before);

	sent(INTERNAL, OTHER, SAFI_UNICAST);
	answer(false, WAY_X, 0);
	check("and comes back with the route", ls_routes() == before + 1);
	kept(INTERNAL, OTHER, true);
	answer(false, 0, 0);
	check("the kept route goes with its next hop", !path_in(def, OTHER));
	check("and its prefix in BGP-LS too", ls_routes() == before);
	kept(INTERNAL, OTHER, false);
	end();
}

/* a route that dampening suppresses when the distribution starts, and is withdrawn then */
static void damped_link_state_case(void)
{
	const struct bgp_path_info *pi;
	unsigned int before;

	begin("the BGP-LS prefix of a withdrawn route that dampening keeps");
	/* what a commit that switches the distribution on does */
	bgp_ls_export_bgp_topology(def);
	before = ls_routes();
	bgp_damp_enable(def, AFI_IP, SAFI_UNICAST, 15 * 60, 750, 900, 60 * 60);
	sent(EXTERNAL, OTHER, SAFI_UNICAST);
	answer(true, WAY_X, 0);
	withdrawn(EXTERNAL, OTHER, SAFI_UNICAST);
	check("the prefix goes with the first withdrawal", ls_routes() == before);
	sent(EXTERNAL, OTHER, SAFI_UNICAST);
	pi = path_in(def, OTHER);
	check("the route is suppressed", pi && CHECK_FLAG(pi->flags, BGP_PATH_DAMPED) &&
						 !CHECK_FLAG(pi->flags, BGP_PATH_HISTORY));
	bgp_ls_export_bgp_topology(def);
	check("the distribution takes it all the same", ls_routes() == before + 1);
	withdrawn(EXTERNAL, OTHER, SAFI_UNICAST);
	pi = path_in(def, OTHER);
	check("the withdrawn route is history", pi && CHECK_FLAG(pi->flags, BGP_PATH_HISTORY));
	check("its prefix in BGP-LS is not there", ls_routes() == before);
	bgp_damp_disable(def, AFI_IP, SAFI_UNICAST);
	settle();
	end();
}

/* ------------------------------------------------------------------ */
/* the metric in an import map                                        */
/* ------------------------------------------------------------------ */

/* what the import map wrote into RED's import of prefix */
static uint64_t written(const char *prefix, bool aigp)
{
	const struct bgp_path_info *import = path_in(red, prefix);

	if (!import)
		return UINT64_MAX;
	return aigp ? bgp_attr_get_aigp_metric(import->attr) : import->attr->med;
}

static void import_map_case(safi_t safi, bool aigp, const char *name)
{
	struct route_map *map = route_map_get(aigp ? "RED-AIGP" : "RED-MED");
	struct route_map_index *permit = route_map_index_get(map, RMAP_PERMIT, 10);

	begin(name);
	if (aigp)
		assert(route_map_add_set(permit, "aigp-metric", "igp-metric") ==
		       RMAP_COMPILE_SUCCESS);
	else
		assert(route_map_add_set(permit, "metric", "igp") == RMAP_COMPILE_SUCCESS);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], map->name);
	/* one route comes before the answer about its next hop, the other after it */
	sent(INTERNAL, ROUTE, safi);
	answer(false, WAY_X | LABELLED, 10);
	sent(INTERNAL, OTHER, safi);
	check("the import is valid", import_valid());
	if (written(OTHER, aigp) != 10) {
		printf("  the map does not write the metric at all\n");
		exit(1);
	}
	check("the metric is in the route that came before the answer", written(ROUTE, aigp) == 10);
	answer(false, WAY_X | LABELLED, 20);
	check("the map wrote the new metric into the first", written(ROUTE, aigp) == 20);
	check("and into the second", written(OTHER, aigp) == 20);
	answer(false, 0, 0);
	answer(false, WAY_X | LABELLED, 20);
	check("the metric is there again with the next hop",
	      import_valid() && written(ROUTE, aigp) == 20);
	withdrawn(INTERNAL, ROUTE, safi);
	withdrawn(INTERNAL, OTHER, safi);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	end();
}

/*
 * One answer is about an EVPN prefix route and a VPN route, and the import of each
 * reads the metric. The copy of the first goes with its route, a metric that comes
 * then is for the route that comes after it.
 */
static void import_map_beside_case(void)
{
	struct route_map *map = route_map_get("RED-BESIDE");
	struct route_map_index *permit = route_map_index_get(map, RMAP_PERMIT, 10);

	begin("an import map that reads the metric, an EVPN prefix route beside a VPN route");
	assert(route_map_add_set(permit, "metric", "igp") == RMAP_COMPILE_SUCCESS);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], map->name);
	sent(INTERNAL, ROUTE, SAFI_EVPN);
	sent(INTERNAL, OTHER, SAFI_MPLS_VPN);
	answer(false, WAY_X | LABELLED, 10);
	check("both have the metric", written(ROUTE, false) == 10 && written(OTHER, false) == 10);
	answer(false, WAY_X | LABELLED, 20);
	check("both have the new one", written(ROUTE, false) == 20 && written(OTHER, false) == 20);
	withdrawn(INTERNAL, ROUTE, SAFI_EVPN);
	answer(false, WAY_X | LABELLED, 30);
	check("the withdrawn route has no import, the other one the metric",
	      !path_in(red, ROUTE) && written(OTHER, false) == 30);
	sent(INTERNAL, ROUTE, SAFI_EVPN);
	check("it comes back with the metric of now", written(ROUTE, false) == 30);
	answer(false, WAY_X | LABELLED, 40);
	check("and follows the next one", written(ROUTE, false) == 40);
	withdrawn(INTERNAL, ROUTE, SAFI_EVPN);
	withdrawn(INTERNAL, OTHER, SAFI_MPLS_VPN);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	end();
}

/* a route of EXTERNAL needs a connected next hop, or not: it goes to the other entry of HOP */
static void connected_check(bool on)
{
	struct event at = { .arg = def, .master = bm->master, .yield = ULONG_MAX };
	struct peer *peer = neighbor(EXTERNAL);
	void (*look)(struct event *event);

	COND_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK, !on);
	bgp_nht_input_changed(def, peer, BGP_NHT_INPUT_CONNECTED);
	assert(def->t_nht_inputs);
	look = def->t_nht_inputs->func;
	event_cancel(&def->t_nht_inputs);
	look(&at);
	settle();
}

/*
 * A setting of the neighbor moves its route to another entry of the next hop:
 * the import has the metric there, as that of a route that comes now.
 */
static void import_map_move_case(void)
{
	struct route_map *map = route_map_get("RED-MOVE");
	struct route_map_index *permit = route_map_index_get(map, RMAP_PERMIT, 10);

	assert(route_map_add_set(permit, "metric", "igp") == RMAP_COMPILE_SUCCESS);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], map->name);
	/* the internal neighbor's route keeps the entry of any route */
	sent(INTERNAL, OTHER, SAFI_MPLS_VPN);
	answer(false, WAY_X | LABELLED, 20);
	sent(EXTERNAL, ROUTE, SAFI_MPLS_VPN);
	answer(true, WAY_X | LABELLED, 10);

	begin("an import map that reads the metric, the route moves to an entry with an answer");
	check("each has its metric", written(ROUTE, false) == 10 && written(OTHER, false) == 20);
	connected_check(false);
	check("the map wrote the metric there", import_valid() && written(ROUTE, false) == 20);
	end();

	begin("an import map that reads the metric, the route moves to an entry without an answer");
	connected_check(true);
	answer(true, WAY_X | LABELLED, 0);
	check("the map wrote the metric 0", import_valid() && written(ROUTE, false) == 0);
	answer(true, WAY_X | LABELLED, 10);
	check("and the next one", import_valid() && written(ROUTE, false) == 10);
	end();

	begin("an import map that reads the metric, the route moves out of a lost next hop");
	answer(true, 0, 0);
	check("the import is not valid", !import_valid());
	connected_check(false);
	check("the map wrote the metric there", import_valid() && written(ROUTE, false) == 20);
	end();

	begin("an import map that reads the metric, the route moves to a lost next hop");
	connected_check(true);
	answer(true, WAY_X | LABELLED, 10);
	answer(false, 0, 0);
	connected_check(false);
	check("the import is not valid", !import_valid());
	answer(false, WAY_X | LABELLED, 30);
	check("the map wrote the metric of the answer",
	      import_valid() && written(ROUTE, false) == 30);
	end();

	connected_check(true);
	withdrawn(EXTERNAL, ROUTE, SAFI_MPLS_VPN);
	withdrawn(INTERNAL, OTHER, SAFI_MPLS_VPN);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
}

/* ------------------------------------------------------------------ */
/* a route goes to another next hop                                   */
/* ------------------------------------------------------------------ */

/* RED's import of ROUTE goes to hop. Its attribute, which is for others, is had */
static bool import_goes(const char *hop, const struct attr *had)
{
	const struct bgp_path_info *import = path_in(red, ROUTE);
	struct bgp_path_way way;
	struct prefix address;

	if (!import || import->attr != had || !CHECK_FLAG(import->flags, BGP_PATH_VALID))
		return false;
	assert(str2prefix(hop, &address));
	way = bgp_path_way(import);
	return prefix_same(&way.address, &address);
}

/*
 * The map of RED's import writes a next hop for others, so the import keeps its
 * attribute when the route goes elsewhere: it is marked as changed all the same,
 * for zebra. Of an EVPN prefix route that is the copy of a copy, and the one
 * between can be removed and wait for its reap.
 */
static void import_moves_case(safi_t safi, const char *name)
{
	struct route_map *map = route_map_get("RED-HOP");
	struct route_map_index *permit = route_map_index_get(map, RMAP_PERMIT, 10);
	const struct bgp_path_info *import;
	struct attr *had;

	begin(name);
	assert(route_map_add_set(permit, "ip next-hop", "192.0.2.77") == RMAP_COMPILE_SUCCESS);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], map->name);
	sent(INTERNAL, ROUTE, safi);
	/* these two keep the entries of the next hops */
	sent(INTERNAL, THIRD, safi);
	received(INTERNAL, OTHER, safi, HOP_NEXT);
	answer(false, WAY_X | LABELLED, 10);
	answer_about(HOP_NEXT, false, WAY_Y | LABELLED, 10);
	import = path_in(red, ROUTE);
	assert(import);
	/* held, so that its address is not another attribute's */
	had = bgp_attr_intern(import->attr);
	check("the import goes where the route goes", import_goes(HOP, had));
	check("nothing waits", !CHECK_FLAG(import->flags, BGP_PATH_ATTR_CHANGED));

	received(INTERNAL, ROUTE, safi, HOP_NEXT);
	check("the import goes with the route", import_goes(HOP_NEXT, had));
	check("it is marked as changed",
	      CHECK_FLAG(path_in(red, ROUTE)->flags, BGP_PATH_ATTR_CHANGED));
	settle();

	taken_back(INTERNAL, ROUTE, safi);
	check("no import of a withdrawn route", !path_in(red, ROUTE));
	received(INTERNAL, ROUTE, safi, HOP);
	check("the import is back with the route", import_goes(HOP, had));
	settle();
	check("and stays", import_goes(HOP, had));

	bgp_attr_unintern(&had);
	withdrawn(INTERNAL, ROUTE, safi);
	withdrawn(INTERNAL, OTHER, safi);
	withdrawn(INTERNAL, THIRD, safi);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN], NULL);
	end();
}

int main(void)
{
	model_process_startup();
	bgp_if_init();
	interface_made("to-x", ON_X);
	interface_made("to-y", ON_Y);
	vrf_get(RED_ID, "RED");
	tree_made();

	mpls_forwarding_case(WAY_Y, "MPLS forwarding on the interface of a next hop with one way");
	mpls_forwarding_case(WAY_X | WAY_Y,
			     "MPLS forwarding on an interface of a next hop with two ways");
	kept_link_state_case();
	damped_link_state_case();
	import_map_case(SAFI_MPLS_VPN, false,
			"the IGP metric that an import map writes as the MED");
	import_map_case(SAFI_MPLS_VPN, true,
			"the IGP metric that an import map writes as the AIGP metric");
	import_map_case(SAFI_EVPN, false,
			"the IGP metric of an EVPN prefix route that an import map writes as the MED");
	import_map_case(SAFI_EVPN, true,
			"the IGP metric of an EVPN prefix route that an import map writes as the AIGP metric");
	import_map_beside_case();
	import_map_move_case();
	import_moves_case(SAFI_MPLS_VPN,
			  "an import with a next hop for others, the VPN route goes elsewhere");
	import_moves_case(SAFI_EVPN,
			  "an import with a next hop for others, the EVPN prefix route goes elsewhere");

	session(INTERNAL, false);
	session(EXTERNAL, false);
	model_process_shutdown();
	return failed;
}
