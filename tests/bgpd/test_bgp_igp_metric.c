// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The IGP metric of a path is the metric to the next hop that it forwards by:
 * the selection and the route-maps read that one, for a copy in another table
 * too. A copy with a next hop of its own (a gateway IP, a color of the export
 * policy) has the metric of that and leaves its source's alone, a copy
 * without one has its source's, also when only the metric changes.
 *
 * The process is a model bgpd without zebra (test_bgp_model_process.h) with
 * the stand-ins of test_bgp_igp_metric.h. Routes come through bgp_update(),
 * an answer through bgp_nexthop_update(), the queues run by hand. A case
 * looks at which neighbor's route is selected, or at what a route-map wrote.
 *
 * Not seen here: zebra's resolution (an answer is made by hand), the
 * sessions, what a peer is sent.
 */

#include <zebra.h>
#include <fcntl.h>

#include "if.h"
#include "mpls.h"
#include "printfrr.h"
#include "routemap.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "zapi_evpn.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_gateway_owner.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_igp_metric.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_evpn_said.h"

#define RED_ID	10
#define BLUE_ID 11
#define L2VNI	100
#define L3VNI	4000
#define PE_A	"192.0.2.2"
#define PE_B	"192.0.2.3"
#define CE_A	"198.51.100.2"
#define CE_B	"198.51.100.3"
#define PREFIX	"10.1.0.0/24"
#define GATEWAY "10.2.0.1"
#define COLOR	20
/* a network of RED, BLUE imports it */
#define NETWORK "10.9.0.0/24"
/* the originator of the routes that two neighbors send */
#define ORIGINATOR "192.0.2.9"

static int failed;
static const char *title;
static bool bad;

static struct bgp *def, *red, *blue;
static struct evpn_bd *bd100;
static esi_t segment;

static void begin(const char *name)
{
	title = name;
	bad = false;
}

static void end(void)
{
	printf("%s: %s\n", title, bad ? "failed" : "OK");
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

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s: %s\n", title, what);
	exit(2);
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	return ZCLIENT_SEND_SUCCESS;
}

/* how often a selection of PREFIX in the tenant went out to the neighbors */
static unsigned int red_announced;

void __wrap_group_announce_dest(struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_dest *dest,
				struct bgp_path_info *pi)
{
	if (bgp == red && safi == SAFI_UNICAST && pi)
		red_announced++;
	__real_group_announce_dest(bgp, afi, safi, dest, pi);
}

/* one destination: its new winners, the neighbor of the first, how often zebra gets one */
static struct {
	const struct bgp_dest *dest;
	unsigned int n, installed;
	const struct peer *first;
} watched;

void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *path,
				    struct bgp *bgp, bool install, struct evpn_bd *vpn,
				    bool is_sync)
{
	if (dest == watched.dest && install)
		watched.installed++;
	__real_bgp_zebra_route_install(dest, path, bgp, install, vpn, is_sync);
}

void __wrap_bgp_dest_select(struct bgp_dest *dest, struct bgp_path_info *new_select)
{
	if (dest == watched.dest && !watched.n++ && new_select)
		watched.first = new_select->peer;
	__real_bgp_dest_select(dest, new_select);
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	static struct interface device = { .name = "vrf-dev", .ifindex = 100, .flags = IFF_UP };

	return vrf_id == RED_ID || vrf_id == BLUE_ID ? &device : __real_if_get_vrf_loopback(vrf_id);
}

static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* the judgment of the tenant's gateways, the imports and the selections, to their end */
static void settle(void)
{
	struct event *judge = NULL;

	do {
		if (judge) {
			struct event now = *judge;

			event_cancel(&red->evpn_gateways->t_judge);
			now.func(&now);
		}
		bgp_evpn_import_finish(def);
		drain(red);
		drain(def);
		drain(red);
		drain(blue);
		judge = red->evpn_gateways ? red->evpn_gateways->t_judge : NULL;
	} while (judge);
}

/* zebra has no route to hop any more */
static void unreachable(struct bgp *bgp, const char *hop)
{
	const struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = { .safi = SAFI_UNICAST };
	struct prefix match;

	given("an address", str2prefix(hop, &match));
	nhr.prefix = match;
	bgp_nexthop_update(vrf_lookup_by_id(bgp->vrf_id), &match, &nhr, &header);
}

/* the walk over the readers of a setting of bgp that changed */
static void run_event(struct bgp *bgp)
{
	struct event now;

	if (bgp->t_nht_inputs) {
		now = *bgp->t_nht_inputs;
		event_cancel(&bgp->t_nht_inputs);
		now.func(&now);
	}
	settle();
}

/*
 * zebra's answer to bgp's question about hop: a route with metric. A color is
 * the answer of a policy. host: it is the host route of a MAC/IP route.
 */
static void answer(struct bgp *bgp, const char *hop, uint32_t color, uint32_t metric, bool host)
{
	static uint32_t change;
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB, .change = ++change };
	struct zapi_route nhr = { .safi = SAFI_UNICAST,
				  .srte_color = color,
				  .type = host ? ZEBRA_ROUTE_BGP : ZEBRA_ROUTE_OSPF,
				  .metric = metric,
				  .nexthop_num = 1 };
	struct prefix match;

	given("an address", str2prefix(hop, &match));
	if (host)
		header.source = ZAPI_NHT_SOURCE_YES;
	/* a network asks for its own prefix */
	if (match.prefixlen < IPV4_MAX_BITLEN)
		SET_FLAG(header.flags, ZAPI_NHT_RESOLVE_VIA_DEFAULT);
	nhr.prefix = match;
	nhr.nexthops[0].type = NEXTHOP_TYPE_IPV4_IFINDEX;
	nhr.nexthops[0].ifindex = 5;
	nhr.nexthops[0].vrf_id = bgp->vrf_id;
	inet_pton(AF_INET, "10.0.1.1", &nhr.nexthops[0].gate.ipv4);
	SET_FLAG(nhr.nexthops[0].flags, ZAPI_NEXTHOP_FLAG_LABEL);
	nhr.nexthops[0].label_num = 1;
	nhr.nexthops[0].labels[0] = 300;
	bgp_nexthop_update(vrf_lookup_by_id(bgp->vrf_id), &match, &nhr, &header);
	settle();
}

/* ------------------------------------------------------------------ */
/* the tree and the routes                                            */
/* ------------------------------------------------------------------ */

#define PE(address)                                                                               \
	"{\"address\":\"" address "\",\"remote-as\":65001,\"address-family\":{"                   \
	"\"ipv4-vpn\":{\"admin-state\":\"enable\"},\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}"
#define CE(address)                                                                               \
	"{\"address\":\"" address "\",\"remote-as\":65001,\"address-family\":{"                   \
	"\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}"
/* RED exports 65001:9 under 65001:7 and imports 65001:1 */
#define LEAKS                                                                                     \
	"\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"      \
	"\"assigned-number\":7}},\"export-route-target\":{\"as2\":[{\"global-admin\":65001,"      \
	"\"local-admin\":9}]},\"export-label\":100,\"export-to-vpn\":true,"                       \
	"\"import-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":1}]},"         \
	"\"import-from-vpn\":true}"
/* BLUE imports what RED exports */
#define BLUE_LEAKS                                                                                \
	"\"vpn-leaking\":{\"import-route-target\":{\"as2\":[{\"global-admin\":65001,"             \
	"\"local-admin\":9}]},\"import-from-vpn\":true}"

#define TREE                                                                                        \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":"                \
	"\"default\",\"transport\":{\"vxlan\":{}}}],\"vpls\":[{\"name\":\"bd100\",\"vrf\":"         \
	"\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},"                         \
	"\"frr-vrf:vrf\":[{\"name\":\"default\","                                                   \
	"\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                         \
	"\"router-id\":\"192.0.2.1\",\"neighbor\":[" PE(PE_A) "," PE(                               \
		PE_B) "]}},"                                                                        \
		      "{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\","                \
		      "\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"neighbor\":[" CE(             \
			      CE_A) "," CE(CE_B) "],\"address-family\":{\"ipv4-unicast\":{" LEAKS   \
						 ",\"network\":[{\"prefix\":\"" NETWORK "\"}]"      \
						 "}}},\"frr-services:l3vpn\":{\"domain\":["         \
						 "{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}},"  \
						 "{\"name\":\"BLUE\",\"type\":\"tenant\","          \
						 "\"linux-vrf\":\"BLUE\",\"frr-bgp:bgp\":{"         \
						 "\"autonomous-system\":65001,\"address-family\":{" \
						 "\"ipv4-unicast\":{" BLUE_LEAKS "}}}}]}"

static struct peer *peer_of(struct bgp *bgp, const char *address)
{
	union sockunion su;
	struct peer *peer;

	given("the neighbor's address", str2sockunion(address, &su) == 0);
	peer = peer_lookup(bgp, &su);
	given("the neighbor", !!peer);
	return peer;
}

static void sessions_up(bool up)
{
	enum bgp_fsm_status status = up ? Established : Idle;

	peer_of(def, PE_A)->connection->status = status;
	peer_of(def, PE_B)->connection->status = status;
	peer_of(red, CE_A)->connection->status = status;
	peer_of(red, CE_B)->connection->status = status;
}

/* what a case needs beside the route: 0 or NULL is without it */
struct more {
	uint64_t aigp;
	uint32_t med;
	const char *gateway;
	/* another route target, or that of the segment */
	const char *target;
	bool of_segment;
	/* another prefix */
	const char *prefix;
	/* an EVPN route that is forwarded by its label, without an encapsulation */
	bool labeled;
	/* the RD of that neighbor's routes */
	const char *rd;
};

/* peer is the next hop, its routes have RDs of its own */
static void rd_of(const char *peer, uint8_t number, struct prefix_rd *rd)
{
	char text[32];

	snprintfrr(text, sizeof(text), "%s:%u", peer, number);
	given("the route distinguisher", str2prefix_rd(text, rd));
}

/* the attributes of the route of peer, its next hop is peer */
static void attributes(struct attr *attr, struct bgp *bgp, const char *peer, safi_t safi,
		       struct more more)
{
	static const struct ethaddr router = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
	struct ecommunity_val val = {};
	struct ecommunity *ecom;

	bgp_attr_default_set(attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, peer, &attr->nexthop);
	if (safi == SAFI_UNICAST) {
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
		attr->mp_nexthop_len = 0;
	} else {
		attr->mp_nexthop_global_in = attr->nexthop;
		attr->mp_nexthop_len = safi == SAFI_EVPN ? BGP_ATTR_NHLEN_IPV4
							 : BGP_ATTR_NHLEN_VPNV4;
	}
	ecom = ecommunity_str2com(more.target	      ? more.target
				  : safi == SAFI_EVPN ? "65001:4000"
						      : "65001:1",
				  ECOMMUNITY_ROUTE_TARGET, 0);
	if (more.of_segment) {
		val.val[0] = ECOMMUNITY_ENCODE_EVPN;
		val.val[1] = ECOMMUNITY_EVPN_SUBTYPE_ES_IMPORT_RT;
		memcpy(&val.val[2], &segment.val[1], ETH_ALEN);
		ecommunity_add_val(ecom, &val, false, false);
		memset(&val, 0, sizeof(val));
	}
	if (safi == SAFI_EVPN && !more.labeled) {
		val.val[0] = ECOMMUNITY_ENCODE_OPAQUE;
		val.val[1] = ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP;
		val.val[7] = BGP_ENCAP_TYPE_VXLAN;
		ecommunity_add_val(ecom, &val, false, false);
		val.val[0] = ECOMMUNITY_ENCODE_EVPN;
		val.val[1] = ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC;
		memcpy(&val.val[2], &router, ETH_ALEN);
		if (!more.gateway)
			ecommunity_add_val(ecom, &val, false, false);
	}
	bgp_attr_set_ecommunity(attr, ecom);
	if (more.aigp)
		bgp_attr_set_aigp_metric(attr, more.aigp);
	if (more.med)
		bgp_attr_set_med(attr, more.med);
}

/* the overlay of an EVPN route: its parser makes one for each, bgp_update() takes it */
static struct bgp_route_evpn *overlay_of(const char *gateway)
{
	struct bgp_route_evpn *overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));

	if (gateway) {
		overlay->type = OVERLAY_INDEX_GATEWAY_IP;
		given("the gateway", str2ipaddr(gateway, &overlay->gw_ip) == 0);
	}
	return overlay;
}

/* the route p of peer in the family, through itself, under the RD of its own with number */
static void route_of(struct bgp *bgp, const char *peer, uint8_t number, const struct prefix *p,
		     afi_t afi, safi_t safi, struct more more)
{
	const bool evpn = safi == SAFI_EVPN, plain = safi == SAFI_UNICAST;
	struct bgp_attr_section section;
	struct aspath *aspath;
	struct attr attr, *held;
	mpls_label_t label = 0;
	struct prefix_rd rd;

	rd_of(more.rd ? more.rd : peer, number, &rd);
	if (evpn) {
		vni2label(L3VNI, &label);
	} else {
		encode_label(200, &label);
		bgp_set_valid_label(&label);
	}
	attributes(&attr, bgp, peer, safi, more);

	/* the lists of attr are shared ones, as those of a parsed attribute */
	aspath = attr.aspath;
	held = bgp_attr_intern(&attr);
	bgp_attr_dup_into(&attr, held);
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	bgp_update(peer_of(bgp, peer), p, 0, &attr, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   plain ? NULL : &rd, plain ? NULL : &label, plain ? 0 : 1, 0,
		   evpn ? overlay_of(more.gateway) : NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_flush(&attr);
	bgp_attr_unintern(&held);
	aspath_unintern(&aspath);
	settle();
}

static void withdrawn_of(struct bgp *bgp, const char *peer, uint8_t number, const struct prefix *p,
			 afi_t afi, safi_t safi)
{
	struct prefix_rd rd;

	rd_of(peer, number, &rd);
	bgp_withdraw(peer_of(bgp, peer), p, 0, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     safi == SAFI_UNICAST ? NULL : &rd, NULL, 0);
	settle();
}

/* The key of an IP prefix, PREFIX for NULL, in the family. */
static struct prefix key_of(const char *text, safi_t safi)
{
	struct prefix_evpn evp;
	struct prefix p, key = {};

	given("the prefix", str2prefix(text ? text : PREFIX, &p));
	if (safi != SAFI_EVPN)
		return p;
	build_type5_prefix_from_ip_prefix(&evp, &p);
	memcpy(&key, &evp, sizeof(evp));
	return key;
}

/* the route of peer for an IP prefix */
static void route(struct bgp *bgp, const char *peer, afi_t afi, safi_t safi, struct more more)
{
	const struct prefix p = key_of(more.prefix, safi);

	route_of(bgp, peer, 1, &p, afi, safi, more);
}

static void withdrawn(struct bgp *bgp, const char *peer, afi_t afi, safi_t safi)
{
	const struct prefix p = key_of(NULL, safi);

	withdrawn_of(bgp, peer, 1, &p, afi, safi);
}

/* the same for a route with the RD of another neighbor */
static void withdrawn_under(struct bgp *bgp, const char *peer, const char *rd_peer, afi_t afi,
			    safi_t safi)
{
	const struct prefix p = key_of(NULL, safi);
	struct prefix_rd rd;

	rd_of(rd_peer, 1, &rd);
	bgp_withdraw(peer_of(bgp, peer), &p, 0, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd,
		     NULL, 0);
	settle();
}

static struct bgp_dest *red_dest(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	given("the prefix", str2prefix(PREFIX, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	if (dest)
		bgp_dest_unlock_node(dest);
	return dest;
}

/* the valid paths of PREFIX in RED */
static unsigned int red_paths(void)
{
	struct bgp_dest *dest = red_dest();
	unsigned int n = 0;

	for (struct bgp_path_info *pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi;
	     pi = pi->next)
		if (CHECK_FLAG(pi->flags, BGP_PATH_VALID) &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			n++;
	return n;
}

/* the route that RED selected for PREFIX is that of the neighbor */
static bool red_selects(struct bgp *bgp, const char *peer)
{
	struct bgp_dest *dest = red_dest();
	struct bgp_path_info *pi = dest ? bgp_dest_selected(dest) : NULL;

	return pi && bgp_get_imported_bpi_ultimate(pi)->peer == peer_of(bgp, peer);
}

/* ------------------------------------------------------------------ */
/* the cases                                                          */
/* ------------------------------------------------------------------ */

/* the metric of a route alone changes: the table that imports it selects again */
static void evpn_metric_case(void)
{
	begin("two EVPN prefix routes, the metric to one VTEP changes");
	route(def, PE_A, AFI_L2VPN, SAFI_EVPN, (struct more){});
	route(def, PE_B, AFI_L2VPN, SAFI_EVPN, (struct more){});
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	given("two imports", red_paths() == 2);
	check("the tenant selects the near VTEP", red_selects(def, PE_A));
	answer(def, PE_A, 0, 30, false);
	check("the way to it is longer now, the tenant selects the other one",
	      red_selects(def, PE_B));
	withdrawn(def, PE_A, AFI_L2VPN, SAFI_EVPN);
	withdrawn(def, PE_B, AFI_L2VPN, SAFI_EVPN);
	end();
}

/* the VPN table selected the route of the neighbor for PREFIX under the RD of rd_peer */
static bool vpn_selects(const char *peer, const char *rd_peer)
{
	const struct prefix p = key_of(NULL, SAFI_MPLS_VPN);
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_rd rd;

	rd_of(rd_peer, 1, &rd);
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p, &rd);
	if (!dest)
		return false;
	pi = bgp_dest_selected(dest);
	bgp_dest_unlock_node(dest);
	return pi && pi->peer == peer_of(def, peer);
}

/* a labeled route is copied into the VPN table: the copy is as near as the route */
static void labeled_metric_case(void)
{
	const struct more more = { .labeled = true, .rd = PE_A, .target = "65001:1" };

	begin("two labeled EVPN prefix routes of one RD, the metric to one node changes");
	route(def, PE_A, AFI_L2VPN, SAFI_EVPN, more);
	route(def, PE_B, AFI_L2VPN, SAFI_EVPN, more);
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	given("two imports", red_paths() == 2);
	check("the VPN table selects the near node", vpn_selects(PE_A, PE_A));
	check("the tenant too", red_selects(def, PE_A));
	answer(def, PE_A, 0, 30, false);
	check("the way to it is longer now, the VPN table selects the other one",
	      vpn_selects(PE_B, PE_A));
	check("and the tenant", red_selects(def, PE_B));
	withdrawn_under(def, PE_A, PE_A, AFI_L2VPN, SAFI_EVPN);
	withdrawn_under(def, PE_B, PE_A, AFI_L2VPN, SAFI_EVPN);
	given("no import", red_paths() == 0);
	end();
}

/* a route behind a gateway IP forwards to the gateway, its VTEP is not on the way */
static void gateway_metric_case(void)
{
	begin("a gateway IP nearer than a VTEP, the metric to the VTEP of its route changes");
	route(def, PE_A, AFI_L2VPN, SAFI_EVPN, (struct more){ .gateway = GATEWAY });
	route(def, PE_B, AFI_L2VPN, SAFI_EVPN, (struct more){});
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	answer(red, GATEWAY, 0, 5, true);
	given("two imports", red_paths() == 2);
	check("the tenant selects the gateway", red_selects(def, PE_A));
	answer(def, PE_A, 0, 30, false);
	/* RED selects again */
	route(def, PE_B, AFI_L2VPN, SAFI_EVPN, (struct more){ .med = 1 });
	route(def, PE_B, AFI_L2VPN, SAFI_EVPN, (struct more){});
	check("the gateway is as near as before and stays selected", red_selects(def, PE_A));
	withdrawn(def, PE_A, AFI_L2VPN, SAFI_EVPN);
	withdrawn(def, PE_B, AFI_L2VPN, SAFI_EVPN);
	end();
}

/* the sum that goes out with next hop self has the metric in it, also of the only path */
static void aigp_only_path_case(void)
{
	begin("the only path of a tenant's prefix has an AIGP metric, the metric to its VTEP changes");
	route(def, PE_A, AFI_L2VPN, SAFI_EVPN, (struct more){ .aigp = 100 });
	answer(def, PE_A, 0, 10, false);
	given("one import", red_paths() == 1 && red_selects(def, PE_A));
	given("with the attribute",
	      bgp_attr_exists(bgp_dest_selected(red_dest())->attr, BGP_ATTR_AIGP));
	red_announced = 0;
	answer(def, PE_A, 0, 30, false);
	check("the tenant announces it again", red_announced == 1);
	withdrawn(def, PE_A, AFI_L2VPN, SAFI_EVPN);
	end();
}

static struct route_map *export_map(const char *name, const char *set, const char *arg)
{
	struct route_map *map = route_map_get(name);
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);

	given("the policy", route_map_add_set(index, set, arg) == RMAP_COMPILE_SUCCESS);
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], map->name);
	return map;
}

static void export_map_end(struct route_map *map)
{
	bgp_rmap_bind(&red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN], NULL);
	route_map_index_delete(route_map_index_get(map, RMAP_PERMIT, 10), 0);
}

/* the VPN copy of the route of CE_A or CE_B in RED, the first one of its source */
static struct bgp_path_info *vpn_copy(const char *peer)
{
	struct bgp_dest *dest = red_dest();
	struct bgp_copy_link *link;

	for (struct bgp_path_info *pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi;
	     pi = pi->next) {
		if (pi->peer != peer_of(red, peer) || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		link = bgp_copy_first(pi, BGP_COPY_VPN_EXPORT);
		return link ? link->copy : NULL;
	}
	return NULL;
}

/* the export policy gives the VPN copy a color, and a policy leads there another way */
static void color_metric_case(void)
{
	struct route_map *map;

	begin("a VPN copy with a color, its policy has a longer way than its source");
	map = export_map("IGP-COLOR", "sr-te color", "20");
	route(red, CE_A, AFI_IP, SAFI_UNICAST, (struct more){});
	route(red, CE_B, AFI_IP, SAFI_UNICAST, (struct more){});
	answer(red, CE_A, 0, 10, false);
	answer(red, CE_B, 0, 20, false);
	given("two routes", red_paths() == 2);
	given("a VPN copy", !!vpn_copy(CE_A));
	given("on a next hop", !!vpn_copy(CE_A)->nexthop);
	given("of its own", vpn_copy(CE_A)->nexthop->srte_color == COLOR);
	check("RED selects the near neighbor", red_selects(red, CE_A));
	answer(red, CE_A, COLOR, 50, false);
	/* RED selects again */
	route(red, CE_B, AFI_IP, SAFI_UNICAST, (struct more){ .med = 1 });
	route(red, CE_B, AFI_IP, SAFI_UNICAST, (struct more){});
	check("the source goes the same way as before and stays selected", red_selects(red, CE_A));
	withdrawn(red, CE_A, AFI_IP, SAFI_UNICAST);
	withdrawn(red, CE_B, AFI_IP, SAFI_UNICAST);
	export_map_end(map);
	end();
}

/* RFC 7311, 4: the AIGP attribute with the metric to the next hop added */
static void aigp_import_case(void)
{
	begin("two imported VPN routes with an AIGP metric");
	SET_FLAG(red->flags, BGP_FLAG_COMPARE_AIGP);
	route(def, PE_A, AFI_IP, SAFI_MPLS_VPN, (struct more){ .aigp = 120 });
	route(def, PE_B, AFI_IP, SAFI_MPLS_VPN, (struct more){ .aigp = 100 });
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 10, false);
	given("two imports", red_paths() == 2);
	given("the AIGP metric decides", red_selects(def, PE_B));
	answer(def, PE_B, 0, 50, false);
	check("120 and 10 are less than 100 and 50", red_selects(def, PE_A));
	withdrawn(def, PE_A, AFI_IP, SAFI_MPLS_VPN);
	withdrawn(def, PE_B, AFI_IP, SAFI_MPLS_VPN);
	UNSET_FLAG(red->flags, BGP_FLAG_COMPARE_AIGP);
	end();
}

/* a policy that sets the AIGP metric to the IGP metric */
static void aigp_policy_case(void)
{
	struct route_map *map;
	struct bgp_path_info *copy;

	begin("an export policy sets the AIGP metric to the IGP metric");
	map = export_map("IGP-AIGP", "aigp-metric", "igp-metric");
	route(red, CE_A, AFI_IP, SAFI_UNICAST, (struct more){ .med = 7 });
	answer(red, CE_A, 0, 30, false);
	copy = vpn_copy(CE_A);
	given("a VPN copy", !!copy);
	given("with the attribute", bgp_attr_exists(copy->attr, BGP_ATTR_AIGP));
	check("it is the metric to the next hop", bgp_attr_get_aigp_metric(copy->attr) == 30);
	withdrawn(red, CE_A, AFI_IP, SAFI_UNICAST);
	export_map_end(map);
	end();
}

/* the destination of p in table */
static struct bgp_dest *row_of(struct bgp_table *table, const struct prefix *p)
{
	struct bgp_dest *dest = bgp_node_lookup(table, p);

	if (dest)
		bgp_dest_unlock_node(dest);
	return dest;
}

/* the live paths of dest */
static unsigned int paths_of(struct bgp_dest *dest)
{
	unsigned int n = 0;

	for (struct bgp_path_info *pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi;
	     pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			n++;
	return n;
}

static bool selects(struct bgp_dest *dest, const char *peer)
{
	return bgp_dest_selected(dest) && bgp_dest_selected(dest)->peer == peer_of(def, peer);
}

/* what happens to dest from here on */
static void watch(const struct bgp_dest *dest)
{
	memset(&watched, 0, sizeof(watched));
	watched.dest = dest;
}

/*
 * Two neighbors send the route evp of one originator, the first one under two
 * RDs. The table of a bridge domain or of a segment has no RD: three paths in
 * one destination, two of them on one next hop.
 */
static void owner_table_case(const char *name, struct bgp_table *table,
			     const struct prefix_evpn *evp, struct more more)
{
	const struct prefix *p = (const struct prefix *)evp;
	struct bgp_dest *dest;

	begin(name);
	/* the entry of the next hop leads to the last one first: that is the winner */
	route_of(def, PE_A, 2, p, AFI_L2VPN, SAFI_EVPN, more);
	route_of(def, PE_A, 1, p, AFI_L2VPN, SAFI_EVPN, more);
	route_of(def, PE_B, 1, p, AFI_L2VPN, SAFI_EVPN, more);
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	dest = row_of(table, p);
	given("three copies", paths_of(dest) == 3);
	check("the near neighbor is selected", selects(dest, PE_A));
	watch(dest);
	answer(def, PE_A, 0, 30, false);
	check("the way to it is longer now, the other one is selected", selects(dest, PE_B));
	check("by the first selection behind the answer, and the last one",
	      watched.n == 1 && watched.first == peer_of(def, PE_B));
	/* zebra gets the routes of a bridge domain */
	check("zebra gets one route", watched.installed == (table->evpn_bd ? 1 : 0));
	check("no destination waits", !bgp_path_dest_selections_pending());
	watch(NULL);
	withdrawn_of(def, PE_A, 1, p, AFI_L2VPN, SAFI_EVPN);
	withdrawn_of(def, PE_A, 2, p, AFI_L2VPN, SAFI_EVPN);
	withdrawn_of(def, PE_B, 1, p, AFI_L2VPN, SAFI_EVPN);
	end();
}

static void bridge_domain_case(void)
{
	struct prefix_evpn evp;
	struct ipaddr from;

	str2ipaddr(ORIGINATOR, &from);
	build_evpn_type3_prefix(&evp, 0, &from);
	owner_table_case("a bridge domain, the metric to one of two next hops changes",
			 bd100->ip_table, &evp, (struct more){ .target = "65001:100" });
}

/* the lower next hop decides over a host before the metric: zebra has nothing to hear */
static void host_case(void)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 0x77, 0x01 } };
	const struct more more = { .target = "65001:100" };
	struct ipaddr none = {};
	struct prefix_evpn evp;
	struct bgp_dest *dest;

	begin("a host behind two VTEPs, the metric to the selected one changes");
	build_evpn_type2_prefix(&evp, 0, &mac, &none);
	route_of(def, PE_A, 1, (struct prefix *)&evp, AFI_L2VPN, SAFI_EVPN, more);
	route_of(def, PE_B, 1, (struct prefix *)&evp, AFI_L2VPN, SAFI_EVPN, more);
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	dest = row_of(bd100->mac_table, (struct prefix *)&evp);
	given("two copies", paths_of(dest) == 2);
	check("the lower next hop is selected", selects(dest, PE_A));
	watch(dest);
	answer(def, PE_A, 0, 30, false);
	check("it stays selected", selects(dest, PE_A));
	check("and nothing is told", !watched.n && !watched.installed);
	watch(NULL);
	withdrawn_of(def, PE_A, 1, (struct prefix *)&evp, AFI_L2VPN, SAFI_EVPN);
	withdrawn_of(def, PE_B, 1, (struct prefix *)&evp, AFI_L2VPN, SAFI_EVPN);
	end();
}

/* the event that gives the selected routes to zebra, and learns of segments by them */
static void zebra_told(void)
{
	struct event now;

	while (bm->t_bgp_zebra_route) {
		now = *bm->t_bgp_zebra_route;
		event_cancel(&bm->t_bgp_zebra_route);
		now.func(&now);
	}
}

/*
 * What ends while an answer is given to the paths of an entry, one behind the
 * other, and copies of the later ones wait. The routes of three rows of the
 * bridge domain: of two originators, sent by PE_A and PE_B, and a host of PE_A.
 */
struct ending {
	struct prefix_evpn imet[2], host;
};

static void ending_routes(struct ending *e, bool there)
{
	static const char *const originators[] = { ORIGINATOR, "192.0.2.10" };
	const struct more more = { .target = "65001:100" };
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 0x77, 0x02 } };
	const struct prefix *keys[] = { (struct prefix *)&e->imet[0], (struct prefix *)&e->imet[1],
					(struct prefix *)&e->host };
	struct ipaddr address;

	for (size_t i = 0; i < array_size(e->imet); i++) {
		str2ipaddr(originators[i], &address);
		build_evpn_type3_prefix(&e->imet[i], 0, &address);
	}
	str2ipaddr("10.3.0.1", &address);
	build_evpn_type2_prefix(&e->host, 0, &mac, &address);
	for (size_t i = 0; i < array_size(keys); i++) {
		if (!there) {
			withdrawn_of(def, PE_A, 1, keys[i], AFI_L2VPN, SAFI_EVPN);
			withdrawn_of(def, PE_B, 1, keys[i], AFI_L2VPN, SAFI_EVPN);
			continue;
		}
		route_of(def, PE_A, 1, keys[i], AFI_L2VPN, SAFI_EVPN, more);
		if (keys[i] != (struct prefix *)&e->host)
			route_of(def, PE_B, 1, keys[i], AFI_L2VPN, SAFI_EVPN, more);
	}
	if (!there)
		return;
	answer(def, PE_A, 0, 10, false);
	answer(def, PE_B, 0, 20, false);
	for (size_t i = 0; i < array_size(e->imet); i++)
		given("a row with two copies", paths_of(row_of(bd100->ip_table, keys[i])) == 2);
}

/* PE_A's route p in the EVPN table, or NULL */
static struct bgp_path_info *received(const struct prefix_evpn *p)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix_rd rd;

	rd_of(PE_A, 1, &rd);
	dest = bgp_safi_node_lookup(def->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (const struct prefix *)p, &rd);
	if (!dest)
		return NULL;
	pi = bgp_dest_get_bgp_path_info(dest);
	bgp_dest_unlock_node(dest);
	return pi;
}

/* both rows went to PE_B, by the walk itself */
static void rows_left(const struct ending *e)
{
	for (size_t i = 0; i < array_size(e->imet); i++) {
		struct bgp_dest *dest = row_of(bd100->ip_table, (struct prefix *)&e->imet[i]);

		check("the copy of the row is gone", dest && paths_of(dest) == 1);
		check("the other one is selected", dest && selects(dest, PE_B));
	}
	check("no destination waits", !bgp_path_dest_selections_pending());
}

/*
 * The copies end with their routes, and with the last one a segment of PE_A
 * alone. A segment of others ends by what zebra is told, in an event of its own.
 * Only where a bridge domain goes down the selection tells zebra itself: that
 * is set here, to have the segment end in the walk.
 */
static void copies_end_case(void)
{
	const struct more more = { .target = "65001:100" };
	const uint32_t tags[] = { 0, BGP_EVPN_AD_ES_ETH_TAG };
	struct prefix_evpn ad[array_size(tags)];
	struct ipaddr none = {};
	struct ending e;
	esi_t remote;

	begin("the way to a VTEP is gone: its copies and a segment end in the walk");
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &remote);
	ending_routes(&e, true);
	ipaddr_set_v4(&none, (struct in_addr){});
	for (size_t i = 0; i < array_size(tags); i++) {
		build_evpn_type1_prefix(&ad[i], tags[i], &remote, none);
		route_of(def, PE_A, 1, (struct prefix *)&ad[i], AFI_L2VPN, SAFI_EVPN, more);
	}
	zebra_told();
	given("the segment", !!test_evpn_segment(&remote));
	SET_FLAG(def->flags, BGP_FLAG_VNI_DOWN);
	unreachable(def, PE_A);
	UNSET_FLAG(def->flags, BGP_FLAG_VNI_DOWN);
	rows_left(&e);
	check("the segment is gone", !test_evpn_segment(&remote));
	settle();
	for (size_t i = 0; i < array_size(tags); i++)
		withdrawn_of(def, PE_A, 1, (struct prefix *)&ad[i], AFI_L2VPN, SAFI_EVPN);
	ending_routes(&e, false);
	end();
}

/* a path that a restart of its neighbor keeps is deleted when its next hop is lost */
static void path_ends_case(void)
{
	struct bgp_path_info *pi;
	struct ending e;

	begin("the way to a restarting VTEP is gone: its paths end in the walk");
	ending_routes(&e, true);
	for (size_t i = 0; i < array_size(e.imet); i++) {
		pi = received(&e.imet[i]);
		given("the route", !!pi);
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_STALE);
		bgp_path_info_note_set(pi, BGP_PATH_RESTART_KEPT);
	}
	unreachable(def, PE_A);
	rows_left(&e);
	for (size_t i = 0; i < array_size(e.imet); i++) {
		pi = received(&e.imet[i]);
		check("the path is withdrawn, not reaped in the walk",
		      pi && CHECK_FLAG(pi->flags, BGP_PATH_REMOVED));
	}
	settle();
	check("its selection reaps it", !received(&e.imet[0]) && !received(&e.imet[1]));
	ending_routes(&e, false);
	end();
}

/*
 * The selection that a copy waits for reaps the copy, the last path of its
 * destination, and with the last one the record of the copies.
 */
static void copy_reaped_case(void)
{
	struct bgp_path_info *pi, *copies[4];
	struct bgp_copy_link *link;
	struct ending e;
	size_t n = 0;

	begin("withdrawn copies wait: their selection in the walk reaps them");
	ending_routes(&e, true);
	pi = received(&e.host);
	given("the host's route with copies", pi && pi->copies);
	frr_each (bgp_copy_links, &pi->copies->links, link)
		if (n < array_size(copies))
			copies[n++] = link->copy;
	given("one in each table of the bridge domain", n == 2);
	for (size_t i = 0; i < n; i++)
		bgp_path_info_mark_for_delete(copies[i]->net, copies[i]);
	given("both wait", bgp_path_dest_selections_pending() == 2);
	answer(def, PE_A, 0, 30, false);
	check("the route has no copy any more", !pi->copies);
	check("no destination waits", !bgp_path_dest_selections_pending());
	ending_routes(&e, false);
	end();
}

static void segment_case(void)
{
	struct prefix_evpn evp;
	struct ipaddr from, own;

	str2ipaddr("192.0.2.1", &own);
	bgp_evpn_local_es_add(def, &segment, own, true, 1, false, false, 0);
	settle();
	given("the segment", !!test_evpn_segment(&segment));
	str2ipaddr(ORIGINATOR, &from);
	build_evpn_type4_prefix(&evp, &segment, from);
	/* its own ES route is in another destination */
	owner_table_case("the table of a segment, the metric to one of two next hops changes",
			 test_evpn_segment(&segment)->route_table, &evp,
			 (struct more){ .of_segment = true });
	bgp_evpn_local_es_del(def, &segment);
	settle();
}

/*
 * A network leaves the entry of the import check by the setting: the import in
 * BLUE reads the metric of the network through the VPN copy, none of the three
 * is on an entry then.
 */
static void network_case(void)
{
	struct bgp_dest *dest;
	struct prefix p;

	begin("a network with an import in another tenant, the import check is turned off");
	bgp_instance_network_import_check_set(red);
	run_event(red);
	answer(red, NETWORK, 0, 10, false);
	route(def, PE_A, AFI_IP, SAFI_MPLS_VPN,
	      (struct more){ .target = "65001:9", .prefix = NETWORK });
	answer(def, PE_A, 0, 5, false);
	given("the prefix", str2prefix(NETWORK, &p));
	dest = bgp_node_lookup(blue->rib[AFI_IP][SAFI_UNICAST], &p);
	given("two imports in BLUE", dest && paths_of(dest) == 2);
	watch(dest);
	bgp_instance_network_import_check_unset(red);
	settle();
	check("BLUE selects again", watched.n == 1);
	watch(NULL);
	bgp_dest_unlock_node(dest);
	run_event(red);
	settle();
	p = key_of(NETWORK, SAFI_MPLS_VPN);
	withdrawn_of(def, PE_A, 1, &p, AFI_IP, SAFI_MPLS_VPN);
	end();
}

/* a table map reads the metric of the only path of a prefix, too */
static void table_map_case(void)
{
	begin("the only path of a tenant's prefix, a table map sets its metric to the IGP metric");
	route(def, PE_A, AFI_L2VPN, SAFI_EVPN, (struct more){});
	answer(def, PE_A, 0, 10, false);
	given("one import", red_paths() == 1 && red_selects(def, PE_A));
	bgp_rmap_bind(&red->table_map[AFI_IP][SAFI_UNICAST], "IGP-TABLE");
	watch(red_dest());
	answer(def, PE_A, 0, 30, false);
	check("zebra gets the route again", watched.installed == 1);
	bgp_rmap_bind(&red->table_map[AFI_IP][SAFI_UNICAST], NULL);
	watch(red_dest());
	answer(def, PE_A, 0, 40, false);
	check("without the map there is nothing to tell", !watched.installed);
	watch(NULL);
	withdrawn(def, PE_A, AFI_L2VPN, SAFI_EVPN);
	end();
}

/* ------------------------------------------------------------------ */

static void start(void)
{
	static struct zclient_options options = { .auxiliary = true };
	const struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_name l2, l3;
	struct in_addr group = {};
	struct ipaddr vtep;
	bool taken;

	title = "the setup";
	/* a connection to zebra that takes everything */
	bgp_zclient = zclient_new(bm->master, &options, NULL, 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a connection to zebra", bgp_zclient->sock > 0);
	vrf_get(RED_ID, "RED");
	vrf_get(BLUE_ID, "BLUE");
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	taken = model_committed(TREE);
	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	given("the model", taken);
	def = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	given("the instances", def && red && blue);
	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l2(&l2, "dc", "bd100", "RED", L2VNI);
	bgp_model_evpn_vni_add(def, &l2, l2_said(&l2, &vtep, RED_ID, group, 1100));
	bd100 = evpn_bd_lookup(def, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	zapi_evpn_name_l3(&l3, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&l3, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });
	given("RED holds its L3VNI", red->l3vni == L3VNI);
	sessions_up(true);
	settle();
}

/* a Linux VRF goes, and with it what it held of its instance */
static void vrf_end(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *held = vrf->info;

	vrf_delete(vrf);
	if (held)
		bgp_unlock(held);
}

static void stop(void)
{
	settle();
	sessions_up(false);
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	model_committed(NULL);
	vrf_end("RED");
	vrf_end("BLUE");
	zclient_free(bgp_zclient);
	bgp_zclient = NULL;
}

int main(void)
{
	model_process_startup();
	start();

	evpn_metric_case();
	labeled_metric_case();
	gateway_metric_case();
	aigp_only_path_case();
	color_metric_case();
	aigp_import_case();
	aigp_policy_case();
	bridge_domain_case();
	host_case();
	copies_end_case();
	path_ends_case();
	copy_reaped_case();
	segment_case();
	network_case();
	table_map_case();

	stop();
	model_process_shutdown();
	return failed;
}
