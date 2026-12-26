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
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_igp_metric.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define RED_ID	10
#define L3VNI	4000
#define PE_A	"192.0.2.2"
#define PE_B	"192.0.2.3"
#define CE_A	"198.51.100.2"
#define CE_B	"198.51.100.3"
#define PREFIX	"10.1.0.0/24"
#define GATEWAY "10.2.0.1"
#define COLOR	20

static int failed;
static const char *title;
static bool bad;

static struct bgp *def, *red;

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

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	static struct interface device = { .name = "vrf-dev", .ifindex = 100, .flags = IFF_UP };

	return vrf_id == RED_ID ? &device : __real_if_get_vrf_loopback(vrf_id);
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
		judge = red->evpn_gateways ? red->evpn_gateways->t_judge : NULL;
	} while (judge);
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

#define TREE                                                                                      \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":"              \
	"\"default\",\"transport\":{\"vxlan\":{}}}]},\"frr-vrf:vrf\":[{\"name\":\"default\","     \
	"\"type\":\"shared\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"                       \
	"\"router-id\":\"192.0.2.1\",\"neighbor\":[" PE(PE_A) "," PE(                             \
		PE_B) "]}},"                                                                      \
		      "{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\","              \
		      "\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"neighbor\":[" CE(           \
			      CE_A) "," CE(CE_B) "],\"address-family\":{\"ipv4-unicast\":{" LEAKS \
						 "}}},\"frr-services:l3vpn\":{\"domain\":["       \
						 "{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}}]}"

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
};

/* peer is the next hop, its route has an RD of its own */
static void rd_of(const char *peer, struct prefix_rd *rd)
{
	char text[32];

	snprintfrr(text, sizeof(text), "%s:1", peer);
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
	ecom = ecommunity_str2com(safi == SAFI_EVPN ? "65001:4000" : "65001:1",
				  ECOMMUNITY_ROUTE_TARGET, 0);
	if (safi == SAFI_EVPN) {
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

/* the route PREFIX of peer in the family, through itself */
static void route(struct bgp *bgp, const char *peer, afi_t afi, safi_t safi, struct more more)
{
	const bool evpn = safi == SAFI_EVPN, plain = safi == SAFI_UNICAST;
	struct bgp_attr_section section;
	struct aspath *aspath;
	struct attr attr, *held;
	struct prefix_evpn evp;
	mpls_label_t label = 0;
	struct prefix_rd rd;
	struct prefix p;

	given("the prefix", str2prefix(PREFIX, &p));
	rd_of(peer, &rd);
	build_type5_prefix_from_ip_prefix(&evp, &p);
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
	bgp_update(peer_of(bgp, peer), evpn ? (struct prefix *)&evp : &p, 0, &attr, afi, safi,
		   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, plain ? NULL : &rd, plain ? NULL : &label,
		   plain ? 0 : 1, 0, evpn ? overlay_of(more.gateway) : NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_flush(&attr);
	bgp_attr_unintern(&held);
	aspath_unintern(&aspath);
	settle();
}

static void withdrawn(struct bgp *bgp, const char *peer, afi_t afi, safi_t safi)
{
	struct prefix_evpn evp;
	struct prefix_rd rd;
	struct prefix p;

	given("the prefix", str2prefix(PREFIX, &p));
	rd_of(peer, &rd);
	build_type5_prefix_from_ip_prefix(&evp, &p);
	bgp_withdraw(peer_of(bgp, peer), safi == SAFI_EVPN ? (struct prefix *)&evp : &p, 0, afi,
		     safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, safi == SAFI_UNICAST ? NULL : &rd,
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
	red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN] = map;
	return map;
}

static void export_map_end(struct route_map *map)
{
	red->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_TOVPN] = NULL;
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

/* ------------------------------------------------------------------ */

static void start(void)
{
	static struct zclient_options options = { .auxiliary = true };
	const struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_name l3;
	struct ipaddr vtep;
	bool taken;

	title = "the setup";
	/* a connection to zebra that takes everything */
	bgp_zclient = zclient_new(bm->master, &options, NULL, 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a connection to zebra", bgp_zclient->sock > 0);
	vrf_get(RED_ID, "RED");
	taken = model_committed(TREE);
	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	given("the model", taken);
	def = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	given("the instances", def && red);
	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l3(&l3, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&l3, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });
	given("RED holds its L3VNI", red->l3vni == L3VNI);
	sessions_up(true);
	settle();
}

static void stop(void)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");

	settle();
	sessions_up(false);
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	model_committed(NULL);
	/* the Linux VRF goes, and with it what it held of its instance */
	red = vrf->info;
	vrf_delete(vrf);
	if (red)
		bgp_unlock(red);
	zclient_free(bgp_zclient);
	bgp_zclient = NULL;
}

int main(void)
{
	model_process_startup();
	start();

	evpn_metric_case();
	gateway_metric_case();
	aigp_only_path_case();
	color_metric_case();
	aigp_import_case();
	aigp_policy_case();

	stop();
	model_process_shutdown();
	return failed;
}
