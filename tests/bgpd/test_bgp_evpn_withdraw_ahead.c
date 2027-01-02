// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A bgpd that restarted waits with the selection, and zebra still has what the
 * bgpd before it said. A leaf that withdraws a host says that the host is gone
 * from there: that goes to zebra at once, with the leaf's name, where no other
 * path of the host is left. What only looks like it does not: a route that comes
 * again, one whose session or next hop went, one on a segment, a prefix.
 *
 * bd100 with VNI 100 is a bridge domain of the tenant RED with L3VNI 4000. The
 * leaves' routes come as UPDATEs of one neighbor, a route reflector. Told is
 * what zebra hears of the host in the wait: its MAC, its address (both of the
 * bridge domain) and its host route in RED. A map of RED's table can have given
 * zebra's route a next hop that is not the leaf the host is on, so with one no
 * host route goes ahead.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"
#include "vxlan.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_withdraw_ahead.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define L2VNI  100
#define L3VNI  4000
#define RED_ID 10

/* A route of a leaf: the RD 65002:LEAF, the next hop 192.0.2.LEAF. */
struct route {
	uint8_t leaf;
	/* NULL: the MAC alone */
	const char *address;
	/* a type 5 route of the address */
	bool prefix_route;
	bool on_segment;
	/* the MAC mobility sequence number */
	uint32_t number;
};

static struct bgp *base, *red;
static struct peer *from;
static struct evpn_bd *bd100;
static struct ethaddr host_mac = { .octet = { 0x02, 0, 0, 0, 4, 1 } };
static const esi_t segment = { { 0x00, 9, 9, 9, 9, 9, 9, 9, 9, 9 } };
static char told[512];
/* no message has room for a route that comes now */
static bool refuses;
static int failed;

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* What zebra hears. */

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* zebra's name of the bridge domain bd100, one name at a time. */
static const struct zapi_evpn_name *bd_name(void)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l2(&name, "dc", "bd100", "RED", L2VNI);
	return &name;
}

/* zebra's name of the L3VNI of the vrf entry, one name at a time. */
static const struct zapi_evpn_name *l3_name(const char *entry, vni_t vni)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l3(&name, "dc", entry, vni);
	return &name;
}

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

static void hears(const char *word, const char *row, const char *leaf)
{
	size_t len = strlen(told);

	snprintfrr(told + len, sizeof(told) - len, "%s%s%s %s", len ? ", " : "", word, row, leaf);
}

static enum zclient_send_status hears_macip(const char *word, const struct prefix_evpn *p,
					    const struct bgp_path_info *pi)
{
	char leaf[INET_ADDRSTRLEN];

	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return ZCLIENT_SEND_SUCCESS;
	inet_ntop(AF_INET, &pi->attr->mp_nexthop_global_in, leaf, sizeof(leaf));
	hears(word, is_evpn_prefix_ipaddr_none(p) ? "MAC" : "address", leaf);
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_evpn_zebra_install(struct bgp *of, struct evpn_bd *vpn,
						   const struct prefix_evpn *p,
						   struct bgp_path_info *pi)
{
	return hears_macip("+", p, pi);
}

enum zclient_send_status __wrap_evpn_zebra_uninstall(struct bgp *of, struct evpn_bd *vpn,
						     const struct prefix_evpn *p,
						     struct bgp_path_info *pi, bool is_sync)
{
	return hears_macip("-", p, pi);
}

enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	char leaf[64] = "of any leaf";

	if (CHECK_FLAG(api->message, ZAPI_MESSAGE_NEXTHOP)) {
		const struct zapi_nexthop *nh = &api->nexthops[0];
		struct in_addr ip = nh->gate.ipv4;
		bool v6 = api->prefix.family == AF_INET6;

		if (v6)
			ipv4_mapped_ipv6_to_ipv4(&nh->gate.ipv6, &ip);
		if (api->nexthop_num != 1 || !CHECK_FLAG(nh->flags, ZAPI_NEXTHOP_FLAG_EVPN) ||
		    nh->type != (v6 ? NEXTHOP_TYPE_IPV6_IFINDEX : NEXTHOP_TYPE_IPV4_IFINDEX))
			snprintfrr(leaf, sizeof(leaf), "on %u next hops, the first of type %d",
				   api->nexthop_num, nh->type);
		else if (!nh->evpn.target.vni || nh->vrf_id != RED_ID || is_zero_mac(&nh->rmac))
			snprintfrr(leaf, sizeof(leaf), "without its VNI, tenant or router MAC");
		else
			inet_ntop(AF_INET, &ip, leaf, sizeof(leaf));
	}
	hears(cmd == ZEBRA_ROUTE_ADD ? "+" : "-", "route", leaf);
	return refuses && cmd == ZEBRA_ROUTE_ADD ? ZCLIENT_SEND_FAILURE : ZCLIENT_SEND_SUCCESS;
}

static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The selections run, then the queue to zebra goes out. */
static void turn(void)
{
	drain(base);
	drain(red);
	while (bm->t_bgp_zebra_route) {
		void (*serve)(struct event *event) = bm->t_bgp_zebra_route->func;

		event_cancel(&bm->t_bgp_zebra_route);
		serve(NULL);
	}
}

/* The wire. */

static void put_nlri(struct stream *s, const struct route *r)
{
	struct ipaddr ip = {}, gateway = {};
	size_t bytes = 0;

	if (r->address) {
		given("an address of a route", !str2ipaddr(r->address, &ip));
		bytes = IS_IPADDR_V4(&ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	}
	stream_putc(s, r->prefix_route ? BGP_EVPN_IP_PREFIX_ROUTE : BGP_EVPN_MAC_IP_ROUTE);
	stream_putc(s, r->prefix_route ? 8 + 10 + 4 + 1 + 2 * bytes + 3
				       : 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3 * (r->address ? 2 : 1));
	stream_putw(s, 0);
	stream_putw(s, 65002);
	stream_putl(s, r->leaf);
	stream_put(s, r->on_segment ? &segment : zero_esi, ESI_BYTES);
	stream_putl(s, 0);
	if (r->prefix_route) {
		stream_putc(s, bytes * 8);
		stream_put(s, &ip.ip.addr, bytes);
		stream_put(s, &gateway.ip.addr, bytes);
		stream_put3(s, L3VNI);
		return;
	}
	stream_putc(s, 48);
	stream_put(s, &host_mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &ip.ip.addr, bytes);
	stream_put3(s, L2VNI);
	if (r->address)
		stream_put3(s, L3VNI);
}

static void put_rt(struct stream *s, uint32_t vni)
{
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
	stream_putw(s, 65001);
	stream_putl(s, vni);
}

static void put_attributes(struct stream *s, const struct route *r)
{
	const uint8_t router_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 3, r->leaf };
	size_t at, start;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	stream_putc(s, 5 * ECOMMUNITY_SIZE);
	put_rt(s, L2VNI);
	put_rt(s, L3VNI);
	stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
	stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
	stream_putl(s, 0);
	stream_putw(s, BGP_ENCAP_TYPE_VXLAN);
	stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
	stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY);
	stream_putw(s, 0);
	stream_putl(s, r->number);
	stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
	stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
	stream_put(s, router_mac, ETH_ALEN);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	start = stream_get_endp(s);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	stream_putc(s, 4);
	stream_putl(s, 0xc0000200 | r->leaf);
	stream_putc(s, 0);
	put_nlri(s, r);
	stream_putc_at(s, at, stream_get_endp(s) - start);
}

static void receive(const struct route *r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	stream_reset(s);
	put_attributes(s, r);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

static void withdraw(const struct route *r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	stream_reset(s);
	put_nlri(s, r);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
}

/* The path of r as the neighbor sent it. */
static struct bgp_path_info *global_path(const struct route *r, struct bgp_dest **dest)
{
	struct bgp_table *table = base->rib[AFI_L2VPN][SAFI_EVPN];
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct bgp_path_info *pi;
	struct prefix_evpn p;
	struct ipaddr ip;

	given("an address of a route", !str2ipaddr(r->address, &ip));
	build_evpn_type2_prefix(&p, 0, &host_mac, &ip);
	str2prefix_rd("65002:2", &prd);
	*dest = bgp_evpn_global_node_lookup(table, SAFI_EVPN, &p, &prd, NULL);
	given("a received route", !!*dest);
	bgp_dest_unlock_node(*dest);
	pi = bgp_dest_get_bgp_path_info(*dest);
	given("a received path", !!pi);
	return pi;
}

/* The wait. */

static void never(struct event *event)
{
}

static void wait_open(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	event_add_timer(bm->master, never, NULL, 3600, &evpn->t_select_deferral);
	evpn->af_enabled = true;
	evpn->route_sync_tier2 = false;
}

/* The selections that waited run, the bridge domain's first. */
static void wait_over(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	event_cancel(&evpn->t_select_deferral);
	evpn->route_sync_tier2 = true;
	bgp_do_deferred_path_selection(base, AFI_L2VPN, SAFI_EVPN);
	bgp_do_deferred_path_selection(red, AFI_IP, SAFI_UNICAST);
	bgp_do_deferred_path_selection(red, AFI_IP6, SAFI_UNICAST);
	drain(base);
	drain(red);
}

static void wait_end(void)
{
	wait_over();
	turn();
}

/* What the neighbor's session is. */
static void session(bool up, bool said_all)
{
	from->connection->status = up ? Established : Clearing;
	COND_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_RECEIVED, said_all);
}

/* The configuration. */

static bool committed(const char *more)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{\"vni\":100%s}}]}]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000%s}}]}}]}";
	char json[4096];

	snprintfrr(json, sizeof(json), tree, more, more);
	return model_committed(json);
}

/* the targets the routes have, and one more */
#define ONE_MORE_TARGET                                                                           \
	",\"route-target\":{\"import\":{\"as2\":["                                                \
	"{\"global-admin\":65001,\"local-admin\":100},"                                           \
	"{\"global-admin\":65001,\"local-admin\":4000},"                                          \
	"{\"global-admin\":65001,\"local-admin\":9}]}}"

/* What happens in the wait, to a host that leaf 2 announced in it. */

static void goes(const struct route *r)
{
	withdraw(r);
}

static void goes_on_a_segment(const struct route *r)
{
	struct route on_segment = *r;

	on_segment.on_segment = true;
	receive(&on_segment);
	turn();
	withdraw(&on_segment);
}

static void goes_from_one_of_two(const struct route *r)
{
	struct route other = *r;

	other.leaf = 3;
	receive(&other);
	turn();
	withdraw(r);
}

static void goes_from_both(const struct route *r)
{
	struct route other = *r;

	goes_from_one_of_two(r);
	turn();
	other.leaf = 3;
	withdraw(&other);
}

static void goes_with_the_mac_left(const struct route *r)
{
	const struct route mac = { .leaf = 2 };

	receive(&mac);
	turn();
	withdraw(r);
}

/* zebra has learned the host on a port of this node, with the next number */
static void is_here(const struct route *r)
{
	struct ipaddr ip, no_ip = {};

	given("an address of a route", !str2ipaddr(r->address, &ip));
	bgp_evpn_local_macip_add(base, L2VNI, &host_mac, &no_ip, 0, 0, 1, zero_esi);
	bgp_evpn_local_macip_add(base, L2VNI, &host_mac, &ip, 0, 0, 1, zero_esi);
}

static void goes_and_is_here(const struct route *r)
{
	is_here(r);
	turn();
	withdraw(r);
}

static void goes_before_end_of_rib(const struct route *r)
{
	session(true, false);
	withdraw(r);
}

static void goes_with_the_session(const struct route *r)
{
	session(false, true);
	withdraw(r);
}

static void goes_and_comes_back(const struct route *r)
{
	withdraw(r);
	receive(r);
}

static void changes(const struct route *r)
{
	struct route again = *r;

	again.number = 7;
	receive(&again);
}

static void loses_its_next_hop(const struct route *r)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi = global_path(r, &dest);

	bgp_path_info_unset_flag(dest, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_END, evpn_import_everywhere);
}

static void one_more_target(const struct route *r)
{
	given("one more import route target", committed(ONE_MORE_TARGET));
}

static void prefix_goes(const struct route *r)
{
	struct route prefix = *r;

	withdraw(r);
	turn();
	told[0] = '\0';
	prefix.prefix_route = true;
	receive(&prefix);
	turn();
	withdraw(&prefix);
}

/* RED's tables have the map of that name, NULL: none any more */
static void table_map(const char *name)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		if (name)
			bgp_af_table_map_set(red, afi, SAFI_UNICAST, name);
		else if (red->table_map[afi][SAFI_UNICAST].name)
			bgp_af_table_map_unset(red, afi, SAFI_UNICAST);
	turn();
}

static void goes_under_a_denying_map(const struct route *r)
{
	table_map("DENY");
	withdraw(r);
}

static void goes_under_a_next_hop_map(const struct route *r)
{
	table_map("ELSEWHERE");
	withdraw(r);
}

static void goes_under_a_metric_map(const struct route *r)
{
	table_map("METRIC");
	withdraw(r);
}

static void goes_before_a_map(const struct route *r)
{
	withdraw(r);
	drain(base);
	drain(red);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		bgp_af_table_map_set(red, afi, SAFI_UNICAST, "ELSEWHERE");
}

static void goes_behind_a_map(const struct route *r)
{
	table_map("ELSEWHERE");
	table_map(NULL);
	withdraw(r);
}

static void nothing(const struct route *r)
{
}

static const struct {
	const char *name;
	void (*happens)(const struct route *r);
	const char *want;
	/* when the wait ends behind it, NULL: not asked for */
	const char *at_the_end;
} cases[] = {
	{ "it stays", nothing, "", "+MAC 192.0.2.2, +address 192.0.2.2, +route 192.0.2.2" },
	{ "its leaf withdraws it", goes, "-address 192.0.2.2, -MAC 192.0.2.2, -route 192.0.2.2",
	  "" },
	{ "its leaf withdraws it, another one has it", goes_from_one_of_two, "", NULL },
	{ "its two leaves withdraw it", goes_from_both,
	  "-address 192.0.2.3, -MAC 192.0.2.3, -route 192.0.2.3", "" },
	{ "its leaf withdraws the address and keeps the MAC", goes_with_the_mac_left,
	  "-address 192.0.2.2, -route 192.0.2.2", "+MAC 192.0.2.2" },
	{ "its leaf withdraws it, it is here now", goes_and_is_here, "-route 192.0.2.2", "" },
	{ "on a segment, a leaf of it withdraws it", goes_on_a_segment, "", NULL },
	{ "its leaf withdraws it before its End-of-RIB", goes_before_end_of_rib, "", "" },
	{ "the session of its leaf ends", goes_with_the_session, "", "" },
	{ "its leaf withdraws it and announces it again", goes_and_comes_back, "", NULL },
	{ "its leaf announces it with other communities", changes, "", NULL },
	{ "the next hop to its leaf is lost", loses_its_next_hop, "", NULL },
	{ "a commit adds an import route target", one_more_target, "", NULL },
	{ "a leaf withdraws a prefix", prefix_goes, "", "" },
	{ "its leaf withdraws it, a map of the table denies it", goes_under_a_denying_map,
	  "-address 192.0.2.2, -MAC 192.0.2.2", "" },
	{ "its leaf withdraws it, a map of the table sets the next hop", goes_under_a_next_hop_map,
	  "-address 192.0.2.2, -MAC 192.0.2.2", "" },
	{ "its leaf withdraws it, a map of the table sets the metric", goes_under_a_metric_map,
	  "-address 192.0.2.2, -MAC 192.0.2.2", "" },
	{ "its leaf withdraws it, a map of the table comes before zebra hears it",
	  goes_before_a_map, "-address 192.0.2.2, -MAC 192.0.2.2", "" },
	{ "its leaf withdraws it, the map of the table went", goes_behind_a_map,
	  "-address 192.0.2.2, -MAC 192.0.2.2, -route 192.0.2.2", "" },
};

/*
 * The host comes here in the wait, then leaf 2 announces it again with a higher
 * number: again. The selection waits, so zebra keeps the host as its own and
 * this node goes on announcing it, whatever is heard of the leaf until then.
 * Only the tenant's host route to the leaf can go, it is no route of this node.
 */

static void stays_there(const struct route *again)
{
}

static void is_said_with_the_mac_alone(const struct route *again)
{
	const struct route mac = { .leaf = 2, .number = again->number };

	receive(&mac);
}

static void goes_on_to_another_leaf(const struct route *again)
{
	struct route other = *again;

	other.leaf = 3;
	other.number++;
	receive(&other);
	turn();
	withdraw(again);
}

#define LEAF_2_HAS_IT "+MAC 192.0.2.2, +address 192.0.2.2, +route 192.0.2.2"

static const struct {
	const char *name;
	void (*happens)(const struct route *again);
	/* the leaf has not learned the address again, it announces the MAC */
	bool mac_alone;
	const char *in_the_wait;
	/* what zebra hears when the wait ends, and what is announced then */
	const char *at_the_end;
	const char *announced;
} back_cases[] = {
	{ "it stays there", stays_there, false, "", LEAF_2_HAS_IT, "" },
	/* the address goes when zebra has made the MAC the leaf's and says so */
	{ "its leaf announces the MAC alone", stays_there, true, "", "+MAC 192.0.2.2", "address" },
	{ "its leaf announces the MAC alone too", is_said_with_the_mac_alone, false, "",
	  LEAF_2_HAS_IT, "" },
	{ "its leaf announces it with other communities", changes, false, "", LEAF_2_HAS_IT, "" },
	{ "its leaf withdraws it and announces it again", goes_and_comes_back, false, "",
	  LEAF_2_HAS_IT, "" },
	{ "a commit adds an import route target", one_more_target, false, "", LEAF_2_HAS_IT, "" },
	{ "it goes on to another leaf", goes_on_to_another_leaf, false, "",
	  "+MAC 192.0.2.3, +address 192.0.2.3, +route 192.0.2.3", "" },
	{ "its leaf withdraws it", goes, false, "-route 192.0.2.2", "", "MAC, address" },
	{ "the session of its leaf ends", goes_with_the_session, false, "", "", "MAC, address" },
	{ "the next hop to its leaf is lost", loses_its_next_hop, false, "", "", "MAC, address" },
};

/* The routes of the host that this node announces, as text. */
static const char *announced_here(const struct route *r)
{
	static char text[32];
	const char *const addresses[] = { NULL, r->address };

	text[0] = '\0';
	for (size_t i = 0; i < array_size(addresses); i++) {
		struct bgp_path_info *pi = NULL;
		struct bgp_dest *dest;
		struct prefix_evpn p;
		struct ipaddr ip = {};

		if (addresses[i])
			given("an address of a route", !str2ipaddr(addresses[i], &ip));
		build_evpn_type2_prefix(&p, 0, &host_mac, &ip);
		dest = bgp_evpn_global_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p,
						   &bd100->evi->prd, NULL);
		if (!dest)
			continue;
		bgp_dest_unlock_node(dest);
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->peer == base->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				break;
		if (pi)
			snprintfrr(text + strlen(text), sizeof(text) - strlen(text), "%s%s",
				   text[0] ? ", " : "", addresses[i] ? "address" : "MAC");
	}
	return text;
}

static void check(const char *title, const char *want)
{
	if (strmatch(told, want)) {
		printf("%s: OK\n", title);
		return;
	}
	printf("%s: failed\n  got:  %s\n  want: %s\n", title, told, want);
	failed = 1;
}

/* Every route of the case goes, zebra and the tables have nothing of it. */
static void clean_up(const struct route *r)
{
	struct route other = *r;
	const struct route mac = { .leaf = 2 };
	struct ipaddr ip, no_ip = {};

	session(true, true);
	table_map(NULL);
	given("an address of a route", !str2ipaddr(r->address, &ip));
	bgp_evpn_local_macip_del(base, L2VNI, &host_mac, &ip, ZEBRA_NEIGH_ACTIVE);
	bgp_evpn_local_macip_del(base, L2VNI, &host_mac, &no_ip, ZEBRA_NEIGH_ACTIVE);
	withdraw(r);
	withdraw(&mac);
	other.leaf = 3;
	withdraw(&other);
	turn();
	given("the configuration committed again", committed(""));
	turn();
	told[0] = '\0';
}

static const struct route hosts[] = {
	{ .leaf = 2, .address = "10.1.1.5" },
	{ .leaf = 2, .address = "2001:db8:1::5" },
};
static const char *const family[] = { "an IPv4 host", "an IPv6 host" };

static void host_cases(void)
{
	struct route other = { .leaf = 3 };
	char title[160];

	for (size_t f = 0; f < array_size(hosts); f++) {
		for (size_t i = 0; i < array_size(cases); i++) {
			wait_open();
			receive(&hosts[f]);
			turn();
			given("a route in the wait tells zebra nothing", !told[0]);
			cases[i].happens(&hosts[f]);
			turn();
			snprintfrr(title, sizeof(title), "in the wait, %s: %s", family[f],
				   cases[i].name);
			check(title, cases[i].want);
			told[0] = '\0';
			wait_end();
			if (cases[i].at_the_end) {
				strlcat(title, ", the wait ends", sizeof(title));
				check(title, cases[i].at_the_end);
			}
			clean_up(&hosts[f]);
		}

		/* with no wait the selection says it, and zebra knows whose route it is */
		receive(&hosts[f]);
		turn();
		told[0] = '\0';
		withdraw(&hosts[f]);
		turn();
		snprintfrr(title, sizeof(title), "behind the wait, %s: its leaf withdraws it",
			   family[f]);
		check(title, "-address 192.0.2.2, -MAC 192.0.2.2, -route of any leaf");
		clean_up(&hosts[f]);

		/* zebra would go on with a route that is not the selected one any more */
		receive(&hosts[f]);
		turn();
		told[0] = '\0';
		refuses = true;
		other.address = hosts[f].address;
		receive(&other);
		withdraw(&hosts[f]);
		turn();
		refuses = false;
		snprintfrr(title, sizeof(title),
			   "behind the wait, %s: a route that cannot be sent takes the old one along",
			   family[f]);
		check(title, "+route 192.0.2.3, -route of any leaf");
		clean_up(&hosts[f]);
	}
}

static void check_announced(const char *title, const struct route *r, const char *want)
{
	const char *got = announced_here(r);

	if (strmatch(got, want)) {
		printf("%s, announced here: OK\n", title);
		return;
	}
	printf("%s, announced here: failed\n  got:  %s\n  want: %s\n", title, got, want);
	failed = 1;
}

static void back_host_cases(void)
{
	char title[200];

	for (size_t f = 0; f < array_size(hosts); f++) {
		const struct route mac = { .leaf = 2, .number = 2 };
		struct route again = hosts[f];

		again.number = 2;
		for (size_t i = 0; i < array_size(back_cases) * 2; i++) {
			/* the word of the leaf that the host left came, or did not */
			bool withdrawn = i % 2 == 0;

			/* else the address of the life before is still the leaf's */
			if (back_cases[i / 2].mac_alone && !withdrawn)
				continue;
			wait_open();
			receive(&hosts[f]);
			turn();
			is_here(&hosts[f]);
			turn();
			if (withdrawn)
				withdraw(&hosts[f]);
			turn();
			told[0] = '\0';
			receive(back_cases[i / 2].mac_alone ? &mac : &again);
			turn();
			back_cases[i / 2].happens(&again);
			turn();
			snprintfrr(title, sizeof(title),
				   "in the wait, %s came here%s and goes back: %s", family[f],
				   withdrawn ? "" : " unnoticed", back_cases[i / 2].name);
			check(title, back_cases[i / 2].in_the_wait);
			check_announced(title, &again, "MAC, address");
			told[0] = '\0';
			wait_end();
			strlcat(title, ", the wait ends", sizeof(title));
			check(title, back_cases[i / 2].at_the_end);
			check_announced(title, &again, back_cases[i / 2].announced);
			clean_up(&again);
		}
	}
}

static void table_maps(void)
{
	struct route_map_index *index;

	route_map_index_get(route_map_get("DENY"), RMAP_DENY, 10);
	index = route_map_index_get(route_map_get("ELSEWHERE"), RMAP_PERMIT, 10);
	given("a map with next hops",
	      route_map_add_set(index, "ip next-hop", "192.0.2.9") == RMAP_COMPILE_SUCCESS &&
		      route_map_add_set(index, "ipv6 next-hop global", "::ffff:192.0.2.9") ==
			      RMAP_COMPILE_SUCCESS);
	index = route_map_index_get(route_map_get("METRIC"), RMAP_PERMIT, 10);
	given("a map with a metric",
	      route_map_add_set(index, "metric", "7") == RMAP_COMPILE_SUCCESS);
}

static void start(void)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	vrf_enable(vrf_get(RED_ID, "RED"));
	if (!committed("")) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	given("the instances", base && red);
	if (!bgp_zclient)
		bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_vni_add(base, bd_name(), l2_said(bd_name(), &vtep, RED_ID, mcast, 1100));
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });
	given("RED holds its L3VNI", red->l3vni == L3VNI);

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* a session of this restarter with a neighbor that did not restart */
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->flags, PEER_FLAG_GRACEFUL_RESTART);
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV | PEER_CAP_RESTART_ADV |
				    PEER_CAP_RESTART_RCV | PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	session(true, true);
	turn();
	told[0] = '\0';
}

/* A route of the bridge domain is in the queue to zebra. */
static bool waits_in(const struct evpn_bd *bd)
{
	struct bgp_bp_install_node *inode;

	frr_each (zebra_announce, &bm->zebra_announce_head, inode)
		if (inode->vpn == bd)
			return true;
	return false;
}

int main(int argc, char **argv)
{
	/* each line out at once, also before an abort */
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();
	table_maps();

	host_cases();
	back_host_cases();

	/* bgpd ends with a host on its way to zebra: what waits goes with its bridge domain */
	wait_open();
	receive(&hosts[0]);
	turn();
	wait_over();
	given("the host waits for its turn", waits_in(bd100) && !told[0]);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	printf("end.\n");
	model_process_shutdown();
	printf("bgpd ends with a host on its way to zebra: OK\n");
	return failed;
}
