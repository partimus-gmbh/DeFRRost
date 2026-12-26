// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which forms of MAC/IP and IP prefix routes an IP-VRF imports: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001, its neighbor 192.0.2.2,
 * the bridge domain bd100 (VNI 100) of the tenant RED, RED's IP-VRF of
 * L3VNI 4000 and the IP-VRF of L3VNI 4001 of the tenant BLUE, both with one
 * import route target. The neighbor's routes are UPDATE octets that go
 * through the parsers of the attributes and of the EVPN NLRI.
 *
 * Each form in both families, as a new route, when the tenant asks for its
 * routes again, and in the place of a route a tenant can use. A withdrawal
 * leaves no copy:
 * - RFC 9135 5.2: a MAC/IP route asks for symmetric forwarding by a second
 *   label. One label, or a second label of zero, stays in the bridge domain;
 * - RFC 9135 5.1, RFC 9136 3.2 and 4.4.1: over VXLAN a tenant sends to a
 *   router MAC. A route without one, or with one that is zero or a group
 *   address, is no route of the tenant;
 * - RFC 8365 6: a route that names encapsulations and not VXLAN is not for
 *   this node. The reserved tunnel type 0 names nothing;
 * - RFC 9136 3.2, Table 1: the overlay index of an IP prefix route with an
 *   ESI, or with a label of zero, has to be resolved, which bgpd does not do;
 * - an IP prefix route without an encapsulation belongs in the VPN table.
 * The bridge domain has its copy of every MAC/IP route.
 *
 * Each form again after the events that make the import ask once more: its
 * next hop comes back, the import route target comes back, the tenant strips
 * the symmetric attributes and accepts them again. A tenant that strips has
 * no MAC/IP route, and the IP prefix routes as before.
 *
 * Then the labels of a copy through a sequence of UPDATEs that differ in the
 * labels alone, a tenant without a VRF id, a tenant that asks again and
 * nothing changed, a router MAC that is this node's, the router MAC of a
 * route with a gateway IP, a copy that is removed and not reaped, two paths
 * of one host, a route that loses the tenant's route target, an inbound
 * policy that changes what the import reads, and the router MAC bgpd has for
 * the next hop of an Ethernet segment's hosts.
 */

#include <zebra.h>

#include <fcntl.h>

#include "command.h"
#include "frrevent.h"
#include "hash.h"
#include "printfrr.h"
#include "routemap.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID	   10
#define BLUE_ID	   11
#define UNDER_ID   12
#define L2VNI	   100
#define L3VNI	   4000
#define BLUE_L3VNI 4001
#define BASE_L3VNI 4002
#define NEIGHBOR   "192.0.2.2"
#define OTHER_VTEP "192.0.2.3"
#define POLICY	   "IMPORT"
#define ROUTES_RT  "65001:100 65001:4000"
#define MAX_ENCAPS 2
#define FAMILIES   2
/* the one route target of both tenants */
#define IMPORT_RT                                                                                 \
	"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":4000}]}}"
#define NO_ENCAP { -1, -1 }
#define VXLAN	 { BGP_ENCAP_TYPE_VXLAN, -1 }

static struct bgp *base, *red, *blue;
static struct evpn_bd *bd100;
static struct peer *from;
static int failed;

static const struct ethaddr peer_rmac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
static const struct ethaddr other_rmac = { .octet = { 0x02, 0, 0, 0, 3, 2 } };
static const struct ethaddr zero_rmac = {};
static const struct ethaddr multicast_rmac = { .octet = { 0x01, 0, 0x5e, 0, 0, 1 } };
static const struct ethaddr broadcast_rmac = { .octet = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };

/* What becomes of a route. */
enum due {
	IMPORTED,
	/* received, and no tenant has a copy */
	NOT_IMPORTED,
	/* treated as withdrawn at its receipt */
	WITHDRAWN,
};

/* One form of a route. */
struct form {
	const char *name;
	bool prefix_route;
	/* the labels of a MAC/IP route; an IP prefix route has one, l3label */
	uint8_t labels;
	vni_t l3label;
	/* NULL: without the community */
	const struct ethaddr *rmac;
	/* the tunnel types of its encapsulation communities, -1: none */
	int encaps[MAX_ENCAPS];
	/* these communities are not transitive: none of them counts */
	bool not_transitive;
	/* the tunnel type of its Tunnel Encapsulation attribute, 0: without */
	uint16_t attribute;
	/* its BGP next hop, NULL: the neighbor */
	const char *nexthop;
	/* without the route target of the tenants */
	bool foreign;
	const esi_t *esi;
	bool gateway;
	/* and it is another address */
	bool other_gateway;
	/* a site of origin, a community that a copy keeps */
	bool site;
	enum due due;
};

/* A form with its host or prefix. */
struct route {
	const struct form *form;
	uint8_t number;
	bool v6;
	/* another route distinguisher for the same host or prefix */
	bool other_rd;
};

static esi_t far_esi;
/* a MAC of this node, NULL: none that a route has */
static const struct ethaddr *local_mac;
/* the withdrawals of a tenant's copies from the VPN table */
static unsigned int withdrawals;

/* The stand-ins. */

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* zebra's name of the bridge domain bd100 of the vrf entry tenant, one name at a time. */
static const struct zapi_evpn_name *bd_name(const char *tenant)
{
	static struct zapi_evpn_name name;

	zapi_evpn_name_l2(&name, "dc", "bd100", tenant, L2VNI);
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

/* a gateway resolves */
static bool gateway_resolves = true;
/* the copies with a gateway that were valid when the word on it was asked for */
static unsigned int valid_when_asked;
/* the paths that the aggregates of the instances took in */
static unsigned int aggregated;

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	struct bgp_evpn_gateway unused;
	const bool gateway = bgp_path_evpn_gateway(pi, &unused);

	if (gateway && CHECK_FLAG(pi->flags, BGP_PATH_VALID))
		valid_when_asked++;
	return (struct bgp_path_nht_result){ .says = true, .valid = !gateway || gateway_resolves };
}

void __wrap_bgp_aggregate_increment(struct bgp *bgp, const struct prefix *p,
				    struct bgp_path_info *pi, afi_t a, safi_t safi)
{
	if (safi == SAFI_UNICAST)
		aggregated++;
	__real_bgp_aggregate_increment(bgp, p, pi, a, safi);
}

bool __wrap_bgp_mac_exist(const struct ethaddr *mac)
{
	return local_mac && !memcmp(mac, local_mac, ETH_ALEN);
}

void __wrap_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
				       struct bgp_path_info *path_vrf)
{
	withdrawals++;
	__real_vpn_leak_from_vrf_withdraw(to_bgp, from_bgp, path_vrf);
}

/* The frame. */

/* what a tenant's state sent to zebra again was: the segments' groups, then its routes */
static unsigned int replays[3];

static void given(const char *what, bool holds);

void __wrap_bgp_evpn_mh_zebra_replay_vrf(struct bgp *bgp_vrf)
{
	given("the groups before the routes that use them", !replays[1] && !replays[2]);
	replays[0]++;
}

void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t a, safi_t safi)
{
	replays[a == AFI_IP6 ? 2 : 1]++;
}

/* What zebra was told of a tenant's VTEPs, and of the groups that name them. */
struct told_group {
	uint32_t id;
	size_t size;
	struct ipaddr member[4];
};
static struct ipaddr told_neighbor[8];
static struct told_group told_group[8];
static size_t told_neighbors, told_groups;
/* no group ever named a VTEP without a neighbor */
static bool told_in_order;
/* each member of a group named RED's L3VNI, and brought no interface and no router MAC */
static bool told_by_name = true;
static unsigned int members_said, groups_said;
/* the members of the group that was said last */
static size_t said_size;

static bool neighbor_told(const struct ipaddr *vtep)
{
	for (size_t i = 0; i < told_neighbors; i++)
		if (ipaddr_is_same(&told_neighbor[i], vtep))
			return true;
	return false;
}

static void told_order_check(void)
{
	for (size_t i = 0; i < told_groups; i++)
		for (size_t j = 0; j < told_group[i].size; j++)
			if (!neighbor_told(&told_group[i].member[j]))
				told_in_order = false;
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;
	uint16_t command = stream_getw_from(s, ZEBRA_HEADER_SIZE - 2);
	struct zapi_evpn_name name;
	struct ipaddr vtep = {};
	struct zmsghdr hdr;
	size_t i;

	if (command != ZEBRA_EVPN_REMOTE_NH_ADD && command != ZEBRA_EVPN_REMOTE_NH_DEL)
		return __real_zclient_send_message(zclient);
	given("a next hop of RED's L3VNI",
	      zapi_parse_header(s, &hdr) && zapi_evpn_name_decode(s, &name) &&
		      zapi_evpn_name_same(&name, l3_name("RED", L3VNI)) &&
		      stream_get_ipaddr(s, &vtep));
	for (i = 0; i < told_neighbors; i++)
		if (ipaddr_is_same(&told_neighbor[i], &vtep))
			break;
	if (command == ZEBRA_EVPN_REMOTE_NH_ADD) {
		given("room for a neighbor", i < array_size(told_neighbor));
		told_neighbor[i] = vtep;
		if (i == told_neighbors)
			told_neighbors++;
	} else if (i < told_neighbors) {
		told_neighbor[i] = told_neighbor[--told_neighbors];
	}
	told_order_check();
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_zclient_nhg_send(struct zclient *zclient, int cmd,
						 struct zapi_nhg *api_nhg)
{
	struct told_group *g;
	size_t i;

	for (i = 0; i < told_groups; i++)
		if (told_group[i].id == api_nhg->id)
			break;
	if (cmd == ZEBRA_NHG_DEL) {
		if (i < told_groups)
			told_group[i] = told_group[--told_groups];
		return ZCLIENT_SEND_SUCCESS;
	}
	given("room for a group", i < array_size(told_group));
	groups_said++;
	said_size = api_nhg->nexthop_num;
	g = &told_group[i];
	*g = (struct told_group){ .id = api_nhg->id, .size = api_nhg->nexthop_num };
	given("room for its members", g->size <= array_size(g->member));
	for (size_t j = 0; j < g->size; j++) {
		const struct zapi_nexthop *nh = &api_nhg->nexthops[j];

		if (nh->type == NEXTHOP_TYPE_IPV6 || nh->type == NEXTHOP_TYPE_IPV6_IFINDEX)
			ipaddr_set_v6(&g->member[j], &nh->gate.ipv6);
		else
			ipaddr_set_v4(&g->member[j], nh->gate.ipv4);
		members_said++;
		if (!CHECK_FLAG(nh->flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED) ||
		    CHECK_FLAG(nh->flags, ZAPI_NEXTHOP_FLAG_EVPN) || nh->ifindex ||
		    nh->vrf_id != RED_ID || nh->evpn.own.vni != L3VNI ||
		    nh->evpn.target.encap != EVPN_ENCAP_NONE)
			told_by_name = false;
	}
	if (i == told_groups)
		told_groups++;
	told_order_check();
	return ZCLIENT_SEND_SUCCESS;
}

/* how often zebra is told of a route of RED: IPv4, IPv6 */
static unsigned int red_told[FAMILIES];

/* The queue of routes for zebra holds its paths and is not worked off here. */
void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
				    struct bgp *bgp, bool install, struct evpn_bd *vpn,
				    bool is_sync)
{
	if (bgp == red && !vpn)
		red_told[bgp_dest_get_prefix(dest)->family == AF_INET6]++;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* The work queue of one instance, run to its end: best paths, and removed paths reaped. */
static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

static void drain_all(void)
{
	drain(base);
	drain(red);
	drain(blue);
}

/* The keys. */

static void address_of(const struct route *r, struct prefix *p)
{
	char text[PREFIX_STRLEN];

	if (r->v6)
		snprintfrr(text, sizeof(text),
			   r->form->prefix_route ? "2001:db8:2:%x::/64" : "2001:db8:1::%x/128",
			   r->number);
	else
		snprintfrr(text, sizeof(text),
			   r->form->prefix_route ? "10.2.%u.0/24" : "10.1.1.%u/32", r->number);
	given("an address of a route", str2prefix(text, p) == 1);
}

static void key_of(const struct route *r, struct prefix_evpn *evp, struct prefix_rd *prd)
{
	uint32_t number = htonl((r->form->prefix_route ? L3VNI : L2VNI) + r->other_rd);
	struct ipaddr ip = {};
	struct prefix p;

	address_of(r, &p);
	if (r->v6)
		ipaddr_set_v6(&ip, &p.u.prefix6);
	else
		ipaddr_set_v4(&ip, p.u.prefix4);
	memset(evp, 0, sizeof(*evp));
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	if (r->form->prefix_route) {
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip = ip;
		evp->prefix.prefix_addr.ip_prefix_length = p.prefixlen;
	} else {
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac =
			(struct ethaddr){ .octet = { 0x02, 0, 0, r->v6, 4, r->number } };
		evp->prefix.macip_addr.ip = ip;
	}
	/* type 0: 65001:100 of the bridge domain, 65001:4000 of the IP-VRF, or one more */
	memset(prd, 0, sizeof(*prd));
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	prd->val[2] = 65001 >> 8;
	prd->val[3] = 65001 & 0xff;
	memcpy(prd->val + 4, &number, 4);
}

/* The wire. */

static void put_nlri(struct stream *s, const struct route *r)
{
	const struct form *f = r->form;
	const size_t bytes = r->v6 ? IPV6_MAX_BYTELEN : IPV4_MAX_BYTELEN;
	struct prefix gateway = {};
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct prefix p;

	key_of(r, &evp, &prd);
	address_of(r, &p);
	stream_putc(s, evp.prefix.route_type);
	if (f->prefix_route)
		stream_putc(s, 8 + 10 + 4 + 1 + bytes + bytes + 3);
	else
		stream_putc(s, 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3 * f->labels);
	stream_put(s, prd.val, 8);
	/* the ESI, Ethernet Tag 0 */
	stream_put(s, f->esi, ESI_BYTES);
	stream_putl(s, 0);
	if (f->prefix_route) {
		if (f->gateway)
			given("a gateway IP",
			      str2prefix(f->other_gateway ? (r->v6 ? "2001:db8:9::8" : "10.9.9.8")
							  : (r->v6 ? "2001:db8:9::9" : "10.9.9.9"),
					 &gateway) == 1);
		stream_putc(s, p.prefixlen);
		stream_put(s, &p.u, bytes);
		stream_put(s, &gateway.u, bytes);
		stream_put3(s, f->l3label);
		return;
	}
	stream_putc(s, 48);
	stream_put(s, &evp.prefix.macip_addr.mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &p.u, bytes);
	stream_put3(s, L2VNI);
	if (f->labels > 1)
		stream_put3(s, f->l3label);
}

static void put_as_community(struct stream *s, uint8_t sub_type, uint32_t number)
{
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, sub_type);
	stream_putw(s, 65001);
	stream_putl(s, number);
}

static void put_communities(struct stream *s, const struct form *f)
{
	if (!f->prefix_route)
		put_as_community(s, ECOMMUNITY_ROUTE_TARGET, L2VNI);
	if (!f->foreign)
		put_as_community(s, ECOMMUNITY_ROUTE_TARGET, L3VNI);
	if (f->site)
		put_as_community(s, ECOMMUNITY_SITE_ORIGIN, 77);
	for (size_t i = 0; i < array_size(f->encaps); i++) {
		if (f->encaps[i] < 0)
			continue;
		stream_putc(s, f->not_transitive ? ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS
						 : ECOMMUNITY_ENCODE_OPAQUE);
		stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
		stream_putl(s, 0);
		stream_putw(s, f->encaps[i]);
	}
	if (f->rmac) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
		stream_put(s, f->rmac, ETH_ALEN);
	}
}

/* second: another route of the same UPDATE, NULL for none */
static void put_attributes(struct stream *s, const struct route *r, const struct route *second)
{
	struct in_addr nexthop;
	size_t at;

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
	at = stream_get_endp(s);
	stream_putc(s, 0);
	put_communities(s, r->form);
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);

	if (r->form->attribute) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_ENCAP);
		stream_putc(s, 4);
		stream_putw(s, r->form->attribute);
		/* no sub-TLV */
		stream_putw(s, 0);
	}

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, r->form->nexthop ? r->form->nexthop : NEIGHBOR, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, r);
	if (second)
		put_nlri(s, second);
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
}

/* The neighbor sends r and, in the same UPDATE with the attributes of r, second. */
static void receive_both(const struct route *r, const struct route *second)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};
	int ret;

	stream_reset(s);
	put_attributes(s, r, second);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	ret = bgp_nlri_parse_evpn(from, &attr, &update, false);
	given("the EVPN NLRI of an UPDATE is taken",
	      update.length && (ret == BGP_NLRI_PARSE_OK || r->form->due == WITHDRAWN));
	bgp_attr_unintern_sub(&attr);
}

/* The neighbor sends r. */
static void receive(const struct route *r)
{
	receive_both(r, NULL);
}

/* Its removed paths are not reaped yet. */
static void withdraw_unreaped(const struct route *r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	stream_reset(s);
	put_nlri(s, r);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse_evpn(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
}

static void withdraw(const struct route *r)
{
	withdraw_unreaped(r);
	drain_all();
}

/* The tables. */

/* The one path of dest that is not removed, NULL for none. */
static struct bgp_path_info *live_path(struct bgp_dest *dest)
{
	struct bgp_path_info *pi, *found = NULL;

	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		given("one path of a route", !found);
		found = pi;
	}
	if (dest)
		bgp_dest_unlock_node(dest);
	return found;
}

/* The received path of r in the EVPN table. */
static struct bgp_path_info *received(const struct route *r)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(r, &evp, &prd);
	return live_path(bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
					      (struct prefix *)&evp, &prd));
}

/* The copy of r in the unicast table of tenant. */
static struct bgp_path_info *copy_in(struct bgp *tenant, const struct route *r)
{
	struct prefix p;

	address_of(r, &p);
	return live_path(bgp_node_lookup(tenant->rib[family2afi(p.family)][SAFI_UNICAST], &p));
}

/* The copy in RED of the path of r, which may be one of several paths of its host. */
static struct bgp_path_info *copy_of_path(const struct route *r)
{
	struct bgp_path_info *pi, *found = NULL, *parent = received(r);
	struct bgp_dest *dest;
	struct prefix p;

	address_of(r, &p);
	dest = bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra && pi->extra->vrfleak &&
		    pi->extra->vrfleak->parent == parent)
			found = pi;
	if (dest)
		bgp_dest_unlock_node(dest);
	return parent ? found : NULL;
}

/* The copy of the MAC/IP route r in bd100. */
static struct bgp_path_info *copy_in_domain(const struct route *r)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(r, &evp, &prd);
	return live_path(bgp_evpn_vni_ip_node_lookup(bd100->ip_table, &evp, NULL));
}

/* The last label of a copy, 0 for none. */
static vni_t label_of(const struct bgp_path_info *pi)
{
	uint8_t n = BGP_PATH_INFO_NUM_LABELS(pi);

	return n ? label2vni(&pi->extra->labels->label[n - 1]) : 0;
}

/* The events. */

static void l3vni_add_on(vni_t l3vni, vrf_id_t vrf_id, ifindex_t svi_ifindex)
{
	const char *entry = vrf_id == VRF_DEFAULT ? "default" : vrf_id == RED_ID ? "RED" : "BLUE";
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, vrf_id } };
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	bgp_model_evpn_l3vni_add(l3_name(entry, l3vni), vrf_id,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = vrr },
				 svi_ifindex);
}

static void l3vni_add(vni_t l3vni, vrf_id_t vrf_id)
{
	l3vni_add_on(l3vni, vrf_id, 1000);
}

/* RED loses its L3VNI and gets it again: it asks for every route it imports. */
static void red_asks_again(void)
{
	bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
	drain_all();
	l3vni_add(L3VNI, RED_ID);
	drain_all();
}

/* The next hop of a received path goes or comes back, as next hop tracking acts on it. */
static void nexthop_set(const struct route *r, bool up)
{
	struct bgp_path_info *pi = received(r);

	given("a received route whose next hop changes", !!pi);
	if (up)
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
}

/* The import route target of RED: the committed one, or one that no route has. */
static void import_rt_set(bool own)
{
	struct bgp_evpn_rt_config *want = bgp_evpn_rt_config_new();
	const struct bgp_evpn_cfgd_rt rt = {
		.type = BGP_EVPN_CFGD_RT_TYPE_AS2,
		.payload.as2_rt = { .as = 65001, .local_admin = own ? L3VNI : 9 },
	};

	bgp_evpn_cfgd_rt_slu_add(&want->cfgd_import, bgp_evpn_cfgd_rt_dup(&rt));
	bgp_evpn_vrf_rt_policy_apply(red, want, false, false);
	bgp_evpn_rt_config_free(want);
}

/* RED strips the symmetric attributes of MAC/IP routes, or accepts them. */
static void strip_set(bool strip)
{
	red->evpn_info->rt2_strip_symmetric = strip;
	bgp_evpn_vrf_rt2_receive_apply(red);
}

/* mac becomes one of this node, or (NULL) the one before is none any more. */
static void local_mac_set(const struct ethaddr *mac)
{
	const struct ethaddr *changed = mac ? mac : local_mac;

	local_mac = mac;
	bgp_evpn_self_mac_changed(changed);
}

/* The forms. */

static const struct form usable[] = {
	{ .name = "MAC/IP", .labels = 2, .l3label = L3VNI, .rmac = &peer_rmac, .encaps = VXLAN },
	{ .name = "IP prefix",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN },
};

static const struct form forms[] = {
	{ .name = "MAC/IP with two labels and a router MAC",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .due = IMPORTED },
	{ .name = "MAC/IP without an encapsulation",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = NO_ENCAP,
	  .due = IMPORTED },
	{ .name = "MAC/IP of the reserved tunnel type",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_RESERVED, -1 },
	  .due = IMPORTED },
	{ .name = "MAC/IP of VXLAN and MPLS",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_VXLAN, BGP_ENCAP_TYPE_MPLS },
	  .due = IMPORTED },
	{ .name = "MAC/IP with one label",
	  .labels = 1,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP with a second label of zero",
	  .labels = 2,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP without a router MAC",
	  .labels = 2,
	  .l3label = L3VNI,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP with a router MAC of zero",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &zero_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP with a multicast router MAC",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &multicast_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP with a broadcast router MAC",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &broadcast_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP of GRE alone",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, -1 },
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP of MPLS alone",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_MPLS, -1 },
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP of GRE and VXLAN",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, BGP_ENCAP_TYPE_VXLAN },
	  .due = IMPORTED },
	{ .name = "MAC/IP of GRE and MPLS",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, BGP_ENCAP_TYPE_MPLS },
	  .due = NOT_IMPORTED },
	{ .name = "MAC/IP of GRE in a community that is not transitive",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, -1 },
	  .not_transitive = true,
	  .due = IMPORTED },
	{ .name = "MAC/IP of VXLAN with the attribute of GRE",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .attribute = BGP_ENCAP_TYPE_GRE,
	  .due = IMPORTED },
	{ .name = "MAC/IP of GRE with the attribute of VXLAN",
	  .labels = 2,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, -1 },
	  .attribute = BGP_ENCAP_TYPE_VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix of GRE and VXLAN",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, BGP_ENCAP_TYPE_VXLAN },
	  .due = IMPORTED },
	{ .name = "IP prefix of GRE and MPLS",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, BGP_ENCAP_TYPE_MPLS },
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix of VXLAN in a community that is not transitive",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .not_transitive = true,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with the attribute of VXLAN alone",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = NO_ENCAP,
	  .attribute = BGP_ENCAP_TYPE_VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with a gateway IP and no encapsulation",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .encaps = NO_ENCAP,
	  .gateway = true,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with a label and a router MAC",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .due = IMPORTED },
	{ .name = "IP prefix of VXLAN and MPLS",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_VXLAN, BGP_ENCAP_TYPE_MPLS },
	  .due = IMPORTED },
	{ .name = "IP prefix with a gateway IP",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .encaps = VXLAN,
	  .gateway = true,
	  .due = IMPORTED },
	{ .name = "IP prefix with a gateway IP, of GRE alone",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .encaps = { BGP_ENCAP_TYPE_GRE, -1 },
	  .gateway = true,
	  .due = IMPORTED },
	{ .name = "IP prefix without an encapsulation",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = NO_ENCAP,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix of the reserved tunnel type",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_RESERVED, -1 },
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix without a router MAC",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with a router MAC of zero",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &zero_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with a label of zero",
	  .prefix_route = true,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with an ESI",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = VXLAN,
	  .esi = &far_esi,
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix of GRE alone",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .encaps = { BGP_ENCAP_TYPE_GRE, -1 },
	  .due = NOT_IMPORTED },
	{ .name = "IP prefix with a multicast router MAC",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &multicast_rmac,
	  .encaps = VXLAN,
	  .due = WITHDRAWN },
	{ .name = "IP prefix with nothing to forward by",
	  .prefix_route = true,
	  .encaps = VXLAN,
	  .due = WITHDRAWN },
	{ .name = "IP prefix with an ESI and a gateway IP",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .encaps = VXLAN,
	  .esi = &far_esi,
	  .gateway = true,
	  .due = WITHDRAWN },
};

static void form_check(const struct route *r, const char *when)
{
	const enum due due = r->form->due;
	char name[200];

	given("a received route is stored", !!received(r) == (due != WITHDRAWN));
	snprintfrr(name, sizeof(name), "%s, %s, %s", r->form->name, r->v6 ? "IPv6" : "IPv4", when);
	check(name, !!copy_in(red, r) == (due == IMPORTED));
}

/* The neighbor withdraws r: no copy is left. */
static void withdrawn_check(const struct route *r, const char *when)
{
	char name[200];

	withdraw(r);
	given("nothing received is left of a withdrawn route", !received(r));
	snprintfrr(name, sizeof(name), "%s, %s, withdrawn %s", r->form->name,
		   r->v6 ? "IPv6" : "IPv4", when);
	check(name, !copy_in(red, r));
}

static void form_cases(void)
{
	bool in_domain = true;

	for (size_t i = 0; i < array_size(forms); i++)
		for (int v6 = 0; v6 < FAMILIES; v6++) {
			const struct route first = { &forms[i], i + 1, v6 };
			/* another host or prefix: what the first may leave is not its copy */
			const struct route second = { &forms[i], i + 101, v6 };
			const struct route before = { &usable[forms[i].prefix_route], i + 101, v6 };

			receive(&first);
			form_check(&first, "new");
			drain_all();
			if (!forms[i].prefix_route && !copy_in_domain(&first))
				in_domain = false;
			red_asks_again();
			form_check(&first, "the tenant asks again");
			withdrawn_check(&first, "after it");

			receive(&before);
			given("the copy of a usable route", !!copy_in(red, &before));
			drain_all();
			receive(&second);
			form_check(&second, "in the place of a usable route");
			if (!forms[i].prefix_route && !copy_in_domain(&second))
				in_domain = false;
			drain_all();
			withdrawn_check(&second, "in the place of it");
		}
	check("the bridge domain has its copy of every MAC/IP route", in_domain);
}

/* What makes the import ask again, and each form after it. */
static void event_cases(void)
{
	for (size_t i = 0; i < array_size(forms); i++)
		for (int v6 = 0; v6 < FAMILIES; v6++) {
			/* a host or prefix of its own, see form_cases() */
			const struct route r = { &forms[i], i + 51, v6 };
			char name[200];

			if (forms[i].due == WITHDRAWN)
				continue;
			receive(&r);
			drain_all();
			nexthop_set(&r, false);
			given("no copy of a route without its next hop", !copy_in(red, &r));
			drain_all();
			nexthop_set(&r, true);
			form_check(&r, "its next hop comes back");
			drain_all();

			import_rt_set(false);
			given("no copy by another route target", !copy_in(red, &r));
			drain_all();
			import_rt_set(true);
			form_check(&r, "the import route target comes back");
			drain_all();

			strip_set(true);
			snprintfrr(name, sizeof(name), "%s, %s, the tenant strips", forms[i].name,
				   v6 ? "IPv6" : "IPv4");
			check(name, !!copy_in(red, &r) ==
					    (forms[i].prefix_route && forms[i].due == IMPORTED));
			drain_all();
			strip_set(false);
			form_check(&r, "the tenant accepts again");
			drain_all();
			withdraw(&r);
			given("nothing left of a withdrawn route", !received(&r));
		}
}

/* UPDATEs of one host that differ in nothing but their labels. */
static void label_cases(void)
{
	static const struct {
		const char *name;
		uint8_t labels;
		vni_t l3label;
	} steps[] = {
		{ "a second label", 2, L3VNI },	      { "then zero", 2, 0 },
		{ "then the first again", 2, L3VNI }, { "then none", 1, 0 },
		{ "then another", 2, 5000 },
	};
	char name[200];

	for (int v6 = 0; v6 < FAMILIES; v6++) {
		struct form f = usable[0];
		const struct route r = { &f, 200, v6 };

		for (size_t i = 0; i < array_size(steps); i++) {
			struct bgp_path_info *copy;

			f.labels = steps[i].labels;
			f.l3label = steps[i].l3label;
			receive(&r);
			copy = copy_in(red, &r);
			snprintfrr(name, sizeof(name), "the labels of a copy, %s: %s",
				   v6 ? "IPv6" : "IPv4", steps[i].name);
			check(name, steps[i].l3label ? copy && label_of(copy) == steps[i].l3label
						     : !copy);
			drain_all();
		}
		withdraw(&r);
	}
}

/*
 * RED and BLUE import by one route target. While one of them has no VRF id
 * the other has its copy, whichever of them the import comes to first.
 */
static void no_vrf_id_cases(void)
{
	struct {
		struct bgp *without;
		struct bgp *with;
		const char *name;
	} const pairs[] = {
		{ red, blue, "RED without a VRF id" },
		{ blue, red, "BLUE without a VRF id" },
	};
	char name[200];

	for (size_t i = 0; i < array_size(pairs); i++)
		for (size_t j = 0; j < array_size(usable); j++) {
			const struct route r = { &usable[j], 201 };
			vrf_id_t vrf_id = pairs[i].without->vrf_id;

			pairs[i].without->vrf_id = VRF_UNKNOWN;
			receive(&r);
			snprintfrr(name, sizeof(name), "%s: the %s route in the other tenant",
				   pairs[i].name, usable[j].name);
			check(name, !!copy_in(pairs[i].with, &r));
			pairs[i].without->vrf_id = vrf_id;
			withdraw(&r);
		}

	/* what a tenant without a VRF id has is removed all the same */
	for (size_t j = 0; j < array_size(usable); j++) {
		struct form f = usable[j];
		const struct route r = { &f, 205 };
		const char *kind = usable[j].name;

		receive(&r);
		drain_all();
		red->vrf_id = VRF_UNKNOWN;
		withdraw(&r);
		snprintfrr(name, sizeof(name), "the VRF id goes: the %s route withdrawn", kind);
		check(name, !copy_in(red, &r));
		red->vrf_id = RED_ID;

		receive(&r);
		drain_all();
		given("a copy again", !!copy_in(red, &r));
		red->vrf_id = VRF_UNKNOWN;
		f.l3label = BLUE_L3VNI;
		receive(&r);
		snprintfrr(name, sizeof(name),
			   "the VRF id goes: the %s route changes and stays usable", kind);
		check(name, !copy_in(red, &r));
		red->vrf_id = RED_ID;
		withdraw(&r);

		f = usable[j];
		receive(&r);
		drain_all();
		given("a copy once more", !!copy_in(red, &r));
		red->vrf_id = VRF_UNKNOWN;
		/* the labels alone change: no end under old communities comes first */
		f.labels = 1;
		f.l3label = 0;
		receive(&r);
		snprintfrr(name, sizeof(name),
			   "the VRF id goes: the %s route has no label of the tenant now", kind);
		check(name, !copy_in(red, &r));
		red->vrf_id = RED_ID;
		withdraw(&r);

		f = usable[j];
		bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
		red->vrf_id = VRF_UNKNOWN;
		receive(&r);
		drain_all();
		given("no copy without an L3VNI", !copy_in(red, &r));
		red->vrf_id = RED_ID;
		l3vni_add(L3VNI, RED_ID);
		snprintfrr(name, sizeof(name), "the L3VNI comes with the VRF id: the %s route",
			   kind);
		check(name, !!copy_in(red, &r));
		withdraw(&r);
	}
}

/*
 * A route whose router MAC is one of this node is not imported, with a
 * gateway IP or without. The MAC of a route with a gateway IP is not used:
 * the copy has none.
 */
static void own_mac_cases(void)
{
	static const struct form of_gateway = {
		.name = "IP prefix with a gateway IP and a router MAC",
		.prefix_route = true,
		.l3label = L3VNI,
		.rmac = &peer_rmac,
		.encaps = VXLAN,
		.gateway = true,
	};
	static const struct form *const kinds[] = { &usable[0], &usable[1], &of_gateway };
	struct ethaddr vrr = peer_rmac;
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	for (size_t i = 0; i < array_size(kinds); i++)
		for (int v6 = 0; v6 < FAMILIES; v6++) {
			const struct route r = { kinds[i], 206, v6 };
			const char *family = v6 ? "IPv6" : "IPv4";
			struct bgp_path_info *copy;
			char name[200];

			receive(&r);
			drain_all();
			copy = copy_in(red, &r);
			given("a copy of a usable route", !!copy);
			snprintfrr(name, sizeof(name), "%s, %s: the router MAC of the copy",
				   kinds[i]->name, family);
			check(name, !memcmp(bgp_attr_get_rmac(copy->attr),
					    kinds[i]->gateway ? &zero_rmac : &peer_rmac, ETH_ALEN));

			local_mac_set(&peer_rmac);
			snprintfrr(name, sizeof(name), "%s, %s: its router MAC becomes local",
				   kinds[i]->name, family);
			check(name, !copy_in(red, &r));
			drain_all();
			local_mac_set(NULL);
			snprintfrr(name, sizeof(name), "%s, %s: its router MAC is not local again",
				   kinds[i]->name, family);
			check(name, !!copy_in(red, &r));
			drain_all();

			bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID,
						 &(const struct zapi_evpn_l3_said){
							 .source = originator, .own = vrr },
						 1000);
			snprintfrr(name, sizeof(name), "%s, %s: the tenant takes its router MAC",
				   kinds[i]->name, family);
			check(name, !copy_in(red, &r));
			drain_all();
			l3vni_add(L3VNI, RED_ID);
			snprintfrr(name, sizeof(name), "%s, %s: the tenant has another one again",
				   kinds[i]->name, family);
			check(name, !!copy_in(red, &r));
			drain_all();
			withdraw(&r);
		}
}

/*
 * The copy of a route with a gateway IP: the gateway is all that it says of its next
 * hop, whatever addresses the VTEP had.
 */
static void gateway_cases(void)
{
	static const struct form form = { .name = "a gateway IP",
					  .prefix_route = true,
					  .l3label = L3VNI,
					  .rmac = &peer_rmac,
					  .encaps = VXLAN,
					  .gateway = true };
	static const struct in6_addr none;

	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		const struct route r = { &form, 211, v6 };
		const struct bgp_path_info *copy;
		struct bgp_path_info *parent;
		struct attr attr;
		char name[200];

		receive(&r);
		drain_all();
		parent = received(&r);
		given("a route with a gateway", !!parent);
		bgp_attr_dup_into(&attr, parent->attr);
		given("a global address",
		      inet_pton(AF_INET6, "2001:db8:1::1", &attr.mp_nexthop_global));
		given("a link local one", inet_pton(AF_INET6, "fe80::1", &attr.mp_nexthop_local));
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		attr.nh_lla_ifindex = 7;
		SET_FLAG(attr.nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		bgp_path_attr_set(parent->net, parent, bgp_attr_intern(&attr),
				  BGP_PATH_ATTR_SET_ROUTE);
		red_asks_again();
		copy = copy_in(red, &r);
		given("the copy", !!copy);
		snprintfrr(name, sizeof(name), "a gateway, %s: no address of the VTEP is left",
			   family);
		check(name,
		      !memcmp(&copy->attr->mp_nexthop_local, &none, sizeof(none)) &&
			      !copy->attr->nh_lla_ifindex &&
			      !CHECK_FLAG(copy->attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL) &&
			      copy->attr->mp_nexthop_len == (v6 ? IPV6_MAX_BYTELEN : 0) &&
			      (v6 || !memcmp(&copy->attr->mp_nexthop_global, &none, sizeof(none))));

		withdraw(&r);
	}
}

/* A copy that is removed and not reaped yet, and what comes next. */
static void unreaped_cases(void)
{
	for (size_t j = 0; j < array_size(usable); j++) {
		const char *kind = usable[j].name;
		struct form f = usable[j];
		const struct route r = { &f, 207 };
		struct bgp_path_info *copy;
		char name[200];

		receive(&r);
		drain_all();
		withdraw_unreaped(&r);
		given("a withdrawn copy", !copy_in(red, &r));
		f.l3label = 5000;
		f.rmac = &other_rmac;
		receive(&r);
		copy = copy_in(red, &r);
		snprintfrr(name, sizeof(name),
			   "removed and not reaped: the %s route with another label and router MAC",
			   kind);
		check(name, copy && label_of(copy) == 5000 &&
				    !memcmp(bgp_attr_get_rmac(copy->attr), &other_rmac, ETH_ALEN));
		drain_all();

		withdraw_unreaped(&r);
		f.rmac = NULL;
		receive(&r);
		snprintfrr(name, sizeof(name),
			   "removed and not reaped: the %s route without a router MAC", kind);
		check(name, !copy_in(red, &r));
		drain_all();

		f = usable[j];
		receive(&r);
		drain_all();
		given("a copy at rest", !!copy_in(red, &r));
		nexthop_set(&r, false);
		given("the end of a copy", !copy_in(red, &r));
		withdrawals = 0;
		withdraw_unreaped(&r);
		snprintfrr(name, sizeof(name),
			   "removed and not reaped: a second end of the %s route's copy", kind);
		check(name, !withdrawals && !copy_in(red, &r));
		drain_all();
	}
}

/*
 * Two paths of one host or prefix, under two route distinguishers. A tenant
 * has the copy of the one it can use, whichever came first and whichever goes.
 */
static void two_path_cases(void)
{
	for (size_t j = 0; j < array_size(usable); j++)
		for (int bad_first = 0; bad_first < 2; bad_first++) {
			const char *order = bad_first ? "after the other" : "before the other";
			struct form without = usable[j];
			const struct route good = { &usable[j], 208 };
			const struct route bad = { &without, 208, .other_rd = true };
			char name[200];

			without.rmac = NULL;
			receive(bad_first ? &bad : &good);
			drain_all();
			receive(bad_first ? &good : &bad);
			drain_all();
			given("two paths", received(&good) && received(&bad));
			snprintfrr(name, sizeof(name), "two paths, the usable %s route %s: %s",
				   usable[j].name, order, "it is imported");
			check(name, !!copy_of_path(&good));
			snprintfrr(name, sizeof(name), "two paths, the usable %s route %s: %s",
				   usable[j].name, order, "the other is not");
			check(name, !copy_of_path(&bad));

			withdraw(&bad);
			snprintfrr(name, sizeof(name), "two paths, the usable %s route %s: %s",
				   usable[j].name, order, "it stays when the other goes");
			check(name, !!copy_of_path(&good));
			receive(&bad);
			drain_all();
			withdraw(&good);
			snprintfrr(name, sizeof(name), "two paths, the usable %s route %s: %s",
				   usable[j].name, order, "no copy when it goes");
			check(name, !copy_in(red, &good));
			withdraw(&bad);
		}
}

/* An UPDATE takes the route target of the tenants from a route, the next one brings it. */
static void judged_check(const char *family, const char *what, unsigned int asked,
			 unsigned int taken)
{
	char name[200];

	snprintfrr(name, sizeof(name), "the word on a gateway, %s: %s", family, what);
	if (valid_when_asked != asked || aggregated != taken)
		printf("  %u valid before it, %u taken into the aggregates\n", valid_when_asked,
		       aggregated);
	/* both tenants import it */
	check(name, valid_when_asked == 2 * asked && aggregated == 2 * taken);
	valid_when_asked = aggregated = 0;
}

/*
 * A copy with a gateway IP is made and brought back as one that cannot be used, and
 * so is one that gets another gateway: nobody counts it before the word on that.
 */
static void judged_cases(bool v6)
{
	const char *family = v6 ? "IPv6" : "IPv4";
	struct form f = usable[1];
	const struct route r = { &f, 213, v6 };

	f.gateway = true;
	gateway_resolves = false;
	valid_when_asked = aggregated = 0;

	receive(&r);
	judged_check(family, "a new copy, it does not resolve", 0, 0);
	drain_all();

	withdraw_unreaped(&r);
	receive(&r);
	judged_check(family, "a copy that comes back, it does not resolve", 0, 0);
	withdraw(&r);

	gateway_resolves = true;
	receive(&r);
	judged_check(family, "a new copy, it resolves", 0, 1);
	drain_all();

	/* the word stands while the gateway is the same */
	f.l3label = 5000;
	receive(&r);
	judged_check(family, "another label", 1, 1);
	drain_all();

	gateway_resolves = false;
	f.other_gateway = true;
	receive(&r);
	judged_check(family, "another gateway, that one does not resolve", 0, 0);
	drain_all();

	f.gateway = false;
	receive(&r);
	drain_all();
	given("a copy without a gateway", !!copy_in(red, &r));
	valid_when_asked = aggregated = 0;
	f.gateway = true;
	receive(&r);
	judged_check(family, "a gateway where there was none, it does not resolve", 0, 0);
	gateway_resolves = true;
	withdraw(&r);
}

static void route_target_cases(void)
{
	for (size_t j = 0; j < array_size(usable); j++) {
		struct form f = usable[j];
		const struct route r = { &f, 209 };
		char name[200];

		receive(&r);
		given("a copy by the route target", !!copy_in(red, &r));
		drain_all();
		f.foreign = true;
		receive(&r);
		snprintfrr(name, sizeof(name), "the %s route loses the tenant's route target",
			   usable[j].name);
		check(name, !copy_in(red, &r));
		drain_all();
		f.foreign = false;
		receive(&r);
		snprintfrr(name, sizeof(name), "the %s route has the tenant's route target again",
			   usable[j].name);
		check(name, !!copy_in(red, &r));
		withdraw(&r);
	}
}

/* The neighbor's inbound route-map: the clauses up to one without a name, or (NULL) none. */
struct clause {
	const char *set;
	const char *value;
};

static void policy_set(enum route_map_type type, const struct clause *clauses)
{
	struct bgp_filter *filter = &from->filter[AFI_L2VPN][SAFI_EVPN];
	static char map_name[] = POLICY;
	struct route_map_index *index;

	if (ROUTE_MAP_IN(filter)) {
		route_map_delete(ROUTE_MAP_IN(filter));
		ROUTE_MAP_IN(filter) = NULL;
		ROUTE_MAP_IN_NAME(filter) = NULL;
	}
	if (!clauses)
		return;
	ROUTE_MAP_IN(filter) = route_map_get(map_name);
	ROUTE_MAP_IN_NAME(filter) = map_name;
	index = route_map_index_get(ROUTE_MAP_IN(filter), type, 10);
	for (; clauses->set; clauses++)
		given("a clause of the route-map",
		      route_map_add_set(index, clauses->set, clauses->value) ==
			      RMAP_COMPILE_SUCCESS);
}

/* The policy changes and the neighbor's routes are stored: they go through it again. */
static void stored_replay(void)
{
	given("the replay", bgp_soft_reconfig_in(from, AFI_L2VPN, SAFI_EVPN));
	drain_all();
}

static bool copy_has(const struct route *r, vni_t label, const struct ethaddr *rmac)
{
	const struct bgp_path_info *copy = copy_in(red, r);

	return copy && label_of(copy) == label &&
	       !memcmp(bgp_attr_get_rmac(copy->attr), rmac, ETH_ALEN);
}

static const struct clause none[] = { {} };
static const struct clause other_mac[] = { { "extcommunity evpn rmac", "02:00:00:00:03:02" }, {} };
static const struct clause group_mac[] = { { "extcommunity evpn rmac", "01:00:5e:00:00:01" }, {} };
/* the route targets come back, the router MAC does not */
static const struct clause zero_gateway[] = { { "evpn gateway-ip ipv4", "0.0.0.0" }, {} };
static const struct clause no_mac[] = { { "extcommunity", "none" },
					{ "extcommunity rt", ROUTES_RT },
					{} };

/* The import reads what the inbound policy left, not what the neighbor sent. */
static void policy_cases(void)
{
	static const struct clause no_label[] = { { "evpn rt2-mpls-label2", "none" }, {} };
	static const struct clause zero_label[] = { { "evpn rt2-mpls-label2", "0" }, {} };
	struct form f = usable[0], gateway = usable[1];
	const struct route host = { &f, 210 }, via = { &gateway, 210 };

	policy_set(RMAP_PERMIT, other_mac);
	f.rmac = NULL;
	receive(&host);
	check("a policy sets the router MAC of a route without one",
	      copy_has(&host, L3VNI, &other_rmac));
	withdraw(&host);
	f.rmac = &peer_rmac;
	receive(&host);
	drain_all();
	local_mac_set(&peer_rmac);
	check("the router MAC a policy replaced becomes local",
	      copy_has(&host, L3VNI, &other_rmac));
	drain_all();
	local_mac_set(&other_rmac);
	check("the router MAC a policy set becomes local", !copy_in(red, &host));
	drain_all();
	local_mac_set(NULL);
	check("the router MAC a policy set is not local again",
	      copy_has(&host, L3VNI, &other_rmac));
	withdraw(&host);

	policy_set(RMAP_PERMIT, no_mac);
	receive(&host);
	given("the route a policy took its communities from", !!received(&host));
	check("a policy takes the router MAC", !copy_in(red, &host));
	withdraw(&host);

	policy_set(RMAP_PERMIT, group_mac);
	gateway.gateway = true;
	receive(&via);
	check("a policy sets a group router MAC on a route with a gateway IP",
	      copy_has(&via, L3VNI, &zero_rmac));
	withdraw(&via);

	/* it stands for a gateway that nothing resolves, not for a route without one */
	gateway.gateway = false;
	policy_set(RMAP_PERMIT, zero_gateway);
	receive(&via);
	given("the route a policy gave a gateway IP of zero", !!received(&via));
	check("a policy sets a gateway IP of zero", !copy_in(red, &via));
	withdraw(&via);

	policy_set(RMAP_PERMIT, no_label);
	receive(&host);
	check("a policy takes the second label", !copy_in(red, &host));
	withdraw(&host);

	policy_set(RMAP_PERMIT, zero_label);
	receive(&host);
	check("a policy sets the second label to zero", !copy_in(red, &host));
	withdraw(&host);
	/*
	 * The setter writes an MPLS label where another tunnel type comes
	 * before VXLAN in the communities: the octets are those of VNI 1.
	 */
	f.encaps[0] = BGP_ENCAP_TYPE_GRE;
	f.encaps[1] = BGP_ENCAP_TYPE_VXLAN;
	receive(&host);
	check("a policy sets the second label of a route of GRE and VXLAN to zero",
	      copy_has(&host, 1, &peer_rmac));
	withdraw(&host);
	policy_set(RMAP_PERMIT, NULL);
}

/* The policy changes under a route: with a stored one at once, else by the next UPDATE. */
static void policy_change_cases(void)
{
	uint64_t *const flags = &from->af_flags[AFI_L2VPN][SAFI_EVPN];
	const struct route host = { &usable[0], 216 };

	receive(&host);
	drain_all();
	policy_set(RMAP_PERMIT, other_mac);
	red_asks_again();
	check("a policy changes, no route stored: the copy is that of the policy before",
	      copy_has(&host, L3VNI, &peer_rmac));
	receive(&host);
	check("a policy changes, no route stored: the neighbor sends the route again",
	      copy_has(&host, L3VNI, &other_rmac));
	policy_set(RMAP_DENY, none);
	receive(&host);
	check("a policy refuses the route", !copy_in(red, &host));
	drain_all();
	policy_set(RMAP_PERMIT, NULL);

	SET_FLAG(*flags, PEER_FLAG_SOFT_RECONFIG);
	receive(&host);
	drain_all();
	policy_set(RMAP_PERMIT, other_mac);
	stored_replay();
	check("a policy changes, the route stored: it sets another router MAC",
	      copy_has(&host, L3VNI, &other_rmac));
	policy_set(RMAP_PERMIT, no_mac);
	stored_replay();
	check("a policy changes, the route stored: it takes the router MAC", !copy_in(red, &host));
	policy_set(RMAP_PERMIT, NULL);
	stored_replay();
	check("a policy changes, the route stored: there is none",
	      copy_has(&host, L3VNI, &peer_rmac));
	withdraw(&host);
	UNSET_FLAG(*flags, PEER_FLAG_SOFT_RECONFIG);
}

/* The tenant asks for its routes and nothing changed: no copy is written again. */
static void nothing_changed_cases(void)
{
	char name[200];

	for (int site = 0; site < 2; site++)
		for (size_t j = 0; j < array_size(usable); j++) {
			struct form f = usable[j];
			const struct route r = { &f, 202 };
			struct bgp_path_info *copy;

			f.site = site;
			receive(&r);
			drain_all();
			copy = copy_in(red, &r);
			given("a copy at rest",
			      copy && !CHECK_FLAG(copy->net->flags, BGP_NODE_PROCESS_SCHEDULED));
			bgp_evpn_vrf_install_routes(red);
			snprintfrr(name, sizeof(name),
				   "nothing changed: the copy of the %s route %s a kept community",
				   f.name, site ? "with" : "without");
			check(name,
			      copy_in(red, &r) == copy &&
				      !CHECK_FLAG(copy->net->flags, BGP_NODE_PROCESS_SCHEDULED));
			drain_all();
			withdraw(&r);
		}
}

/* The router MAC that bgpd holds for the tunnel address vtep in RED. */
static bool answer_is(const struct route *r, enum evpn_vrf_import_answer want, bool want_copy)
{
	enum evpn_vrf_import_answer answer;
	struct ethaddr rmac;
	bool copy;

	return bgp_evpn_vrf_import_ask(red, received(r), &answer, &rmac, &copy) &&
	       answer == want && copy == want_copy;
}

/*
 * A host of the site of origin of this node, whose segment becomes local while
 * the site keeps it out of every tenant. The site goes: the segment answers.
 */
static void own_site_cases(void)
{
	struct ecommunity *site = ecommunity_str2com("65001:77", ECOMMUNITY_SITE_ORIGIN, 0);
	struct form f = usable[0];
	const struct route r = { &f, 222 };
	struct ipaddr vtep;
	esi_t esi;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:0a", &esi);
	f.site = true;
	f.esi = &esi;
	receive(&r);
	drain_all();
	given("the answer import", answer_is(&r, EVPN_VRF_IMPORT, true));
	bgp_evpn_handle_global_macvrf_soo_change(base, site);
	drain_all();
	check("the site of origin becomes the node's own",
	      answer_is(&r, EVPN_VRF_IMPORT_OWN_SITE, false));
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false);
	bgp_evpn_local_es_evi_add(base, &esi, L2VNI, &(struct zapi_evpn_es_evi){ .number = 1 });
	red_asks_again();
	check("its segment becomes local meanwhile",
	      answer_is(&r, EVPN_VRF_IMPORT_OWN_SITE, false));
	bgp_evpn_handle_global_macvrf_soo_change(base, NULL);
	drain_all();
	check("the site of origin is another one again",
	      answer_is(&r, EVPN_VRF_IMPORT_LOCAL_SEGMENT, false));
	bgp_evpn_local_es_evi_del(base, &esi, L2VNI);
	bgp_evpn_local_es_del(base, &esi);
	drain_all();
	check("its segment is not local again", answer_is(&r, EVPN_VRF_IMPORT, true));
	withdraw(&r);
}

/*
 * The L3VNI's message comes again. Nothing that zebra has of RED names the SVI,
 * so with another number of it nothing goes out again.
 */
static void underlay_cases(const char *underlay)
{
	const struct route r = { &usable[0], 222 };
	struct bgp_path_info own = { .peer = base->peer_self };
	char name[96];

	receive(&r);
	own.net = received(&r)->net;
	snprintfrr(name, sizeof(name), "%s: the VTEP of a received route is reached there",
		   underlay);
	check(name, evpn_path_underlay_vrf(received(&r)) == base);
	snprintfrr(name, sizeof(name), "%s: a route of this node is of the same underlay",
		   underlay);
	check(name, evpn_path_underlay_vrf(&own) == base);
	withdraw(&r);
	drain_all();
}

static void svi_number_cases(void)
{
	struct form f = usable[0], kept = usable[0];
	const struct route r = { &f, 220 }, s = { &kept, 221 };
	static const struct {
		const char *name;
		ifindex_t number;
	} adds[] = {
		{ "the same number", 1000 },
		{ "another number", 1001 },
		{ "the other number again", 1001 },
		{ "the first number", 1000 },
	};
	char name[200];
	bool quiet;

	kept.site = true;
	receive(&r);
	receive(&s);
	drain_all();
	for (size_t i = 0; i < array_size(adds); i++) {
		memset(replays, 0, sizeof(replays));
		l3vni_add_on(L3VNI, RED_ID, adds[i].number);
		quiet = work_queue_empty(red->process_queue);
		snprintfrr(name, sizeof(name), "the L3VNI is added with %s of its SVI",
			   adds[i].name);
		check(name, quiet && !replays[0] && !replays[1] && !replays[2] &&
				    red->l3vni_svi_ifindex == adds[i].number);
		drain_all();
	}
	withdraw(&r);
	withdraw(&s);
}

static const struct ethaddr *vtep_rmac(const char *vtep, bool v6)
{
	char mapped[INET6_ADDRSTRLEN];
	const struct bgp_evpn_nh *nh;
	struct bgp_evpn_nh key = {};

	/* the next hop of an IPv6 host is the IPv4 one, mapped */
	snprintfrr(mapped, sizeof(mapped), "::ffff:%s", vtep);
	given("a next hop", str2ipaddr(v6 ? mapped : vtep, &key.ip) == 0);
	nh = hash_lookup(red->evpn_nh_table, &key);
	return nh ? &nh->rmac : &zero_rmac;
}

static const struct ethaddr *nexthop_rmac(bool v6)
{
	return vtep_rmac(NEIGHBOR, v6);
}

/* Three hosts of the segment esi, and which of them the next hop has its router MAC from. */
static void segment_choice_cases(esi_t *esi, bool v6)
{
	struct form f[3] = { usable[0], usable[0], usable[0] };
	const struct route host[3] = { { &f[0], 211, v6 }, { &f[1], 212, v6 }, { &f[2], 213, v6 } };
	const char *family = v6 ? "IPv6" : "IPv4";
	char name[200];

	for (size_t i = 0; i < array_size(f); i++)
		f[i].esi = esi;

	f[0].rmac = &multicast_rmac;
	receive(&host[0]);
	drain_all();
	receive(&host[1]);
	snprintfrr(name, sizeof(name),
		   "a segment's next hop, %s: a host with a router MAC after one with a group MAC",
		   family);
	check(name, !memcmp(nexthop_rmac(v6), &peer_rmac, ETH_ALEN));
	drain_all();
	withdraw(&host[0]);
	withdraw(&host[1]);

	f[0].rmac = &peer_rmac;
	f[1].rmac = NULL;
	f[2].rmac = &other_rmac;
	for (size_t i = 0; i < array_size(host); i++) {
		receive(&host[i]);
		drain_all();
	}
	snprintfrr(name, sizeof(name), "a segment's next hop, %s: the first router MAC stays",
		   family);
	check(name, !memcmp(nexthop_rmac(v6), &peer_rmac, ETH_ALEN));
	withdraw(&host[0]);
	snprintfrr(name, sizeof(name), "a segment's next hop, %s: its host goes, another has one",
		   family);
	check(name, !memcmp(nexthop_rmac(v6), &other_rmac, ETH_ALEN));

	f[2].nexthop = OTHER_VTEP;
	receive(&host[2]);
	snprintfrr(name, sizeof(name), "a segment's next hop, %s: the host moves to another one",
		   family);
	check(name, is_zero_mac(nexthop_rmac(v6)) &&
			    !memcmp(vtep_rmac(OTHER_VTEP, v6), &other_rmac, ETH_ALEN));
	drain_all();
	withdraw(&host[2]);
	withdraw(&host[1]);
}

/* A copy says whether its next hop is the group of its host's segment. */
static bool copy_uses_group(const struct route *r)
{
	const struct bgp_path_info *copy = copy_in(red, r);

	given("a copy of the host of a segment", !!copy);
	/* its VTEP has a router MAC entry by it exactly then */
	return copy->extra->evpn && copy->extra->evpn->mh_info &&
	       copy->extra->evpn->mh_info->nh_info && copy->extra->evpn->mh_info->nh_info->nh;
}

/* The segment joins RED and leaves it, and the groups are off and on again. */
static void segment_group_cases(esi_t *esi, bool v6)
{
	struct form f = usable[0], without = usable[0];
	const struct route r = { &f, 214, v6 }, bad = { &without, 215, v6 };
	const char *family = v6 ? "IPv6" : "IPv4";
	char name[200];

	f.esi = without.esi = esi;
	without.rmac = NULL;
	receive(&r);
	receive(&bad);
	drain_all();
	snprintfrr(name, sizeof(name), "a segment's group, %s: used", family);
	check(name, copy_uses_group(&r));
	bgp_evpn_local_es_evi_del(base, esi, L2VNI);
	drain_all();
	snprintfrr(name, sizeof(name), "a segment's group, %s: the segment leaves the tenant",
		   family);
	check(name, !copy_uses_group(&r));
	bgp_evpn_local_es_evi_add(base, esi, L2VNI, &(struct zapi_evpn_es_evi){ .number = 1 });
	drain_all();
	snprintfrr(name, sizeof(name), "a segment's group, %s: the segment joins the tenant",
		   family);
	check(name, copy_uses_group(&r));
	bgp_evpn_mh_use_l3nhg_change(false);
	drain_all();
	snprintfrr(name, sizeof(name), "a segment's group, %s: the groups off", family);
	check(name, !copy_uses_group(&r));
	snprintfrr(name, sizeof(name),
		   "a segment's group, %s: the groups off, a host without a router MAC", family);
	check(name, !copy_in(red, &bad));
	bgp_evpn_mh_use_l3nhg_change(true);
	drain_all();
	snprintfrr(name, sizeof(name), "a segment's group, %s: the groups on", family);
	check(name, copy_uses_group(&r));
	snprintfrr(name, sizeof(name),
		   "a segment's group, %s: the groups on, a host without a router MAC", family);
	check(name, !copy_in(red, &bad));
	withdraw(&bad);
	withdraw(&r);
	snprintfrr(name, sizeof(name), "a segment's group, %s: its members name the L3VNI", family);
	check(name, members_said && told_by_name);
}

static unsigned int paths_of_vtep(bool v6)
{
	char mapped[INET6_ADDRSTRLEN];
	const struct bgp_evpn_nh *nh;
	struct bgp_evpn_nh key = {};

	snprintfrr(mapped, sizeof(mapped), "::ffff:%s", NEIGHBOR);
	given("a next hop", str2ipaddr(v6 ? mapped : NEIGHBOR, &key.ip) == 0);
	nh = hash_lookup(red->evpn_nh_table, &key);
	return nh ? listcount(nh->pi_list) : 0;
}

/*
 * Only the host of a segment is reached by the segment's group, and only its
 * copy gives a VTEP of the group its router MAC. An IP prefix route in the
 * same UPDATE is on no segment.
 */
static void segment_one_update_cases(const esi_t *esi, bool v6)
{
	struct form f = usable[0], g = usable[1];
	const struct route host = { &f, 216, v6 }, net = { &g, 217, v6 };
	const char *family = v6 ? "IPv6" : "IPv4";
	char name[200];

	f.esi = esi;
	for (int order = 0; order < 2; order++) {
		if (order)
			receive_both(&net, &host);
		else
			receive_both(&host, &net);
		snprintfrr(name, sizeof(name),
			   "a segment's group, %s: a prefix route %s a host in one UPDATE", family,
			   order ? "before" : "after");
		check(name,
		      copy_uses_group(&host) && !copy_uses_group(&net) && paths_of_vtep(v6) == 1);
		drain_all();
		withdraw(&host);
		withdraw(&net);
	}
}

/* The groups of the segment in RED that are in zebra: bit 0 for IPv4 hosts, bit 1 for IPv6. */
static bool group_active(const esi_t *esi, bool v6)
{
	const struct bgp_evpn_es *es = bgp_evpn_es_find(esi);
	const struct bgp_evpn_es_vrf *es_vrf;
	struct listnode *node;

	given("the segment", !!es);
	for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, node, es_vrf))
		if (es_vrf->bgp_vrf == red)
			return CHECK_FLAG(es_vrf->flags, 1u << v6);
	given("the segment in the tenant", false);
	return false;
}

/*
 * The Ethernet A-D routes of the VTEP of r for esi in bd100 come or go, as the
 * install of selected ones acts on them.
 */
static void ad_tag_set(const esi_t *esi, const struct route *r, uint32_t tag, bool there)
{
	struct bgp_path_info *pi = received(r);
	struct ipaddr vtep = {};
	struct prefix_evpn evp;
	esi_t id = *esi;

	given("a route of the VTEP", !!pi);
	ipaddr_set_v4(&vtep, pi->attr->mp_nexthop_global_in);
	build_evpn_type1_prefix(&evp, tag, &id, vtep);
	if (there)
		bgp_evpn_remote_es_evi_add(base, bd100, &evp, pi);
	else
		bgp_evpn_remote_es_evi_del(base, bd100, &evp, pi);
	drain_all();
}

/* Per segment and per EVI: a VTEP is active with both. */
static void ad_route_set(const esi_t *esi, const struct route *r, bool there)
{
	ad_tag_set(esi, r, 0, there);
	ad_tag_set(esi, r, BGP_EVPN_AD_ES_ETH_TAG, there);
}

/* The host has a copy, and it goes to the group of its segment, which is in zebra. */
static bool uses_active_group(const struct route *r)
{
	struct bgp_path_info *copy = copy_in(red, r);
	uint32_t id;

	return copy && bgp_evpn_path_es_use_nhg(red, copy, &id) && id;
}

/*
 * A VTEP is in the group of a segment in RED while its Ethernet A-D routes say
 * so and a host gives RED a router MAC of it, for each family. The group has
 * this one VTEP: it is there while the VTEP is a member.
 */
static void segment_member_cases(void)
{
	const struct route carrier = { &usable[0], 223 };
	char name[200];
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0b", &esi);
	receive(&carrier);
	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		struct form f = usable[0], g = usable[0];
		const struct route host = { &f, 224, v6 }, second = { &g, 225, v6 };
		struct bgp_path_info *copy;

		f.esi = g.esi = &esi;
#define MEMBER_CHECK(what, ok)                                                                    \
	do {                                                                                      \
		snprintfrr(name, sizeof(name), "a VTEP of a segment, %s: %s", family, what);      \
		check(name, ok);                                                                  \
		drain_all();                                                                      \
	} while (0)
		ad_route_set(&esi, &carrier, true);
		MEMBER_CHECK("no host, no group", !group_active(&esi, v6));
		receive(&host);
		MEMBER_CHECK("its first host starts the group",
			     group_active(&esi, v6) && uses_active_group(&host));
		MEMBER_CHECK("not the one of the other family", !group_active(&esi, !v6));
		f.labels = 1;
		receive(&host);
		MEMBER_CHECK("its only host loses the second label",
			     !copy_in(red, &host) && !group_active(&esi, v6));
		f.labels = 2;
		receive(&host);
		MEMBER_CHECK("the second label is back",
			     group_active(&esi, v6) && uses_active_group(&host));
		receive(&second);
		drain_all();
		withdraw(&host);
		MEMBER_CHECK("one of its two hosts goes",
			     group_active(&esi, v6) && uses_active_group(&second));
		ad_route_set(&esi, &carrier, false);
		MEMBER_CHECK("its Ethernet A-D route goes",
			     copy_in(red, &second) && !uses_active_group(&second));
		ad_route_set(&esi, &carrier, true);
		MEMBER_CHECK("its Ethernet A-D route comes back",
			     group_active(&esi, v6) && uses_active_group(&second));
		bgp_evpn_mh_use_l3nhg_change(false);
		MEMBER_CHECK("the groups off", !copy_uses_group(&second) && !paths_of_vtep(v6));
		bgp_evpn_mh_use_l3nhg_change(true);
		MEMBER_CHECK("the groups on", group_active(&esi, v6) && uses_active_group(&second));
		red_asks_again();
		MEMBER_CHECK("the tenant asks again",
			     group_active(&esi, v6) && uses_active_group(&second));
		copy = copy_in(red, &second);
		given("a copy", copy && !copy->extra->vrfleak->bgp_orig);
		copy->extra->vrfleak->bgp_orig = blue;
		MEMBER_CHECK("a route leaked from another VRF uses no group",
			     bgp_evpn_path_answers_group(copy, NULL) == BGP_EVPN_ES_GROUP_NONE);
		copy->extra->vrfleak->bgp_orig = NULL;
		copy = copy_in_domain(&second);
		MEMBER_CHECK("nor does the copy in the bridge domain",
			     copy && bgp_evpn_path_answers_group(copy, NULL) ==
					     BGP_EVPN_ES_GROUP_NONE);
		withdraw(&second);
		MEMBER_CHECK("its last host goes", !group_active(&esi, v6));
		ad_route_set(&esi, &carrier, false);
	}
#undef MEMBER_CHECK
	withdraw(&carrier);
}

/* How often zebra was told of a group since groups_said was 0, and the last one's members */
static void check_group_said(const char *family, const char *what, unsigned int often, size_t size)
{
	char name[200];

	drain_all();
	snprintfrr(name, sizeof(name), "a group is said, %s: %s", family, what);
	if (groups_said != often || said_size != size)
		printf("  said %u times, %zu members the last time\n", groups_said, said_size);
	check(name, groups_said == often && said_size == size);
	groups_said = 0;
}

/*
 * A second leaf of a segment comes, gets a host and goes. zebra is told of the
 * group when its members are others than it was told, and of nothing else: the
 * leaf is one from its first router MAC on.
 */
static void segment_said_cases(void)
{
	struct form far = usable[0];
	const struct route carrier = { &usable[0], 228 }, other = { &far, 229 };
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:10", &esi);
	far.nexthop = OTHER_VTEP;
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a zebra", bgp_zclient->sock >= 0);
	receive(&carrier);
	receive(&other);
	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		struct form f = usable[0], g = far;
		const struct route host = { &f, 230, v6 }, second = { &g, 231, v6 };

		f.esi = g.esi = &esi;
		ad_route_set(&esi, &carrier, true);
		groups_said = 0;
		receive(&host);
		check_group_said(family, "with its first leaf", 1, 1);
		ad_route_set(&esi, &other, true);
		check_group_said(family, "not for a leaf without a router MAC", 0, 1);
		receive(&second);
		check_group_said(family, "once for the leaf's router MAC", 1, 2);
		ad_route_set(&esi, &other, false);
		check_group_said(family, "once without a leaf that goes", 1, 1);
		ad_route_set(&esi, &other, true);
		check_group_said(family, "once for a leaf that is back with its hosts", 1, 2);
		withdraw(&second);
		check_group_said(family, "once without the leaf that has no host", 1, 1);
		ad_route_set(&esi, &other, false);
		check_group_said(family, "not for the end of a leaf without a router MAC", 0, 1);
		withdraw(&host);
		ad_route_set(&esi, &carrier, false);
	}
	withdraw(&other);
	withdraw(&carrier);
	drain_all();
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/*
 * Zebra is told of a host route again when it goes by another way: with the
 * group of its own family, and not when the groups are off.
 */
static void segment_told_cases(void)
{
	const struct route carrier = { &usable[0], 226 };
	const struct bgp_evpn_es *es;
	char name[200];
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0c", &esi);
	receive(&carrier);
	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		struct form f = usable[0];
		const struct route host = { &f, 227, v6 };

		f.esi = &esi;
		ad_route_set(&esi, &carrier, true);
		receive(&host);
		drain_all();
		given("a host by the group of its segment", uses_active_group(&host));

		red_told[v6] = 0;
		ad_tag_set(&esi, &carrier, BGP_EVPN_AD_ES_ETH_TAG, false);
		snprintfrr(name, sizeof(name), "%s: the group ends, zebra is told of its host",
			   family);
		check(name, !group_active(&esi, v6) && red_told[v6]);
		red_told[v6] = 0;
		ad_tag_set(&esi, &carrier, BGP_EVPN_AD_ES_ETH_TAG, true);
		snprintfrr(name, sizeof(name), "%s: the group starts, zebra is told of its host",
			   family);
		check(name, uses_active_group(&host) && red_told[v6]);

		bgp_evpn_mh_use_l3nhg_change(false);
		drain_all();
		red_told[v6] = 0;
		es = bgp_evpn_es_find(&esi);
		ad_route_set(&esi, &carrier, false);
		given("the segment out of the tenant", !listcount(es->es_vrf_list));
		snprintfrr(name, sizeof(name),
			   "%s: the groups off, the segment leaves the tenant: not a word", family);
		check(name, copy_in(red, &host) && !red_told[v6]);
		ad_route_set(&esi, &carrier, true);
		given("the segment in the tenant", listcount(es->es_vrf_list) == 1);
		snprintfrr(name, sizeof(name),
			   "%s: the groups off, the segment joins the tenant: not a word", family);
		check(name, copy_in(red, &host) && !red_told[v6]);
		bgp_evpn_mh_use_l3nhg_change(true);
		withdraw(&host);
		ad_route_set(&esi, &carrier, false);
	}
	withdraw(&carrier);
}

/*
 * The bridge domain in the VRF of the EVPN instance: the tables of the bridge
 * domain and of the tenant are of one instance. The copy of a host in the
 * bridge domain is no route of the tenant and has no group.
 */
static void default_tenant_cases(void)
{
	const struct route carrier = { &usable[0], 228 };
	struct form f = usable[0];
	const struct route host = { &f, 229 };
	const struct bgp_evpn_es *es;
	struct bgp_path_info *copy;
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0d", &esi);
	f.esi = &esi;
	given("bd100 in the default VRF", bd100->bgp_vrf == base);
	receive(&carrier);
	ad_route_set(&esi, &carrier, true);
	receive(&host);
	drain_all();
	es = bgp_evpn_es_find(&esi);
	given("the segment in the default VRF", es && listcount(es->es_vrf_list) == 1);
	copy = copy_in_domain(&host);
	given("the copy in the bridge domain", !!copy);
	check("the default VRF a tenant: the copy in the bridge domain has no group",
	      bgp_evpn_path_answers_group(copy, NULL) == BGP_EVPN_ES_GROUP_NONE);
	bgp_evpn_mh_use_l3nhg_change(false);
	check("the default VRF a tenant, the groups off: nothing waits in the bridge domain",
	      !bgp_path_dest_selections_pending());
	bgp_evpn_mh_use_l3nhg_change(true);
	check("the default VRF a tenant, the groups on: nothing waits in the bridge domain",
	      !bgp_path_dest_selections_pending());
	withdraw(&host);
	ad_route_set(&esi, &carrier, false);
	withdraw(&carrier);
}

/*
 * EVPN in an underlay VRF and no BGP in the default VRF: an IP prefix route
 * without an encapsulation belongs in the VPN table, and there is none. The
 * tenant does not take it instead.
 */
static void no_default_instance_cases(void)
{
	static const struct form form = { .name = "for the VPN table",
					  .prefix_route = true,
					  .l3label = L3VNI,
					  .rmac = &peer_rmac,
					  .encaps = NO_ENCAP };
	char name[200];

	given("no default instance", !bgp_get_default());
	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		const struct route r = { &form, 230, v6 };

		receive(&r);
		drain_all();
		given("the route received", !!received(&r));
		snprintfrr(name, sizeof(name),
			   "no default instance, %s: a route for the VPN table has no copy",
			   family);
		check(name, answer_is(&r, EVPN_VRF_IMPORT_VPN_ROUTE, false) && !copy_in(red, &r) &&
				    !copy_in(blue, &r));
		red_asks_again();
		snprintfrr(name, sizeof(name),
			   "no default instance, %s: nor when the tenant asks again", family);
		check(name, answer_is(&r, EVPN_VRF_IMPORT_VPN_ROUTE, false) && !copy_in(red, &r));
		withdraw(&r);
		given("the route withdrawn", !received(&r));
	}
}

/* How many members the groups in zebra have, with one of them at most. */
static size_t told_members(void)
{
	given("one group at most", told_groups <= 1);
	return told_groups ? told_group[0].size : 0;
}

/* The copy of a host goes as a path of RED's own table, the import has no part in it. */
static void copy_goes_alone(const struct route *r)
{
	struct bgp_path_info *copy = copy_in(red, r);

	given("the copy of a host", !!copy);
	/* a leaked copy would hold it */
	vpn_leak_from_vrf_withdraw(base, red, copy);
	bgp_path_info_mark_for_delete(copy->net, copy);
	bgp_process(red, copy->net, copy, r->v6 ? AFI_IP6 : AFI_IP, SAFI_UNICAST);
	drain_all();
	given("the copy is gone", !copy_in(red, r));
}

/* A copy has another router MAC in place, without an end of the copy in front of it. */
static void copy_rmac_set(const struct route *r, const struct ethaddr *rmac)
{
	struct bgp_path_info *copy = copy_in(red, r);
	struct attr attr;

	given("the copy of a host", !!copy);
	bgp_attr_dup_into(&attr, copy->attr);
	bgp_attr_set_rmac(&attr, rmac);
	bgp_path_attr_set(copy->net, copy, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	bgp_evpn_path_nh_add(red, copy);
	bgp_evpn_path_nh_settle();
}

/* A host behind the Ethernet A-D routes of its VTEP: the VTEP is active, and joins with it. */
static void segment_join_cases(const struct route *host)
{
	const char *family = host->v6 ? "IPv6" : "IPv4";
	char name[200];

	receive(host);
	snprintfrr(name, sizeof(name), "a VTEP joins a group, %s: with its host", family);
	check(name, told_in_order && told_members() == 2 && told_neighbors == 2);
	copy_rmac_set(host, &other_rmac);
	snprintfrr(name, sizeof(name), "a VTEP joins a group, %s: the copy has another router MAC",
		   family);
	check(name, !memcmp(nexthop_rmac(host->v6), &other_rmac, ETH_ALEN));
	drain_all();
}

/* The event of the router MACs, if it is due. The others would end the session. */
static void rmac_event_run(void)
{
	struct event ev;

	if (!bgp_mh_info->t_nh_settle)
		return;
	ev = *bgp_mh_info->t_nh_settle;
	event_cancel(&bgp_mh_info->t_nh_settle);
	ev.func(&ev);
}

/*
 * A copy goes with its path and not by a step of the import: an event looks at
 * its VTEP then. The segment, the tenant or its next hops can end before it
 * runs. zebra is there, and keeps neither a group nor a neighbor of them.
 */
static void segment_event_cases(void)
{
	static const char *const what[] = {
		"the event runs",  "the segment leaves the tenant", "the segment's routes go",
		"the tenant ends", "the tenant's next hops end",
	};
	struct form far = usable[0];
	const struct route near_vtep = { &usable[0], 226 }, far_vtep = { &far, 227 };
	char name[200];
	esi_t esi;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0c", &esi);
	far.nexthop = OTHER_VTEP;
	receive(&near_vtep);
	receive(&far_vtep);
	drain_all();
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a zebra", bgp_zclient->sock >= 0);
	told_in_order = true;
	for (int v6 = 0; v6 < FAMILIES; v6++)
		for (size_t i = 0; i < array_size(what); i++) {
			struct form f = usable[0], g = far;
			const struct route host = { &f, 228, v6 }, other = { &g, 229, v6 };

			f.esi = g.esi = &esi;
			receive(&host);
			receive(&other);
			drain_all();
			ad_route_set(&esi, &near_vtep, true);
			ad_route_set(&esi, &far_vtep, true);
			given("both VTEPs in the group",
			      told_members() == 2 && told_neighbors == 2);

			copy_goes_alone(&host);
			given("an event", !!bgp_mh_info->t_nh_settle);
			if (i == 1)
				bgp_evpn_es_evi_vrf_deref(bd100);
			if (i == 2) {
				ad_route_set(&esi, &near_vtep, false);
				ad_route_set(&esi, &far_vtep, false);
			}
			if (i == 3)
				bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
			if (i == 4)
				bgp_evpn_nh_finish(red);
			rmac_event_run();
			snprintfrr(name, sizeof(name), "a copy goes without a step, %s: %s",
				   v6 ? "IPv6" : "IPv4", what[i]);
			if (!i)
				check(name, told_in_order && told_members() == 1 &&
						    told_neighbors == 1 &&
						    neighbor_told(&told_group[0].member[0]));
			else if (i == 4)
				check(name, !told_neighbors);
			else
				check(name, told_in_order && !told_groups && !told_neighbors);

			if (i == 1)
				bgp_evpn_es_evi_vrf_ref(bd100);
			if (i == 3)
				l3vni_add(L3VNI, RED_ID);
			if (i == 4)
				bgp_evpn_nh_init(red);
			drain_all();
			withdraw(&host);
			if (!i) {
				segment_join_cases(&host);
				withdraw(&host);
			}
			withdraw(&other);
			ad_route_set(&esi, &near_vtep, false);
			ad_route_set(&esi, &far_vtep, false);
			given("nothing left in zebra", !told_groups && !told_neighbors);
			told_in_order = true;
		}
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	withdraw(&near_vtep);
	withdraw(&far_vtep);
}

/* An Ethernet A-D route with an ESI of zero makes no group for the routes without a segment. */
static void segment_zero_cases(void)
{
	const struct route other = { &usable[0], 218 };
	char name[200];

	receive(&other);
	ad_route_set(zero_esi, &other, true);
	/* it has to be in the tenant */
	group_active(zero_esi, false);
	for (int v6 = 0; v6 < FAMILIES; v6++)
		for (size_t j = 0; j < array_size(usable); j++) {
			const struct route r = { &usable[j], 219, v6 };

			receive(&r);
			snprintfrr(name, sizeof(name),
				   "an Ethernet A-D route with an ESI of zero, %s: the %s route",
				   v6 ? "IPv6" : "IPv4", usable[j].name);
			check(name, !copy_uses_group(&r) && !paths_of_vtep(v6));
			drain_all();
			withdraw(&r);
		}
	ad_route_set(zero_esi, &other, false);
	withdraw(&other);
}

/*
 * RED's L3VNI ends while copies that the walk over the routes does not end have the
 * segment's next hop: their routes are hidden from that walk by hand, as ones that no
 * neighbor sent. zebra is told the end
 * of the next hop all the same, nothing of it while there is no L3VNI, and the next hop
 * again with each add of the L3VNI: zebra can have lost it before that.
 */
static void segment_left_over_cases(const esi_t *esi, bool v6)
{
	const char *family = v6 ? "IPv6" : "IPv4";
	struct form f = usable[0], g = usable[0];
	const struct route r = { &f, 205, v6 }, second = { &g, 206, v6 };
	char name[200];

	f.esi = g.esi = esi;
	g.rmac = &other_rmac;
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a zebra", bgp_zclient->sock >= 0);
	receive(&r);
	receive(&second);
	drain_all();
	given("zebra has the next hop", told_neighbors == 1);
	received(&r)->sub_type = received(&second)->sub_type = BGP_ROUTE_STATIC;
	bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
	snprintfrr(name, sizeof(name), "a next hop a copy still has, %s: zebra is told its end",
		   family);
	check(name, !told_neighbors);
	/* the cases behind this one ask for theirs, not for one left over here */
	told_neighbors = 0;
	drain_all();
	/* the router MAC would be that of the other copy now */
	copy_goes_alone(&r);
	snprintfrr(name, sizeof(name),
		   "a next hop a copy still has, %s: nothing is told of it without the L3VNI",
		   family);
	check(name, !told_neighbors);
	told_neighbors = 0;
	received(&r)->sub_type = received(&second)->sub_type = BGP_ROUTE_NORMAL;
	l3vni_add(L3VNI, RED_ID);
	drain_all();
	snprintfrr(name, sizeof(name), "a next hop a copy still has, %s: it is told again", family);
	check(name, told_neighbors == 1);
	told_neighbors = 0;
	l3vni_add(L3VNI, RED_ID);
	drain_all();
	snprintfrr(name, sizeof(name),
		   "a next hop a copy still has, %s: it is told with a repeated add too", family);
	check(name, told_neighbors == 1);
	withdraw(&r);
	withdraw(&second);
	drain_all();
	snprintfrr(name, sizeof(name), "a next hop a copy still has, %s: it goes with the route",
		   family);
	check(name, !told_neighbors);
	told_neighbors = 0;
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/*
 * The hosts of an Ethernet segment that is remote (local, in LACP bypass) and
 * linked to RED: zebra resolves the segment's next hop group by the MACs that
 * bgpd gives it for each VTEP. The MAC is one that a host's route has now.
 */
static void segment_rmac_cases(void)
{
	struct ipaddr vtep;
	esi_t esi;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:07", &esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, true);
	bgp_evpn_local_es_evi_add(base, &esi, L2VNI, &(struct zapi_evpn_es_evi){ .number = 1 });

	for (int v6 = 0; v6 < FAMILIES; v6++) {
		const char *family = v6 ? "IPv6" : "IPv4";
		struct form f = usable[0], g = usable[0];
		const struct route first = { &f, 203, v6 }, second = { &g, 204, v6 };
		char name[200];

		f.esi = g.esi = &esi;
		receive(&first);
		given("a copy of the host of a remote segment", !!copy_in(red, &first));
		snprintfrr(name, sizeof(name), "a segment's next hop, %s: the host's router MAC",
			   family);
		check(name, !memcmp(nexthop_rmac(v6), &peer_rmac, ETH_ALEN));
		drain_all();

		f.rmac = &other_rmac;
		receive(&first);
		snprintfrr(name, sizeof(name),
			   "a segment's next hop, %s: the host has another router MAC", family);
		check(name, !memcmp(nexthop_rmac(v6), &other_rmac, ETH_ALEN));
		drain_all();

		f.rmac = NULL;
		receive(&first);
		snprintfrr(name, sizeof(name), "a segment's next hop, %s: the host has none now",
			   family);
		check(name, is_zero_mac(nexthop_rmac(v6)));
		drain_all();
		withdraw(&first);

		receive(&first);
		drain_all();
		receive(&second);
		snprintfrr(name, sizeof(name),
			   "a segment's next hop, %s: a host with a router MAC after one without",
			   family);
		check(name, !memcmp(nexthop_rmac(v6), &peer_rmac, ETH_ALEN));
		drain_all();
		withdraw(&first);
		withdraw(&second);
		segment_choice_cases(&esi, v6);
		segment_group_cases(&esi, v6);
		segment_one_update_cases(&esi, v6);
		segment_left_over_cases(&esi, v6);
	}
	bgp_evpn_local_es_evi_del(base, &esi, L2VNI);
	bgp_evpn_local_es_del(base, &esi);
}

/*
 * zebra names the numbers of the groups behind the hosts of two segments, whose
 * routes one VTEP has. The router MAC of the VTEP comes with the first segment
 * that gets its numbers, and makes the VTEP a member for the second one too.
 */
static void segment_number_cases(void)
{
	const struct route carrier = { &usable[0], 231 };
	struct form f = usable[0], g = usable[0];
	const struct route host = { &f, 232 }, second = { &g, 233 };
	esi_t one, other;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0d", &one);
	str_to_esi("03:00:00:5e:00:53:00:00:00:0e", &other);
	f.esi = &one;
	g.esi = &other;
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a zebra", bgp_zclient->sock >= 0);
	told_in_order = true;
	receive(&carrier);
	ad_route_set(&one, &carrier, true);
	ad_route_set(&other, &carrier, true);
	receive(&host);
	receive(&second);
	drain_all();
	check("no numbers for groups yet: the hosts of two segments go by next hop",
	      copy_in(red, &host) && !copy_uses_group(&host) && copy_in(red, &second) &&
		      !copy_uses_group(&second) && !paths_of_vtep(false) && !told_groups);

	bgp_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1999 });
	drain_all();
	check("zebra names the numbers: each host goes by the group of its segment",
	      uses_active_group(&host) && uses_active_group(&second));
	check("zebra names the numbers: it has both groups, behind their neighbor",
	      told_groups == 2 && told_group[0].size == 1 && told_group[1].size == 1 &&
		      told_in_order);

	withdraw(&host);
	withdraw(&second);
	ad_route_set(&one, &carrier, false);
	ad_route_set(&other, &carrier, false);
	withdraw(&carrier);
	drain_all();
	check("the hosts of two segments go: zebra has no group", !told_groups && !told_neighbors);
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/* What the VRFs are for. */
struct setup {
	/* the VRF of the EVPN instance, its type, its linux-vrf statement and its L3VPN */
	const char *underlay;
	const char *type;
	const char *device;
	const char *l3vpn;
	/* the VRF of bd100 */
	const char *tenant;
	vrf_id_t tenant_id;
};

static void start(const struct setup *setup)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"%s\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"%s\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},\"frr-vrf:vrf\":[{"
		"\"name\":\"%s\",%s\"type\":\"%s\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"" NEIGHBOR "\",\"remote-as\":65001,\"address-family\":{"
		"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}%s},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000," IMPORT_RT "}}]}},{"
		"\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001," IMPORT_RT "}}]}}]}";
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;
	char json[4096];

	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	snprintfrr(json, sizeof(json), tree, setup->underlay, setup->tenant, setup->underlay,
		   setup->device, setup->type, setup->l3vpn);
	if (!model_committed(json)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_evpn();
	red = bgp_lookup_by_vrf_id(RED_ID);
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	given("the instances", base && red && blue);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_vni_add(base, bd_name(setup->tenant),
			       l2_said(bd_name(setup->tenant), &vtep, setup->tenant_id, mcast,
				       1100),
			       setup->tenant_id, 1100);
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	l3vni_add(L3VNI, RED_ID);
	l3vni_add(BLUE_L3VNI, BLUE_ID);
	if (*setup->l3vpn)
		l3vni_add(BASE_L3VNI, VRF_DEFAULT);
	given("the tenants hold their L3VNIs", red->l3vni == L3VNI && blue->l3vni == BLUE_L3VNI);

	str2sockunion(NEIGHBOR, &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
	str_to_esi("03:00:00:5e:00:53:00:00:00:08", &far_esi);
}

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
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	vrf_end("RED");
	vrf_end("BLUE");
}

int main(int argc, char **argv)
{
	static const struct setup separate = { .underlay = "default",
					       .type = "underlay",
					       .device = "",
					       .l3vpn = "",
					       .tenant = "RED",
					       .tenant_id = RED_ID };
	static const struct setup shared = {
		.underlay = "default",
		.type = "shared",
		.device = "",
		.l3vpn = ",\"frr-services:l3vpn\":{\"domain\":[{"
			 "\"name\":\"dc\",\"evpn\":{\"l3vni\":4002," IMPORT_RT "}}]}",
		.tenant = "default",
		.tenant_id = VRF_DEFAULT
	};
	static const struct setup under = { .underlay = "UNDER",
					    .type = "underlay",
					    .device = "\"linux-vrf\":\"UNDER\",",
					    .l3vpn = "",
					    .tenant = "RED",
					    .tenant_id = RED_ID };

	model_process_startup();
	start(&separate);

	segment_number_cases();
	form_cases();
	event_cases();
	label_cases();
	no_vrf_id_cases();
	nothing_changed_cases();
	own_mac_cases();
	gateway_cases();
	unreaped_cases();
	two_path_cases();
	judged_cases(false);
	judged_cases(true);
	route_target_cases();
	policy_cases();
	policy_change_cases();
	segment_rmac_cases();
	segment_zero_cases();
	segment_member_cases();
	segment_said_cases();
	segment_told_cases();
	segment_event_cases();
	svi_number_cases();
	own_site_cases();
	underlay_cases("underlay default");

	stop();
	start(&shared);
	default_tenant_cases();
	stop();
	vrf_enable(vrf_get(UNDER_ID, "UNDER"));
	start(&under);
	no_default_instance_cases();
	underlay_cases("underlay UNDER");
	stop();
	vrf_end("UNDER");
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
