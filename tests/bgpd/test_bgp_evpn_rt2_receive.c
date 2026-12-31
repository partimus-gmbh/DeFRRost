// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Whether an IP-VRF imports the MAC/IP routes of its peers: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001, its neighbor
 * 192.0.2.2, the bridge domain bd100 (VNI 100) of the tenant RED and RED's
 * IP-VRF of L3VNI 4000, both live by zebra's messages. The neighbor's
 * routes are UPDATE octets that go through the parser of the attributes
 * and of the EVPN NLRI:
 * - MAC/IP routes of an IPv4 and an IPv6 host with the L3VNI as second
 *   label, one with another second label (a downstream VNI), one whose
 *   Router's MAC a case makes a local MAC, one with one label, which no
 *   IP-VRF takes;
 * - IP prefix routes of both families.
 * All carry the route targets of bd100 and of RED's IP-VRF and one site of
 * origin.
 *
 * The promise, checked in full after every event: a tenant that strips
 * holds no copy of a MAC/IP route and every copy of an IP prefix route
 * that its other rules let in; one that accepts holds the copy of every
 * route they let in; the bridge domain holds its copy of every MAC/IP
 * route under both values. Where the site of origin of the MAC-VRFs is the
 * routes', neither holds a copy of a MAC/IP route, and the IP prefix routes
 * are as without it. No event but a new UPDATE changes the
 * attributes or the labels of a received path.
 *
 * Under both values as the start, every event and then every event: the
 * routes new or updated, withdrawn, their next hop unreachable and
 * reachable, the L3VNI deleted and added, the value set and unset, the
 * import route targets changed and back, the Router's MAC of a route local
 * and not, the site of origin of the MAC-VRFs the routes', another one and
 * none. The values and the route targets also in every pair inside one
 * hold of a commit. The value set and set back before the removed copies are
 * reaped. Then routes whose copy is not what an import would make now: an IP
 * prefix route that goes to the VPN table and has no copy in the tenant.
 * Then the hosts of a local Ethernet segment, of which no tenant holds a
 * copy: the host moved there, or the segment became local under it, with an
 * EVI or without one, or left LACP bypass, and what the tenant refers to when
 * the bridge domain of the segment goes and is back. Then hosts whose segment becomes
 * local or ends while their routes are unreachable, left out by the site of
 * origin or stored: once they are imported zebra and the tenant have them as
 * what the segment is, and the path selected is the one that wins with it. Then a segment that goes through
 * its states (not local, its port up or down, in LACP bypass or not) under a
 * host of this node, of a peer, of both and of two peers: what zebra was told
 * last, what this node advertises and what the tenant holds are what they are
 * for a host learned in the last state, and the attribute of a received path
 * is left alone. Then the nexthop group of the segment that comes and goes
 * under a host route of the tenant, and by what zebra has the host's route:
 * the last peer goes, the setting changes, zebra says the numbers of groups.
 * Then three paths of a host that beat each other in a circle. Then the value as the commit of
 * a tree writes it, alone and together with the import route targets.
 *
 * Then a segment of three other nodes, as zebra hears of it: from every state of
 * their A-D per ES routes (none, all-active, single-active) and A-D per EVI
 * routes every change of one, there and back. The messages to zebra are read
 * by a model of its member list. A member is a node with both routes. While one
 * imported A-D per ES route says single-active, also that of a node that is
 * no member, each member is told as one of a single-active segment. A segment
 * of which nobody says so sends what it sent without the flag: a message for
 * a node that becomes a member or stops, and none else.
 *
 * And routes of every type that come in one UPDATE: each has the segment it
 * names itself, whatever route stands before it.
 *
 * Last the tenant BLUE, with an L3VNI of its own, which imports RED's routes
 * and advertises them as its own IP prefix routes: the overlay index and the
 * segment of a received route say how to reach the VTEP or the gateway of that
 * route. The route that BLUE originates has none of them, but the gateway IP
 * that BLUE's own setting gives it, and the received route keeps its own. Then
 * the SVI of RED's L3VNI becomes another one: zebra has it for the routes of RED
 * and for those that BLUE forwards by it.
 *
 * And what the nodes of a segment say of each EVI, "primary" or "backup": by it
 * RED's hosts go to one of them, in bridge domains of both tenants.
 */

#include <zebra.h>

#include <fcntl.h>
#include <sys/wait.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#include "tests/helpers/c/fork_alone.h"

#define RED_ID	   10
#define BLUE_ID	   20
#define L2VNI	   100
#define L3VNI	   4000
#define BLUE_L3VNI 4001
/* the host whose segment changes */
#define CHANGING_HOST "10.1.1.8/32"

static struct bgp *base, *red, *blue;
static struct evpn_bd *bd100;
static struct peer *from;
static int failed;

/* what the events made of the process */
static bool reachable = true;
static bool mac_is_local;
static struct {
	bool held;
	bool l3vni;
	bool strip;
	bool own_rt;
	/* the site of origin of the MAC-VRFs is the routes' */
	bool own_site;
} now;

/* a second UPDATE of a route differs in its MED */
static uint32_t med;

static const struct ethaddr peer_rmac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
static const struct ethaddr moving_rmac = { .octet = { 0x02, 0, 0, 0, 3, 2 } };

/* One route of the neighbor. */
struct route {
	const char *name;
	/* the host of a MAC/IP route, the prefix of an IP prefix route */
	const char *address;
	uint8_t mac;
	bool prefix_route;
	/* the second label of a MAC/IP route (0: none), the label of an IP prefix route */
	vni_t l3label;
	const struct ethaddr *rmac;
	/* its Ethernet segment, NULL: none */
	const esi_t *esi;
	/* the gateway IP of an IP prefix route, NULL: none */
	const char *gateway;
	/* an IP prefix route without the encapsulation, it goes to the VPN table */
	bool vpn;
	/* one of the neighbor's paths of the route, 0: its only one */
	uint32_t path_id;
	/* 0: 100 */
	uint32_t local_pref;
	/* the neighbor knows the host by proxy */
	bool proxy;
	/* its next hop, NULL: 192.0.2.2 */
	const char *nexthop;
	/* the MAC Mobility sequence number of a MAC/IP route with an address */
	uint32_t seq;
	/* a MAC/IP route of a MAC alone under bd100's own RD: its MAC Mobility sequence number */
	uint32_t mobility;
	/* a MAC/IP route of a group MAC, which bgpd ignores */
	bool group;
	/* an EAD, IMET or Ethernet segment route with address as the originator, 0: none of them */
	uint8_t other_type;
	/* such an EAD route is for the whole segment, not for bd100 */
	bool per_es;
	/* under a Route Distinguisher of the node of its next hop */
	bool own_rd;
	/* the number of that Route Distinguisher, 0: by the kind of the route */
	uint8_t rd_number;
	/*
	 * The bridge domains of its route targets, up to a 0, of which an EAD route
	 * names the first one. NULL: bd100 alone
	 */
	const vni_t *vnis;
	/* its L2 attributes community (RFC 7432bis 7.11) by its control flags */
	bool l2_attributes;
	uint16_t l2_flags;
	/* its ESI Label communities, each by its flags */
	uint8_t esi_labels[2];
	unsigned int nr_esi_labels;

	/* the received path and what it held at the last check */
	struct bgp_path_info *pi;
	const struct attr *attr;
	const struct bgp_labels *labels;
};

static struct route routes[] = {
	{ .name = "MAC/IP IPv4",
	  .address = "10.1.1.1/32",
	  .mac = 1,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
	{ .name = "MAC/IP IPv6",
	  .address = "2001:db8:1::1/128",
	  .mac = 1,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
	{ .name = "MAC/IP of a downstream VNI",
	  .address = "10.1.1.2/32",
	  .mac = 2,
	  .l3label = 5000,
	  .rmac = &peer_rmac },
	{ .name = "MAC/IP with the moving Router's MAC",
	  .address = "10.1.1.3/32",
	  .mac = 3,
	  .l3label = L3VNI,
	  .rmac = &moving_rmac },
	{ .name = "MAC/IP with one label", .address = "10.1.1.4/32", .mac = 4 },
	{ .name = "IP prefix IPv4",
	  .address = "10.2.0.0/16",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
	{ .name = "IP prefix IPv6",
	  .address = "2001:db8:2::/48",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
};

/* The stand-ins. */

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
	/* an import is as valid as its source and has no entry of its own */
	return (struct bgp_path_nht_result){
		.says = true,
		.valid = reachable || pi->sub_type == BGP_ROUTE_IMPORTED,
	};
}

bool __wrap_bgp_mac_exist(const struct ethaddr *mac)
{
	return mac_is_local && !memcmp(mac, &moving_rmac, ETH_ALEN);
}

/* the copies withdrawn from a tenant */
static unsigned int withdrawn;

void __wrap_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
				       struct bgp_path_info *path_vrf)
{
	withdrawn++;
	__real_vpn_leak_from_vrf_withdraw(to_bgp, from_bgp, path_vrf);
}

/*
 * The imports of the paths a neighbor sent with an identifier. An import looks
 * at the segment of a path once, however many route targets the path has: the
 * segment is a fact of the path, not of a target.
 */
static unsigned int imported;

void __wrap_bgp_evpn_path_es_look(struct bgp_path_info *route)
{
	if (route->addpath_rx_id)
		imported++;
	__real_bgp_evpn_path_es_look(route);
}

/* The frame. */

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
/* What bgpd checks where an event has marked hosts, asked behind every one. */
static void none_owed(void)
{
	given("no selection of a bridge domain owed behind an event",
	      !bgp_path_dest_selections_pending());
}

static void drain(struct bgp *bgp)
{
	none_owed();
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The keys. */

static void rd_octets(uint8_t *out, const struct route *r)
{
	/* type 0: 65001:100 of the bridge domain, 65001:4000 of the IP-VRF */
	uint32_t number = htonl(r->prefix_route ? L3VNI : L2VNI);

	/* type 1: the node's address and a number for each kind of its routes */
	if (r->own_rd) {
		out[0] = 0;
		out[1] = RD_TYPE_IP;
		given("a next hop of a route", inet_pton(AF_INET, r->nexthop, out + 2) == 1);
		out[6] = 0;
		out[7] = r->rd_number ? r->rd_number : r->per_es ? 1 : 2;
		return;
	}
	out[0] = out[1] = 0;
	out[2] = 65001 >> 8;
	out[3] = 65001 & 0xff;
	memcpy(out + 4, &number, 4);
}

static void address_of(const struct route *r, struct prefix *p)
{
	given("an address of a route", str2prefix(r->address, p) == 1);
}

/* The Ethernet Tag of an EAD route. */
static uint32_t ead_tag(const struct route *r)
{
	return r->per_es ? BGP_EVPN_AD_ES_ETH_TAG : BGP_EVPN_AD_EVI_ETH_TAG;
}

static void key_of(const struct route *r, struct prefix_evpn *evp, struct prefix_rd *prd)
{
	struct prefix p;
	struct ipaddr ip = {};
	esi_t esi = {};

	address_of(r, &p);
	if (p.family == AF_INET)
		ipaddr_set_v4(&ip, p.u.prefix4);
	else
		ipaddr_set_v6(&ip, &p.u.prefix6);
	if (r->esi)
		esi = *r->esi;
	memset(evp, 0, sizeof(*evp));
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	if (r->other_type == BGP_EVPN_AD_ROUTE) {
		/* its key has no originator */
		ipaddr_set_v4(&ip, (struct in_addr){});
		build_evpn_type1_prefix(evp, ead_tag(r), &esi, ip);
	} else if (r->other_type == BGP_EVPN_IMET_ROUTE) {
		build_evpn_type3_prefix(evp, 0, &ip);
		/* a received one is keyed without the length */
		evp->prefix.imet_addr.ip_prefix_length = 0;
	} else if (r->other_type == BGP_EVPN_ES_ROUTE) {
		build_evpn_type4_prefix(evp, &esi, ip);
	} else if (r->prefix_route) {
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip = ip;
		evp->prefix.prefix_addr.ip_prefix_length = p.prefixlen;
	} else {
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac = (struct ethaddr){ .octet = { r->group ? 0x03 : 0x02,
									  0, 0, 0, 4, r->mac } };
		if (!r->mobility)
			evp->prefix.macip_addr.ip = ip;
	}
	memset(prd, 0, sizeof(*prd));
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	rd_octets(prd->val, r);
	if (r->mobility)
		*prd = *evpn_bd_held_rd(bd100);
}

/* The wire. */

static void put_label(struct stream *s, vni_t vni)
{
	stream_put3(s, vni);
}

/* The NLRI of r: route type, length and the route. */
static void put_nlri(struct stream *s, const struct route *r)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct prefix p;
	size_t bytes;
	size_t length;

	key_of(r, &evp, &prd);
	address_of(r, &p);
	bytes = p.family == AF_INET ? 4 : 16;
	if (r->other_type == BGP_EVPN_AD_ROUTE)
		length = 8 + 10 + 4 + 3;
	else if (r->other_type == BGP_EVPN_IMET_ROUTE)
		length = 8 + 4 + 1 + bytes;
	else if (r->other_type == BGP_EVPN_ES_ROUTE)
		length = 8 + 10 + 1 + bytes;
	else if (r->prefix_route)
		length = 8 + 10 + 4 + 1 + bytes + bytes + 3;
	else if (r->mobility)
		length = 8 + 10 + 4 + 1 + 6 + 1 + 3;
	else
		length = 8 + 10 + 4 + 1 + 6 + 1 + bytes + 3 + (r->l3label ? 3 : 0);
	if (r->path_id)
		stream_putl(s, r->path_id);
	stream_putc(s, evp.prefix.route_type);
	stream_putc(s, length);
	stream_put(s, prd.val, 8);
	/* the ESI, the Ethernet Tag */
	if (r->other_type != BGP_EVPN_IMET_ROUTE)
		stream_put(s, r->esi, ESI_BYTES);
	if (r->other_type != BGP_EVPN_ES_ROUTE)
		stream_putl(s, ead_tag(r));
	if (r->other_type == BGP_EVPN_AD_ROUTE) {
		put_label(s, r->per_es ? 0 : r->vnis ? r->vnis[0] : L2VNI);
		return;
	}
	if (r->other_type) {
		stream_putc(s, bytes * 8);
		stream_put(s, &p.u, bytes);
		return;
	}
	if (r->prefix_route) {
		stream_putc(s, p.prefixlen);
		stream_put(s, &p.u, bytes);
		memset(&p, 0, sizeof(p));
		given("a gateway IP", !r->gateway || str2prefix(r->gateway, &p) == 1);
		stream_put(s, &p.u, bytes);
		put_label(s, r->l3label);
		return;
	}
	stream_putc(s, 48);
	stream_put(s, &evp.prefix.macip_addr.mac, ETH_ALEN);
	stream_putc(s, r->mobility ? 0 : bytes * 8);
	stream_put(s, &p.u, r->mobility ? 0 : bytes);
	put_label(s, L2VNI);
	if (r->l3label)
		put_label(s, r->l3label);
}

static void put_rt(struct stream *s, uint32_t number)
{
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_ROUTE_TARGET);
	stream_putw(s, 65001);
	stream_putl(s, number);
}

/* The site of origin of every route. */
static void put_site(struct stream *s)
{
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, ECOMMUNITY_SITE_ORIGIN);
	stream_putw(s, 65001);
	stream_putl(s, 77);
}

/* The path attributes of an UPDATE as r wants them, up to its MP_REACH_NLRI. */
static void put_attributes(struct stream *s, const struct route *r)
{
	size_t at, start;

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, BGP_ORIGIN_IGP);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_AS_PATH);
	stream_putc(s, 0);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MULTI_EXIT_DISC);
	stream_putc(s, 4);
	stream_putl(s, med);

	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, r->local_pref ? r->local_pref : 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	start = stream_get_endp(s);
	if (!r->prefix_route && !r->vnis)
		put_rt(s, L2VNI);
	for (const vni_t *vni = r->vnis; vni && *vni; vni++)
		put_rt(s, *vni);
	put_rt(s, L3VNI);
	put_site(s);
	if (!r->vpn) {
		/* the encapsulation VXLAN */
		stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
		stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
		stream_putl(s, 0);
		stream_putw(s, BGP_ENCAP_TYPE_VXLAN);
	}
	if (r->rmac) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
		stream_put(s, r->rmac, ETH_ALEN);
	}
	if (r->mobility || r->seq) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY);
		stream_putw(s, 0);
		stream_putl(s, r->mobility ? r->mobility : r->seq);
	}
	for (unsigned int i = 0; i < r->nr_esi_labels; i++) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ESI_LABEL);
		stream_putc(s, r->esi_labels[i]);
		stream_putw(s, 0);
		stream_put3(s, 0);
	}
	if (r->l2_attributes) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_LAYER2_ATTR);
		stream_putw(s, r->l2_flags);
		stream_putw(s, 0);
		stream_putw(s, 0);
	}
	if (r->proxy) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ND);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_PROXY_FLAG);
		stream_put(s, NULL, 5);
	}
	stream_putc_at(s, at, stream_get_endp(s) - start);
}

/* The MP_REACH_NLRI up to its routes. Where its length stands, for reach_end(). */
static size_t reach_begin(struct stream *s, const struct route *r)
{
	struct in_addr nexthop;
	size_t at;

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, r->nexthop ? r->nexthop : "192.0.2.2", &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	return at;
}

static void reach_end(struct stream *s, size_t at)
{
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);
}

/* The neighbor sends the UPDATE that its stream holds. */
static void update_receive(void)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

/* The neighbor sends r. */
static void receive(const struct route *r)
{
	struct stream *s = from->connection->curr;
	size_t at;

	stream_reset(s);
	put_attributes(s, r);
	at = reach_begin(s, r);
	put_nlri(s, r);
	reach_end(s, at);
	update_receive();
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

/* What zebra hears. */

/* The last message to zebra about a host, as sent. */
struct told {
	struct ipaddr host;
	bool sent;
	uint16_t command;
	uint8_t flags;
	uint32_t seq;
	struct ipaddr vtep;
	size_t length;
	uint8_t octets[256];
};

static struct told told[64];

/* The routes told that name this node as the VTEP of a peer's host. */
static unsigned int told_of_itself;

static struct told *told_of_host(const struct ipaddr *host)
{
	for (size_t i = 0; i < array_size(told); i++) {
		if (!told[i].sent)
			told[i].host = *host;
		if (ipaddr_is_same(&told[i].host, host))
			return &told[i];
	}
	given("a place for the last message about a host", false);
	return NULL;
}

static struct told *told_of(const struct route *r)
{
	struct ipaddr host = {};
	struct prefix p;

	address_of(r, &p);
	if (p.family == AF_INET)
		ipaddr_set_v4(&host, p.u.prefix4);
	else
		ipaddr_set_v6(&host, &p.u.prefix6);
	return told_of_host(&host);
}

/* who reads each message to zebra beside that, NULL: nobody */
static void (*message_reader)(struct stream *s);

/* what a message to zebra comes to: a slow zebra leaves it in the buffer */
static enum zclient_send_status sent = ZCLIENT_SEND_SUCCESS;
/* the messages while it does, since somebody last looked */
static unsigned int buffered;
/* the program has no other bridge domain now */
static bool only_bd100 = true;

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;
	struct ipaddr host = {}, itself;
	struct zapi_evpn_name name;
	struct zmsghdr hdr;
	struct told *t;
	uint16_t bytes;

	buffered += sent == ZCLIENT_SEND_BUFFERED;
	if (message_reader) {
		message_reader(s);
		stream_set_getp(s, 0);
	}
	if (!zapi_parse_header(s, &hdr) ||
	    (hdr.command != ZEBRA_REMOTE_MACIP_ADD && hdr.command != ZEBRA_REMOTE_MACIP_DEL))
		return sent;
	given("the name of the bridge domain",
	      zapi_evpn_name_decode(s, &name) &&
		      (!only_bd100 || zapi_evpn_name_same(&name, bd_name())));
	stream_forward_getp(s, ETH_ALEN);
	bytes = stream_getw(s);
	if (bytes != IPV4_MAX_BYTELEN && bytes != IPV6_MAX_BYTELEN)
		return sent;
	host.ipa_type = bytes == IPV4_MAX_BYTELEN ? IPADDR_V4 : IPADDR_V6;
	stream_get(&host.ip, s, bytes);
	t = told_of_host(&host);
	memset(t, 0, sizeof(*t));
	t->host = host;
	t->sent = true;
	t->command = hdr.command;
	/*
	 * A withdrawal names the VTEP of the route before it. Of a host it was
	 * told about on this session zebra takes the one route, whatever it names.
	 */
	if (hdr.command == ZEBRA_REMOTE_MACIP_ADD) {
		t->length = stream_get_endp(s);
		given("the length of a message about a host", t->length <= sizeof(t->octets));
		memcpy(t->octets, STREAM_DATA(s), t->length);
		/* empty for a host on a segment, whose VTEP comes last */
		given("the VTEP of a message about a host", stream_get_ipaddr(s, &t->vtep));
		t->flags = stream_getc(s);
		t->seq = stream_getl(s);
		stream_forward_getp(s, ESI_BYTES + 1);
		given("the peer of a message about a host", stream_get_ipaddr(s, &t->vtep));
		str2ipaddr("192.0.2.1", &itself);
		if (!CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH) &&
		    ipaddr_is_same(&t->vtep, &itself))
			told_of_itself++;
	}
	return sent;
}

enum way { NO_ROUTE, BY_NEXT_HOP, BY_GROUP };

/* The last word to zebra about the changing host in RED's table. */
static struct {
	enum way way;
	uint32_t group;
} tenant_told;

/* who reads the routes and the nexthop groups of RED instead, NULL: nobody */
static void (*route_reader)(uint8_t cmd, const struct zapi_route *api);
static void (*group_reader)(int cmd, const struct zapi_nhg *api_nhg);

enum zclient_send_status __wrap_zclient_nhg_send(struct zclient *zclient, int cmd,
						 struct zapi_nhg *api_nhg)
{
	if (group_reader)
		group_reader(cmd, api_nhg);
	return ZCLIENT_SEND_SUCCESS;
}

/* An IPv4 and an IPv6 prefix that BLUE imports from RED */
#define IMPORTED_V4 "10.6.4.0/24"
#define IMPORTED_V6 "2001:db8:6:4::/64"

/* How often zebra is told of these two in a tenant, and the interface it was told last. */
struct routes_told {
	unsigned int routes[2];
	ifindex_t ifindex[2];
};
static struct routes_told red_told, blue_told;

static void routes_told_note(uint8_t cmd, const struct zapi_route *api)
{
	struct routes_told *t = api->vrf_id == RED_ID ? &red_told : &blue_told;
	bool v6 = api->prefix.family == AF_INET6;
	struct prefix p;

	str2prefix(v6 ? IMPORTED_V6 : IMPORTED_V4, &p);
	if ((api->vrf_id != RED_ID && api->vrf_id != BLUE_ID) || cmd != ZEBRA_ROUTE_ADD ||
	    !prefix_same(&api->prefix, &p))
		return;
	t->routes[v6]++;
	t->ifindex[v6] = api->nexthop_num == 1 ? api->nexthops[0].ifindex : 0;
}

enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	struct prefix host;

	if (route_reader && api->vrf_id == RED_ID) {
		route_reader(cmd, api);
		return ZCLIENT_SEND_SUCCESS;
	}
	routes_told_note(cmd, api);
	str2prefix(CHANGING_HOST, &host);
	if (api->vrf_id != RED_ID || !prefix_same(&api->prefix, &host))
		return __real_zclient_route_send(cmd, zclient, api);
	tenant_told.group = 0;
	if (cmd == ZEBRA_ROUTE_DELETE) {
		tenant_told.way = NO_ROUTE;
	} else if (CHECK_FLAG(api->message, ZAPI_MESSAGE_NHG)) {
		tenant_told.way = BY_GROUP;
		tenant_told.group = api->nhgid;
	} else {
		tenant_told.way = BY_NEXT_HOP;
	}
	return ZCLIENT_SEND_SUCCESS;
}

static bool queued(const struct bgp *bgp)
{
	return bgp->process_queue && !work_queue_empty(bgp->process_queue);
}

/*
 * The selections of both instances and the messages about them, to their end:
 * the turn of an EAD route in the queue to zebra is what makes its VTEP one of
 * the segment, and the hosts of the tenant are selected again.
 */
static void drain_to_zebra(void)
{
	do {
		drain(base);
		drain(red);
		event_cancel(&bm->t_bgp_zebra_route);
		bgp_zclient->zebra_buffer_write_ready();
	} while (event_is_scheduled(bm->t_bgp_zebra_route) || queued(base) || queued(red));
}

/* The tables. */

/* The path of dest that is not removed and that accept takes; how many in n. */
static struct bgp_path_info *live_path(struct bgp_dest *dest, const struct bgp_path_info *parent,
				       unsigned int *n)
{
	struct bgp_path_info *pi, *found = NULL;

	*n = 0;
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		(*n)++;
		if (!parent ||
		    (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->parent == parent))
			found = pi;
	}
	return found;
}

/* The received path of r in the EVPN table. */
static struct bgp_path_info *received(const struct route *r)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	unsigned int n;

	key_of(r, &evp, &prd);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, &prd);
	pi = live_path(dest, NULL, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return pi;
}

/* The copies of r in RED's unicast table: exactly due, each of the received path. */
static bool vrf_copies(const struct route *r, unsigned int due)
{
	struct bgp_path_info *pi;
	struct prefix p;
	struct bgp_dest *dest;
	unsigned int n;

	address_of(r, &p);
	dest = bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	pi = live_path(dest, r->pi, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return n == due && (!due || (r->pi && pi));
}

/* The same in the table of bd100. */
static bool bd_copies(const struct route *r, unsigned int due)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	unsigned int n;

	key_of(r, &evp, &prd);
	dest = bgp_evpn_vni_ip_node_lookup(bd100->ip_table, &evp, NULL);
	pi = live_path(dest, r->pi, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return n == due && (!due || (r->pi && pi));
}

/* What RED imports beside the value: the rules an accepting tenant has. */
static bool let_in(const struct route *r)
{
	return now.held && reachable && now.l3vni && now.own_rt &&
	       !(mac_is_local && r->rmac == &moving_rmac) && (r->prefix_route || !now.own_site) &&
	       r->l3label && r->rmac;
}

/* The promise for every route after what: false and a line where it is broken. */
static bool promise(const char *what, bool update)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(routes); i++) {
		struct route *r = &routes[i];
		struct bgp_path_info *pi = received(r);
		const char *broken = NULL;

		if (!!pi != now.held)
			broken = "the received path";
		else if (pi && !update && r->pi == pi &&
			 (r->attr != pi->attr ||
			  r->labels != (pi->extra ? pi->extra->labels : NULL)))
			broken = "the received path's attributes or labels";
		r->pi = pi;
		r->attr = pi ? pi->attr : NULL;
		r->labels = pi && pi->extra ? pi->extra->labels : NULL;
		if (!broken && !vrf_copies(r, let_in(r) && (r->prefix_route || !now.strip)))
			broken = "the copies in the tenant";
		if (!broken && !r->prefix_route &&
		    !bd_copies(r, now.held && reachable && !now.own_site))
			broken = "the copies in the bridge domain";
		if (!broken)
			continue;
		printf("  %s: %s of %s\n", what, broken, r->name);
		ok = false;
	}
	return ok;
}

/*
 * The events. Those after which RED asks for routes that were there before run the
 * walk that brings them too.
 */

static void l3vni_add(void)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = vrr });
	bgp_evpn_import_finish(base);
	now.l3vni = true;
}

static void l3vni_del(void)
{
	bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
	now.l3vni = false;
}

static void routes_receive(void)
{
	med++;
	for (size_t i = 0; i < array_size(routes); i++)
		receive(&routes[i]);
	now.held = true;
}

static void routes_withdraw(void)
{
	for (size_t i = 0; i < array_size(routes); i++)
		withdraw(&routes[i]);
	now.held = false;
}

/* The next hop of a received path, as evaluate_paths() acts on a change. */
static void path_nexthop_set(struct bgp_path_info *pi, bool up)
{
	if (up)
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
}

/* The next hop of the routes held. */
static void nexthop_set(bool up)
{
	bool change = reachable != up;

	reachable = up;
	for (size_t i = 0; change && i < array_size(routes); i++) {
		struct bgp_path_info *pi = received(&routes[i]);

		if (pi)
			path_nexthop_set(pi, up);
	}
}

static void nexthop_down(void)
{
	nexthop_set(false);
}

static void nexthop_up(void)
{
	nexthop_set(true);
}

static void strip(void)
{
	bgp_evpn_vrf_rt2_strip_symmetric_set(red, true);
	bgp_evpn_import_finish(base);
	now.strip = true;
}

static void accept_symmetric(void)
{
	bgp_evpn_vrf_rt2_strip_symmetric_set(red, false);
	bgp_evpn_import_finish(base);
	now.strip = false;
}

/* The import route targets of RED: another one alone, or the automatic one. */
static void import_rts_set(bool own)
{
	struct bgp_evpn_rt_config *want = bgp_evpn_rt_config_new();
	const struct bgp_evpn_cfgd_rt other = {
		.type = BGP_EVPN_CFGD_RT_TYPE_AS2,
		.payload.as2_rt = { .as = 65001, .local_admin = 9 },
	};

	if (!own)
		bgp_evpn_cfgd_rt_slu_add(&want->cfgd_import, bgp_evpn_cfgd_rt_dup(&other));
	bgp_evpn_vrf_rt_policy_apply(red, want, false, false);
	bgp_evpn_import_finish(base);
	bgp_evpn_rt_config_free(want);
	now.own_rt = own;
}

static void rt_other(void)
{
	import_rts_set(false);
}

static void rt_own(void)
{
	import_rts_set(true);
}

static void mac_local(void)
{
	mac_is_local = true;
	bgp_evpn_self_mac_changed(&moving_rmac);
}

static void mac_not_local(void)
{
	mac_is_local = false;
	bgp_evpn_self_mac_changed(&moving_rmac);
}

/* The site of origin of the MAC-VRFs: the routes', another one, none. */
static void site_set(const char *site)
{
	bgp_evpn_handle_global_macvrf_soo_change(base,
						 site ? ecommunity_str2com(site,
									   ECOMMUNITY_SITE_ORIGIN,
									   0)
						      : NULL);
}

static void site_own(void)
{
	site_set("65001:77");
	now.own_site = true;
}

static void site_other(void)
{
	site_set("65001:78");
	now.own_site = false;
}

static void site_none(void)
{
	site_set(NULL);
	now.own_site = false;
}

struct happening {
	const char *name;
	void (*act)(void);
	/* a new UPDATE: the received path may change */
	bool update;
};

static const struct happening events[] = {
	{ "the routes received", routes_receive, true },
	{ "the routes withdrawn", routes_withdraw, true },
	{ "the next hop unreachable", nexthop_down },
	{ "the next hop reachable", nexthop_up },
	{ "the L3VNI deleted", l3vni_del },
	{ "the L3VNI added", l3vni_add },
	{ "strip-symmetric", strip },
	{ "accept-symmetric", accept_symmetric },
	{ "another import route target", rt_other },
	{ "the import route target back", rt_own },
	{ "a Router's MAC local", mac_local },
	{ "the Router's MAC not local", mac_not_local },
	{ "the routes' site of origin", site_own },
	{ "another site of origin", site_other },
	{ "no site of origin", site_none },
};

/* One event and the promise after it, before and after the best paths ran. */
static bool step(const struct happening *e, const char *what)
{
	bool ok;

	e->act();
	ok = promise(what, e->update);
	drain(base);
	drain(red);
	return promise(what, false) && ok;
}

/* The routes held, everything up, the value as given: the start of a sequence. */
static void restart(bool stripping)
{
	nexthop_up();
	mac_not_local();
	site_none();
	rt_own();
	if (!now.l3vni)
		l3vni_add();
	routes_receive();
	if (stripping)
		strip();
	else
		accept_symmetric();
	given("the start of a sequence", promise("the start", true));
}

static const char *value_name(bool stripping)
{
	return stripping ? "strip-symmetric" : "accept-symmetric";
}

/* Under both values every event, and after it every event. */
static void event_cases(void)
{
	char name[200], what[200];
	bool ok;

	for (int stripping = 0; stripping < 2; stripping++)
		for (size_t i = 0; i < array_size(events); i++) {
			ok = true;
			for (size_t j = 0; j < array_size(events); j++) {
				restart(stripping);
				ok = step(&events[i], events[i].name) && ok;
				snprintfrr(what, sizeof(what), "%s, then %s", events[i].name,
					   events[j].name);
				ok = step(&events[j], what) && ok;
			}
			snprintfrr(name, sizeof(name), "%s: %s, then every event",
				   value_name(stripping), events[i].name);
			check(name, ok);
		}
}

/* Two changes of the import policy in one hold: the last ones decide at its release. */
static void hold_cases(void)
{
	static const struct happening policy[] = {
		{ "strip-symmetric", strip },
		{ "accept-symmetric", accept_symmetric },
		{ "another import route target", rt_other },
		{ "the import route target back", rt_own },
	};
	char name[200];

	for (int stripping = 0; stripping < 2; stripping++)
		for (size_t i = 0; i < array_size(policy); i++)
			for (size_t j = 0; j < array_size(policy); j++) {
				restart(stripping);
				snprintfrr(name, sizeof(name), "%s, in one hold: %s, then %s",
					   value_name(stripping), policy[i].name, policy[j].name);
				bgp_evpn_hold_take();
				policy[i].act();
				policy[j].act();
				bgp_evpn_hold_release();
				check(name, promise(name, false));
			}
}

static void value_set(bool stripping)
{
	if (stripping)
		strip();
	else
		accept_symmetric();
}

/* The value there and back, twice, while the copies it removed are not reaped. */
static void unreaped_cases(void)
{
	char name[200];
	bool ok;

	for (int stripping = 0; stripping < 2; stripping++) {
		restart(stripping);
		ok = true;
		for (int i = 0; i < 4; i++) {
			value_set(!now.strip);
			ok = promise(value_name(now.strip), false) && ok;
		}
		drain(base);
		drain(red);
		snprintfrr(name, sizeof(name), "%s: there and back before the copies are reaped",
			   value_name(stripping));
		check(name, promise("the best paths", false) && ok);
	}
}

/* A route beside the table: received, and whether RED holds due copies of it. */
static void beside_receive(struct route *r)
{
	receive(r);
	r->pi = received(r);
	given("the received path of a route", !!r->pi);
}

static void beside_withdraw(struct route *r)
{
	withdraw(r);
	r->pi = NULL;
}

static bool beside_copies(const char *what, struct route *r, size_t n, unsigned int due)
{
	bool ok = true;

	for (size_t i = 0; i < n; i++) {
		if (vrf_copies(&r[i], due))
			continue;
		printf("  %s: the copies in the tenant of %s\n", what, r[i].name);
		ok = false;
	}
	return ok;
}

/*
 * IP prefix routes that go to the VPN table, whose tenant imports nothing
 * from it: a change of the value is no reason to import them, and their
 * withdrawal leaves nothing.
 */
static void vpn_prefix_cases(void)
{
	static struct route prefixes[] = {
		{ .name = "IP prefix IPv4 for the VPN table",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .vpn = true },
		{ .name = "IP prefix IPv6 for the VPN table",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .vpn = true },
	};
	/* each round its own prefixes: what one leaves behind is no copy of the next */
	static const char *const addresses[2][2][2] = {
		{ { "10.3.0.0/24", "2001:db8:3:0::/64" }, { "10.3.1.0/24", "2001:db8:3:1::/64" } },
		{ { "10.3.2.0/24", "2001:db8:3:2::/64" }, { "10.3.3.0/24", "2001:db8:3:3::/64" } },
	};
	const size_t n = array_size(prefixes);
	char name[200];
	bool ok;

	for (int stripping = 0; stripping < 2; stripping++)
		for (int held = 0; held < 2; held++) {
			restart(stripping);
			for (size_t i = 0; i < n; i++) {
				prefixes[i].address = addresses[stripping][held][i];
				beside_receive(&prefixes[i]);
			}
			given("no copy of a route for the VPN table",
			      beside_copies("the start", prefixes, n, 0));
			if (held)
				bgp_evpn_hold_take();
			value_set(!stripping);
			if (held)
				bgp_evpn_hold_release();
			ok = beside_copies(value_name(!stripping), prefixes, n, 0);
			snprintfrr(name, sizeof(name),
				   "%s%s: %s imports no route for the VPN table",
				   value_name(stripping), held ? ", in one hold" : "",
				   value_name(!stripping));
			check(name, promise("the change", false) && ok);

			for (size_t i = 0; i < n; i++)
				beside_withdraw(&prefixes[i]);
			ok = beside_copies("the withdrawal", prefixes, n, 0);
			drain(base);
			drain(red);
			snprintfrr(name, sizeof(name), "%s%s: %s, then the route withdrawn",
				   value_name(stripping), held ? ", in one hold" : "",
				   value_name(!stripping));
			check(name, beside_copies("the best paths", prefixes, n, 0) && ok);
		}
}

/* The copies not removed in RED's unicast table at the host of r. */
static unsigned int summary_host_copies(const struct route *r)
{
	struct bgp_dest *dest;
	struct prefix p;
	unsigned int n;

	address_of(r, &p);
	dest = bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	live_path(dest, NULL, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return n;
}

/*
 * A host the neighbor announces with four paths, the first copy of which in
 * the tenant's list has another MED than the others: the tenant's summary
 * comes with its removal and suppresses the others, and all of them go.
 */
static void summary_cases(void)
{
	static struct route host[] = {
		{ .path_id = 1 },
		{ .path_id = 2 },
		{ .path_id = 3 },
		{ .path_id = 4 },
	};
	const size_t n = array_size(host);
	struct prefix summary;
	unsigned int left;
	bool ok;

	restart(false);
	str2prefix("10.1.0.0/16", &summary);
	given("the tenant's aggregate",
	      bgp_af_aggregate_set(red, AFI_IP, SAFI_UNICAST, &summary, NULL, 1, 0,
				   BGP_ORIGIN_UNSPECIFIED, true, NULL, false, false, 0,
				   NULL) == BGP_CFG_OK);
	SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], PEER_CAP_ADDPATH_AF_RX_ADV);
	SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], PEER_CAP_ADDPATH_AF_TX_RCV);
	for (size_t i = 0; i < n; i++) {
		host[i].name = "MAC/IP of a host with four paths";
		host[i].address = "10.1.7.1/32";
		host[i].mac = 7;
		host[i].l3label = L3VNI;
		host[i].rmac = &peer_rmac;
		med = i == n - 1 ? 7 : 100;
		beside_receive(&host[i]);
	}
	left = summary_host_copies(&host[0]);
	given("a copy of each path", left == n);
	strip();
	left = summary_host_copies(&host[0]);
	ok = !left;
	if (!ok)
		printf("  strip-symmetric: %u copies left\n", left);
	check("the copies of one host under a summary: strip-symmetric takes all", ok);

	accept_symmetric();
	for (size_t i = 0; i < n; i++)
		beside_withdraw(&host[i]);
	UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], PEER_CAP_ADDPATH_AF_RX_ADV);
	UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], PEER_CAP_ADDPATH_AF_TX_RCV);
	med = 0;
	drain(base);
	drain(red);
	given("the aggregate gone",
	      bgp_af_aggregate_unset(red, AFI_IP, SAFI_UNICAST, &summary, NULL) == BGP_CFG_OK);
	drain(red);
}

/*
 * Hosts whose peer moves them to an Ethernet segment that is local here and
 * linked to the tenant already: no tenant holds a copy of them there.
 */
static struct route moving_hosts[] = {
	{ .name = "MAC/IP IPv4 of a moving host",
	  .address = "10.1.1.6/32",
	  .mac = 6,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
	{ .name = "MAC/IP IPv6 of a moving host",
	  .address = "2001:db8:1::6/128",
	  .mac = 6,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac },
};

static esi_t local_esi;

static void hosts_receive(const esi_t *esi)
{
	med++;
	for (size_t i = 0; i < array_size(moving_hosts); i++) {
		moving_hosts[i].esi = esi;
		beside_receive(&moving_hosts[i]);
	}
}

static bool host_copies(const char *what, unsigned int due)
{
	return beside_copies(what, moving_hosts, array_size(moving_hosts), due);
}

/* An accepting tenant that had a copy of each host, which is on the local segment. */
static void hosts_moved(void)
{
	restart(false);
	hosts_receive(NULL);
	given("a copy of each host", host_copies("the start", 1));
	hosts_receive(&local_esi);
	given("the hosts on the local segment", host_copies("the move", 0));
}

static void local_segment_cases(void)
{
	static const struct {
		const char *name;
		void (*first)(void);
		void (*second)(void);
	} commits[] = {
		{ "strip-symmetric alone", strip, NULL },
		{ "strip-symmetric, then another import route target", strip, rt_other },
		{ "another import route target, then strip-symmetric", rt_other, strip },
		{ "accept-symmetric, then strip-symmetric", accept_symmetric, strip },
	};
	struct bgp_evpn_es *es;
	struct ipaddr vtep;
	char name[200];
	bool ok;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &local_esi);
	bgp_evpn_local_es_add(base, &local_esi, vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	es = test_evpn_segment(&local_esi);
	given("a local segment linked to the tenant", es && listcount(es->es_vrf_list) == 1);

	restart(false);
	hosts_receive(NULL);
	hosts_receive(&local_esi);
	check("a host that moved to a local segment", host_copies("the move", 0));

	hosts_moved();
	strip();
	ok = host_copies("strip-symmetric", 0);
	drain(base);
	drain(red);
	check("a host that moved to a local segment: strip-symmetric",
	      host_copies("the best paths", 0) && promise("strip-symmetric", false) && ok);
	accept_symmetric();
	check("accept-symmetric while it is there", host_copies("accept-symmetric", 0));
	hosts_receive(NULL);
	check("the host off the segment", host_copies("the UPDATE", 1));

	hosts_receive(&local_esi);
	strip();
	hosts_receive(NULL);
	check("off the segment under strip-symmetric", host_copies("the UPDATE", 0));

	for (size_t i = 0; i < array_size(commits); i++) {
		hosts_moved();
		bgp_evpn_hold_take();
		commits[i].first();
		if (commits[i].second)
			commits[i].second();
		bgp_evpn_hold_release();
		ok = host_copies("the release", 0) && promise("the release", false);
		snprintfrr(name, sizeof(name), "a host on a local segment, in one hold: %s",
			   commits[i].name);
		check(name, ok);
	}

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	check("the hosts withdrawn", host_copies("the withdrawal", 0));
	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	bgp_evpn_local_es_del(base, &local_esi);
}

/* zebra has not said yet which numbers it has no group of */
static void group_number_cases(void)
{
	struct bgp_evpn_es_vrf *es_vrf;
	struct bgp_evpn_es *es;
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &local_esi);
	bgp_evpn_local_es_add(base, &local_esi, vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	es = test_evpn_segment(&local_esi);
	given("a segment in the tenant", es && listcount(es->es_vrf_list) == 1);
	es_vrf = listgetdata(listhead(es->es_vrf_list));

	check("a segment before zebra's first word has no group",
	      !es_vrf->nhg_id && !es_vrf->v6_nhg_id);

	bgp_nhg_window_told((struct nhg_window){});
	check("nor behind a word without numbers", !es_vrf->nhg_id);

	bgp_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1008 });
	check("it gets two of the first numbers zebra names",
	      es_vrf->nhg_id == 1001 && es_vrf->v6_nhg_id == 1002);

	/* zebra restarted alone, what bgpd said means the same to it */
	bgp_nhg_window_told((struct nhg_window){ .first = 2001, .last = 2008 });
	check("it keeps them when zebra names others",
	      es_vrf->nhg_id == 1001 && es_vrf->v6_nhg_id == 1002);

	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	es_vrf = listgetdata(listhead(es->es_vrf_list));
	check("the next segment gets others, not those just given back",
	      es_vrf->nhg_id == 1003 && es_vrf->v6_nhg_id == 1004);

	/* a segment that has one number only has no group */
	for (unsigned int i = 0; i < 3; i++)
		given("a number is left", bgp_nhg_id_alloc());
	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	given("a number is left", bgp_nhg_id_alloc() == 1008);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	es_vrf = listgetdata(listhead(es->es_vrf_list));
	check("a segment has two numbers or none", !es_vrf->nhg_id == !es_vrf->v6_nhg_id);
	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	bgp_evpn_local_es_del(base, &local_esi);
}

static void l2vni_set(bool present)
{
	struct in_addr mcast = {};
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	if (present)
		bgp_model_evpn_vni_add(base, bd_name(),
				       l2_said(bd_name(), &vtep, RED_ID, mcast, 1100));
	else
		bgp_model_evpn_vni_del(base, bd_name());
}

/*
 * The tenant refers to a segment for as long as the segment is in a bridge
 * domain of it that is in service. Its hosts stay out of the tenant either way.
 */
/* The routes that bgpd holds already come to a new bridge domain by a walk of its own time. */
static void l2vni_routes_import(void)
{
	bgp_evpn_import_finish(base);
}

static void segment_reference_cases(void)
{
	struct bgp_evpn_es *es;
	struct ipaddr vtep;

	restart(false);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_evpn_local_es_add(base, &local_esi, vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	es = test_evpn_segment(&local_esi);
	given("a segment linked to the tenant", es && listcount(es->es_vrf_list) == 1);
	hosts_receive(&local_esi);
	given("no copy of its hosts", host_copies("the start", 0));

	l2vni_set(false);
	check("the bridge domain of a local segment gone: the tenant does not refer to it",
	      !evpn_bd_is_live(bd100) && listcount(es->es_vrf_list) == 0);
	check("the bridge domain of a local segment gone: no copy of its hosts",
	      host_copies("the delete", 0));
	l2vni_set(true);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });
	check("the bridge domain and its segment back: one reference of the tenant",
	      evpn_bd_is_live(bd100) && listcount(es->es_vrf_list) == 1 &&
		      ((struct bgp_evpn_es_vrf *)listgetdata(listhead(es->es_vrf_list)))->ref_cnt ==
			      1);
	check("the bridge domain and its segment back: no copy of its hosts",
	      host_copies("the add", 0));

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	bgp_evpn_local_es_del(base, &local_esi);
}

/* The hosts with their next hop unreachable or reachable. */
static void hosts_nexthop_set(bool up)
{
	for (size_t i = 0; i < array_size(moving_hosts); i++)
		path_nexthop_set(moving_hosts[i].pi, up);
}

/*
 * The segment of the hosts counts as local: zebra has each as a host of a peer
 * on this segment and the tenant has no copy. If not, zebra has it as a host
 * behind the peer and the tenant has one.
 */
static bool hosts_segment_local(bool local)
{
	bool ok;

	drain_to_zebra();
	ok = host_copies("the tenant", local ? 0 : 1);
	for (size_t i = 0; i < array_size(moving_hosts); i++) {
		const struct told *t = told_of(&moving_hosts[i]);

		if (t->sent && t->command == ZEBRA_REMOTE_MACIP_ADD &&
		    !!CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH) == local)
			continue;
		printf("  zebra: the last message about %s\n", moving_hosts[i].name);
		ok = false;
	}
	return ok;
}

/*
 * A segment that becomes local or ends while the routes of its hosts cannot
 * take note: once they are imported they are told as what it is now.
 */
static void segment_change_cases(void)
{
	esi_t esi;
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &esi);
	restart(false);
	hosts_receive(&esi);
	given("the hosts on a remote segment", hosts_segment_local(false));

	hosts_nexthop_set(false);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	hosts_nexthop_set(true);
	check("a segment local since its hosts were unreachable", hosts_segment_local(true));

	hosts_nexthop_set(false);
	bgp_evpn_local_es_del(base, &esi);
	hosts_nexthop_set(true);
	check("a segment not local since its hosts were unreachable", hosts_segment_local(false));

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	drain(base);
	drain(red);
	reachable = false;
	hosts_receive(&esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	reachable = true;
	hosts_nexthop_set(true);
	check("a segment local since its hosts were received unreachable",
	      hosts_segment_local(true));
	bgp_evpn_local_es_del(base, &esi);

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	drain(base);
	drain(red);
	site_own();
	hosts_receive(&esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	site_none();
	check("a segment local since its hosts were left out by the site of origin",
	      hosts_segment_local(true));
	bgp_evpn_local_es_del(base, &esi);

	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	hosts_receive(&esi);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	given("the hosts on a segment that is local now", hosts_segment_local(true));
	given("the replay", bgp_soft_reconfig_in(from, AFI_L2VPN, SAFI_EVPN));
	check("a segment local since its hosts were stored", hosts_segment_local(true));

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	UNSET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	bgp_evpn_local_es_del(base, &esi);
}

/*
 * A segment that becomes local or ends under the copies of its hosts: with
 * the EVI of a bridge domain or without one, and by LACP bypass, in which the
 * segment counts as remote.
 */
static void segment_copies_cases(void)
{
	struct ipaddr vtep;
	char name[200];
	esi_t esi;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:03", &esi);
	restart(false);
	hosts_receive(&esi);
	given("a copy of each host on a remote segment", host_copies("the start", 1));

	for (int evi = 0; evi < 2; evi++) {
		const char *with = evi ? "with an EVI" : "without an EVI";

		withdrawn = 0;
		bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, true, false, 0);
		if (evi)
			bgp_evpn_local_es_evi_add(base, &esi, L2VNI,
						  &(struct zapi_evpn_es_evi){ .number = 1 });
		snprintfrr(name, sizeof(name), "a segment %s in LACP bypass", with);
		check(name, host_copies("the bypass", 1));
		snprintfrr(name, sizeof(name),
			   "a segment %s in LACP bypass: no copy is withdrawn on the way", with);
		check(name, !withdrawn);
		withdrawn = 0;
		bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
		snprintfrr(name, sizeof(name), "the end of LACP bypass of a segment %s", with);
		check(name, host_copies("the end of the bypass", 0));
		snprintfrr(name, sizeof(name),
			   "the end of LACP bypass of a segment %s: each copy is withdrawn once",
			   with);
		check(name, withdrawn == array_size(moving_hosts));
		bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, true, false, 0);
		snprintfrr(name, sizeof(name), "LACP bypass again of a segment %s", with);
		check(name, host_copies("the bypass", 1));
		bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
		if (evi)
			bgp_evpn_local_es_evi_del(base, &esi, L2VNI);
		bgp_evpn_local_es_del(base, &esi);
		snprintfrr(name, sizeof(name), "the end of a local segment %s", with);
		check(name, host_copies("the end of the segment", 1));
	}

	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	check("a segment that becomes local without an EVI", host_copies("the add", 0));
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, true, false, 0);
	bgp_evpn_local_es_del(base, &esi);
	withdrawn = 0;
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	check("a segment that ended in LACP bypass is local again without it",
	      host_copies("the add", 0) && withdrawn == array_size(moving_hosts));
	bgp_evpn_local_es_del(base, &esi);

	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	drain(base);
	drain(red);
}

/* The path of r that the EVPN table selected, by its identifier: 0 for none. */
static uint32_t selected_path(const struct route *r)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	uint32_t id = 0;

	drain(base);
	key_of(r, &evp, &prd);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, &prd);
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (bgp_path_is_selected(pi))
			id = pi->addpath_rx_id;
	if (dest)
		bgp_dest_unlock_node(dest);
	return id;
}

/*
 * Two paths of one host on one segment, of a neighbor that knows it by proxy
 * and one that has it. The first is preferred, but on a local segment the
 * second wins: a change of the segment selects again.
 */
static void segment_selection_cases(void)
{
	enum { ITSELF = 1, BY_PROXY = 2 };
	static struct route paths[] = {
		{ .name = "MAC/IP of the host itself",
		  .address = "10.1.1.7/32",
		  .mac = 7,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .path_id = ITSELF },
		{ .name = "MAC/IP of the host by proxy",
		  .address = "10.1.1.7/32",
		  .mac = 7,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .path_id = BY_PROXY,
		  .local_pref = 200,
		  .proxy = true },
	};
	const uint32_t add_path = PEER_CAP_ADDPATH_AF_RX_ADV | PEER_CAP_ADDPATH_AF_TX_RCV;
	struct ipaddr vtep;
	esi_t esi;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:04", &esi);
	restart(false);
	SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	for (size_t i = 0; i < array_size(paths); i++) {
		paths[i].esi = &esi;
		receive(&paths[i]);
	}
	given("the preferred path selected on a remote segment",
	      selected_path(&paths[0]) == BY_PROXY);

	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	check("a segment becomes local: the path of the host itself is selected",
	      selected_path(&paths[0]) == ITSELF);
	bgp_evpn_local_es_del(base, &esi);
	check("the segment ends: the preferred path is selected",
	      selected_path(&paths[0]) == BY_PROXY);

	site_own();
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	site_none();
	check("a segment local since the site of origin left the paths out: the selection",
	      selected_path(&paths[0]) == ITSELF);
	bgp_evpn_local_es_del(base, &esi);

	/* the paths come while the site of origin is theirs: the segment does not know them */
	for (size_t i = 0; i < array_size(paths); i++)
		withdraw(&paths[i]);
	drain(base);
	site_own();
	for (size_t i = 0; i < array_size(paths); i++)
		receive(&paths[i]);
	given("the preferred path selected before the segment is local",
	      selected_path(&paths[0]) == BY_PROXY);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	imported = 0;
	site_none();
	check("paths the site of origin left out from the start: each is imported once",
	      imported == array_size(paths));
	check("paths the site of origin left out from the start: the selection",
	      selected_path(&paths[0]) == ITSELF);

	for (size_t i = 0; i < array_size(paths); i++)
		withdraw(&paths[i]);
	UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	bgp_evpn_local_es_del(base, &esi);
	drain(base);
	drain(red);
}

/*
 * A segment in each of its states under each kind of host. What was said about
 * the host after the segment went from one state to another is what is said
 * about a host that is learned in the state the segment is in.
 */
enum segment_state { REMOTE, PORT_UP, PORT_DOWN, BYPASS_UP, BYPASS_DOWN, SEGMENT_STATES };

static const char *const segment_state_names[] = {
	[REMOTE] = "not local",
	[PORT_UP] = "its port up",
	[PORT_DOWN] = "its port down",
	[BYPASS_UP] = "in LACP bypass",
	[BYPASS_DOWN] = "in LACP bypass with its port down",
};

enum host_kind { OF_THIS_NODE, OF_A_PEER, OF_BOTH, OF_TWO_PEERS, OF_THREE_PEERS, HOST_KINDS };

static const char *const host_kind_names[] = {
	[OF_THIS_NODE] = "a host of this node",
	[OF_A_PEER] = "a host of a peer",
	[OF_BOTH] = "a host of this node and a peer",
	[OF_TWO_PEERS] = "a host of two peers, one by proxy",
	[OF_THREE_PEERS] = "a host of three peers, two by proxy",
};

static esi_t changing_esi;

static struct route changing_host[] = {
	{ .name = "MAC/IP of a host of a changing segment",
	  .address = CHANGING_HOST,
	  .mac = 8,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .esi = &changing_esi },
	{ .name = "MAC/IP by proxy of a host of a changing segment",
	  .address = CHANGING_HOST,
	  .mac = 8,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .esi = &changing_esi,
	  .local_pref = 200,
	  .proxy = true },
	{ .name = "MAC/IP by proxy, the most preferred, of a host of a changing segment",
	  .address = CHANGING_HOST,
	  .mac = 8,
	  .l3label = L3VNI,
	  .rmac = &peer_rmac,
	  .esi = &changing_esi,
	  .path_id = 3,
	  .local_pref = 300,
	  .proxy = true },
};

/* What this node says about the changing host. */
struct said {
	struct told to_zebra;
	/* the extended communities of its own route in the EVPN table */
	char to_peers[512];
	/* the tenant's copies */
	unsigned int in_tenant;
};

static void segment_set(enum segment_state to)
{
	static enum segment_state at = REMOTE;
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	if (to == REMOTE) {
		if (at != REMOTE) {
			bgp_evpn_local_es_evi_del(base, &changing_esi, L2VNI);
			bgp_evpn_local_es_del(base, &changing_esi);
		}
	} else {
		bgp_evpn_local_es_add(base, &changing_esi, vtep, to == PORT_UP || to == BYPASS_UP,
				      32767, to == BYPASS_UP || to == BYPASS_DOWN, false, 0);
		if (at == REMOTE)
			bgp_evpn_local_es_evi_add(base, &changing_esi, L2VNI,
						  &(struct zapi_evpn_es_evi){ .number = 1 });
	}
	at = to;
	none_owed();
}

static void segment_go(enum segment_state to)
{
	segment_set(to);
	drain_to_zebra();
}

static void add_path_set(bool on)
{
	const uint32_t add_path = PEER_CAP_ADDPATH_AF_RX_ADV | PEER_CAP_ADDPATH_AF_TX_RCV;

	if (on)
		SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	else
		UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
}

static void changing_host_learn(enum host_kind kind)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	memset(told, 0, sizeof(told));
	add_path_set(kind == OF_TWO_PEERS || kind == OF_THREE_PEERS);
	changing_host[0].path_id = kind == OF_TWO_PEERS || kind == OF_THREE_PEERS ? 1 : 0;
	changing_host[1].path_id = 2;
	/* on a local segment the last of them wins, and two change places */
	if (kind == OF_THREE_PEERS) {
		receive(&changing_host[2]);
		receive(&changing_host[1]);
	}
	if (kind != OF_THIS_NODE)
		beside_receive(&changing_host[0]);
	if (kind == OF_TWO_PEERS)
		receive(&changing_host[1]);
	if (kind == OF_THIS_NODE || kind == OF_BOTH) {
		key_of(&changing_host[0], &evp, &prd);
		given("a host of this node learned",
		      !bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac,
						&evp.prefix.macip_addr.ip, 0, 0, 0, &changing_esi));
	}
	drain_to_zebra();
}

static void changing_host_forget(enum host_kind kind)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	if (kind == OF_THIS_NODE || kind == OF_BOTH) {
		key_of(&changing_host[0], &evp, &prd);
		bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac,
					 &evp.prefix.macip_addr.ip, ZEBRA_NEIGH_ACTIVE);
	}
	if (kind != OF_THIS_NODE)
		beside_withdraw(&changing_host[0]);
	if (kind == OF_TWO_PEERS || kind == OF_THREE_PEERS)
		withdraw(&changing_host[1]);
	if (kind == OF_THREE_PEERS)
		withdraw(&changing_host[2]);
	drain_to_zebra();
	add_path_set(false);
}

/* The extended communities of this node's own route for the host of r in the EVPN table. */
static void said_to_peers(const struct route *r, char *said, size_t size)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	char *text;

	said[0] = '\0';
	key_of(r, &evp, &prd);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, evpn_bd_held_rd(bd100));
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
		if (pi->sub_type != BGP_ROUTE_STATIC || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		text = ecommunity_ecom2str(bgp_attr_get_ecommunity(pi->attr),
					   ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		strlcpy(said, text, size);
		XFREE(MTYPE_ECOMMUNITY_STR, text);
	}
	if (dest)
		bgp_dest_unlock_node(dest);
}

static void changing_host_said(struct said *said)
{
	struct prefix host;
	struct bgp_dest *dest;

	memset(said, 0, sizeof(*said));
	said->to_zebra = *told_of(&changing_host[0]);
	said_to_peers(&changing_host[0], said->to_peers, sizeof(said->to_peers));

	address_of(&changing_host[0], &host);
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &host);
	live_path(dest, NULL, &said->in_tenant);
	if (dest)
		bgp_dest_unlock_node(dest);
}

static void said_print(const char *when, const struct said *said)
{
	printf("  %s: zebra %s flags 0x%x seq %u, peers [%s], %u in the tenant\n", when,
	       !said->to_zebra.sent				  ? "nothing"
	       : said->to_zebra.command == ZEBRA_REMOTE_MACIP_ADD ? "add"
								  : "delete",
	       said->to_zebra.flags, said->to_zebra.seq, said->to_peers, said->in_tenant);
}

static bool said_as(const struct said *due, enum segment_state to)
{
	struct said said;

	changing_host_said(&said);
	if (!memcmp(&said, due, sizeof(said)))
		return true;
	printf("  %s\n", segment_state_names[to]);
	said_print("said", &said);
	said_print("due", due);
	return false;
}

static void segment_state_cases(void)
{
	static struct said due[HOST_KINDS][SEGMENT_STATES];
	const struct attr *held;
	char name[200];

	str_to_esi("03:00:00:5e:00:53:00:00:00:05", &changing_esi);
	restart(false);
	for (int kind = 0; kind < HOST_KINDS; kind++)
		for (int at = 0; at < SEGMENT_STATES; at++) {
			segment_go(at);
			changing_host_learn(kind);
			changing_host_said(&due[kind][at]);
			changing_host_forget(kind);
		}
	given("the tenant's communities in the route of a host",
	      !!strstr(due[OF_THIS_NODE][PORT_UP].to_peers, "65001:4000"));
	given("none of them while the port of its segment is down",
	      !strstr(due[OF_THIS_NODE][PORT_DOWN].to_peers, "65001:4000"));
	given("a host of this node that a peer has too on a local segment",
	      CHECK_FLAG(due[OF_BOTH][PORT_UP].to_zebra.flags, ZEBRA_MACIP_TYPE_SYNC_PATH) &&
		      CHECK_FLAG(due[OF_BOTH][PORT_DOWN].to_zebra.flags,
				 ZEBRA_MACIP_TYPE_SYNC_PATH));
	given("nothing of the peer in LACP bypass",
	      due[OF_BOTH][BYPASS_UP].to_zebra.command == ZEBRA_REMOTE_MACIP_DEL &&
		      due[OF_BOTH][BYPASS_DOWN].to_zebra.command == ZEBRA_REMOTE_MACIP_DEL);
	given("a synchronized host on a local segment",
	      CHECK_FLAG(due[OF_A_PEER][PORT_UP].to_zebra.flags, ZEBRA_MACIP_TYPE_SYNC_PATH));

	for (int kind = 0; kind < HOST_KINDS; kind++)
		for (int at = 0; at < SEGMENT_STATES; at++)
			for (int to = 0; to < SEGMENT_STATES; to++) {
				bool ok = true;

				if (to == at)
					continue;
				segment_go(at);
				changing_host_learn(kind);
				segment_go(to);
				snprintfrr(name, sizeof(name), "%s: the segment %s, then %s",
					   host_kind_names[kind], segment_state_names[at],
					   segment_state_names[to]);
				check(name, said_as(&due[kind][to], to));
				for (int next = 0; next < SEGMENT_STATES; next++) {
					segment_go(next);
					ok &= said_as(&due[kind][next], next);
					segment_go(to);
				}
				snprintfrr(name, sizeof(name),
					   "%s: the segment %s, then %s, then every state",
					   host_kind_names[kind], segment_state_names[at],
					   segment_state_names[to]);
				check(name, ok);
				changing_host_forget(kind);
			}

	for (int kind = 0; kind < HOST_KINDS; kind++) {
		bool ok = true;

		for (int at = 0; at < SEGMENT_STATES; at++)
			for (int way = 0; way < SEGMENT_STATES; way++)
				for (int to = 0; to < SEGMENT_STATES; to++) {
					segment_go(at);
					changing_host_learn(kind);
					segment_set(way);
					segment_go(to);
					ok &= said_as(&due[kind][to], to);
					changing_host_forget(kind);
				}
		snprintfrr(name, sizeof(name), "%s: two changes before zebra is told",
			   host_kind_names[kind]);
		check(name, ok);
	}
	check("no host of a changing segment is told as one behind this node", !told_of_itself);

	for (int at = 0; at < SEGMENT_STATES; at++)
		for (int to = 0; to < SEGMENT_STATES; to++) {
			if (to == at)
				continue;
			segment_go(at);
			changing_host_learn(OF_A_PEER);
			held = changing_host[0].pi->attr;
			segment_go(to);
			snprintfrr(name, sizeof(name),
				   "the attribute of a received path: the segment %s, then %s",
				   segment_state_names[at], segment_state_names[to]);
			check(name, received(&changing_host[0])->attr == held);
			changing_host_forget(OF_A_PEER);
		}
	segment_go(REMOTE);
}

/* The tenant's only copy of r. */
static struct bgp_path_info *tenant_copy(const struct route *r)
{
	struct bgp_path_info *pi;
	struct prefix p;
	struct bgp_dest *dest;
	unsigned int n;

	drain_to_zebra();
	address_of(r, &p);
	dest = bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	pi = live_path(dest, r->pi, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return n == 1 ? pi : NULL;
}

static bool in_router_macs(const struct bgp_path_info *pi)
{
	return pi->extra && pi->extra->evpn && pi->extra->evpn->mh_info &&
	       pi->extra->evpn->mh_info->nh_info && pi->extra->evpn->mh_info->nh_info->nh;
}

/* What the peer says of the segment: that it is active on all of it, and in bd100. */
enum { AD_PER_ES, AD_PER_EVI, AD_KINDS };

static struct route ad_routes[AD_KINDS] = {
	[AD_PER_ES] = { .name = "A-D per segment",
			.address = CHANGING_HOST,
			.esi = &changing_esi,
			.other_type = BGP_EVPN_AD_ROUTE,
			.per_es = true },
	[AD_PER_EVI] = { .name = "A-D per EVI",
			 .address = CHANGING_HOST,
			 .esi = &changing_esi,
			 .other_type = BGP_EVPN_AD_ROUTE },
};

/*
 * The nexthop group of the segment in the tenant comes and goes with the A-D
 * routes of the peer: the host route is the route it was, and its entry of the
 * Router's MAC is there while the group is asked.
 */
static void segment_group_cases(void)
{
	static struct route prefix_route = { .name = "IP prefix with a segment",
					     .address = "10.3.0.0/16",
					     .prefix_route = true,
					     .l3label = L3VNI,
					     .rmac = &peer_rmac,
					     .esi = &changing_esi };
	struct route *host = &changing_host[0];
	struct bgp_path_info *copy;
	char name[200];
	uint32_t nhg;

	for (int with = 1; with >= 0; with--)
		for (int at = REMOTE; at <= BYPASS_UP; at += BYPASS_UP - REMOTE) {
			const char *state = segment_state_names[at];
			const char *setting = with ? "with groups" : "without groups";

			base->evpn_attachment->settings.host_routes_use_l3nhg = with;
			segment_go(at);
			changing_host_learn(OF_A_PEER);
			copy = tenant_copy(host);
			given("the tenant's copy of a host", !!copy);
			copy->uptime = 1;
			receive(&ad_routes[0]);
			receive(&ad_routes[1]);
			copy = tenant_copy(host);
			given("the copy with the A-D routes", !!copy);
			given("the members of the segment, by its group or not",
			      bgp_evpn_path_es_use_nhg(red, copy, &nhg) && !!nhg == !!with);
			snprintfrr(name, sizeof(name),
				   "%s, the segment %s: the age of a host route as the group comes",
				   setting, state);
			check(name, copy->uptime == 1);
			snprintfrr(name, sizeof(name),
				   "%s, the segment %s: the entry of the Router's MAC", setting,
				   state);
			check(name, in_router_macs(copy));

			copy->uptime = 1;
			withdraw(&ad_routes[0]);
			withdraw(&ad_routes[1]);
			copy = tenant_copy(host);
			given("the copy without the A-D routes", !!copy);
			bgp_evpn_path_es_use_nhg(red, copy, &nhg);
			given("no group of the segment", !nhg);
			snprintfrr(name, sizeof(name),
				   "%s, the segment %s: the age of a host route as the group goes",
				   setting, state);
			check(name, copy->uptime == 1);
			changing_host_forget(OF_A_PEER);
		}

	base->evpn_attachment->settings.host_routes_use_l3nhg = BGP_EVPN_MH_USE_ES_L3NHG_DEF;
	segment_go(BYPASS_UP);
	beside_receive(&prefix_route);
	copy = tenant_copy(&prefix_route);
	check("an IP prefix route with a segment asks for no group",
	      !copy || !in_router_macs(copy));
	beside_withdraw(&prefix_route);
	segment_go(REMOTE);
	drain_to_zebra();
}

/*
 * By what zebra has the route of a host of a peer on the segment: way, and an
 * entry of the Router's MAC (macs) or not.
 */
static bool tenant_route_with(const char *what, enum way way, bool macs)
{
	const struct bgp_path_info *copy = tenant_copy(&changing_host[0]);

	if (copy && tenant_told.way == way && !tenant_told.group == (way != BY_GROUP) &&
	    in_router_macs(copy) == macs)
		return true;
	printf("  %s: %s, way %d, group %u, %sin the Router's MACs\n", what,
	       copy ? "a copy" : "no copy", tenant_told.way, tenant_told.group,
	       copy && in_router_macs(copy) ? "" : "not ");
	return false;
}

/* By next hop: its own one, no node is on the segment. */
static bool tenant_route_by(const char *what, enum way way)
{
	return tenant_route_with(what, way, way != BY_NEXT_HOP);
}

/*
 * The last peer of a segment says that it goes with the EAD routes of one
 * kind, or with both kinds. The segment is out of the tenant when no EAD route
 * of either kind is left, but for a local one with an EVI. Then the setting,
 * then the numbers of groups that zebra says late.
 */
static void segment_route_cases(void)
{
	char name[200];

	base->evpn_attachment->settings.host_routes_use_l3nhg = true;
	for (int at = REMOTE; at <= BYPASS_UP; at += BYPASS_UP - REMOTE)
		for (int first = 0; first < AD_KINDS; first++) {
			const char *state = segment_state_names[at];
			enum way left = at == REMOTE ? BY_NEXT_HOP : NO_ROUTE;
			bool ok = true;

			segment_go(at);
			changing_host_learn(OF_A_PEER);
			receive(&ad_routes[AD_PER_ES]);
			receive(&ad_routes[AD_PER_EVI]);
			given("a host by the group of its segment",
			      tenant_route_by("the start", BY_GROUP));

			withdraw(&ad_routes[first]);
			snprintfrr(name, sizeof(name), "the segment %s, the last %s goes: no route",
				   state, ad_routes[first].name);
			check(name, tenant_route_by(name, NO_ROUTE));
			withdraw(&ad_routes[!first]);
			ok &= tenant_route_by("then the other kind", left);
			receive(&ad_routes[first]);
			ok &= tenant_route_by("one kind back", NO_ROUTE);
			receive(&ad_routes[!first]);
			ok &= tenant_route_by("both kinds back", BY_GROUP);
			withdraw(&ad_routes[first]);
			withdraw(&ad_routes[!first]);
			ok &= tenant_route_by("both kinds at once", left);
			receive(&ad_routes[first]);
			receive(&ad_routes[!first]);
			ok &= tenant_route_by("both kinds back at once", BY_GROUP);
			snprintfrr(name, sizeof(name),
				   "the segment %s, both kinds of A-D routes go, %s first: %s",
				   state, ad_routes[first].name,
				   at == REMOTE ? "by next hop" : "no route");
			check(name, ok);

			if (first == AD_PER_EVI) {
				bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, false);
				ok = tenant_route_with("off", BY_NEXT_HOP, true);
				bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, true);
				ok &= tenant_route_by("on", BY_GROUP);
				bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, false);
				bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, true);
				ok &= tenant_route_by("off and on at once", BY_GROUP);
				snprintfrr(name, sizeof(name),
					   "the segment %s: the setting changes under a host route",
					   state);
				check(name, ok);
			}

			withdraw(&ad_routes[AD_PER_ES]);
			withdraw(&ad_routes[AD_PER_EVI]);
			changing_host_forget(OF_A_PEER);
		}

	/* bgpd starts: zebra has not said yet which numbers are free */
	segment_go(REMOTE);
	bgp_nhg_finish();
	changing_host_learn(OF_A_PEER);
	receive(&ad_routes[AD_PER_ES]);
	receive(&ad_routes[AD_PER_EVI]);
	check("a group without a number: the host by next hop",
	      tenant_route_with("before the numbers", BY_NEXT_HOP, true));
	bgp_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1008 });
	check("the group gets its number: the host by the group",
	      tenant_route_by("the numbers", BY_GROUP));
	withdraw(&ad_routes[AD_PER_ES]);
	withdraw(&ad_routes[AD_PER_EVI]);
	changing_host_forget(OF_A_PEER);
	base->evpn_attachment->settings.host_routes_use_l3nhg = BGP_EVPN_MH_USE_ES_L3NHG_DEF;
}

/*
 * Two hosts of a peer on a segment that becomes local, the first of them
 * unreachable: the other one is a host of the segment for zebra all the same.
 */
static void segment_unreachable_host_case(void)
{
	const struct route *host = &moving_hosts[1];
	struct ipaddr vtep;
	esi_t esi;

	str2ipaddr("192.0.2.1", &vtep);
	str_to_esi("03:00:00:5e:00:53:00:00:00:06", &esi);
	restart(false);
	hosts_receive(&esi);
	given("the hosts on a remote segment", hosts_segment_local(false));
	path_nexthop_set(moving_hosts[0].pi, false);
	bgp_evpn_local_es_add(base, &esi, vtep, true, 32767, false, false, 0);
	drain_to_zebra();
	check("a segment becomes local behind an unreachable host: the next host is told",
	      told_of(host)->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(told_of(host)->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));

	bgp_evpn_local_es_del(base, &esi);
	for (size_t i = 0; i < array_size(moving_hosts); i++)
		beside_withdraw(&moving_hosts[i]);
	drain_to_zebra();
}

/* The peer withdraws a host that this node has too: zebra hears no more of the peer's. */
static void segment_peer_withdraws_case(void)
{
	const struct told *t = told_of(&changing_host[0]);

	segment_go(PORT_UP);
	changing_host_learn(OF_BOTH);
	given("the peer's route of a host of this node",
	      t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	beside_withdraw(&changing_host[0]);
	drain_to_zebra();
	check("a host of this node and a peer: the peer withdraws it",
	      t->sent && t->command == ZEBRA_REMOTE_MACIP_DEL);
	beside_receive(&changing_host[0]);
	drain_to_zebra();
	check("a host of this node and a peer: the peer has it again",
	      t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	changing_host_forget(OF_BOTH);
	segment_go(REMOTE);
}

/* This node's own route of the host of r in the EVPN table. */
static struct bgp_path_info *own_route(const struct route *r)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;

	key_of(r, &evp, &prd);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, evpn_bd_held_rd(bd100));
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (pi->sub_type == BGP_ROUTE_STATIC && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	if (dest)
		bgp_dest_unlock_node(dest);
	return pi;
}

/*
 * What a peer says of a host of this node is for zebra. The route this node
 * sends says nothing of it, so a word of the peer leaves it as it is.
 */
static void segment_peer_word_case(void)
{
	const struct attr *held;
	uint32_t version;

	segment_go(PORT_UP);
	changing_host_learn(OF_THIS_NODE);
	given("this node's route of its host", !!own_route(&changing_host[0]));
	held = own_route(&changing_host[0])->attr;
	version = own_route(&changing_host[0])->net->version;
	beside_receive(&changing_host[0]);
	drain_to_zebra();
	given("zebra hears of the peer",
	      CHECK_FLAG(told_of(&changing_host[0])->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	check("a peer has a host of this node too: this node's route has nothing of the peer",
	      !(bgp_attr_get_es_flags(own_route(&changing_host[0])->attr) & ~ATTR_ES_PROXY_ADVERT) &&
		      !bgp_attr_get_mm_sync_seqnum(own_route(&changing_host[0])->attr));
	check("a peer has a host of this node too: this node's route is the same",
	      own_route(&changing_host[0])->attr == held);
	check("a peer has a host of this node too: this node's route is not sent again",
	      own_route(&changing_host[0])->net->version == version);
	changing_host_forget(OF_BOTH);
	segment_go(REMOTE);
}

/*
 * Two peers have a host of this node: one on its segment, and one on another
 * segment, whose route is the better one of the two.
 */
static void segment_peer_behind_another_case(void)
{
	static const esi_t other_esi = { .val = { 0, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
						  0x44, 0x44 } };
	static struct route on_segment = { .name = "MAC/IP of a peer on the segment",
					   .address = CHANGING_HOST,
					   .mac = 8,
					   .l3label = L3VNI,
					   .rmac = &peer_rmac,
					   .esi = &changing_esi,
					   .path_id = 1 };
	static struct route elsewhere = { .name = "MAC/IP of a peer on another segment",
					  .address = CHANGING_HOST,
					  .mac = 8,
					  .l3label = L3VNI,
					  .rmac = &peer_rmac,
					  .esi = &other_esi,
					  .path_id = 2,
					  .seq = 3 };
	const struct told *t = told_of(&on_segment);
	struct prefix_evpn evp;
	struct prefix_rd prd;

	segment_go(PORT_UP);
	memset(told, 0, sizeof(told));
	add_path_set(true);
	key_of(&on_segment, &evp, &prd);
	given("a host of this node with a high number",
	      !bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac,
					&evp.prefix.macip_addr.ip, 0, 0, 5, &changing_esi));
	receive(&on_segment);
	drain_to_zebra();
	given("zebra hears of the peer on the segment",
	      t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	receive(&elsewhere);
	drain_to_zebra();
	check("a better route of another segment: zebra keeps the word of the peer on this one",
	      t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	withdraw(&elsewhere);
	withdraw(&on_segment);
	bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac,
				 &evp.prefix.macip_addr.ip, ZEBRA_NEIGH_ACTIVE);
	drain_to_zebra();
	add_path_set(false);
	segment_go(REMOTE);
}

static void changing_host_said_again(uint32_t seq)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(&changing_host[0], &evp, &prd);
	given("a host of this node said again",
	      !bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac,
					&evp.prefix.macip_addr.ip, 0, 0, seq, &changing_esi));
}

/*
 * The neighbor of a peer's route is down, and the route is not cleared yet: it
 * has no word. A restart that keeps the route keeps the word.
 */
static void segment_peer_down_case(void)
{
	const struct told *t = told_of(&changing_host[0]);

	segment_go(PORT_UP);
	changing_host_learn(OF_BOTH);
	given("zebra hears of the peer", CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));

	from->connection->status = Idle;
	SET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	changing_host_said_again(1);
	drain_to_zebra();
	check("a neighbor that restarts: its word of a host stays",
	      t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));

	UNSET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	changing_host_said_again(2);
	drain_to_zebra();
	check("a neighbor that is down: it has no word of a host",
	      t->command == ZEBRA_REMOTE_MACIP_DEL);

	from->connection->status = Established;
	changing_host_forget(OF_BOTH);

	changing_host_learn(OF_THIS_NODE);
	beside_receive(&changing_host[0]);
	memset(told, 0, sizeof(told));
	from->connection->status = Idle;
	drain_to_zebra();
	check("a neighbor that went down before zebra heard its word: zebra hears none",
	      !told_of(&changing_host[0])->sent);
	from->connection->status = Established;
	changing_host_forget(OF_BOTH);
	segment_go(REMOTE);
}

/*
 * A local segment, its port down, whose only reference is a host of this node.
 * It ends, and the selection that brings takes the route of a peer elsewhere:
 * the host's path lies beside it, and holds the segment until zebra takes the
 * host back. No order of events is known that leaves the better route waiting
 * till then, so the selection is held back here by hand.
 */
static void segment_last_host_case(void)
{
	static struct route elsewhere = { .name = "MAC/IP of the changing host elsewhere",
					  .address = CHANGING_HOST,
					  .mac = 8,
					  .l3label = L3VNI,
					  .rmac = &peer_rmac,
					  .seq = 3 };
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	struct ipaddr vtep;
	const struct told *t;

	str2ipaddr("192.0.2.1", &vtep);
	bgp_evpn_local_es_add(base, &changing_esi, vtep, false, 32767, false, false, 0);
	changing_host_learn(OF_THIS_NODE);
	key_of(&changing_host[0], &evp, &prd);
	dest = bgp_evpn_vni_ip_node_lookup(bd100->ip_table, &evp, NULL);
	given("the host in the bridge domain", !!dest);

	SET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
	beside_receive(&elsewhere);
	UNSET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
	bgp_dest_unlock_node(dest);
	bgp_evpn_local_es_del(base, &changing_esi);
	drain_to_zebra();
	t = told_of(&changing_host[0]);
	check("a segment that ends, its last host is beaten",
	      test_evpn_segment(&changing_esi) && t->command == ZEBRA_REMOTE_MACIP_ADD &&
		      !CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH) && t->seq == elsewhere.seq);
	changing_host_forget(OF_THIS_NODE);
	drain_to_zebra();
	check("a segment that ends with its last host", !test_evpn_segment(&changing_esi));
	beside_withdraw(&elsewhere);
	drain_to_zebra();
}

/* The paths of the changing host in bd100's table that are selected; the last of them. */
static unsigned int selected_in_bd(struct bgp_path_info **selected)
{
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	unsigned int n = 0;

	key_of(&changing_host[0], &evp, &prd);
	dest = bgp_evpn_vni_ip_node_lookup(bd100->ip_table, &evp, NULL);
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (bgp_path_is_selected(pi)) {
			*selected = pi;
			n++;
		}
	if (dest)
		bgp_dest_unlock_node(dest);
	return n;
}

/*
 * One path is selected, and zebra has it: a peer's with its VTEP. Of a host of
 * this node it has nothing but what a peer on the segment says too.
 */
static bool one_winner(const char *what)
{
	struct bgp_path_info *pi = NULL;
	const struct told *t;
	char text[200] = "";
	struct ipaddr vtep;
	unsigned int n;
	bool added, ok;

	drain_to_zebra();
	t = told_of(&changing_host[0]);
	n = selected_in_bd(&pi);
	added = t->sent && t->command == ZEBRA_REMOTE_MACIP_ADD;
	if (n == 1 && pi->sub_type == BGP_ROUTE_IMPORTED) {
		ipaddr_set_v4(&vtep, pi->attr->mp_nexthop_global_in);
		ok = added && ipaddr_is_same(&t->vtep, &vtep);
		snprintfrr(text, sizeof(text), "%pIA flags 0x%x for %pIA", &t->vtep, t->flags,
			   &vtep);
	} else {
		ok = n == 1 && (!added || CHECK_FLAG(t->flags, ZEBRA_MACIP_TYPE_SYNC_PATH));
	}
	if (!ok)
		printf("  %s: %u selected, zebra has %s %s\n", what, n, added ? "a route" : "none",
		       text);
	return ok;
}

/*
 * Three paths of one host of which each beats another one: on a local segment
 * the host's own path comes before one by proxy, and the lower next hop comes
 * first against a path of another segment. A path of this node comes before
 * each of its segment, and the higher sequence number against another segment.
 * Which one wins depends on the order they come in, but one does.
 */
static void circle_cases(void)
{
	static const struct {
		const char *name;
		/* this node has the host too */
		bool own;
		struct route paths[3];
	} circles[] = {
		{ .name = "three paths of a host in a circle, by proxy, its own and elsewhere",
		  .paths = { { .proxy = true, .nexthop = "192.0.2.2", .esi = &changing_esi },
			     { .nexthop = "192.0.2.4", .esi = &changing_esi },
			     { .nexthop = "192.0.2.3" } } },
		{ .name = "three paths of a host in a circle, of this node, of a peer and elsewhere",
		  .own = true,
		  .paths = { { .seq = 5, .nexthop = "192.0.2.2", .esi = &changing_esi },
			     { .seq = 3, .nexthop = "192.0.2.3" } } },
	};
	static const int orders[][3] = {
		{ 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 },
	};
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(&changing_host[0], &evp, &prd);
	for (size_t c = 0; c < array_size(circles); c++) {
		bool ok = true;

		for (size_t i = 0; i < array_size(orders); i++) {
			struct route paths[3];

			segment_go(PORT_UP);
			memset(told, 0, sizeof(told));
			add_path_set(true);
			for (int j = 0; j < 3; j++) {
				int p = orders[i][j];

				paths[p] = circles[c].paths[p];
				paths[p].address = CHANGING_HOST;
				paths[p].mac = changing_host[0].mac;
				paths[p].l3label = L3VNI;
				paths[p].rmac = &peer_rmac;
				paths[p].path_id = p + 1;
				if (p == 2 && circles[c].own)
					bgp_evpn_local_macip_add(base, L2VNI,
								 &evp.prefix.macip_addr.mac,
								 &evp.prefix.macip_addr.ip, 0, 0,
								 0, &changing_esi);
				else
					receive(&paths[p]);
			}
			ok &= one_winner("the start");
			segment_go(REMOTE);
			ok &= one_winner("the segment ends");
			segment_go(PORT_DOWN);
			ok &= one_winner("the segment is back");
			for (int p = 0; p < 3; p++)
				if (paths[p].nexthop)
					withdraw(&paths[p]);
			bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac,
						 &evp.prefix.macip_addr.ip, ZEBRA_NEIGH_ACTIVE);
			drain_to_zebra();
			add_path_set(false);
		}
		check(circles[c].name, ok);
	}
	segment_go(REMOTE);
}

static void own_host(const struct route *r, bool learned)
{
	esi_t segment = *r->esi;
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(r, &evp, &prd);
	if (learned)
		given("a host of this node learned",
		      !bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac,
						&evp.prefix.macip_addr.ip, 0, 0, 0, &segment));
	else
		bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac,
					 &evp.prefix.macip_addr.ip, ZEBRA_NEIGH_ACTIVE);
}

/*
 * A MAC address of this node without an IP address has a route of its own, which
 * is selected again with those of the hosts. It has no tenant, so it says the
 * same in every state of its segment.
 */
static void mac_alone_cases(void)
{
	struct route alone = changing_host[0];
	char due[512], said[512], name[200];
	struct prefix_evpn evp;
	struct prefix_rd prd;

	alone.mac = 28;
	alone.mobility = true;
	key_of(&alone, &evp, &prd);
	for (int at = 0; at < SEGMENT_STATES; at++) {
		struct ipaddr none = {};
		bool ok = true;

		segment_go(at);
		given("a MAC address of this node learned",
		      !bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac, &none, 0,
						0, 0, &changing_esi));
		drain_to_zebra();
		said_to_peers(&alone, due, sizeof(due));
		given("the route of a MAC address alone", due[0]);
		for (int to = 0; to < SEGMENT_STATES; to++) {
			segment_go(to);
			said_to_peers(&alone, said, sizeof(said));
			ok &= !strcmp(said, due);
			segment_go(at);
		}
		snprintfrr(name, sizeof(name),
			   "a MAC address of this node: the segment %s, then every state",
			   segment_state_names[at]);
		check(name, ok);
		bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac, &none,
					 ZEBRA_NEIGH_ACTIVE);
		drain_to_zebra();
	}
	segment_go(REMOTE);
}

/*
 * A host that three nodes have learned with one sequence number: this node and
 * a peer on its segment, and a node elsewhere whose next hop is between theirs.
 * This node's path is taken for the peer's of the segment, which is better than
 * the one from elsewhere. The peer withdraws its path. The segment is not local,
 * so this node's path is not built again and stays until it is: then it loses.
 */
enum contender { ON_THE_SEGMENT, ELSEWHERE, CONTENDERS };

static struct route contenders[CONTENDERS];

static void contest_begin(const esi_t *segment, const esi_t *elsewhere)
{
	struct bgp_path_info *pi = NULL;
	struct route own = changing_host[0];

	memset(told, 0, sizeof(told));
	add_path_set(true);
	for (int i = 0; i < CONTENDERS; i++) {
		contenders[i] = changing_host[0];
		contenders[i].path_id = i + 1;
		contenders[i].nexthop = i == ON_THE_SEGMENT ? "192.0.1.1" : "192.0.1.2";
		contenders[i].esi = i == ON_THE_SEGMENT ? segment : elsewhere;
	}
	receive(&contenders[ELSEWHERE]);
	receive(&contenders[ON_THE_SEGMENT]);
	own.esi = segment;
	own_host(&own, true);
	withdraw(&contenders[ON_THE_SEGMENT]);
	drain_to_zebra();
	given("the host of this node selected, with a better path beside it",
	      selected_in_bd(&pi) == 1 && pi->sub_type == BGP_ROUTE_STATIC);
}

/* The better path is selected, and this node's own is gone. */
static bool contest_lost(const char *what)
{
	struct bgp_path_info *pi = NULL;
	char to_peers[512];

	if (!one_winner(what))
		return false;
	said_to_peers(&changing_host[0], to_peers, sizeof(to_peers));
	return selected_in_bd(&pi) == 1 && pi->sub_type == BGP_ROUTE_IMPORTED && !to_peers[0];
}

static void contest_end(void)
{
	withdraw(&contenders[ELSEWHERE]);
	own_host(&changing_host[0], false);
	drain_to_zebra();
	add_path_set(false);
}

/*
 * A segment becomes local or leaves LACP bypass: the routes of its hosts are
 * built again, one after the other. One of them is beaten in its turn, and the
 * next has its turn too.
 */
static void beaten_host_cases(void)
{
	static const enum segment_state changes[][2] = {
		{ REMOTE, PORT_UP },
		{ BYPASS_UP, PORT_UP },
		{ BYPASS_DOWN, PORT_UP },
		{ BYPASS_UP, PORT_DOWN },
	};
	struct route next = changing_host[0];
	char name[200], to_peers[512];

	next.address = "10.1.1.18/32";
	next.mac = 18;
	for (size_t i = 0; i < array_size(changes); i++) {
		const enum segment_state at = changes[i][0], to = changes[i][1];

		segment_go(at);
		contest_begin(&changing_esi, NULL);
		own_host(&next, true);
		drain_to_zebra();
		segment_go(to);
		snprintfrr(name, sizeof(name),
			   "a host that a better path beats: the segment %s, then %s",
			   segment_state_names[at], segment_state_names[to]);
		check(name, contest_lost(name));
		said_to_peers(&next, to_peers, sizeof(to_peers));
		snprintfrr(name, sizeof(name),
			   "the host behind one that is beaten: the segment %s, then %s",
			   segment_state_names[at], segment_state_names[to]);
		check(name, to_peers[0] && !!strstr(to_peers, "65001:4000") == (to == PORT_UP));
		contest_end();
		own_host(&next, false);
		drain_to_zebra();
	}
	segment_go(REMOTE);
}

/*
 * zebra came back without a segment. A path on it is better than one of this
 * node on another segment, which nothing but that path holds: it is beaten in
 * the turn of the first, and its segment ends when zebra takes the host back.
 */
static void beaten_segment_case(void)
{
	esi_t held;

	str_to_esi("03:00:00:5e:00:53:00:00:00:06", &held);
	segment_go(PORT_UP);
	contest_begin(&held, &changing_esi);
	given("the segment of the host", !!test_evpn_segment(&held));
	bgp_evpn_mh_zebra_mark_stale(base);
	bgp_evpn_mh_zebra_sweep_stale(base);
	check("a segment of a host that is beaten when the one before it is swept",
	      contest_lost("the sweep") && test_evpn_segment(&held));
	/* swept with its ES-EVI already */
	segment_set(REMOTE);
	contest_end();
	check("a segment that ends when zebra takes its beaten host back",
	      !test_evpn_segment(&held));
}

/* A value set while the instance has no L3VNI decides the first import of its add. */
/*
 * A MAC address of this node that the neighbor has too, under the same RD and
 * more recently. The site of origin left the neighbor's path out, so the local
 * one is selected in the bridge domain. Let in again, the neighbor's path wins
 * there, and the local one goes to the head of the global list to be withdrawn.
 */
static void moved_mac_case(void)
{
	static struct route path = { .name = "MAC of a host that moved",
				     .address = CHANGING_HOST,
				     .mac = 8,
				     .path_id = 1,
				     .mobility = 5 };
	const uint32_t add_path = PEER_CAP_ADDPATH_AF_RX_ADV | PEER_CAP_ADDPATH_AF_TX_RCV;
	struct bgp_path_info *pi;
	struct ipaddr no_ip = {};
	struct prefix_evpn evp;
	struct prefix_rd prd;
	struct bgp_dest *dest;
	esi_t no_esi = {};

	restart(false);
	site_own();
	key_of(&path, &evp, &prd);
	bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac, &no_ip, 0, 0, 0, &no_esi);
	drain(base);
	SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	receive(&path);
	drain(base);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&evp, &prd);
	pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL;
	given("the neighbor's path ahead of the local one",
	      pi && pi->peer == from && pi->next && pi->next->peer == base->peer_self);
	bgp_dest_unlock_node(dest);

	imported = 0;
	site_none();
	check("a host that moved away, its site is let in again: the path is imported once",
	      imported == 1);

	withdraw(&path);
	UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac, &no_ip, 0);
	drain(base);
}

static void before_add_case(void)
{
	bool ok;

	restart(false);
	l3vni_del();
	strip();
	l3vni_add();
	ok = promise("the add", false);
	check("strip-symmetric before the L3VNI is added", ok);
	accept_symmetric();
	check("accept-symmetric after it", promise("accept-symmetric", false));
}

/*
 * Another L3VNI in the place of the one RED holds, with no delete of it in
 * between: RED imports by the route target of the new one alone, so nothing
 * of it is left under the old route target when RED goes.
 */
static void l3vni_replaced(vni_t l3vni)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	bgp_evpn_local_l3vni_add(l3vni, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = vrr },
				 &originator, 0);
	bgp_evpn_import_finish(base);
	given("RED holds the L3VNI added", red->l3vni == l3vni);
}

static void replaced_cases(void)
{
	restart(false);
	l3vni_replaced(L3VNI + 1);
	now.own_rt = false;
	check("another L3VNI in the place of RED's: no copy by the old route target",
	      promise("the add", false));
	routes_receive();
	check("and none of a new UPDATE", promise("the UPDATE", true));
	l3vni_replaced(L3VNI);
	now.own_rt = true;
	check("the first L3VNI back in its place", promise("the add", false));
}

/* A bridge domain in the services: its number, its tenant and its number again. */
#define BRIDGE_DOMAIN(vni, tenant)                                                                \
	"{\"name\":\"bd" vni "\",\"vrf\":\"" tenant "\",\"domain\":[{"                            \
	"\"name\":\"dc\",\"evpn\":{\"vni\":" vni "}}]}"
/* bd50 of BLUE, bd200 of RED, and bd100 of tenant */
#define THREE_BRIDGE_DOMAINS(tenant)                                                              \
	BRIDGE_DOMAIN("50", "BLUE")                                                               \
	"," BRIDGE_DOMAIN("100", tenant) "," BRIDGE_DOMAIN("200", "RED")
/* BLUE beside RED */
#define BLUE_TREE                                                                                 \
	",{\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"        \
	"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"                                   \
	"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001}}]}}"
/* RED's bd100 imports 65001:300 alone */
#define BD100_IMPORTS_300                                                                         \
	"{\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":100," \
	"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":300}]}}}}]}"
static const char *bridge_domains = BRIDGE_DOMAIN("100", "RED");

/* The tree with node ahead of the domains of services and tenant as RED's l3vpn block. */
/* node: more of the services, unicast: of RED's BGP, tenant: RED's L3VPN, others: more vrfs */
static bool tree_committed(const char *node, const char *unicast, const char *tenant,
			   const char *others)
{
	static const char tree[] =
		"{\"frr-services:services\":{%s\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[%s]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001%s},\"frr-services:l3vpn\":{"
		"%s}}%s]}";
	char json[4096];

	snprintfrr(json, sizeof(json), tree, node, bridge_domains, unicast, tenant, others);
	return model_committed(json);
}

static bool committed(const char *node, const char *tenant)
{
	return tree_committed(node, "", tenant, "");
}

/* RED's IP-VRF, with more settings of it. */
#define IPVRF(more)    "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000" more "}}]"
#define RECEIVE(value) "\"rt2-irb-model\":{\"receive\":\"" value "\"}"
#define OTHER_RT                                                                                  \
	"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":9}]}}"

/* The import route targets and the value, both changed by one commit. */
static void commit_both_cases(void)
{
	static const struct {
		const char *name;
		const char *ipvrf;
		bool own_rt;
		bool strip;
	} commits[] = {
		{ "another import route target and strip-symmetric",
		  IPVRF("," OTHER_RT "," RECEIVE("strip-symmetric")), false, true },
		{ "the import route target back and accept-symmetric", IPVRF(""), true, false },
		{ "another import route target and accept-symmetric",
		  IPVRF("," OTHER_RT "," RECEIVE("accept-symmetric")), false, false },
		{ "the import route target back and strip-symmetric",
		  IPVRF("," RECEIVE("strip-symmetric")), true, true },
		{ "another import route target and accept-symmetric after strip",
		  IPVRF("," OTHER_RT), false, false },
		{ "the import route target back alone", IPVRF(""), true, false },
	};
	char name[200];
	bool ok;

	restart(false);
	for (size_t i = 0; i < array_size(commits); i++) {
		ok = committed("", commits[i].ipvrf);
		now.own_rt = commits[i].own_rt;
		now.strip = commits[i].strip;
		snprintfrr(name, sizeof(name), "committed: %s", commits[i].name);
		check(name, ok && promise("the commit", false));
	}
}

/* The value as commits write it: resolved for the IP-VRF, and gone with it. */
static void commit_cases(void)
{
	restart(false);
	now.strip = true;
	check("committed: strip-symmetric at the node",
	      committed("\"evpn\":{" RECEIVE("strip-symmetric") "},", IPVRF("")) &&
		      promise("the commit", false));
	now.strip = false;
	check("committed: accept-symmetric of the IP-VRF over it",
	      committed("\"evpn\":{" RECEIVE("strip-symmetric") "},",
			IPVRF("," RECEIVE("accept-symmetric"))) &&
		      promise("the commit", false));
	now.strip = true;
	check("committed: strip-symmetric of the IP-VRF",
	      committed("", IPVRF("," RECEIVE("strip-symmetric"))) && promise("the commit", false));

	now.strip = now.l3vni = false;
	check("committed: the IP-VRF of a stripping tenant removed",
	      committed("", "") && !red->evpn_info->rt2_strip_symmetric &&
		      promise("the commit", false));
	given("the IP-VRF committed again", committed("", IPVRF("")));
	if (!red->l3vni)
		l3vni_add();
	now.l3vni = red->l3vni == L3VNI;
	check("committed: the IP-VRF back without a value", now.l3vni && promise("the add", false));
}

/* Routes of every type, each with the segment that is its own and with none. */
static esi_t peer_esi;

static struct route together[] = {
	{ .name = "a host on a local segment",
	  .address = "10.1.7.1/32",
	  .mac = 71,
	  .l3label = L3VNI,
	  .esi = &local_esi },
	{ .name = "a host on another segment",
	  .address = "10.1.7.2/32",
	  .mac = 72,
	  .l3label = L3VNI,
	  .esi = &peer_esi },
	{ .name = "a host on no segment", .address = "10.1.7.3/32", .mac = 73, .l3label = L3VNI },
	{ .name = "an IP prefix route",
	  .address = "10.7.1.0/24",
	  .prefix_route = true,
	  .l3label = L3VNI },
	{ .name = "an IP prefix route with a segment as overlay index",
	  .address = "2001:db8:7:1::/64",
	  .prefix_route = true,
	  .l3label = L3VNI,
	  .esi = &peer_esi },
	{ .name = "an EAD per EVI route",
	  .address = "192.0.2.2/32",
	  .esi = &peer_esi,
	  .other_type = BGP_EVPN_AD_ROUTE },
	{ .name = "an IMET route", .address = "192.0.2.2/32", .other_type = BGP_EVPN_IMET_ROUTE },
	{ .name = "an Ethernet segment route",
	  .address = "192.0.2.2/32",
	  .esi = &peer_esi,
	  .other_type = BGP_EVPN_ES_ROUTE },
};

/*
 * The attributes of the received path of r: the segment is r's own, and only a
 * MAC/IP route has one. The proxy flag is the UPDATE's.
 */
static bool own_segment(const char *what, const struct route *r)
{
	static const esi_t none;
	const esi_t *own = r->esi && !r->prefix_route && !r->other_type ? r->esi : &none;
	const struct bgp_path_info *pi = received(r);
	const char *wrong = NULL;
	uint16_t es_flags;

	given("a route of the UPDATE is stored", !!pi);
	es_flags = bgp_attr_get_es_flags(pi->attr);
	if (memcmp(bgp_attr_get_esi(pi->attr), own, sizeof(none)))
		wrong = "the segment";
	else if (!CHECK_FLAG(es_flags, ATTR_ES_PROXY_ADVERT))
		wrong = "the proxy flag";
	if (wrong)
		printf("  %s: %s of %s\n", what, wrong, r->name);
	return !wrong;
}

/*
 * Two routes in one UPDATE, every one of them before every other one, side by
 * side and with a route between them that bgpd ignores. The UPDATE's
 * attributes are the same for both.
 */
static void one_update_cases(void)
{
	static const struct route update = { .rmac = &peer_rmac, .proxy = true };
	static const struct route ignored = {
		.address = "10.1.7.9/32", .mac = 79, .l3label = L3VNI, .group = true
	};
	struct stream *s = from->connection->curr;
	struct ipaddr vtep;
	char name[200];
	size_t at;
	bool ok;

	str2ipaddr("192.0.2.1", &vtep);
	given("the segments", str_to_esi("03:00:00:5e:00:53:00:00:00:01", &local_esi) &&
				      str_to_esi("03:00:00:5e:00:53:00:00:00:07", &peer_esi));
	bgp_evpn_local_es_add(base, &local_esi, vtep, true, 32767, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &local_esi, L2VNI,
				  &(struct zapi_evpn_es_evi){ .number = 1 });

	for (size_t i = 0; i < array_size(together) * 2; i++) {
		const struct route *first = &together[i / 2];
		bool between = i % 2;

		snprintfrr(name, sizeof(name), "in one UPDATE behind %s%s", first->name,
			   between ? " and an ignored route" : "");
		ok = true;
		for (size_t j = 0; j < array_size(together); j++) {
			const struct route *second = &together[j];

			if (first == second)
				continue;
			stream_reset(s);
			put_attributes(s, &update);
			at = reach_begin(s, &update);
			put_nlri(s, first);
			if (between)
				put_nlri(s, &ignored);
			put_nlri(s, second);
			reach_end(s, at);
			update_receive();
			given("the ignored route is not stored", !received(&ignored));
			ok &= own_segment(name, first);
			ok &= own_segment(name, second);
			withdraw(first);
			withdraw(second);
			drain(base);
		}
		check(name, ok);
	}

	bgp_evpn_local_es_evi_del(base, &local_esi, L2VNI);
	bgp_evpn_local_es_del(base, &local_esi);
}

/* The segment of three other nodes, of which node n has the next hop 192.0.2.(11 + n). */

/* what a member's message says beside ZAPI_ES_VTEP_FLAG_ESR_RXED */
#define SAID_SINGLE_ACTIVE (1U << 1)

#define NODES 3

static const char *const node_addresses[NODES] = { "192.0.2.11", "192.0.2.12", "192.0.2.13" };

/* what a node sent: 0 no A-D per ES route, 1 all-active, 2 single-active, and 3 more with one per EVI */
#define NODE_STATES 6

static struct {
	struct route per_es, per_evi;
	unsigned int state;
	/* zebra's member by the messages, and their number since the last look */
	bool told;
	bool told_single;
	unsigned int messages;
} nodes[NODES];

static void member_read(struct stream *s)
{
	struct zmsghdr hdr = {};
	struct ipaddr vtep, address;
	uint32_t flags = 0;
	esi_t esi;

	stream_set_getp(s, 0);
	given("the header of a message", zapi_parse_header(s, &hdr));
	if (hdr.command != ZEBRA_REMOTE_ES_VTEP_ADD && hdr.command != ZEBRA_REMOTE_ES_VTEP_DEL)
		return;
	stream_get(&esi, s, sizeof(esi));
	given("the member of a message", stream_get_ipaddr(s, &vtep));
	if (memcmp(&esi, &peer_esi, sizeof(esi)))
		return;
	if (hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD)
		flags = stream_getl(s);
	for (size_t i = 0; i < NODES; i++) {
		str2ipaddr(node_addresses[i], &address);
		if (!ipaddr_is_same(&vtep, &address))
			continue;
		nodes[i].told = hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD;
		nodes[i].told_single = CHECK_FLAG(flags, SAID_SINGLE_ACTIVE);
		nodes[i].messages++;
		return;
	}
	given("a member that sent its routes", false);
}

/* bgpd selects, and the messages that wait for it go to zebra */
static void segment_drain(void)
{
	drain(base);
	bgp_zclient->zebra_buffer_write_ready();
}

static void node_sends(size_t i, unsigned int state)
{
	unsigned int before = nodes[i].state;

	med++;
	/* what it takes back first, so that it is no member on the way */
	if (before % 3 && !(state % 3))
		withdraw(&nodes[i].per_es);
	if (before / 3 && !(state / 3))
		withdraw(&nodes[i].per_evi);
	if (state % 3 && state % 3 != before % 3) {
		nodes[i].per_es.esi_labels[0] = state % 3 == 2;
		receive(&nodes[i].per_es);
	}
	if (state / 3 && !(before / 3))
		receive(&nodes[i].per_evi);
	nodes[i].state = state;
	segment_drain();
}

static bool anyone_single(void)
{
	bool single = false;

	for (size_t i = 0; i < NODES; i++)
		single |= nodes[i].state % 3 == 2;
	return single;
}

static bool is_member(unsigned int state)
{
	return state > 3;
}

static struct {
	bool members, mode, silent, once;
} segment_ok;

/* Node i sends what makes its state another one, and zebra is as it has to be. */
static void node_checked(size_t i, unsigned int state)
{
	unsigned int before = nodes[i].state;
	bool single = anyone_single();

	for (size_t j = 0; j < NODES; j++)
		nodes[j].messages = 0;
	node_sends(i, state);
	for (size_t j = 0; j < NODES; j++) {
		bool came_or_went = j == i && is_member(before) != is_member(state);

		segment_ok.members &= nodes[j].told == is_member(nodes[j].state);
		segment_ok.mode &= !nodes[j].told || nodes[j].told_single == anyone_single();
		segment_ok.once &= nodes[j].messages <= 1;
		if (single == anyone_single())
			segment_ok.silent &= nodes[j].messages == came_or_went;
	}
}

static bool all_told(bool single)
{
	bool ok = true;

	for (size_t i = 0; i < NODES; i++)
		ok &= nodes[i].told == is_member(nodes[i].state) &&
		      nodes[i].told_single == (nodes[i].told && single);
	return ok;
}

/*
 * The hosts of a tenant on such a segment: each node reports one with an IPv4
 * and one with an IPv6 address, so the tenant has its router MAC for both. From
 * every state of the nodes every change of one, there and back, with the setting
 * for the groups on and off.
 * Where the frames for a host go is asked of zebra's side: the last word about
 * its route, and the members of the group it names. The answer due comes from the
 * states of the nodes alone.
 */
#define TENANT_HOSTS (2 * NODES)

static struct {
	struct route route;
	size_t reporter;
	enum way way;
	uint32_t group;
	/* by next hop: how many, and which */
	unsigned int hops;
	struct ipaddr hop[NODES];
	unsigned int messages;
} tenant_hosts[TENANT_HOSTS];

static struct {
	uint32_t id;
	unsigned int size;
	struct ipaddr member[NODES];
} groups_told[64];

static size_t nr_groups_told;

/* a route named a group that zebra did not have then */
static bool named_unknown_group;

static void gate_read(const struct zapi_nexthop *nh, struct ipaddr *gate)
{
	if (nh->type == NEXTHOP_TYPE_IPV6 || nh->type == NEXTHOP_TYPE_IPV6_IFINDEX)
		ipaddr_set_v6(gate, &nh->gate.ipv6);
	else
		ipaddr_set_v4(gate, nh->gate.ipv4);
}

static size_t group_told(uint32_t id)
{
	size_t i;

	for (i = 0; i < nr_groups_told; i++)
		if (groups_told[i].id == id)
			break;
	return i;
}

static void group_read(int cmd, const struct zapi_nhg *api_nhg)
{
	size_t i = group_told(api_nhg->id);

	if (cmd == ZEBRA_NHG_DEL) {
		if (i < nr_groups_told)
			groups_told[i] = groups_told[--nr_groups_told];
		return;
	}
	given("room for a group", i < array_size(groups_told));
	if (i == nr_groups_told)
		nr_groups_told++;
	groups_told[i].id = api_nhg->id;
	groups_told[i].size = api_nhg->nexthop_num;
	given("room for its members", groups_told[i].size <= NODES);
	for (size_t j = 0; j < groups_told[i].size; j++)
		gate_read(&api_nhg->nexthops[j], &groups_told[i].member[j]);
}

static void route_read(uint8_t cmd, const struct zapi_route *api)
{
	struct prefix p;

	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		address_of(&tenant_hosts[i].route, &p);
		if (!prefix_same(&p, &api->prefix))
			continue;
		tenant_hosts[i].messages++;
		tenant_hosts[i].way = NO_ROUTE;
		if (cmd == ZEBRA_ROUTE_DELETE)
			return;
		if (CHECK_FLAG(api->message, ZAPI_MESSAGE_NHG)) {
			tenant_hosts[i].way = BY_GROUP;
			tenant_hosts[i].group = api->nhgid;
			named_unknown_group |= group_told(api->nhgid) == nr_groups_told;
			return;
		}
		tenant_hosts[i].way = BY_NEXT_HOP;
		tenant_hosts[i].hops = api->nexthop_num;
		given("room for its next hops", tenant_hosts[i].hops <= NODES);
		for (size_t j = 0; j < tenant_hosts[i].hops; j++)
			gate_read(&api->nexthops[j], &tenant_hosts[i].hop[j]);
	}
}

/* The gateway of a node for a host of the family. */
static struct ipaddr node_gateway(size_t node, uint8_t family)
{
	struct in6_addr mapped;
	struct ipaddr address;

	str2ipaddr(node_addresses[node], &address);
	if (family == AF_INET6) {
		ipv4_to_ipv4_mapped_ipv6(&mapped, address.ipaddr_v4);
		ipaddr_set_v6(&address, &mapped);
	}
	return address;
}

/* The nodes that zebra sends the frames for host i to. A next hop twice is an error: all bits. */
static unsigned int host_nodes(size_t i)
{
	const struct ipaddr *gates = tenant_hosts[i].hop;
	size_t count = tenant_hosts[i].hops;
	struct ipaddr gateway;
	unsigned int bits = 0;
	struct prefix p;
	size_t g;

	if (tenant_hosts[i].way == NO_ROUTE)
		return 0;
	if (tenant_hosts[i].way == BY_GROUP) {
		g = group_told(tenant_hosts[i].group);
		if (g == nr_groups_told)
			return ~0U;
		gates = groups_told[g].member;
		count = groups_told[g].size;
	}
	address_of(&tenant_hosts[i].route, &p);
	for (size_t n = 0; n < NODES; n++) {
		gateway = node_gateway(n, p.family);
		for (size_t m = 0; m < count; m++) {
			if (!ipaddr_is_same(&gateway, &gates[m]))
				continue;
			if (bits & 1 << n)
				return ~0U;
			bits |= 1 << n;
		}
	}
	return bits;
}

/* Frames for host i go to the nodes of the bits in to, by a group or not. */
static bool host_goes(size_t i, unsigned int to, bool by_group)
{
	if (!to)
		return tenant_hosts[i].way == NO_ROUTE;
	return tenant_hosts[i].way == (by_group ? BY_GROUP : BY_NEXT_HOP) && host_nodes(i) == to;
}

/*
 * Each host goes where the states of the nodes say: to the same ones by the
 * group of the segment (by_group) and by next hops of its own.
 */
static bool hosts_go(bool by_group)
{
	unsigned int members = 0, known = 0;
	bool ok = true;

	for (size_t n = 0; n < NODES; n++) {
		members |= is_member(nodes[n].state) << n;
		known |= !!nodes[n].state;
	}
	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		unsigned int reporter = 1 << tenant_hosts[i].reporter;
		unsigned int to = members;

		if (!known) {
			ok &= host_goes(i, reporter, false);
			continue;
		}
		if (anyone_single()) {
			if (members & reporter)
				to = reporter;
			else if (members & (members - 1))
				to = 0;
		}
		ok &= host_goes(i, to, by_group);
	}
	return ok;
}

static struct {
	bool goes, silent, named;
} tenant_ok;

static void hosts_checked(size_t i, unsigned int state, bool setting)
{
	uint32_t group[TENANT_HOSTS];
	enum way way[TENANT_HOSTS];
	unsigned int hops[TENANT_HOSTS];
	unsigned int before = nodes[i].state;
	bool single = anyone_single();

	for (size_t h = 0; h < TENANT_HOSTS; h++) {
		way[h] = tenant_hosts[h].way;
		group[h] = tenant_hosts[h].group;
		hops[h] = way[h] == BY_NEXT_HOP ? host_nodes(h) : 0;
		tenant_hosts[h].messages = 0;
	}
	named_unknown_group = false;
	node_sends(i, state);
	drain_to_zebra();
	if (tenant_ok.goes && !hosts_go(setting)) {
		tenant_ok.goes = false;
		printf("  node %zu says %u after %u, the nodes say %u %u %u:", i, state, before,
		       nodes[0].state, nodes[1].state, nodes[2].state);
		for (size_t h = 0; h < TENANT_HOSTS; h++) {
			size_t g = group_told(tenant_hosts[h].group);

			printfrr(" way %d group %u of %u %pIA,", tenant_hosts[h].way,
				 tenant_hosts[h].group,
				 g < nr_groups_told ? groups_told[g].size : 0,
				 &groups_told[g < nr_groups_told ? g : 0].member[0]);
		}
		printf("\n");
	}
	tenant_ok.named &= !named_unknown_group;
	/* another member of a group is no news for a host that names it, or that goes elsewhere */
	for (size_t h = 0; h < TENANT_HOSTS && single && anyone_single(); h++)
		if (way[h] == tenant_hosts[h].way && group[h] == tenant_hosts[h].group &&
		    (way[h] != BY_NEXT_HOP || hops[h] == host_nodes(h)))
			tenant_ok.silent &= !tenant_hosts[h].messages;
}

static void events_end(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/*
 * What bgpd does of its own accord by now, and what zebra gets of it. The
 * neighbor has no socket: what is due for its session is not done.
 */
static void events_run(void)
{
	struct event event;
	bool end = false;

	event_add_event(bm->master, events_end, &end, 0, NULL);
	while (!end && event_fetch(bm->master, &event))
		if (event.arg != from && event.arg != from->connection)
			event_call(&event);
	drain_to_zebra();
}

/* bgpd knows nothing of the segment any more, and has count numbers for groups. */
static void numbers_anew(unsigned int count)
{
	for (size_t i = 0; i < NODES; i++)
		node_sends(i, 0);
	events_run();
	given("no group at the start", !nr_groups_told);
	bgp_nhg_finish();
	bgp_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1000 + count });
	named_unknown_group = false;
}

/* The nodes whose hosts go by a group. */
static unsigned int grouped_reporters(void)
{
	unsigned int bits = 0;

	for (size_t i = 0; i < TENANT_HOSTS; i++)
		if (tenant_hosts[i].way == BY_GROUP)
			bits |= 1 << tenant_hosts[i].reporter;
	return bits;
}

static bool one_bit(unsigned int bits)
{
	return bits && !(bits & (bits - 1));
}

/*
 * Each host goes to the node that reports it, by a group for those of the nodes
 * in grouped. The hosts of the nodes in without are withdrawn.
 */
static bool hosts_to_reporters(unsigned int grouped, unsigned int without)
{
	bool ok = true;

	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		unsigned int reporter = 1 << tenant_hosts[i].reporter;

		ok &= host_goes(i, without & reporter ? 0 : reporter, grouped & reporter);
	}
	return ok;
}

/* Who got no numbers for its groups gets them when some come free. */
static void segment_number_cases(void)
{
	unsigned int had, seen, count;
	uint32_t held[12];
	bool ok;

	/* the segment in the tenant has two, the forwarder of one node the others */
	numbers_anew(4);
	for (size_t i = 0; i < NODES; i++)
		node_sends(i, 5);
	drain_to_zebra();
	seen = had = grouped_reporters();
	check("single-active: numbers for one forwarder, the hosts of the others by next hop",
	      one_bit(had) && hosts_to_reporters(had, 0));

	ok = true;
	for (unsigned int turn = 0; had && turn < 2 * NODES; turn++) {
		unsigned int before = had;

		for (size_t i = 0; i < TENANT_HOSTS; i++)
			if (before & 1 << tenant_hosts[i].reporter)
				withdraw(&tenant_hosts[i].route);
		drain_to_zebra();
		events_run();
		had = grouped_reporters();
		seen |= had;
		ok &= one_bit(had) && had != before && hosts_to_reporters(had, before);
		med++;
		for (size_t i = 0; i < TENANT_HOSTS; i++)
			if (before & 1 << tenant_hosts[i].reporter)
				receive(&tenant_hosts[i].route);
		drain_to_zebra();
		events_run();
		ok &= hosts_to_reporters(had, 0);
	}
	check("single-active: a forwarder ends and another one gets its numbers", had && ok);
	check("single-active: each forwarder has its turn", seen == (1 << NODES) - 1);
	check("single-active: a group is there before a host that got it names it",
	      !named_unknown_group);

	/* all numbers are taken elsewhere, and come back one by one */
	for (int single = 0; single <= 1; single++) {
		numbers_anew(array_size(held));
		for (count = 0; count < array_size(held); count++)
			held[count] = bgp_nhg_id_alloc();
		given("no number is left", held[count - 1] && !bgp_nhg_id_alloc());
		node_sends(0, 4 + single);
		node_sends(1, 4 + single);
		events_run();
		ok = hosts_go(false);
		bgp_nhg_id_free(held[--count]);
		events_run();
		ok &= hosts_go(false);
		check(single ? "single-active: no number is free, or one: the hosts by next hop"
			     : "all-active: no number is free, or one: the hosts by next hop",
		      ok);
		bgp_nhg_id_free(held[--count]);
		events_run();
		ok = hosts_go(!single);
		check(single ? "single-active: two numbers, for the segment: the hosts by next hop"
			     : "all-active: two numbers, for the segment: the hosts by its group",
		      ok);
		while (count) {
			bgp_nhg_id_free(held[--count]);
			events_run();
		}
		check(single ? "single-active: all numbers are free, each host by its group"
			     : "all-active: all numbers are free, each host by the group",
		      hosts_go(true) && !named_unknown_group);
	}

	numbers_anew(64);
	node_sends(0, 5);
	node_sends(1, 5);
	drain_to_zebra();
	given("the hosts by their groups", hosts_go(true));
}

/*
 * A node that has taken back its A-D per ES route has lost its link to the
 * segment (RFC 7432, section 8.2): no host is reached through it, by a group or
 * not, also while its routes of the hosts are still there. One that has sent none,
 * or none for the EVI, was never a way.
 */
static void segment_left_case(bool setting)
{
	const char *groups = setting ? "on" : "off";
	char name[120];

	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, setting);
	node_sends(0, 4);
	node_sends(1, 4);
	node_sends(2, 0);
	drain_to_zebra();
	given("a node has a host", tenant_hosts[0].reporter == 0);
	snprintfrr(name, sizeof(name), "groups %s: a host goes to both nodes of its segment",
		   groups);
	check(name, host_goes(0, 3, setting));
	node_sends(0, 3);
	drain_to_zebra();
	snprintfrr(name, sizeof(name),
		   "groups %s: a node has left the segment, no host goes there", groups);
	check(name, host_goes(0, 1 << 1, setting));
	node_sends(1, 1);
	drain_to_zebra();
	snprintfrr(name, sizeof(name),
		   "groups %s: no node has the segment, its hosts have no route", groups);
	check(name, host_goes(0, 0, setting));
	node_sends(0, 4);
	drain_to_zebra();
	snprintfrr(name, sizeof(name),
		   "groups %s: a node is back on the segment, its hosts go there", groups);
	check(name, host_goes(0, 1 << 0, setting) && host_goes(1, 1 << 0, setting));
	node_sends(0, 0);
	node_sends(1, 0);
	drain_to_zebra();
}

static void segment_tenant_cases(void)
{
	static const char *const addresses[] = { "10.1.1.21/32",       "10.1.1.22/32",
						 "10.1.1.23/32",       "2001:db8:1::21/128",
						 "2001:db8:1::22/128", "2001:db8:1::23/128" };
	unsigned int states = 1;
	bool ok = true;
	char name[120];

	route_reader = route_read;
	group_reader = group_read;
	for (size_t i = 0; i < NODES; i++)
		states *= NODE_STATES;
	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		tenant_hosts[i].reporter = i % NODES;
		tenant_hosts[i].route = (struct route){ .address = addresses[i],
							.mac = 0x30 + i,
							.l3label = L3VNI,
							.rmac = &peer_rmac,
							.esi = &peer_esi,
							.nexthop = node_addresses[i % NODES],
							.own_rd = true };
	}

	for (int setting = 1; setting >= 0; setting--) {
		bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, setting);
		memset(&tenant_ok, true, sizeof(tenant_ok));
		med++;
		for (size_t i = 0; i < TENANT_HOSTS; i++)
			receive(&tenant_hosts[i].route);
		drain_to_zebra();
		tenant_ok.goes &= hosts_go(setting);
		for (unsigned int n = 0; n < states; n++) {
			for (unsigned int i = 0, rest = n; i < NODES; i++, rest /= NODE_STATES)
				if (nodes[i].state != rest % NODE_STATES)
					hosts_checked(i, rest % NODE_STATES, setting);
			for (size_t i = 0; i < NODES; i++) {
				unsigned int here = nodes[i].state;

				for (unsigned int state = 0; state < NODE_STATES; state++) {
					if (state == here)
						continue;
					hosts_checked(i, state, setting);
					hosts_checked(i, here, setting);
				}
			}
		}
		snprintfrr(name, sizeof(name), "groups %s: a tenant's hosts go where the nodes say",
			   setting ? "on" : "off");
		check(name, tenant_ok.goes);
		snprintfrr(name, sizeof(name),
			   "groups %s: no route names a group zebra does not have",
			   setting ? "on" : "off");
		check(name, tenant_ok.named);
		snprintfrr(name, sizeof(name),
			   "groups %s: a host keeps its route while the group gets another member",
			   setting ? "on" : "off");
		check(name, tenant_ok.silent);
	}

	segment_left_case(true);
	segment_left_case(false);

	/* two nodes, the first one single-active: the setting, the numbers and the hosts change */
	node_sends(0, 5);
	node_sends(1, 4);
	node_sends(2, 0);
	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, true);
	drain_to_zebra();
	ok &= hosts_go(true);
	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, false);
	drain_to_zebra();
	ok &= hosts_go(false);
	check("single-active: the setting for the groups goes on and off", ok);
	check("single-active: no group is left when it is off", !nr_groups_told);

	bgp_nhg_finish();
	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, true);
	for (size_t i = 0; i < NODES; i++)
		node_sends(i, 0);
	node_sends(0, 5);
	node_sends(1, 5);
	drain_to_zebra();
	check("single-active: no number for a group, each host by next hop", hosts_go(false));
	bgp_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1064 });
	drain_to_zebra();
	check("single-active: the numbers come, each host by its group", hosts_go(true));
	segment_number_cases();

	/* the bridge domain goes, and the segment from the tenant with it */
	l2vni_set(false);
	segment_drain();
	drain_to_zebra();
	check("single-active: the bridge domain gone, each host by its reporter's next hop",
	      hosts_to_reporters(0, 0) && !nr_groups_told);
	l2vni_set(true);
	l2vni_routes_import();
	segment_drain();
	drain_to_zebra();
	check("single-active: the bridge domain back, each host by its group", hosts_go(true));

	/* the hosts first one by one, then their nodes */
	ok = true;
	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		withdraw(&tenant_hosts[i].route);
		drain_to_zebra();
		ok &= tenant_hosts[i].way == NO_ROUTE;
	}
	check("single-active: the hosts go", ok);
	for (size_t i = 0; i < NODES; i++)
		node_sends(i, 0);
	drain_to_zebra();
	check("single-active: no group outlives the segment in the tenant", !nr_groups_told);

	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, BGP_EVPN_MH_USE_ES_L3NHG_DEF);
	route_reader = NULL;
	group_reader = NULL;
}

/*
 * bgpd ends with a segment that still has its nodes: all of them go with it. In a
 * child, as nothing of bgpd's works behind it.
 */
static void segment_forced_end_case(void)
{
	struct bgp_evpn_es *es = test_evpn_segment(&peer_esi);
	int status = -1;
	pid_t child;

	given("a segment with nodes that say single-active",
	      es && es->ead_es_cnt && es->single_active_cnt);
	fflush(NULL);
	child = fork_alone();
	given("a child", child >= 0);
	if (!child) {
		bm->terminating = true;
		bgp_model_evpn_terminate();
		_exit(base->evpn_attachment ? 3 : 0);
	}
	waitpid(child, &status, 0);
	check("bgpd ends with a segment that has its nodes: nothing of it is left",
	      WIFEXITED(status) && !WEXITSTATUS(status));
}

static void segment_mode_cases(void)
{
	static const struct {
		unsigned int nr;
		uint8_t flags[2];
		bool single;
	} labels[] = {
		{ 0, {}, false },      { 1, { 0 }, false },   { 1, { 1 }, true },
		{ 1, { 2 }, false },   { 1, { 3 }, true },    { 1, { 0x80 }, false },
		{ 2, { 1, 0 }, true }, { 2, { 0, 1 }, true },
	};
	int sock = bgp_zclient->sock;
	unsigned int states = 1;
	bool ok = true;

	str_to_esi("03:00:00:5e:00:53:00:00:00:08", &peer_esi);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a session to zebra", bgp_zclient->sock >= 0);
	message_reader = member_read;
	memset(&segment_ok, true, sizeof(segment_ok));
	for (size_t i = 0; i < NODES; i++) {
		nodes[i].per_es = (struct route){ .address = "192.0.2.2/32",
						  .esi = &peer_esi,
						  .other_type = BGP_EVPN_AD_ROUTE,
						  .per_es = true,
						  .nexthop = node_addresses[i],
						  .own_rd = true,
						  .nr_esi_labels = 1 };
		nodes[i].per_evi = (struct route){ .address = "192.0.2.2/32",
						   .esi = &peer_esi,
						   .other_type = BGP_EVPN_AD_ROUTE,
						   .nexthop = node_addresses[i],
						   .own_rd = true };
		states *= NODE_STATES;
	}

	for (unsigned int n = 0; n < states; n++) {
		for (unsigned int i = 0, rest = n; i < NODES; i++, rest /= NODE_STATES)
			if (nodes[i].state != rest % NODE_STATES)
				node_checked(i, rest % NODE_STATES);
		for (size_t i = 0; i < NODES; i++) {
			unsigned int here = nodes[i].state;

			for (unsigned int state = 0; state < NODE_STATES; state++) {
				if (state == here)
					continue;
				node_checked(i, state);
				node_checked(i, here);
			}
		}
	}
	check("a segment of other nodes: zebra has the nodes with both A-D routes",
	      segment_ok.members);
	check("a segment of other nodes: the mode stays, no message but for one that comes or goes",
	      segment_ok.silent);
	check("a segment of other nodes: one message for each at most", segment_ok.once);
	check("a segment of other nodes: each is told as single-active while one says so",
	      segment_ok.mode);

	for (size_t i = 0; i < NODES; i++)
		node_sends(i, i ? 4 : 0);
	for (size_t i = 0; i < array_size(labels); i++) {
		node_sends(0, 0);
		nodes[0].per_es.nr_esi_labels = labels[i].nr;
		nodes[0].per_es.esi_labels[1] = labels[i].flags[1];
		nodes[0].per_es.esi_labels[0] = labels[i].flags[0];
		med++;
		receive(&nodes[0].per_es);
		receive(&nodes[0].per_evi);
		nodes[0].state = 4;
		segment_drain();
		ok &= all_told(labels[i].single);
	}
	check("the lowest bit of an ESI Label community says the mode", ok);
	nodes[0].per_es.nr_esi_labels = 1;

	/* the bridge domain goes, and what it knew of the segment with it. The routes stay */
	node_sends(0, 4);
	node_sends(1, 2);
	node_sends(2, 5);
	l2vni_set(false);
	segment_drain();
	check("the bridge domain gone: no member is left",
	      !nodes[0].told && !nodes[1].told && !nodes[2].told);
	l2vni_set(true);
	l2vni_routes_import();
	segment_drain();
	check("the bridge domain back: its members are, from the routes that stayed",
	      nodes[0].told && !nodes[1].told && nodes[2].told);
	check("the bridge domain back: the mode is", all_told(true));
	segment_forced_end_case();
	for (size_t i = 0; i < NODES; i++)
		node_sends(i, 0);
	segment_tenant_cases();

	message_reader = NULL;
	close(bgp_zclient->sock);
	bgp_zclient->sock = sock;
}

/* RED can be imported from, BLUE's two families do: its import and its routes with settings */
static bool blue_committed(const char *import, const char *advertise)
{
	static const char rd[] = "\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{"
				 "\"administrator\":65001,\"assigned-number\":10}}}";
	static const char import_from[] =
		"\"vpn-leaking\":{\"import-from-instance\":[{\"instance\":\"RED\"%s}]}";
	static const char advertised[] = "{\"advertise\":\"enable\"%s}";
	static const char tenant[] =
		",{\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"address-family\":{"
		"\"ipv4-unicast\":{%s},\"ipv6-unicast\":{%s}}},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001,\"ip-prefix-routes\":{"
		"\"ipv4\":%s,\"ipv6\":%s}}}]}}";
	char red_bgp[512], blue_from[256], blue_routes[256], json[2048];

	snprintfrr(red_bgp, sizeof(red_bgp),
		   ",\"address-family\":{\"ipv4-unicast\":{%s},\"ipv6-unicast\":{%s}}", rd, rd);
	snprintfrr(blue_from, sizeof(blue_from), import_from, import);
	snprintfrr(blue_routes, sizeof(blue_routes), advertised, advertise);
	snprintfrr(json, sizeof(json), tenant, blue_from, blue_from, blue_routes, blue_routes);
	return tree_committed("", red_bgp, IPVRF(""), json);
}

static void drain_all(void)
{
	/* RED's copy, its export to BLUE, BLUE's route in the global table */
	bgp_evpn_import_finish(base);
	drain(base);
	drain(red);
	drain(blue);
	drain(base);
}

/* The IP prefix route that BLUE originates for the prefix or the host of r */
static struct bgp_path_info *blue_route(const struct route *r, struct prefix_evpn *evp,
					struct prefix_rd *prd)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	unsigned int n;

	address_of(r, &p);
	build_type5_prefix_from_ip_prefix(evp, &p);
	*prd = *bgp_evpn_vrf_held_rd(blue);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)evp, prd);
	pi = live_path(dest, NULL, &n);
	if (dest)
		bgp_dest_unlock_node(dest);
	return pi;
}

/* The IP prefix route pi has esi and gateway (NULL: zero) on the wire */
static bool index_sent(struct bgp_path_info *pi, const struct prefix_evpn *evp,
		       const struct prefix_rd *prd, const esi_t *esi, const char *gateway)
{
	static const esi_t no_esi;
	bool v4 = IS_IPADDR_V4(&evp->prefix.prefix_addr.ip);
	size_t bytes = v4 ? 4 : 16;
	struct prefix gw = {};
	mpls_label_t label = {};
	const uint8_t *octets;
	struct stream *s;
	bool ok;

	if (!pi)
		return false;
	given("a gateway IP", !gateway || str2prefix(gateway, &gw) == 1);
	s = stream_new(BGP_MAX_PACKET_SIZE);
	bgp_evpn_encode_prefix(s, (const struct prefix *)evp, prd, &label, 1, pi->attr, false, 0);
	/* the type, the length and the RD, the ESI, the Ethernet Tag, the prefix */
	octets = STREAM_DATA(s) + 2 + 8;
	ok = !memcmp(octets, esi ? esi : &no_esi, ESI_BYTES) &&
	     !memcmp(octets + ESI_BYTES + 4 + 1 + bytes, &gw.u, bytes);
	stream_free(s);
	return ok;
}

static void own_index_check(const char *what, struct route *r, const char *gateway)
{
	static const esi_t no_esi;
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct prefix_rd prd;
	char name[200];

	pi = blue_route(r, &evp, &prd);
	if (r->prefix_route && r->esi) {
		/* the segment is not resolved: RED has no copy that BLUE could import */
		snprintfrr(name, sizeof(name), "%s: %s, BLUE has none", what, r->name);
		check(name, !pi);
		key_of(r, &evp, &prd);
		snprintfrr(name, sizeof(name), "%s: %s, the received route keeps its own", what,
			   r->name);
		check(name, index_sent(received(r), &evp, &prd, r->esi, NULL));
		return;
	}
	snprintfrr(name, sizeof(name), "%s: %s, BLUE advertises it", what, r->name);
	check(name, !!pi);
	snprintfrr(name, sizeof(name), "%s: %s, BLUE's route has its own overlay index", what,
		   r->name);
	check(name, index_sent(pi, &evp, &prd, NULL, gateway));
	snprintfrr(name, sizeof(name), "%s: %s, BLUE's route has no segment", what, r->name);
	check(name, pi && !memcmp(bgp_attr_get_esi(pi->attr), &no_esi, ESI_BYTES) &&
			    !bgp_attr_get_es_flags(pi->attr));
	if (!r->prefix_route)
		return;
	key_of(r, &evp, &prd);
	snprintfrr(name, sizeof(name), "%s: %s, the received route keeps its own", what, r->name);
	check(name, index_sent(received(r), &evp, &prd, r->esi, r->gateway));
}

static void blue_l3vni_add(void)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 1, 2 } };
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	bgp_model_evpn_l3vni_add(l3_name("BLUE", BLUE_L3VNI), BLUE_ID,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = mac });
	bgp_evpn_import_finish(base);
}

/* RED's VRF device: what BLUE imports from RED leaves through it */
static void red_device_make(void)
{
	struct interface *ifp = if_get_by_name("RED", RED_ID, "RED");

	if_set_index(ifp, 110);
	ifp->status = ZEBRA_INTERFACE_ACTIVE | ZEBRA_INTERFACE_VRF_LOOPBACK;
	ifp->flags = IFF_UP;
	given("RED's VRF device", if_get_vrf_loopback(RED_ID) == ifp && if_is_operative(ifp));
}

/* The requests for its routes that the neighbor got. */
static unsigned int refreshes;

void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype);
void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype)
{
	refreshes += connection == from->connection && afi == AFI_L2VPN && safi == SAFI_EVPN;
}

/* zebra says another tunnel endpoint of the bridge domain, or of RED's L3VNI. */
static void endpoint_move(bool l3, const char *address)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct in_addr mcast = {};
	struct ipaddr vtep;

	str2ipaddr(address, &vtep);
	if (l3)
		bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID,
					 &(const struct zapi_evpn_l3_said){ .source = vtep,
									    .own = vrr });
	else
		bgp_model_evpn_vni_add(base, bd_name(),
				       l2_said(bd_name(), &vtep, RED_ID, mcast, 1100));
}

/*
 * A route whose next hop is an own tunnel endpoint is dropped. When nothing has
 * that endpoint any more the neighbor's routes are read again: from what is
 * kept of them, or on request.
 */
static void own_endpoint_cases(void)
{
	static const char *const own = "192.0.2.77", *const usual = "192.0.2.1";
	struct route r = { .address = "10.1.1.77/32", .mac = 0x77, .nexthop = own, .own_rd = true };
	bool kept, l3, first, ok;
	char name[160];

	for (unsigned int i = 0; i < 8; i++) {
		kept = i & 1;
		l3 = i & 2;
		first = i & 4;
		if (kept)
			SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
		med++;
		if (first) {
			receive(&r);
			given("a route of another node", received(&r));
		}
		endpoint_move(l3, own);
		if (!first)
			receive(&r);
		events_run();
		refreshes = 0;
		ok = !received(&r);
		/* the other one comes to the same endpoint, and the first leaves it */
		endpoint_move(!l3, own);
		endpoint_move(l3, usual);
		events_run();
		ok &= !received(&r) && !refreshes;
		endpoint_move(!l3, usual);
		ok &= !refreshes;
		events_run();
		ok &= kept ? received(&r) && !refreshes : refreshes == 1;
		snprintfrr(name, sizeof(name), "an own endpoint goes with %s, a route %s: %s",
			   l3 ? "the bridge domain" : "the L3VNI",
			   first ? "from before it" : "that came meanwhile",
			   kept ? "read again" : "asked for");
		check(name, ok);

		withdraw(&r);
		events_run();
		UNSET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	}

	refreshes = 0;
	endpoint_move(false, own);
	events_run();
	endpoint_move(false, usual);
	events_run();
	check("an own endpoint goes that no route was dropped for: nothing is asked", !refreshes);

	/* the VNIs end with it */
	for (int vni = 0; vni < 2; vni++) {
		endpoint_move(vni, own);
		med++;
		receive(&r);
		events_run();
		refreshes = 0;
		if (vni)
			l3vni_del();
		else
			l2vni_set(false);
		events_run();
		check(vni ? "an own endpoint ends with the L3VNI: its routes are asked for"
			  : "an own endpoint ends with the bridge domain: its routes are asked for",
		      refreshes == 1);
		if (vni)
			l3vni_add();
		else
			l2vni_set(true);
		l2vni_routes_import();
		events_run();
	}
}

static void own_index_cases(void)
{
	static esi_t esi;
	static struct route from_peer[] = {
		{ .name = "an IPv4 prefix",
		  .address = "10.6.3.0/24",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac },
		{ .name = "an IPv6 prefix",
		  .address = "2001:db8:6:3::/64",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac },
		{ .name = "an IPv4 prefix with a gateway",
		  .address = "10.6.2.0/24",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .gateway = "10.1.1.77" },
		{ .name = "an IPv4 prefix with a segment",
		  .address = "10.6.1.0/24",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .esi = &esi },
		{ .name = "an IPv6 prefix with a segment",
		  .address = "2001:db8:6:1::/64",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .esi = &esi },
		{ .name = "an IPv6 prefix with a gateway",
		  .address = "2001:db8:6:2::/64",
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .gateway = "2001:db8:1::77" },
		{ .name = "a host on a segment",
		  .address = "10.1.1.9/32",
		  .mac = 9,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac,
		  .esi = &esi },
	};

	given("a segment", str_to_esi("03:00:00:5e:00:53:00:00:00:09", &esi));
	red_device_make();
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	if (!blue_committed("", "")) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	given("the instance of BLUE", !!blue);
	blue_l3vni_add();
	given("BLUE holds its L3VNI", blue->l3vni == BLUE_L3VNI);

	for (size_t i = 0; i < array_size(from_peer); i++)
		receive(&from_peer[i]);
	drain_all();
	for (size_t i = 0; i < array_size(from_peer); i++)
		own_index_check("BLUE imports from RED", &from_peer[i], NULL);

	/* the next hop of BLUE's copy, RED's VTEP or gateway, is the gateway IP BLUE asks for */
	given("BLUE's gateway-ip committed",
	      blue_committed(",\"evpn-route-next-hop\":\"direct\"", ",\"gateway-ip\":\"enable\""));
	drain_all();
	own_index_check("BLUE has gateway-ip", &from_peer[0], "192.0.2.2");
	own_index_check("BLUE has gateway-ip", &from_peer[2], from_peer[2].gateway);

	for (size_t i = 0; i < array_size(from_peer); i++)
		withdraw(&from_peer[i]);
	drain_all();
}

static void red_svi_set(ifindex_t svi)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 1, 1 } };
	struct ipaddr originator;

	memset(&red_told, 0, sizeof(red_told));
	memset(&blue_told, 0, sizeof(blue_told));
	str2ipaddr("192.0.2.1", &originator);
	bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = originator,
								    .own = mac });
	drain_all();
	drain_to_zebra();
}

static bool told_once(const struct routes_told *t, ifindex_t ifindex)
{
	return t->routes[0] == 1 && t->routes[1] == 1 && t->ifindex[0] == ifindex &&
	       t->ifindex[1] == ifindex;
}

/*
 * RED's L3VNI is added again, with the number of its SVI or with another one.
 * No route names the SVI, neither RED's nor what BLUE imports from it: zebra
 * finds it from the L3VNI, so there is nothing to tell.
 */
static void svi_import_cases(void)
{
	static const struct route from_peer[] = {
		{ .name = "an IPv4 prefix",
		  .address = IMPORTED_V4,
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac },
		{ .name = "an IPv6 prefix",
		  .address = IMPORTED_V6,
		  .prefix_route = true,
		  .l3label = L3VNI,
		  .rmac = &peer_rmac },
	};
	static const struct routes_told nothing;

	given("BLUE imports direct", blue_committed(",\"evpn-route-next-hop\":\"direct\"", ""));
	red_svi_set(1000);
	for (size_t i = 0; i < array_size(from_peer); i++)
		receive(&from_peer[i]);
	drain_all();
	drain_to_zebra();
	check("the routes of both tenants name no SVI",
	      told_once(&red_told, 0) && told_once(&blue_told, 0));

	red_svi_set(1000);
	check("the SVI has its number: zebra is told nothing",
	      !memcmp(&red_told, &nothing, sizeof(nothing)) &&
		      !memcmp(&blue_told, &nothing, sizeof(nothing)));
	red_svi_set(1002);
	check("the SVI has another number: the routes of its tenant stay",
	      !memcmp(&red_told, &nothing, sizeof(nothing)));
	check("the SVI has another number: the routes imported direct stay",
	      !memcmp(&blue_told, &nothing, sizeof(nothing)));

	given("BLUE imports through RED", blue_committed("", ""));
	drain_all();
	drain_to_zebra();
	given("RED's device", blue_told.ifindex[0] == 110 && blue_told.ifindex[1] == 110);
	red_svi_set(1003);
	check("the SVI has another number: the routes imported through the VRF device stay",
	      !memcmp(&red_told, &nothing, sizeof(nothing)) &&
		      !memcmp(&blue_told, &nothing, sizeof(nothing)));

	for (size_t i = 0; i < array_size(from_peer); i++)
		withdraw(&from_peer[i]);
	drain_all();
	drain_to_zebra();
}

/*
 * Three nodes say in the L2 attributes of their A-D per EVI routes which of
 * them is open in a bridge domain (RFC 7432bis 7.11): frames for all hosts of
 * it on the segment go to the primary. bd50 is a bridge domain of BLUE, bd100
 * and bd200 are RED's, and a host's route can come to several of them by its
 * route targets. For RED the one with the lowest VNI of its own counts.
 *
 * The bits are sent at the start of a case, and what they lead to is asked with
 * RED's host routes: an EVI, a segment or the tenant of a bridge domain that
 * goes takes with it what was said there.
 */
#define EVIS	   3
#define L2_BACKUP  (1U << 0)
#define L2_PRIMARY (1U << 1)

enum { NODE_V, NODE_W, NODE_X, NOBODY };

static const vni_t all_evis[] = { 50, 100, 200, 0 };
static const vni_t evi_of[EVIS][2] = { { 50 }, { 100 }, { 200 } };

static struct {
	struct route per_es, per_evi[EVIS];
} sayers[NODES];

/* zebra's words of the segment, one for each EVI */
static struct {
	bool there;
	struct evpn_es_word word;
	/* told since somebody looked, and hosts that came while there was none */
	unsigned int words, hosts_before;
} heard[EVIS];

static void word_read(struct stream *s)
{
	struct zapi_evpn_name name;
	struct zmsghdr hdr = {};
	size_t evi = EVIS;
	uint16_t records;
	esi_t esi;

	stream_set_getp(s, 0);
	given("the header of a message", zapi_parse_header(s, &hdr));
	if (hdr.command != ZEBRA_EVPN_ES_FORWARDERS_ADD &&
	    hdr.command != ZEBRA_EVPN_ES_FORWARDERS_DEL && hdr.command != ZEBRA_REMOTE_MACIP_ADD)
		return;
	given("the bridge domain of a message", zapi_evpn_name_decode(s, &name));
	for (size_t i = 0; i < EVIS; i++)
		if (evi_of[i][0] == name.wire.vni)
			evi = i;
	given("one of the three bridge domains", evi < EVIS);
	if (hdr.command == ZEBRA_REMOTE_MACIP_ADD) {
		heard[evi].hosts_before += !heard[evi].there;
		return;
	}
	for (records = stream_getw(s); records; records--) {
		evpn_es_word_clear(&heard[evi].word);
		heard[evi].there = hdr.command == ZEBRA_EVPN_ES_FORWARDERS_ADD;
		if (heard[evi].there)
			given("the word of a message",
			      zapi_evpn_es_word_decode(s, &esi, &heard[evi].word));
		else
			stream_get(&esi, s, sizeof(esi));
		given("a word of the segment", !memcmp(&esi, &peer_esi, sizeof(esi)));
		heard[evi].words++;
	}
	given("nothing behind the records", !STREAM_READABLE(s));
}

/* zebra has the words that bgpd keeps, and no others. */
static bool words_agree(void)
{
	const struct evpn_es_word *kept;
	const struct evpn_bd *vpn;
	bool ok = true;

	for (size_t evi = 0; evi < EVIS; evi++) {
		vpn = evpn_bd_lookup(base, evi_of[evi][0]);
		kept = vpn ? bgp_evpn_es_word_kept(vpn, &peer_esi) : NULL;
		if (kept && !evpn_es_word_is_none(kept))
			ok &= heard[evi].there && evpn_es_word_is_same(kept, &heard[evi].word);
		else
			ok &= !heard[evi].there;
	}
	return ok;
}

static void word_name(struct zapi_evpn_name *name, vni_t vni, const char *tenant)
{
	char bd[16];

	snprintfrr(bd, sizeof(bd), "bd%u", vni);
	zapi_evpn_name_l2(name, "dc", bd, tenant, vni);
}

/* zebra says that the SVI of the tenant's bridge domain is in the VRF. */
static void bridge_domain_in(vni_t vni, const char *tenant, vrf_id_t vrf_id)
{
	struct zapi_evpn_name name;
	struct in_addr mcast = {};
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	word_name(&name, vni, tenant);
	bgp_model_evpn_vni_add(base, &name, l2_said(&name, &vtep, vrf_id, mcast, 1000 + vni));
	bgp_evpn_import_finish(base);
}

/* The bridge domain of the VNI is the tenant's, by the configuration and by zebra. */
static void bridge_domain_of(vni_t vni, const char *tenant, vrf_id_t vrf_id)
{
	bridge_domain_in(vni, tenant, vrf_id);
	given("a bridge domain of its tenant",
	      evpn_bd_lookup(base, vni)->bgp_vrf == bgp_lookup_by_vrf_id(vrf_id));
}

/* The nodes say of the EVI that node is the primary, or that nobody is. */
static void evi_primary(size_t evi, unsigned int node)
{
	med++;
	for (size_t i = 0; i < NODES; i++) {
		sayers[i].per_evi[evi].l2_attributes = true;
		sayers[i].per_evi[evi].l2_flags = i == node ? L2_PRIMARY : 0;
		receive(&sayers[i].per_evi[evi]);
	}
}

/* Each node has the segment in the bridge domains of vnis. */
static void segment_in(const vni_t *vnis)
{
	med++;
	for (size_t i = 0; i < NODES; i++) {
		sayers[i].per_es.vnis = vnis;
		receive(&sayers[i].per_es);
	}
}

/* Each node reports its hosts, to the bridge domains of vnis; NULL: no more. */
static void hosts_in(const vni_t *vnis)
{
	med++;
	for (size_t i = 0; i < TENANT_HOSTS; i++) {
		if (!vnis) {
			withdraw(&tenant_hosts[i].route);
			continue;
		}
		tenant_hosts[i].route.vnis = vnis;
		receive(&tenant_hosts[i].route);
	}
}

/*
 * RED's hosts go to node by a group, with NOBODY each to its reporter. For the
 * bridges zebra has heard the same words.
 */
static void all_go(const char *what, unsigned int node)
{
	bool ok;

	drain_to_zebra();
	ok = words_agree();
	for (size_t i = 0; i < TENANT_HOSTS; i++)
		ok &= host_goes(i, 1U << (node == NOBODY ? tenant_hosts[i].reporter : node), true);
	for (size_t i = 0; !ok && i < TENANT_HOSTS; i++) {
		size_t g = group_told(tenant_hosts[i].group);

		printfrr("  a host of node %zu: way %d, a group of %u with %pIA\n",
			 tenant_hosts[i].reporter, tenant_hosts[i].way,
			 g < nr_groups_told ? groups_told[g].size : 0,
			 &groups_told[g < nr_groups_told ? g : 0].member[0]);
	}
	check(what, ok);
}

/*
 * The segment ends while zebra takes one message at a time, so in the middle of
 * the queue to it, and is back without a primary: behind what waited then, or
 * in front of it.
 */
static void segment_end_case(bool in_front)
{
	unsigned int turns = 0, most = 0;

	hosts_in(NULL);
	drain_to_zebra();
	for (size_t i = 0; i < NODES; i++) {
		withdraw(&sayers[i].per_es);
		for (size_t evi = 0; evi < EVIS; evi++)
			withdraw(&sayers[i].per_evi[evi]);
	}
	drain(base);
	sent = ZCLIENT_SEND_BUFFERED;
	for (bool there = true; turns < 1000 && (there || (!in_front && turns < 100)); turns++) {
		event_cancel(&bm->t_bgp_zebra_route);
		buffered = 0;
		bgp_zclient->zebra_buffer_write_ready();
		most = MAX(most, buffered);
		there = !!test_evpn_segment(&peer_esi);
	}
	given("the segment ends with its last A-D route", !test_evpn_segment(&peer_esi));
	given("zebra was slow", turns > 1);
	check(in_front ? "a segment ends, zebra is slow: no message behind one that waits"
		       : "a segment ends, zebra takes all: no message behind one that waits",
	      most == 1);
	segment_in(all_evis);
	for (size_t evi = 0; evi < EVIS; evi++)
		evi_primary(evi, NOBODY);
	sent = ZCLIENT_SEND_SUCCESS;
	hosts_in(all_evis);
	all_go(in_front ? "a segment is back at once without a primary: each host to its reporter"
			: "a segment is back later without a primary: each host to its reporter",
	       NOBODY);
	evi_primary(1, NODE_X);
	all_go(in_front ? "a segment is back at once and gets another primary: all hosts to it"
			: "a segment is back later and gets another primary: all hosts to it",
	       NODE_X);
}

/* A bridge domain ends its part in the segment, or the segment ends. */
static void word_end_cases(void)
{
	static const vni_t others[] = { 50, 200, 0 };

	segment_in(others);
	for (size_t i = 0; i < NODES; i++)
		withdraw(&sayers[i].per_evi[1]);
	all_go("the last A-D route of bd100 goes: each host to its reporter", NOBODY);
	segment_in(all_evis);
	evi_primary(1, NODE_W);
	all_go("the A-D routes of bd100 are back with a primary: all hosts to it", NODE_W);
	segment_end_case(true);
	segment_end_case(false);
}

/* V has no A-D per EVI route in bd100, where W says that it is the backup. */
static void word_setting_cases(void)
{
	withdraw(&sayers[NODE_V].per_evi[1]);
	med++;
	sayers[NODE_W].per_evi[1].l2_flags = L2_BACKUP;
	receive(&sayers[NODE_W].per_evi[1]);
	sayers[NODE_X].per_evi[1].l2_flags = 0;
	receive(&sayers[NODE_X].per_evi[1]);
	for (int turn = 0; turn < 2; turn++) {
		bool ok;

		drain_to_zebra();
		ok = host_goes(NODE_V, 1U << NODE_W, true) &&
		     host_goes(NODES + NODE_V, 1U << NODE_W, true);
		check(turn ? "ead-evi-receive is on again: V is out in bd100, its hosts to the backup"
			   : "ead-evi-receive on: V is out in bd100, its hosts to the backup",
		      ok);
		base->evpn_attachment->settings.enable_ead_evi_rx = false;
		bgp_evpn_switch_ead_evi_rx(base);
		drain_to_zebra();
		ok = host_goes(NODE_V, 1U << NODE_V, true) &&
		     host_goes(NODES + NODE_V, 1U << NODE_V, true);
		check(turn ? "ead-evi-receive is off again: V says nothing and keeps its hosts"
			   : "ead-evi-receive off: V says nothing and keeps its hosts",
		      ok);
		base->evpn_attachment->settings.enable_ead_evi_rx = true;
		bgp_evpn_switch_ead_evi_rx(base);
	}
	receive(&sayers[NODE_V].per_evi[1]);
	evi_primary(1, NODE_W);
	drain_to_zebra();
}

/* Work for zebra is open for the EVPN table, zebra's replay left out: nobody answers it here. */
static bool table_work_open(void)
{
	int sock = bgp_zclient->sock;
	bool open;

	bgp_zclient->sock = -1;
	open = bgp_gr_work_open(base, AFI_L2VPN, SAFI_EVPN);
	bgp_zclient->sock = sock;
	return open;
}

/* A word waits for a slow zebra, zebra asks for a bridge domain again, a bridge domain ends. */
static void word_told_cases(void)
{
	struct zapi_evpn_name name;
	bool waited = false, open;

	given("nothing is open", !table_work_open());
	/* a message for each bridge domain: the second one has to wait */
	evi_primary(0, NODE_W);
	evi_primary(2, NODE_X);
	drain(base);
	sent = ZCLIENT_SEND_BUFFERED;
	for (unsigned int turn = 0; turn < 100 && !waited; turn++) {
		event_cancel(&bm->t_bgp_zebra_route);
		bgp_zclient->zebra_buffer_write_ready();
		waited = bgp_evpn_es_words_wait();
	}
	open = table_work_open();
	sent = ZCLIENT_SEND_SUCCESS;
	check("a word that is not told yet: zebra's word of the table waits", waited && open);
	drain_to_zebra();
	check("it is told: nothing waits any more",
	      words_agree() && !bgp_evpn_es_words_wait() && !table_work_open());

	evpn_es_word_clear(&heard[1].word);
	heard[1].there = false;
	heard[1].words = 0;
	heard[1].hosts_before = 0;
	bgp_evpn_vni_zebra_replay(base, evpn_bd_lookup(base, 100));
	drain_to_zebra();
	check("zebra asks for bd100: its word once, in front of the hosts",
	      words_agree() && heard[1].words == 1 && !heard[1].hosts_before);

	word_name(&name, 200, "RED");
	bgp_model_evpn_vni_del(base, &name);
	drain_to_zebra();
	check("bd200 ends: zebra hears the end of its word", !heard[2].there && words_agree());
	bridge_domain_of(200, "RED", RED_ID);
	drain_to_zebra();
	check("bd200 is back: zebra has its word again", heard[2].there && words_agree());
}

/*
 * The selection of the hosts in bd100 waits, as a graceful restart has it, or
 * not. While it does, a withdrawn copy of a host stays in its table.
 */
static void bd100_defers(bool defers)
{
	const struct evpn_bd *vpn = evpn_bd_lookup(base, 100);
	struct bgp_table *const tables[] = { vpn->ip_table, vpn->mac_table };
	struct bgp_dest *dest;

	for (size_t i = 0; i < array_size(tables); i++)
		for (dest = bgp_table_top(tables[i]); dest; dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

			if (!bgp_dest_has_bgp_path_info_data(dest) ||
			    evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
				continue;
			if (defers)
				SET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
			else
				UNSET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
		}
}

/* The copies of the hosts in bd100: all of them are withdrawn, or none is. */
static bool bd100_copies(bool gone)
{
	const struct evpn_bd *vpn = evpn_bd_lookup(base, 100);
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;
	size_t copies = 0, others = 0;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!memcmp(bgp_attr_get_esi(pi->attr), &peer_esi, sizeof(peer_esi)) &&
			    ((const struct prefix_evpn *)bgp_dest_get_prefix(dest))
					    ->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
				copies++;
				others += !!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) != gone;
			}
		}
	if (!copies || others)
		printf("  %zu copies of hosts in bd100, %zu are not %s\n", copies, others,
		       gone ? "withdrawn" : "live");
	return copies && !others;
}

/*
 * A copy that is withdrawn is no copy any more, also while it is still in its
 * table: with the update of the route, and when the bridge domain alone lets it
 * go and neither the tenant's copy nor a word changes.
 */
static void word_withdrawn_copy_cases(void)
{
	static const vni_t without_100[] = { 50, 200, 0 }, bd100_twice[] = { 100, 300, 0 };
	static const vni_t all_twice[] = { 50, 100, 200, 300, 0 };
	static const char blue_tree[] = BLUE_TREE;
	const char *const before = bridge_domains;

	bd100_defers(true);
	hosts_in(without_100);
	drain_to_zebra();
	given("the withdrawn copies of bd100 are in its table", bd100_copies(true));
	all_go("withdrawn from bd100, its selection waits: all to the primary of bd200", NODE_X);
	hosts_in(all_evis);
	drain_to_zebra();
	given("the copies of bd100 live again", bd100_copies(false));
	all_go("bd100 has the hosts again, its selection waits: all to its primary", NODE_W);

	segment_in(all_twice);
	sayers[NODE_V].per_evi[1].vnis = bd100_twice;
	sayers[NODE_W].per_evi[1].vnis = bd100_twice;
	sayers[NODE_X].per_evi[1].vnis = bd100_twice;
	evi_primary(1, NODE_W);
	all_go("the A-D routes of bd100 have a second route target: all to its primary", NODE_W);
	bridge_domains = BRIDGE_DOMAIN("50", "BLUE") "," BD100_IMPORTS_300
						     "," BRIDGE_DOMAIN("200", "RED");
	given("bd100 committed with the second one", tree_committed("", "", IPVRF(""), blue_tree));
	bgp_evpn_import_finish(base);
	drain_to_zebra();
	given("bd100 has withdrawn copies and its word", bd100_copies(true) && heard[1].there);
	all_go("bd100 lets the hosts go, its selection waits: all to the primary of bd200", NODE_X);
	bridge_domains = before;
	given("bd100 committed as before", tree_committed("", "", IPVRF(""), blue_tree));
	bgp_evpn_import_finish(base);
	drain_to_zebra();
	given("the copies of bd100 are back", bd100_copies(false));
	all_go("bd100 takes the hosts back, its selection waits: all to its primary", NODE_W);

	bd100_defers(false);
	for (size_t i = 0; i < NODES; i++)
		sayers[i].per_evi[1].vnis = evi_of[1];
	segment_in(all_evis);
	evi_primary(1, NODE_W);
	hosts_in(all_evis);
	all_go("the selection of bd100 goes on: all to its primary", NODE_W);
}

static void segment_word_cases(void)
{
	static const char red_tree[] = BLUE_TREE;
	static const vni_t without_100[] = { 50, 200, 0 }, only_50[] = { 50, 0 };
	const char *const before = bridge_domains;
	int sock = bgp_zclient->sock;
	struct zapi_evpn_name name;

	str_to_esi("03:00:00:5e:00:53:00:00:00:0a", &peer_esi);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a session to zebra", bgp_zclient->sock >= 0);
	route_reader = route_read;
	group_reader = group_read;
	message_reader = word_read;
	only_bd100 = false;
	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, true);
	bridge_domains = THREE_BRIDGE_DOMAINS("RED");
	given("three bridge domains of two tenants", tree_committed("", "", IPVRF(""), red_tree));
	bridge_domain_of(50, "BLUE", BLUE_ID);
	bridge_domain_of(200, "RED", RED_ID);
	for (size_t i = 0; i < NODES; i++) {
		sayers[i].per_es = nodes[i].per_es;
		sayers[i].per_es.esi_labels[0] = 1;
		for (size_t evi = 0; evi < EVIS; evi++) {
			sayers[i].per_evi[evi] = nodes[i].per_evi;
			sayers[i].per_evi[evi].vnis = evi_of[evi];
			sayers[i].per_evi[evi].rd_number = 10 + evi;
		}
	}

	segment_in(all_evis);
	evi_primary(0, NODE_V);
	evi_primary(1, NODE_W);
	evi_primary(2, NODE_X);
	hosts_in(all_evis);
	all_go("three bridge domains have the hosts: all to the primary of RED's lowest VNI",
	       NODE_W);
	hosts_in(without_100);
	all_go("bd100 lets the hosts go: all to the primary of bd200", NODE_X);
	hosts_in(only_50);
	all_go("only BLUE's bridge domain has the hosts: each to its reporter", NOBODY);
	hosts_in(all_evis);
	all_go("bd100 has the hosts again: all to its primary", NODE_W);

	bridge_domains = THREE_BRIDGE_DOMAINS("BLUE");
	given("bd100 committed as BLUE's", tree_committed("", "", IPVRF(""), red_tree));
	bridge_domain_of(100, "BLUE", BLUE_ID);
	all_go("bd100 is BLUE's now: all to the primary of bd200", NODE_X);
	bridge_domains = THREE_BRIDGE_DOMAINS("RED");
	given("bd100 committed as RED's", tree_committed("", "", IPVRF(""), red_tree));
	bridge_domain_of(100, "RED", RED_ID);
	all_go("bd100 is RED's again: all to its primary", NODE_W);
	bridge_domain_in(100, "RED", VRF_DEFAULT);
	given("bd100 without its tenant's VRF", !evpn_bd_lookup(base, 100)->bgp_vrf);
	all_go("the SVI of bd100 leaves RED: all to the primary of bd200", NODE_X);
	bridge_domain_of(100, "RED", RED_ID);
	all_go("the SVI of bd100 is in RED again: all to its primary", NODE_W);

	word_withdrawn_copy_cases();
	word_end_cases();
	word_setting_cases();
	word_told_cases();

	hosts_in(NULL);
	for (size_t i = 0; i < NODES; i++) {
		withdraw(&sayers[i].per_es);
		for (size_t evi = 0; evi < EVIS; evi++)
			withdraw(&sayers[i].per_evi[evi]);
	}
	drain_to_zebra();
	given("no segment is left", !test_evpn_segment(&peer_esi));
	check("the segment is gone: zebra has no word of it",
	      !heard[0].there && !heard[1].there && !heard[2].there);
	word_name(&name, 50, "BLUE");
	bgp_model_evpn_vni_del(base, &name);
	word_name(&name, 200, "RED");
	bgp_model_evpn_vni_del(base, &name);
	bridge_domains = before;
	given("bd100 alone committed", tree_committed("", "", IPVRF(""), red_tree));
	drain_to_zebra();
	bgp_evpn_mh_use_l3nhg_change(base->evpn_attachment, BGP_EVPN_MH_USE_ES_L3NHG_DEF);
	only_bd100 = true;
	route_reader = NULL;
	group_reader = NULL;
	message_reader = NULL;
	close(bgp_zclient->sock);
	bgp_zclient->sock = sock;
}

static void start(void)
{
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	vrf_enable(vrf_get(RED_ID, "RED"));
	if (!committed("", IPVRF(""))) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	given("the instances", base && red);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_vni_add(base, bd_name(), l2_said(bd_name(), &vtep, RED_ID, mcast, 1100));
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	l3vni_add();
	given("RED holds its L3VNI", red->l3vni == L3VNI);
	now.own_rt = true;

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
}

static void vrf_end(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *held = vrf->info;

	vrf_delete(vrf);
	if (held)
		bgp_unlock(held);
}

/* A session with zebra whose messages __wrap_zclient_send_message() reads. */
static void zebra_connect(void)
{
	given("no session with zebra", bgp_zclient && bgp_zclient->sock < 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a session with zebra", bgp_zclient->sock >= 0);
}

static void zebra_disconnect(void)
{
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/*
 * What the instance of the EVPN domain meets when it ends, in the stop below:
 * a peer's segment with a host route by its group, and a host on a segment of
 * this node.
 */
static void instance_end_prepare(void)
{
	base->evpn_attachment->settings.host_routes_use_l3nhg = true;
	zebra_connect();
	segment_go(REMOTE);
	changing_host_learn(OF_A_PEER);
	receive(&ad_routes[AD_PER_ES]);
	receive(&ad_routes[AD_PER_EVI]);
	hosts_receive(&changing_esi);
	given("hosts by the group of their segment", tenant_route_by("the start", BY_GROUP));
}

static void stop(void)
{
	routes_withdraw();
	drain(base);
	drain(red);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	vrf_end("BLUE");
	vrf_end("RED");
}

int main(int argc, char **argv)
{
	model_process_startup();
	start();

	event_cases();
	hold_cases();
	unreaped_cases();
	before_add_case();
	replaced_cases();
	vpn_prefix_cases();
	summary_cases();
	group_number_cases();
	local_segment_cases();
	segment_reference_cases();
	zebra_connect();
	segment_change_cases();
	zebra_disconnect();
	segment_copies_cases();
	segment_selection_cases();
	moved_mac_case();
	zebra_connect();
	segment_state_cases();
	segment_group_cases();
	segment_route_cases();
	segment_unreachable_host_case();
	segment_peer_withdraws_case();
	segment_peer_word_case();
	segment_peer_behind_another_case();
	segment_peer_down_case();
	segment_last_host_case();
	circle_cases();
	mac_alone_cases();
	beaten_host_cases();
	beaten_segment_case();
	zebra_disconnect();
	commit_both_cases();
	commit_cases();
	segment_mode_cases();
	own_endpoint_cases();
	one_update_cases();
	own_index_cases();
	zebra_connect();
	svi_import_cases();
	zebra_disconnect();
	segment_word_cases();

	instance_end_prepare();
	stop();
	check("the EVPN instance ends with a segment, its group and its hosts",
	      !model_evpn_instance());
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
