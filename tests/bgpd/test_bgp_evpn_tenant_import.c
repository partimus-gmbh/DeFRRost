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
 * Then the labels of a copy through a sequence of UPDATEs that differ in the
 * labels alone, a tenant without a VRF id beside one that has it, a tenant
 * that asks again and nothing changed, and the router MAC bgpd has for the
 * next hop of an Ethernet segment's hosts.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "hash.h"
#include "printfrr.h"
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
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define RED_ID	   10
#define BLUE_ID	   11
#define L2VNI	   100
#define L3VNI	   4000
#define BLUE_L3VNI 4001
#define NEIGHBOR   "192.0.2.2"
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
	const esi_t *esi;
	bool gateway;
	/* a site of origin, a community that a copy keeps */
	bool site;
	enum due due;
};

/* A form with its host or prefix. */
struct route {
	const struct form *form;
	uint8_t number;
	bool v6;
};

static esi_t far_esi;

/* The stand-ins. */

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(uint8_t scope, vni_t vni, const char *vrf_name,
					  uint32_t id)
{
}

int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

bool __wrap_bgp_mac_exist(const struct ethaddr *mac)
{
	return false;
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
	uint32_t number = htonl(r->form->prefix_route ? L3VNI : L2VNI);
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
	/* type 0: 65001:100 of the bridge domain, 65001:4000 of the IP-VRF */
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
			      str2prefix(r->v6 ? "2001:db8:9::9" : "10.9.9.9", &gateway) == 1);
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
	put_as_community(s, ECOMMUNITY_ROUTE_TARGET, L3VNI);
	if (f->site)
		put_as_community(s, ECOMMUNITY_SITE_ORIGIN, 77);
	for (size_t i = 0; i < array_size(f->encaps); i++) {
		if (f->encaps[i] < 0)
			continue;
		stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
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

static void put_attributes(struct stream *s, const struct route *r)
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

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, NEIGHBOR, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, r);
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
}

/* The neighbor sends r. */
static void receive(const struct route *r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};
	int ret;

	stream_reset(s);
	put_attributes(s, r);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	ret = bgp_nlri_parse_evpn(from, &attr, &update, false);
	given("the EVPN NLRI of an UPDATE is taken",
	      update.length && (ret == BGP_NLRI_PARSE_OK || r->form->due == WITHDRAWN));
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
	      bgp_nlri_parse_evpn(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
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

static void l3vni_add(vni_t l3vni, vrf_id_t vrf_id)
{
	struct ethaddr svi = { .octet = { 0x02, 0, 0, 0, 1, vrf_id } };
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, vrf_id } };
	struct ipaddr originator;

	str2ipaddr("192.0.2.1", &originator);
	bgp_model_evpn_l3vni_add(l3vni, vrf_id, &svi, &vrr, &originator, 1000, false);
}

/* RED loses its L3VNI and gets it again: it asks for every route it imports. */
static void red_asks_again(void)
{
	bgp_model_evpn_l3vni_del(L3VNI, RED_ID);
	drain_all();
	l3vni_add(L3VNI, RED_ID);
	drain_all();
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

/* The router MAC that bgpd holds for the neighbor's tunnel address in RED. */
static const struct ethaddr *nexthop_rmac(bool v6)
{
	const struct bgp_evpn_nh *nh;
	struct bgp_evpn_nh key = {};

	/* the next hop of an IPv6 host is the IPv4 one, mapped */
	given("a next hop", str2ipaddr(v6 ? "::ffff:" NEIGHBOR : NEIGHBOR, &key.ip) == 0);
	nh = hash_lookup(red->evpn_nh_table, &key);
	return nh ? &nh->rmac : &zero_rmac;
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
	bgp_evpn_local_es_evi_add(base, &esi, L2VNI);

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
	}
	bgp_evpn_local_es_evi_del(base, &esi, L2VNI);
	bgp_evpn_local_es_del(base, &esi);
}

static void start(void)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"" NEIGHBOR "\",\"remote-as\":65001,\"address-family\":{"
		"\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000," IMPORT_RT "}}]}},{"
		"\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001," IMPORT_RT "}}]}}]}";
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	vrf_get(RED_ID, "RED");
	vrf_get(BLUE_ID, "BLUE");
	if (!model_committed(tree)) {
		printf("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	given("the instances", base && red && blue);
	str2ipaddr("192.0.2.1", &vtep);
	bgp_model_evpn_vni_add(base, L2VNI, &vtep, RED_ID, mcast, 1100);
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	l3vni_add(L3VNI, RED_ID);
	l3vni_add(BLUE_L3VNI, BLUE_ID);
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

static void stop(void)
{
	static const char *const tenants[] = { "RED", "BLUE" };

	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	for (size_t i = 0; i < array_size(tenants); i++) {
		struct vrf *vrf = vrf_lookup_by_name(tenants[i]);
		struct bgp *held = vrf->info;

		vrf_delete(vrf);
		if (held)
			bgp_unlock(held);
	}
}

int main(int argc, char **argv)
{
	model_process_startup();
	start();

	form_cases();
	label_cases();
	no_vrf_id_cases();
	nothing_changed_cases();
	segment_rmac_cases();

	stop();
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
