// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a changed EVPN route does to its copies on the way: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001, its neighbor 192.0.2.2,
 * the bridge domain bd100 (VNI 100) of the tenant RED, RED's IP-VRF of L3VNI
 * 4000 and one Ethernet segment, local here with the DF preference 32767. The
 * neighbor's routes are UPDATE octets that go through the parser of the
 * attributes and of the EVPN NLRI, with the communities a case gives them.
 *
 * The end of an event shows each copy right, whatever happened in between.
 * So the program records what happens in between:
 * - each message about a peer of a segment to zebra, in order, and what
 *   zebra's DF election says after each. zebra elects at each message, and a
 *   peer without an ES route is not in the election;
 * - each copy marked for its removal, and each withdrawal from the VPN table;
 * - each walk over the global EVPN table.
 *
 * A route that is wanted by the same place before and after a change is
 * written there, not taken and put back: zebra is told once, the role of this
 * node changes at most once, and only if the neighbor's new preference says
 * so. A change of the import route targets walks the table once, and so do a
 * commit that changes more of a tenant and another site of origin. An ES route
 * without a route target has the same answer in either order of the route and
 * the segment, and leaves nothing behind when it is withdrawn.
 */

#include <zebra.h>

#include <fcntl.h>

#include "frrevent.h"
#include "monotime.h"
#include "printfrr.h"
#include "stream.h"
#include "vrf.h"
#include "workqueue.h"
#include "zapi_evpn.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_import_changes.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define RED_ID	 10
#define OLD_ID	 11
#define L2VNI	 100
#define L3VNI	 4000
#define OWN_PREF 32767
/* the Ethernet Tag of an Ethernet A-D per ES route */
#define PER_ES 0xffffffff
/* the offsets of a message about a peer of a segment: command, peer */
#define AT_COMMAND 8
#define AT_VTEP	   (10 + ESI_BYTES)

/* old: the EVPN instance of before, its routes are kept as stale */
static struct bgp *base, *red, *old;
static struct evpn_bd *bd100;
static struct peer *from;
static esi_t segment;
static int failed;

/* The stand-ins and what they record. */

/* one message about a peer of the segment */
struct told {
	bool add;
	bool esr;
	uint8_t alg;
	uint16_t pref;
	struct ipaddr vtep;
	/* zebra's answer after it: the neighbors do not forward, this node does */
	bool df;
};

static struct told told[32];
static unsigned int n_told;
static unsigned int marked, withdrawn, walks;
/* the walks for bridge domains that had begun, a count of their own */
static uint64_t bd_walks;

/* what zebra knows of the two addresses the neighbor uses */
static struct {
	struct ipaddr vtep;
	bool esr;
	uint8_t alg;
	uint16_t pref;
} known[2];

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

/* zebra starts without a peer. */
static void known_reset(void)
{
	memset(known, 0, sizeof(known));
	str2ipaddr("192.0.2.2", &known[0].vtep);
	str2ipaddr("192.0.2.3", &known[1].vtep);
}

/*
 * zebra's election with what it knows (zebra_evpn_es_run_df_election()): a
 * peer whose ES route names no preference ends it, this node does not forward
 */
static bool elected(void)
{
	for (size_t i = 0; i < array_size(known); i++)
		if (known[i].esr &&
		    (known[i].alg != EVPN_MH_DF_ALG_PREF || known[i].pref > OWN_PREF))
			return false;
	return true;
}

static void hear(struct stream *s)
{
	uint16_t command = stream_getw_from(s, AT_COMMAND);
	struct told t = {};

	if (command != ZEBRA_REMOTE_ES_VTEP_ADD && command != ZEBRA_REMOTE_ES_VTEP_DEL)
		return;
	t.add = command == ZEBRA_REMOTE_ES_VTEP_ADD;
	stream_set_getp(s, AT_VTEP);
	if (!stream_get_ipaddr(s, &t.vtep))
		abort();
	if (t.add) {
		t.esr = CHECK_FLAG(stream_getl(s), ZAPI_ES_VTEP_FLAG_ESR_RXED);
		t.alg = stream_getc(s);
		t.pref = stream_getw(s);
	}
	stream_set_getp(s, 0);
	for (size_t i = 0; i < array_size(known); i++)
		if (ipaddr_is_same(&known[i].vtep, &t.vtep)) {
			known[i].esr = t.esr;
			known[i].alg = t.alg;
			known[i].pref = t.pref;
		}
	t.df = elected();
	if (n_told < array_size(told))
		told[n_told++] = t;
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	hear(zclient->obuf);
	return ZCLIENT_SEND_SUCCESS;
}

void __wrap_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	if (pi->sub_type == BGP_ROUTE_IMPORTED && pi->extra && pi->extra->vrfleak &&
	    pi->extra->vrfleak->parent)
		marked++;
	__real_bgp_path_info_mark_for_delete(dest, pi);
}

void __wrap_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
				       struct bgp_path_info *path_vrf)
{
	withdrawn++;
	__real_vpn_leak_from_vrf_withdraw(to_bgp, from_bgp, path_vrf);
}

struct bgp_table *__wrap_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root)
{
	if (base && root == base->rib[AFI_L2VPN][SAFI_EVPN])
		walks++;
	return __real_bgp_rd_first(it, root);
}

static void listen_anew(void)
{
	n_told = 0;
	marked = withdrawn = walks = 0;
	bd_walks = bgp_evpn_import_walks(base);
}

/* The frame. */

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	failed = 1;
	printf("  marked %u, withdrawn from the VPN table %u, walks %u\n", marked, withdrawn,
	       walks);
	for (unsigned int i = 0; i < n_told; i++)
		printfrr("  told: %s %pIA%s preference %u, this node is %s\n",
			 told[i].add ? "add" : "delete", &told[i].vtep,
			 told[i].esr ? " with an ES route" : "", told[i].pref,
			 told[i].df ? "the DF" : "not the DF");
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The walk for bridge domains, the selections and the queue to zebra, run to their end. */
static void settle(void)
{
	bgp_evpn_import_finish(base);
	drain(base);
	drain(red);
	drain(old);
	while (bm->t_bgp_zebra_route) {
		struct event *e = bm->t_bgp_zebra_route;
		void (*func)(struct event *) = e->func;

		event_cancel(&bm->t_bgp_zebra_route);
		func(NULL);
	}
}

/* One route of the neighbor. */

struct route {
	uint8_t type;
	const char *nexthop;
	/* route type 1 */
	uint32_t tag;
	/* route types 2 and 5 */
	const char *address;
	/* the extended communities, none: no such attribute */
	uint8_t ecom[8 * 8];
	size_t n_ecom;
	/* reflected back: it names this node as its originator */
	bool own_originator;
};

static void put(struct route *r, uint8_t type, uint8_t sub_type, uint16_t high, uint32_t low)
{
	uint8_t *at = &r->ecom[8 * r->n_ecom++];

	given("room for a community", r->n_ecom <= array_size(r->ecom) / 8);
	at[0] = type;
	at[1] = sub_type;
	at[2] = high >> 8;
	at[3] = high;
	at[4] = low >> 24;
	at[5] = low >> 16;
	at[6] = low >> 8;
	at[7] = low;
}

static void put_rt(struct route *r, uint32_t number)
{
	put(r, ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET, 65001, number);
}

static void put_vxlan(struct route *r)
{
	put(r, ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0, BGP_ENCAP_TYPE_VXLAN);
}

static void put_color(struct route *r, uint32_t color)
{
	put(r, ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_COLOR, 0, color);
}

static void put_preference(struct route *r, uint16_t pref)
{
	put(r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_DF_ELECTION,
	    EVPN_MH_DF_ALG_PREF << 8, pref);
}

/* The ES route with the preference pref. The ES-Import target is of the segment's MAC. */
static struct route es_route(uint16_t pref)
{
	struct route r = { .type = BGP_EVPN_ES_ROUTE, .nexthop = "192.0.2.2" };

	put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ES_IMPORT_RT, 0x0000, 0x5e005300);
	put_vxlan(&r);
	put_preference(&r, pref);
	return r;
}

static struct route ad_route(uint32_t tag, uint32_t color)
{
	struct route r = { .type = BGP_EVPN_AD_ROUTE, .nexthop = "192.0.2.2", .tag = tag };

	put_rt(&r, L2VNI);
	put_vxlan(&r);
	if (color)
		put_color(&r, color);
	return r;
}

static struct route host_route(uint32_t sequence, uint32_t color)
{
	struct route r = { .type = BGP_EVPN_MAC_IP_ROUTE,
			   .nexthop = "192.0.2.2",
			   .address = "10.1.1.1/32" };

	put_rt(&r, L2VNI);
	put_rt(&r, L3VNI);
	put_vxlan(&r);
	/* the Router's MAC 02:00:00:00:03:01 */
	put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x0200, 0x00000301);
	if (sequence)
		put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY, 0, sequence);
	if (color)
		put_color(&r, color);
	return r;
}

/* An IP prefix route: for the tenant with the encapsulation VXLAN, else for the VPN table. */
static struct route prefix_route(bool vxlan)
{
	struct route r = { .type = BGP_EVPN_IP_PREFIX_ROUTE,
			   .nexthop = "192.0.2.2",
			   .address = "10.2.0.0/24" };

	put_rt(&r, L3VNI);
	if (vxlan)
		put_vxlan(&r);
	put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x0200, 0x00000301);
	return r;
}

/* The route distinguisher 192.0.2.2:TYPE. */
static void rd_of(const struct route *r, uint8_t rd[8])
{
	const uint8_t octets[8] = { 0, 1, 192, 0, 2, 2, 0, r->type };

	memcpy(rd, octets, sizeof(octets));
}

static void put_nlri(struct stream *s, const struct route *r)
{
	static const struct ethaddr host = { .octet = { 0x02, 0, 0, 0, 4, 1 } };
	struct in_addr vtep;
	struct prefix p;
	uint8_t rd[8];
	size_t at;

	rd_of(r, rd);
	inet_pton(AF_INET, "192.0.2.2", &vtep);
	stream_putc(s, r->type);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	stream_put(s, rd, sizeof(rd));
	switch (r->type) {
	case BGP_EVPN_AD_ROUTE:
		stream_put(s, &segment, ESI_BYTES);
		stream_putl(s, r->tag);
		stream_put3(s, r->tag == PER_ES ? 0 : L2VNI);
		break;
	case BGP_EVPN_ES_ROUTE:
		stream_put(s, &segment, ESI_BYTES);
		stream_putc(s, IPV4_MAX_BITLEN);
		stream_put_in_addr(s, &vtep);
		break;
	case BGP_EVPN_MAC_IP_ROUTE:
		given("an address", str2prefix(r->address, &p) == 1);
		stream_put(s, NULL, ESI_BYTES);
		stream_putl(s, 0);
		stream_putc(s, 48);
		stream_put(s, &host, ETH_ALEN);
		stream_putc(s, IPV4_MAX_BITLEN);
		stream_put_in_addr(s, &p.u.prefix4);
		stream_put3(s, L2VNI);
		stream_put3(s, L3VNI);
		break;
	case BGP_EVPN_IP_PREFIX_ROUTE:
		given("a prefix", str2prefix(r->address, &p) == 1);
		stream_put(s, NULL, ESI_BYTES);
		stream_putl(s, 0);
		stream_putc(s, p.prefixlen);
		stream_put_in_addr(s, &p.u.prefix4);
		stream_putl(s, 0);
		stream_put3(s, L3VNI);
		break;
	}
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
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

	if (r->own_originator) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
		stream_putc(s, BGP_ATTR_ORIGINATOR_ID);
		stream_putc(s, 4);
		stream_put_in_addr(s, &base->router_id);
	}

	if (r->n_ecom) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
		stream_putc(s, 8 * r->n_ecom);
		stream_put(s, r->ecom, 8 * r->n_ecom);
	}

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, r->nexthop, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlri(s, r);
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
}

/* The neighbor sends r, and all it leads to happens. */
static void receive(struct route r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct attr attr = {};

	stream_reset(s);
	put_attributes(s, &r);
	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
	settle();
}

static void withdraw(struct route r)
{
	struct stream *s = from->connection->curr;
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };

	stream_reset(s);
	put_nlri(s, &r);
	nlri.nlri = STREAM_DATA(s);
	nlri.length = stream_get_endp(s);
	given("the EVPN NLRI of a withdrawal parses",
	      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
	settle();
}

/* The tables. */

/* The live paths of dest that are copies, of anything. */
static unsigned int live_copies(struct bgp_dest *dest)
{
	unsigned int n = 0;

	for (struct bgp_path_info *pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi;
	     pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra && pi->extra->vrfleak &&
		    pi->extra->vrfleak->parent)
			n++;
	return n;
}

static unsigned int table_copies(struct bgp_table *table)
{
	unsigned int n = 0;

	for (struct bgp_dest *dest = table ? bgp_table_top(table) : NULL; dest;
	     dest = bgp_route_next(dest))
		n += live_copies(dest);
	return n;
}

static unsigned int segment_copies(void)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(&segment);

	return es ? table_copies(es->route_table) : 0;
}

static unsigned int tenant_copies(void)
{
	return table_copies(red->rib[AFI_IP][SAFI_UNICAST]);
}

/* The copies of the neighbor's IP prefix route in the VPN table. */
static unsigned int vpn_copies(void)
{
	struct bgp_table *table;
	struct bgp_rd_iter rds;
	unsigned int n = 0;

	for (table = bgp_rd_first(&rds, base->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&rds))
		for (struct bgp_dest *dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest))
			for (struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next)
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra &&
				    pi->extra->evpn && pi->extra->evpn->type5_originator)
					n++;
	return n;
}

/* The path the neighbor's route r has in the global table. */
static struct bgp_path_info *received(uint8_t type)
{
	struct bgp_path_info *found = NULL;
	struct bgp_table *table;
	struct bgp_rd_iter rds;

	for (table = bgp_rd_first(&rds, base->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&rds)) {
		for (struct bgp_dest *dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(dest);
			struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);

			for (; pi; pi = pi->next)
				if (evp->prefix.route_type == type && pi->peer == from &&
				    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
					found = pi;
		}
	}
	return found;
}

/* What zebra heard. */

/* the times the role of this node changed, from was on */
static unsigned int role_changes(bool was)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < n_told; i++) {
		n += told[i].df != was;
		was = told[i].df;
	}
	return n;
}

/* One message, about the neighbor with its ES route and the preference pref. */
static bool told_once(uint16_t pref)
{
	return n_told == 1 && told[0].add && told[0].esr && told[0].pref == pref;
}

/* Whether the peer at address is on the segment here with an ES route. */
static bool segment_peer(const char *address)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(&segment);
	struct bgp_evpn_es_vtep *peer;
	struct listnode *node;
	struct ipaddr vtep;

	str2ipaddr(address, &vtep);
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, peer))
		if (ipaddr_is_same(&peer->vtep_ip, &vtep))
			return CHECK_FLAG(peer->flags, BGP_EVPNES_VTEP_ESR);
	return false;
}

/* The segment. */

static void segment_local(void)
{
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	bgp_evpn_local_es_add(base, &segment, vtep, true, OWN_PREF, false);
	bgp_evpn_local_es_evi_add(base, &segment, L2VNI);
	settle();
}

static void segment_ends(void)
{
	bgp_evpn_local_es_evi_del(base, &segment, L2VNI);
	bgp_evpn_local_es_del(base, &segment);
	settle();
}

/* The segment local here, the neighbor on it with its routes and the preference pref. */
static void shared_segment(uint16_t pref)
{
	segment_local();
	receive(ad_route(PER_ES, 0));
	receive(ad_route(0, 0));
	receive(es_route(pref));
	given("zebra has the neighbor's preference", known[0].esr && known[0].pref == pref);
	listen_anew();
}

static void segment_cleared(void)
{
	withdraw(es_route(0));
	withdraw(ad_route(0, 0));
	withdraw(ad_route(PER_ES, 0));
	segment_ends();
	given("zebra knows no neighbor any more", !known[0].esr && !known[1].esr);
	listen_anew();
}

/* A neighbor that changes its preference. */
static void preference_cases(void)
{
	static const struct {
		const char *name;
		uint16_t before, after;
	} changes[] = {
		{ "the DF raises its preference", 40000, 50000 },
		{ "the DF lowers its preference and stays the DF", 50000, 40000 },
		{ "the DF gives its role to this node", 40000, 20000 },
		{ "the neighbor takes the role", 20000, 40000 },
		{ "the neighbor raises its preference and stays behind", 10000, 20000 },
		{ "the same preference again", 40000, 40000 },
	};
	char name[200];

	for (size_t i = 0; i < array_size(changes); i++) {
		bool was = changes[i].before < OWN_PREF, is = changes[i].after < OWN_PREF;
		bool same = changes[i].before == changes[i].after;

		shared_segment(changes[i].before);
		receive(es_route(changes[i].after));
		snprintfrr(name, sizeof(name), "%s: the role of this node", changes[i].name);
		check(name, role_changes(was) == (was != is) && elected() == is);
		snprintfrr(name, sizeof(name), "%s: what zebra is told", changes[i].name);
		check(name, same ? !n_told : told_once(changes[i].after));
		snprintfrr(name, sizeof(name), "%s: the copy", changes[i].name);
		check(name, !marked && segment_copies() == 1);
		segment_cleared();
	}
}

/* What a neighbor does beside its preference. */
static void neighbor_cases(void)
{
	struct route moved = es_route(40000);

	shared_segment(40000);
	receive(ad_route(PER_ES, 7));
	check("another community of the A-D per ES route: zebra", !n_told);
	check("another community of the A-D per ES route: the copy", !marked);
	listen_anew();
	receive(ad_route(0, 7));
	check("another community of the A-D per EVI route: zebra", !n_told);
	check("another community of the A-D per EVI route: the copy", !marked);

	/* the session ends and comes back: this node takes over once and gives back once */
	listen_anew();
	withdraw(es_route(0));
	withdraw(ad_route(0, 0));
	withdraw(ad_route(PER_ES, 0));
	check("all routes of the neighbor gone",
	      role_changes(false) == 1 && elected() && !segment_copies());
	listen_anew();
	receive(ad_route(PER_ES, 0));
	receive(ad_route(0, 0));
	receive(es_route(40000));
	check("all routes of the neighbor back",
	      role_changes(true) == 1 && !elected() && segment_copies() == 1);

	/* another next hop is another peer: the first one goes, the second one comes */
	listen_anew();
	moved.nexthop = "192.0.2.3";
	receive(moved);
	check("another next hop of the ES route",
	      !known[0].esr && segment_copies() == 1 && segment_peer("192.0.2.3"));
	receive(es_route(40000));
	segment_cleared();
}

/* The end of the ES route in each way it can end. */
static void end_cases(void)
{
	struct route refused = es_route(40000);
	struct bgp_path_info *pi;

	shared_segment(40000);
	pi = received(BGP_EVPN_ES_ROUTE);
	bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	settle();
	check("the next hop of the ES route lost", !segment_copies() && !known[0].esr);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	settle();
	check("the next hop of the ES route back", segment_copies() == 1 && known[0].esr);

	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_STALE);
	bgp_clear_stale_route(from, AFI_L2VPN, SAFI_EVPN);
	settle();
	check("the stale ES route swept", !segment_copies() && !known[0].esr);
	receive(es_route(40000));

	refused.own_originator = true;
	put_color(&refused, 7);
	receive(refused);
	check("the ES route refused in an update",
	      !received(BGP_EVPN_ES_ROUTE) && !segment_copies() && !known[0].esr);
	segment_cleared();
}

/* The A-D routes of a neighbor that is on the segment, with an ES route or without one. */
static void neighbor_there(void)
{
	receive(ad_route(PER_ES, 0));
	receive(ad_route(0, 0));
}

static void neighbor_gone(void)
{
	withdraw(ad_route(0, 0));
	withdraw(ad_route(PER_ES, 0));
	given("zebra knows no neighbor any more", !known[0].esr && !known[1].esr);
}

/* An ES route whose communities, or whose route target alone, a policy left out. */
static void bare_route_cases(bool color)
{
	struct route bare = { .type = BGP_EVPN_ES_ROUTE, .nexthop = "192.0.2.2" };
	const char *kind = color ? "without a route target" : "without communities";
	unsigned int before, after;
	char name[200];

	if (color)
		put_color(&bare, 7);

	/* the route after the segment */
	neighbor_there();
	segment_local();
	receive(bare);
	after = segment_copies();
	withdraw(bare);
	snprintfrr(name, sizeof(name), "an ES route %s after the segment, withdrawn", kind);
	check(name, !segment_copies() && !known[0].esr);

	receive(es_route(20000));
	receive(bare);
	snprintfrr(name, sizeof(name), "an ES route comes to be %s", kind);
	check(name, segment_copies() == after);
	withdraw(bare);
	snprintfrr(name, sizeof(name), "an ES route that came to be %s, withdrawn", kind);
	check(name, !segment_copies() && !known[0].esr);
	segment_ends();

	/* the route before the segment */
	receive(bare);
	listen_anew();
	segment_local();
	before = segment_copies();
	snprintfrr(name, sizeof(name), "an ES route %s: the same before and after the segment",
		   kind);
	check(name, before == after);
	withdraw(bare);
	snprintfrr(name, sizeof(name), "an ES route %s before the segment, withdrawn: the copy",
		   kind);
	check(name, !segment_copies());
	snprintfrr(name, sizeof(name), "an ES route %s before the segment, withdrawn: zebra", kind);
	check(name, !known[0].esr && elected());
	segment_ends();
	known_reset();
	neighbor_gone();
	listen_anew();
}

/* A host whose route gets other communities. */
static void host_cases(void)
{
	static const struct {
		const char *name;
		uint32_t sequence, color;
	} changes[] = {
		{ "a higher mobility sequence", 2, 0 },
		{ "a color", 1, 7 },
		{ "the same route again", 1, 0 },
	};
	char name[200];

	for (size_t i = 0; i < array_size(changes); i++) {
		receive(host_route(1, 0));
		given("a copy in the tenant", tenant_copies() == 1);
		listen_anew();
		receive(host_route(changes[i].sequence, changes[i].color));
		snprintfrr(name, sizeof(name), "a host with %s: no copy is taken away",
			   changes[i].name);
		check(name, !marked && tenant_copies() == 1);
		snprintfrr(name, sizeof(name), "a host with %s: the copy in the VPN table",
			   changes[i].name);
		check(name, !withdrawn);
		withdraw(host_route(0, 0));
		check("the host withdrawn", !tenant_copies() && !table_copies(bd100->ip_table) &&
						    !table_copies(bd100->mac_table));
	}
}

/* An IP prefix route that changes the table it goes to. */
static void prefix_cases(void)
{
	struct route bare = prefix_route(false);

	/* no VRF imports it from there */
	SET_FLAG(base->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	receive(prefix_route(true));
	check("an IP prefix route with VXLAN", tenant_copies() == 1 && !vpn_copies());
	receive(prefix_route(false));
	check("it loses the encapsulation", !tenant_copies() && vpn_copies() == 1);
	receive(prefix_route(true));
	check("it has the encapsulation again", tenant_copies() == 1 && !vpn_copies());
	receive(prefix_route(false));
	bare.n_ecom = 0;
	put_color(&bare, 7);
	receive(bare);
	check("it loses its route target and keeps a community", !tenant_copies() && !vpn_copies());
	bare.n_ecom = 0;
	receive(bare);
	check("it loses all communities", !tenant_copies() && !vpn_copies());
	receive(prefix_route(false));
	withdraw(prefix_route(false));
	check("it is withdrawn without the encapsulation", !tenant_copies() && !vpn_copies());
	UNSET_FLAG(base->af_flags[AFI_IP][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
}

/* The model: bd100 with more settings of it, RED with its IP-VRF. */
static bool committed(const char *bd)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{%s\"vni\":100}}]}]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4000}}]}},{"
		"\"name\":\"OLD\",\"linux-vrf\":\"OLD\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"neighbor\":[{"
		"\"address\":\"192.0.2.9\",\"remote-as\":65001}]}}]}";
	char json[2048];

	snprintfrr(json, sizeof(json), tree, bd);
	return model_committed(json);
}

static void bd_import_set(const char *targets)
{
	if (committed(targets))
		return;
	printf("refused: %s\n", model_refusal());
	exit(2);
}

static struct bgp_evpn_rt_config *other_import(void)
{
	struct bgp_evpn_rt_config *want = bgp_evpn_rt_config_new();
	const struct bgp_evpn_cfgd_rt other = {
		.type = BGP_EVPN_CFGD_RT_TYPE_AS2,
		.payload.as2_rt = { .as = 65001, .local_admin = 9 },
	};

	bgp_evpn_cfgd_rt_slu_add(&want->cfgd_import, bgp_evpn_cfgd_rt_dup(&other));
	return want;
}

/* The import route targets change, of the tenant and of the bridge domain. */
static void target_cases(void)
{
	static const char another[] =
		"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":9}]}},";
	struct bgp_evpn_rt_config *own = bgp_evpn_rt_config_new(), *other = other_import();

	receive(host_route(1, 0));
	listen_anew();
	bgp_evpn_vrf_rt_policy_apply(red, other, false, false);
	check("another import route target of the tenant: the copies", !tenant_copies());
	check("another import route target of the tenant: one walk", walks == 1);
	listen_anew();
	bgp_evpn_vrf_rt_policy_apply(red, own, false, false);
	check("the tenant's import route target back: the copies", tenant_copies() == 1);
	check("the tenant's import route target back: one walk", walks == 1);

	listen_anew();
	bd_import_set(another);
	check("another import route target of the bridge domain: the copies",
	      !table_copies(bd100->ip_table));
	settle();
	check("another import route target of the bridge domain: one walk",
	      walks + bgp_evpn_import_walks(base) - bd_walks == 1);
	listen_anew();
	bd_import_set("");
	settle();
	check("the bridge domain's import route target back: the copies",
	      table_copies(bd100->ip_table) == 1);
	check("the bridge domain's import route target back: one walk",
	      walks + bgp_evpn_import_walks(base) - bd_walks == 1);
	withdraw(host_route(0, 0));
	bgp_evpn_rt_config_free(own);
	bgp_evpn_rt_config_free(other);
}

/* One commit gives the tenant the import route targets of want and its receive setting. */
static void tenant_committed(struct bgp_evpn_rt_config *want, bool strip)
{
	listen_anew();
	bgp_commit_hold_take();
	bgp_evpn_vrf_rt_policy_apply(red, want, false, false);
	bgp_evpn_vrf_rt2_strip_symmetric_set(red, strip);
	bgp_commit_hold_release();
}

/* The import route targets and the receive setting of the tenant change in one commit. */
static void commit_cases(void)
{
	struct bgp_evpn_rt_config *own = bgp_evpn_rt_config_new(), *other = other_import();

	receive(host_route(1, 0));
	given("a copy in the tenant", tenant_copies() == 1);
	tenant_committed(other, true);
	check("a commit that ends the imports of the tenant twice over: the copies",
	      !tenant_copies());
	check("a commit that ends the imports of the tenant twice over: one walk", walks == 1);
	tenant_committed(own, false);
	check("a commit that brings them back: the copies", tenant_copies() == 1);
	check("a commit that brings them back: one walk", walks == 1);
	withdraw(host_route(0, 0));
	bgp_evpn_rt_config_free(own);
	bgp_evpn_rt_config_free(other);
}

/* The MAC-VRFs of this node get the site of origin 65001:number, 0: none. */
static void site_set(uint32_t number)
{
	char text[32];

	snprintfrr(text, sizeof(text), "65001:%u", number);
	listen_anew();
	bgp_evpn_handle_global_macvrf_soo_change(base,
						 number ? ecommunity_str2com(text,
									     ECOMMUNITY_SITE_ORIGIN,
									     0)
							: NULL);
	settle();
}

/* The own site of origin becomes that of a host's route, that of another one, and none. */
static void site_cases(void)
{
	struct route first = host_route(1, 0), second = host_route(1, 0);

	put(&first, ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 65001, 77);
	put(&second, ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 65001, 78);
	second.address = "10.1.1.2/32";
	receive(first);
	receive(second);
	given("copies in the tenant", tenant_copies() == 2);
	site_set(77);
	check("the site of origin of a host: the copies", tenant_copies() == 1);
	check("the site of origin of a host: one walk", walks == 1);
	site_set(78);
	check("the site of origin of another host: the copies", tenant_copies() == 1);
	check("the site of origin of another host: one walk", walks == 1);
	site_set(0);
	check("no site of origin: the copies", tenant_copies() == 2);
	check("no site of origin: one walk", walks == 1);
	withdraw(second);
	withdraw(first);
}

/* The route of the neighbor of type in the table of old, sent by old's neighbor. */
static struct bgp_path_info *route_of_old(uint8_t type)
{
	const struct bgp_path_info *like = received(type);
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	union sockunion su;
	struct peer *peer;

	str2sockunion("192.0.2.9", &su);
	peer = peer_lookup(old, &su);
	given("the neighbor of the old instance", !!peer);
	dest = bgp_afi_node_get(old->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
				bgp_dest_get_prefix(like->net), bgp_dest_rd(like->net));
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(like->attr),
		       dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID | BGP_PATH_STALE);
	if (BGP_PATH_INFO_NUM_LABELS(like))
		bgp_path_info_extra_get(pi)->labels = bgp_labels_intern(like->extra->labels);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	return pi;
}

/* What the return of its next hop does with it, then its end. */
static void old_route_returns(uint8_t type, const char *name, unsigned int (*copies)(void))
{
	struct bgp_path_info *pi = route_of_old(type);
	struct bgp_dest *dest = bgp_dest_lock_node(pi->net);

	withdraw((struct route){ .type = type, .nexthop = "192.0.2.2", .address = "10.1.1.1/32" });
	given("no copy of the neighbor's own route", !copies());
	bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	settle();
	check(name, !copies());
	bgp_evpn_import_pass(pi, EVPN_IMPORT_END, evpn_import_everywhere);
	bgp_rib_remove(dest, pi, pi->peer, AFI_L2VPN, SAFI_EVPN);
	bgp_dest_unlock_node(dest);
	settle();
	given("no copy of a route that is gone", !copies());
}

/*
 * The EVPN role moved here from old, and old's neighbor restarts gracefully:
 * its routes stay as stale. The walks for a target do not see them, so no
 * target takes them.
 */
static void old_instance_cases(void)
{
	receive(host_route(1, 0));
	old_route_returns(BGP_EVPN_MAC_IP_ROUTE, "a host in the table of another instance",
			  tenant_copies);
	segment_local();
	receive(es_route(40000));
	old_route_returns(BGP_EVPN_ES_ROUTE, "an ES route in the table of another instance",
			  segment_copies);
	segment_ends();
}

static void start(void)
{
	static struct zclient_options options = { .auxiliary = true };
	struct ethaddr svi = { .octet = { 0x02, 0, 0, 0, 1, 1 } };
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_name l2, l3;
	struct in_addr mcast = {};
	struct ipaddr vtep;
	union sockunion su;

	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	known_reset();
	/* a connection to zebra that takes everything, the stand-in listens */
	bgp_zclient = zclient_new(bm->master, &options, NULL, 0);
	bgp_zclient->sock = open("/dev/null", O_WRONLY);
	given("a connection to zebra", bgp_zclient->sock > 0);

	vrf_get(RED_ID, "RED");
	vrf_get(OLD_ID, "OLD");
	bd_import_set("");
	base = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	old = bgp_lookup_by_vrf_id(OLD_ID);
	given("the instances", base && red && old);
	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l2(&l2, "dc", "bd100", "RED", L2VNI);
	bgp_model_evpn_vni_add(base, &l2, &vtep, RED_ID, mcast, 1100);
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	zapi_evpn_name_l3(&l3, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&l3, RED_ID, &svi, &vrr, &vtep, 1000, false);
	given("RED holds its L3VNI", red->l3vni == L3VNI);

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
	settle();
}

/* The Linux VRF goes, and with it what it held of its instance. */
static void vrf_ends(const char *name)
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
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
	model_committed(NULL);
	vrf_ends("RED");
	vrf_ends("OLD");
	zclient_free(bgp_zclient);
	bgp_zclient = NULL;
}

int main(int argc, char **argv)
{
	model_process_startup();
	start();

	preference_cases();
	neighbor_cases();
	end_cases();
	bare_route_cases(false);
	bare_route_cases(true);
	host_cases();
	prefix_cases();
	target_cases();
	commit_cases();
	site_cases();
	old_instance_cases();

	stop();
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
