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
 * - each message about a peer of a segment to zebra, in order;
 * - each copy marked for its removal, and each withdrawal from the VPN table;
 * - each walk over the global EVPN table.
 *
 * A route that is wanted by the same place before and after a change is
 * written there, not taken and put back: zebra is told once, and nothing of a
 * neighbor whose preference alone is another one. A change of the import route targets walks the table once, and so do a
 * commit that changes more of a tenant and another site of origin. An ES route
 * without a route target has the same answer in either order of the route and
 * the segment, and leaves nothing behind when it is withdrawn.
 *
 * An IP prefix route with a label and no encapsulation has a copy in the VPN
 * table of the default instance while a VRF imports it from there, GREEN here:
 * whichever of the two comes first. The neighbor does not send the route again,
 * so what makes it wanted has to find it in the EVPN table.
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
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_attached.h"
#include "tests/bgpd/test_bgp_evpn_import_changes.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#include "test_evpn_said.h"

#define RED_ID	 10
#define OLD_ID	 11
#define GREEN_ID 12
#define L2VNI	 100
#define L3VNI	 4000
#define BASE_VNI 5000
#define OWN_PREF 32767
/* pairs of events of the long order */
#define LONG_ORDER 500
/* the Ethernet Tag of an Ethernet A-D per ES route */
#define PER_ES 0xffffffff
/* the offsets of a message about a peer of a segment: command, peer */
#define AT_COMMAND 8
#define AT_VTEP	   (10 + ESI_BYTES)

/* old: the EVPN instance of before, its routes are kept as stale */
static struct bgp *base, *red, *old;
/* the VRF that imports from the VPN, while there is one */
static struct bgp *green;
static struct evpn_bd *bd100;
static struct peer *from;
static esi_t segment;
static int failed;
/* nothing runs between two events */
static bool queued;
/* the model has bd200 too, which imports by the route target of bd100 alone */
static bool two_bds;

/* The stand-ins and what they record. */

/* one message about a peer of the segment */
struct told {
	bool add;
	bool esr;
	struct ipaddr vtep;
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
} known[2];

bool __wrap_bgp_zebra_evpn_connected(void)
{
	return true;
}

void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
					  const struct zapi_evpn_name *name, uint32_t id)
{
}

/* whether there is a way to the next hop of a new route */
static bool resolves = true;

bool __wrap_bgp_nht_peer_ask(struct peer *asking)
{
	return true;
}

struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = resolves };
}

/* zebra starts without a peer. */
static void known_reset(void)
{
	memset(known, 0, sizeof(known));
	str2ipaddr("192.0.2.2", &known[0].vtep);
	str2ipaddr("192.0.2.3", &known[1].vtep);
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
	if (t.add)
		t.esr = CHECK_FLAG(stream_getl(s), ZAPI_ES_VTEP_FLAG_ESR_RXED);
	stream_set_getp(s, 0);
	for (size_t i = 0; i < array_size(known); i++)
		if (ipaddr_is_same(&known[i].vtep, &t.vtep))
			known[i].esr = t.esr;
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

/* The wait of a graceful restart ends at wait_end(), not at a commit that finds no one to wait for. */
void __wrap_bgp_gr_waits_ask(struct bgp *bgp)
{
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
		printfrr("  told: %s %pIA%s\n", told[i].add ? "add" : "delete", &told[i].vtep,
			 told[i].esr ? " with an ES route" : "");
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
	if (queued)
		return;
	bgp_evpn_import_finish(base);
	/* what is due in the VPN table outside of a commit */
	if (bm->t_vpn_leak_due) {
		struct event due = *bm->t_vpn_leak_due;

		event_cancel(&bm->t_vpn_leak_due);
		due.func(&due);
	}
	drain(base);
	drain(red);
	drain(old);
	if (green)
		drain(green);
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
	uint8_t ecom[10 * 8];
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
	    EVPN_DF_ALG_HIGHEST << 8, pref);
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
	case BGP_EVPN_IMET_ROUTE:
		stream_putl(s, 0);
		stream_putc(s, IPV4_MAX_BITLEN);
		stream_put_in_addr(s, &vtep);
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
	struct bgp_evpn_es *es = test_evpn_segment(&segment);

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
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
				    vpn_path_is_evpn_projection(pi))
					n++;
	return n;
}

/* The path the neighbor's route r has in the global table. */
static struct bgp_path_info *received(uint8_t type)
{
	struct bgp_path_info *found = NULL;
	const unsigned int walks_before = walks;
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
	/* the program looks here, no event */
	walks = walks_before;
	return found;
}

/* What zebra heard. */

/* Whether the peer at address is on the segment here with an ES route. */
static bool segment_peer(const char *address)
{
	struct bgp_evpn_es *es = test_evpn_segment(&segment);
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
	bgp_evpn_local_es_add(base, &segment, vtep, true, OWN_PREF, false, false, 0);
	bgp_evpn_local_es_evi_add(base, &segment, L2VNI, &(struct zapi_evpn_es_evi){ .number = 1 });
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
	given("zebra has the neighbor", known[0].esr);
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
		shared_segment(changes[i].before);
		receive(es_route(changes[i].after));
		snprintfrr(name, sizeof(name), "%s: nothing is told of the neighbor",
			   changes[i].name);
		check(name, !n_told);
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

	/* the session ends and comes back */
	listen_anew();
	withdraw(es_route(0));
	withdraw(ad_route(0, 0));
	withdraw(ad_route(PER_ES, 0));
	check("all routes of the neighbor gone", !known[0].esr && !segment_copies());
	listen_anew();
	receive(ad_route(PER_ES, 0));
	receive(ad_route(0, 0));
	receive(es_route(40000));
	check("all routes of the neighbor back", known[0].esr && segment_copies() == 1);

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
	struct bgp_dest *dest;
	unsigned int left;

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

	/* as the end of its table does it */
	receive(host_route(1, 0));
	given("the copies of a host", tenant_copies() == 1 && table_copies(bd100->ip_table) == 1);
	pi = received(BGP_EVPN_MAC_IP_ROUTE);
	dest = bgp_dest_lock_node(pi->net);
	bgp_dest_unlock_node(bgp_path_info_reap(dest, pi));
	settle();
	left = tenant_copies() + table_copies(bd100->ip_table) + table_copies(bd100->mac_table);
	check("a host reaped with its table", !left);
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
	check(name, !known[0].esr);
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

static const char other_targets[] =
	"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":9}]}},";
/* what the model has beside: of the tenants, and of the domain the site of origin 65001:77 */
static bool tenant_other, tenant_strips, shared_other, own_site;
/* and the VRF GREEN, which imports the route target of RED's L3VNI from the VPN or nothing */
static bool has_green, green_imports;
/* the VPN table keeps what nobody imports: the default of the leaf */
static bool keeps_all = true;

static const char green_begin[] =
	",{\"name\":\"GREEN\",\"linux-vrf\":\"GREEN\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
	"\"autonomous-system\":65001";
static const char green_import[] = ",\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{"
				   "\"import-from-vpn\":true,\"import-route-target\":{\"as2\":[{"
				   "\"global-admin\":65001,\"local-admin\":4000}]}}}}}}";

/* The model: bd100 with more settings of it, RED with its IP-VRF. */
static bool committed(const char *bd)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		"}}%s}],\"vpls\":[{"
		"\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		"\"name\":\"dc\",\"evpn\":{%s\"vni\":100}}]}%s]},\"frr-vrf:vrf\":[{"
		"\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]%s},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{%s\"l3vni\":5000}}]}},{"
		"\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		"\"domain\":[{\"name\":\"dc\",\"evpn\":{%s%s\"l3vni\":4000}}]}},{"
		"\"name\":\"OLD\",\"linux-vrf\":\"OLD\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"neighbor\":[{"
		"\"address\":\"192.0.2.9\",\"remote-as\":65001}]}}%s%s]}";
	static const char other[] =
		",{\"name\":\"bd200\",\"vrf\":\"RED\",\"domain\":[{\"name\":\"dc\",\"evpn\":{"
		"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":100}]}},"
		"\"vni\":200}}]}";
	static const char site[] =
		",\"evpn\":{\"mac-vrf-site-of-origin\":{\"as2\":{\"global-admin\":65001,\"local-admin\":77}}}";
	static const char drops[] =
		",\"address-family\":{\"ipv4-vpn\":{\"retain-all-vpn-routes\":false}}";
	static const char strips[] = "\"rt2-irb-model\":{\"receive\":\"strip-symmetric\"},";
	char json[3072];

	snprintfrr(json, sizeof(json), tree, own_site ? site : "", bd, two_bds ? other : "",
		   keeps_all ? "" : drops, shared_other ? other_targets : "",
		   tenant_other ? other_targets : "", tenant_strips ? strips : "",
		   has_green ? green_begin : "",
		   !has_green	   ? ""
		   : green_imports ? green_import
				   : "}}");
	return model_committed(json);
}

static void bd_import_set(const char *targets)
{
	if (committed(targets))
		return;
	printf("refused: %s\n", model_refusal());
	exit(2);
}

/*
 * The copy of an IP prefix route in the VPN table.
 */

static void vrf_ends(const char *name);

static void green_set(bool imports)
{
	green_imports = imports;
	bd_import_set("");
	settle();
	drain(green);
}

/* GREEN's VRF leaves the kernel or comes, as bgp_vrf_disable() and bgp_vrf_enable() */
static void green_device(bool there)
{
	if (!there) {
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, base, green);
		green->vrf_id = VRF_UNKNOWN;
		return;
	}
	green->vrf_id = GREEN_ID;
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_FROMVPN, AFI_IP, base, green);
	/* what follows its RD is held, and leaves the walk that is due to the event */
	vpn_leak_hold_take();
	vpn_leak_hold_release();
}

static void retain_set(bool all)
{
	keeps_all = all;
	bd_import_set("");
	settle();
}

/* The live copy in the VPN table, NULL if none. */
static struct bgp_path_info *vpn_copy(void)
{
	struct bgp_path_info *found = NULL;
	struct bgp_table *table;
	struct bgp_rd_iter rds;

	for (table = bgp_rd_first(&rds, base->rib[AFI_IP][SAFI_MPLS_VPN]); table;
	     table = bgp_rd_next(&rds))
		for (struct bgp_dest *dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest))
			for (struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next)
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
				    vpn_path_is_evpn_projection(pi))
					found = pi;
	/* the walk runs to its end, where it gives back what it holds */
	return found;
}

static unsigned int green_copies(void)
{
	return table_copies(green->rib[AFI_IP][SAFI_UNICAST]);
}

/* The neighbor's route is a live path of the VPN table, and of GREEN, if wanted. */
static void vpn_table_checks(const char *event, bool wanted)
{
	char name[160];

	settle();
	drain(green);
	snprintfrr(name, sizeof(name), "%s: the copy in the VPN table", event);
	check(name, vpn_copies() == (wanted ? 1 : 0));
	snprintfrr(name, sizeof(name), "%s: the copy in the VRF", event);
	check(name, green_copies() == (wanted ? 1 : 0));
}

/* The route is there first, then a VRF wants it, by each way a VRF begins to. */
static void vpn_importer_cases(void)
{
	green_set(true);
	receive(prefix_route(false));
	vpn_table_checks("a VRF imports before the route comes", true);
	green_set(false);
	vpn_table_checks("the VRF stops", false);
	green_set(true);
	vpn_table_checks("the VRF imports again", true);
	withdraw(prefix_route(false));
	vpn_table_checks("the route is withdrawn", false);

	green_set(false);
	receive(prefix_route(false));
	vpn_table_checks("no VRF imports the route that comes", false);
	green_set(true);
	vpn_table_checks("a VRF imports after the route came", true);
	withdraw(prefix_route(false));

	/* the instance is configured, the VRF of the kernel comes after the route */
	green_device(false);
	receive(prefix_route(false));
	vpn_table_checks("the route comes while the VRF is not in the kernel", false);
	green_device(true);
	vpn_table_checks("the VRF comes in the kernel", true);
	listen_anew();
	green_device(false);
	green_device(true);
	green_device(false);
	green_device(true);
	settle();
	check("the VRF comes twice in one turn of the event loop: one walk", walks == 1);
	vpn_table_checks("the VRF is there again", true);
	withdraw(prefix_route(false));
}

static void vpn_retain_cases(void)
{
	green_set(false);
	receive(prefix_route(false));
	given("no copy in the VPN table", !vpn_copies());
	retain_set(true);
	check("the VPN table keeps routes that nobody imports, after the route came",
	      vpn_copies() == 1);
	retain_set(false);
	check("it keeps them no longer", !vpn_copies());
	withdraw(prefix_route(false));

	/* the default: whoever imports later finds the copy in the table */
	retain_set(true);
	receive(prefix_route(false));
	check("it keeps the route that comes", vpn_copies() == 1 && !green_copies());
	green_set(true);
	vpn_table_checks("it keeps the route, and a VRF imports later", true);
	withdraw(prefix_route(false));
	green_set(false);
}

/* What the copy is while its route is there. */
static void vpn_copy_cases(void)
{
	struct bgp_path_info *route;

	green_set(true);
	receive(prefix_route(false));
	route = received(BGP_EVPN_IP_PREFIX_ROUTE);
	given("a copy in the VPN table", route && vpn_copy());
	given("nothing left to select", work_queue_empty(base->process_queue));
	bgp_evpn_import_pass(route, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	check("the route is asked again and is the same: nothing to select in the VPN table",
	      work_queue_empty(base->process_queue));
	settle();
	withdraw(prefix_route(false));
	green_set(false);
}

static struct bgp_copy_audit audit_now(void)
{
	struct bgp_copy_audit audit;

	bgp_copy_audit(&audit, NULL, NULL);
	return audit;
}

/*
 * The selection of the VPN table waits, that of the EVPN table does not: the route
 * is reaped before its copy. The next route of the prefix gets a copy of its own.
 */
static void vpn_reap_case(void)
{
	const uint32_t freed = audit_now().sources_freed;
	struct bgp_path_info *route, *copy;
	struct bgp_copy_audit audit;
	struct bgp_dest *dest;

	receive(prefix_route(false));
	route = received(BGP_EVPN_IP_PREFIX_ROUTE);
	copy = vpn_copy();
	given("a route and its copy", route && copy);
	queued = true;
	withdraw(prefix_route(false));
	given("both wait for their reap", CHECK_FLAG(route->flags, BGP_PATH_REMOVED) &&
						  CHECK_FLAG(copy->flags, BGP_PATH_REMOVED));
	dest = bgp_dest_lock_node(route->net);
	bgp_path_info_reap(dest, route);
	bgp_dest_unlock_node(dest);
	audit = audit_now();
	check("the route is reaped before its copy: the copy names no route",
	      !evpn_vpn_copy_route(copy) && audit.sources_freed == freed &&
		      !bgp_copy_audit_errors(&audit));
	receive(prefix_route(false));
	queued = false;
	settle();
	audit = audit_now();
	check("the route comes again meanwhile: one copy, of the new route",
	      vpn_copies() == 1 &&
		      evpn_vpn_copy_route(vpn_copy()) == received(BGP_EVPN_IP_PREFIX_ROUTE) &&
		      !bgp_copy_audit_errors(&audit));
	withdraw(prefix_route(false));
}

/* A second copy of route that no writer makes, under an RD that is not its own. */
static struct bgp_path_info *stray_copy(struct bgp_path_info *route)
{
	struct prefix_rd rd;
	struct bgp_path_info *stray;
	struct bgp_dest *dest;
	struct prefix p;

	str2prefix_rd("192.0.2.77:7", &rd);
	str2prefix("10.2.0.0/24", &p);
	dest = bgp_afi_node_get(base->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN, &p, &rd);
	stray = info_make(route->type, BGP_ROUTE_IMPORTED, 0, route->peer,
			  bgp_attr_intern(route->attr), dest);
	bgp_copy_link(bgp_path_info_projection_new(stray), stray, route, BGP_COPY_VPN_PROJECTION);
	bgp_path_info_add(dest, stray);
	bgp_dest_unlock_node(dest);
	return stray;
}

/* The audit of the record tells each way a copy can be wrong, here made so by hand. */
static void vpn_audit_cases(void)
{
	struct bgp_path_info *route, *copy, *stray;
	struct bgp_copy_audit audit;

	green_set(true);
	receive(prefix_route(false));
	route = received(BGP_EVPN_IP_PREFIX_ROUTE);
	copy = vpn_copy();
	audit = audit_now();
	check("the audit: one copy and no error",
	      copy && audit.links_of_kind[BGP_COPY_VPN_PROJECTION] == 1 &&
		      !bgp_copy_audit_errors(&audit));

	bgp_path_labels_set(copy->net, copy, NULL);
	audit = audit_now();
	check("the audit: a copy with other labels",
	      audit.projection_differs == 1 && bgp_copy_audit_errors(&audit) == 1);
	bgp_evpn_import_pass(route, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	settle();

	bgp_path_info_unset_flag(route->net, route, BGP_PATH_VALID);
	audit = audit_now();
	check("the audit: a copy of a route that is not valid",
	      audit.projection_not_due == 1 && bgp_copy_audit_errors(&audit) == 1);
	bgp_path_info_set_flag(route->net, route, BGP_PATH_VALID);

	stray = stray_copy(route);
	audit = audit_now();
	check("the audit: a second copy, and it is in another place",
	      audit.projection_twice == 1 && audit.projection_place == 1 &&
		      bgp_copy_audit_errors(&audit) == 2);
	bgp_copy_unlink(stray->extra->evpn->projection);
	audit = audit_now();
	check("the audit: a copy without a route",
	      audit.projection_sourceless == 1 && bgp_copy_audit_errors(&audit) == 1);
	bgp_rib_remove(stray->net, stray, stray->peer, AFI_IP, SAFI_MPLS_VPN);
	settle();

	bgp_path_info_mark_for_delete(copy->net, copy);
	audit = audit_now();
	check("the audit: no copy of a route that is wanted",
	      audit.projection_missing == 1 && bgp_copy_audit_errors(&audit) == 1);
	bgp_evpn_import_pass(route, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	settle();
	audit = audit_now();
	check("the audit: the copy is back, and no error",
	      vpn_copies() == 1 && !bgp_copy_audit_errors(&audit));
	withdraw(prefix_route(false));
	green_set(false);
}

static void green_ends(void)
{
	green = NULL;
	has_green = false;
	bd_import_set("");
	vrf_ends("GREEN");
}

static void vpn_table_cases(void)
{
	vrf_get(GREEN_ID, "GREEN");
	has_green = true;
	bd_import_set("");
	green = bgp_lookup_by_vrf_id(GREEN_ID);
	given("the VRF GREEN", !!green);
	retain_set(false);
	vpn_importer_cases();
	vpn_retain_cases();
	vpn_copy_cases();
	vpn_audit_cases();
	retain_set(true);
	vpn_reap_case();
	green_ends();
}

/*
 * The EVPN instance is OLD. bgpd has a default instance or not, and GREEN imports from
 * the VPN or not: the model takes no import without the instance of the VPN table.
 */
static void underlay_committed(bool with_default, bool imports)
{
	static const char tree[] =
		"{\"frr-services:services\":{\"domain\":[{"
		"\"name\":\"dc\",\"underlay-vrf\":\"OLD\",\"transport\":{\"vxlan\":{"
		"}}}]},\"frr-vrf:vrf\":[%s{"
		"\"name\":\"OLD\",\"linux-vrf\":\"OLD\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}}%s%s]}";
	char json[2048];

	snprintfrr(json, sizeof(json), tree,
		   with_default ? "{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
				  "\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\"}},"
				: "",
		   green_begin, imports ? green_import : "}}");
	if (model_committed(json))
		return;
	printf("refused: %s\n", model_refusal());
	exit(2);
}

/* The neighbor is one of bgp, and its session is as start() has it. */
static void session_there(struct bgp *bgp)
{
	union sockunion su;

	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(bgp, &su);
	given("the neighbor", !!from);
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
}

/*
 * The VPN table is the default instance's. A node whose EVPN runs in another VRF
 * can get its default instance after the routes, with the VRF that imports. The
 * VPN table keeps every route, as by default. Last: the model is another one.
 */
static void late_default_case(void)
{
	const int sock = bgp_zclient->sock;
	struct bgp_copy_audit audit;

	settle();
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	/* without zebra no route waits for its withdrawal there, as in stop() */
	bgp_zclient->sock = -1;
	given("nothing is committed", model_committed(NULL));
	bgp_zclient->sock = sock;
	base = red = old = NULL;
	vrf_get(GREEN_ID, "GREEN");
	underlay_committed(false, false);
	old = base = bgp_lookup_by_vrf_id(OLD_ID);
	red = green = bgp_lookup_by_vrf_id(GREEN_ID);
	given("the instances, and no default one", base && green && !bgp_get_default());
	session_there(old);
	receive(prefix_route(false));
	given("the route", !!received(BGP_EVPN_IP_PREFIX_ROUTE));

	/* nobody asks for an import: the table that comes keeps every route */
	underlay_committed(true, false);
	base = bgp_get_default();
	given("the default instance", !!base);
	drain(base);
	audit = audit_now();
	check("the default instance comes after the route, alone: the copy in the VPN table",
	      vpn_copies() == 1 && !green_copies() && !bgp_copy_audit_errors(&audit));
	base = old;
	underlay_committed(false, false);
	settle();
	audit = audit_now();
	check("the default instance ends: the route stays, without a copy",
	      !bgp_get_default() && received(BGP_EVPN_IP_PREFIX_ROUTE) &&
		      !received(BGP_EVPN_IP_PREFIX_ROUTE)->copies &&
		      !bgp_copy_audit_errors(&audit));

	underlay_committed(true, true);
	base = bgp_get_default();
	given("the default instance and the import", !!base);
	drain(base);
	vpn_table_checks("the default instance comes after the route", true);
	/* the same with the route behind it */
	withdraw(prefix_route(false));
	receive(prefix_route(false));
	vpn_table_checks("the route comes after the default instance", true);
	withdraw(prefix_route(false));
	drain(base);
	base = old;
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
	struct bgp_evpn_rt_config *own = bgp_evpn_rt_config_new(), *other = other_import();

	receive(host_route(1, 0));
	listen_anew();
	bgp_evpn_vrf_rt_policy_apply(red, other, false, false);
	check("another import route target of the tenant: the copies", !tenant_copies());
	settle();
	check("another import route target of the tenant: one walk",
	      walks + bgp_evpn_import_walks(base) - bd_walks == 1);
	listen_anew();
	bgp_evpn_vrf_rt_policy_apply(red, own, false, false);
	settle();
	check("the tenant's import route target back: the copies", tenant_copies() == 1);
	check("the tenant's import route target back: one walk",
	      walks + bgp_evpn_import_walks(base) - bd_walks == 1);

	listen_anew();
	bd_import_set(other_targets);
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
 * The EVPN domain moved here from old, and old's neighbor restarts gracefully:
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

/*
 * Orders of events: a route of each type of the neighbor, two bridge domains of which
 * bd200 imports by one route target alone, the tenant, the EVPN instance as a tenant, the
 * segment and the VPN table.
 */

/* What the events have changed. An event that comes again takes its change back. */
enum fact {
	/* of the routes */
	COLOR = 0,
	SEQUENCE,
	METRIC,
	NEXTHOP,
	GONE,
	INVALID,
	/* a mark that the next update takes off */
	LONG_LIVED,
	/* a second route target that names bd100 by its local part, on the routes with one */
	TWO_TARGETS,
	/* no route target names a bridge domain */
	NO_BD_TARGET,
	/* the IP prefix route names no encapsulation */
	NO_VXLAN,
	/* of the targets */
	SEGMENT,
	TENANT_OTHER,
	TENANT_STRIPS,
	SHARED_OTHER,
	NO_L3VNI,
	BD_OTHER,
	OWN_SITE,
	/* of the VPN table: GREEN imports the IP prefix route, its VRF is gone, no other is kept */
	VPN_IMPORTER,
	VPN_IMPORTER_AWAY,
	VPN_DROPS,
	FACTS,
};

static const char *const fact_names[] = {
	[COLOR] = "a color",
	[SEQUENCE] = "a higher mobility sequence",
	[METRIC] = "another metric to the next hop and an update",
	[NEXTHOP] = "another next hop",
	[GONE] = "all routes withdrawn",
	[INVALID] = "the next hop lost",
	[LONG_LIVED] = "the routes stale for long",
	[TWO_TARGETS] = "a second route target of a bridge domain",
	[NO_BD_TARGET] = "no route target of a bridge domain",
	[NO_VXLAN] = "an IP prefix route without encapsulation",
	[SEGMENT] = "the segment local",
	[TENANT_OTHER] = "another import route target of the tenant",
	[TENANT_STRIPS] = "the tenant takes no host routes",
	[SHARED_OTHER] = "another import route target of the EVPN instance",
	[NO_L3VNI] = "no L3VNI",
	[BD_OTHER] = "another import route target of a bridge domain",
	[OWN_SITE] = "the site of origin of the hosts",
	[VPN_IMPORTER] = "a VRF imports from the VPN",
	[VPN_IMPORTER_AWAY] = "that VRF gone from the kernel",
	[VPN_DROPS] = "the VPN table keeps what is imported alone",
};

static bool now[FACTS];
static struct evpn_bd *bd200;

/* the places a route can have a copy in */
enum place {
	MAC_100 = 0,
	IP_100,
	MAC_200,
	IP_200,
	TENANT,
	SHARED,
	SEGMENT_TABLE,
	VPN_TABLE,
	PLACES
};

static struct route route_now(uint8_t type)
{
	struct route r = {
		.type = type,
		.nexthop = now[NEXTHOP] ? "192.0.2.3" : "192.0.2.2",
		.address = type == BGP_EVPN_IP_PREFIX_ROUTE ? "10.2.0.0/24" : "10.1.1.1/32",
	};
	const bool of_bds = type != BGP_EVPN_IP_PREFIX_ROUTE && type != BGP_EVPN_ES_ROUTE;

	if (of_bds && !now[NO_BD_TARGET])
		put_rt(&r, L2VNI);
	if (of_bds && !now[NO_BD_TARGET] && now[TWO_TARGETS])
		put(&r, ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET, 65002, L2VNI);
	if (type == BGP_EVPN_MAC_IP_ROUTE || type == BGP_EVPN_IP_PREFIX_ROUTE) {
		put_rt(&r, L3VNI);
		put_rt(&r, BASE_VNI);
		put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC, 0x0200,
		    0x00000301);
	}
	if (type != BGP_EVPN_IP_PREFIX_ROUTE || !now[NO_VXLAN])
		put_vxlan(&r);
	if (type == BGP_EVPN_MAC_IP_ROUTE)
		put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY, 0,
		    now[SEQUENCE] ? 2 : 1);
	if (type == BGP_EVPN_MAC_IP_ROUTE || type == BGP_EVPN_IMET_ROUTE)
		put(&r, ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 65001, 77);
	if (type == BGP_EVPN_ES_ROUTE) {
		put(&r, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ES_IMPORT_RT, 0x0000,
		    0x5e005300);
		put_preference(&r, now[SEQUENCE] ? 40000 : 100);
	}
	if (now[COLOR])
		put_color(&r, 7);
	return r;
}

/* The live copies of all routes, in the tables of the bridge domain and in all others. */
struct copies {
	unsigned int bd, segment, tenant, vpn;
};

static struct copies copies_now(void)
{
	struct evpn_bd *bd = evpn_bd_lookup(base, L2VNI);

	return (struct copies){
		.bd = table_copies(bd->ip_table) + table_copies(bd->mac_table),
		.segment = segment_copies(),
		.tenant = tenant_copies(),
		.vpn = vpn_copies(),
	};
}

/* What the tracking of the next hop does with each route. */
static void routes_valid_set(bool valid)
{
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		struct bgp_path_info *pi = received(type);

		if (!pi)
			continue;
		if (valid)
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
		else
			bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
		bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	}
	settle();
}

/*
 * New routes of each type whose next hop has no way: nothing takes them, and nothing is
 * undone for them. When there is one, each place has them once.
 */
static void unresolved_cases(void)
{
	static const struct copies none;
	struct copies then, want;

	/* the VPN table has a copy of a prefix without an encapsulation */
	now[NO_VXLAN] = true;
	segment_local();
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++)
		receive(route_now(type));
	want = copies_now();
	given("each kind of place takes a route",
	      want.bd && want.segment && want.tenant && want.vpn);
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++)
		withdraw(route_now(type));
	then = copies_now();
	given("all are gone", !memcmp(&then, &none, sizeof(none)));

	resolves = false;
	listen_anew();
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		receive(route_now(type));
		given("the route is there and not valid",
		      received(type) && !CHECK_FLAG(received(type)->flags, BGP_PATH_VALID));
	}
	then = copies_now();
	check("new routes without a way to the next hop: no copies",
	      !memcmp(&then, &none, sizeof(none)));
	check("new routes without a way to the next hop: nothing is told or undone",
	      !n_told && !marked && !withdrawn);

	resolves = true;
	routes_valid_set(true);
	then = copies_now();
	check("the way is there: each place has its copy", !memcmp(&then, &want, sizeof(want)));
	check("the way is there: none is made twice", !marked && !withdrawn);
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++)
		withdraw(route_now(type));
	segment_ends();
	now[NO_VXLAN] = false;
}

static void routes_sent(void)
{
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		if (now[GONE])
			withdraw(route_now(type));
		else
			receive(route_now(type));
	}
	/* the next hop is back with them, also for a route that is the same */
	if (now[INVALID])
		routes_valid_set(true);
	now[INVALID] = false;
	now[LONG_LIVED] = false;
}

static void l3vni_there(const char *vrf, vrf_id_t vrf_id, uint32_t l3vni, bool there)
{
	struct ethaddr vrr = { .octet = { 0x02, 0, 0, 0, 2, 1 } };
	struct zapi_evpn_name l3;
	struct ipaddr vtep;

	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l3(&l3, "dc", vrf, l3vni);
	if (there)
		bgp_model_evpn_l3vni_add(&l3, vrf_id,
					 &(const struct zapi_evpn_l3_said){ .source = vtep,
									    .own = vrr });
	else
		bgp_model_evpn_l3vni_del(&l3, vrf_id);
	settle();
}

/*
 * zebra answers the question of the received routes with another metric. The
 * stand-in for next-hop tracking gives them no entry: they get one here.
 */
static void next_hop_answered(uint32_t metric)
{
	struct bgp_nexthop_cache *bnc = NULL;
	struct bgp_path_info *pi;
	struct prefix p;

	given("the next hop", str2prefix("192.0.2.77/32", &p));
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		pi = received(type);
		if (!pi)
			continue;
		if (!pi->nexthop) {
			bnc = bnc_find(&base->nexthop_cache_table[AFI_IP], &p, 0, 0, false);
			if (!bnc)
				bnc = bnc_new(&base->nexthop_cache_table[AFI_IP], &p, 0, 0, false,
					      false);
			bnc->bgp = base;
			path_nh_map(pi, bnc, true);
		}
		bnc = pi->nexthop;
	}
	if (!bnc)
		return;
	SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	bnc->nexthop_num = 1;
	bnc->metric = metric;
	bnc->change_flags = BGP_NEXTHOP_METRIC_CHANGED;
	evaluate_paths(bnc);
}

static void happens(enum fact event)
{
	now[event] = !now[event];
	switch (event) {
	case METRIC:
		next_hop_answered(now[METRIC] ? 20 : 10);
		/* and an update */
		now[COLOR] = !now[COLOR];
		fallthrough;
	case COLOR:
	case SEQUENCE:
	case NEXTHOP:
	case GONE:
	case TWO_TARGETS:
	case NO_BD_TARGET:
	case NO_VXLAN:
		routes_sent();
		return;
	case INVALID:
		routes_valid_set(!now[INVALID]);
		return;
	case LONG_LIVED:
		if (now[LONG_LIVED])
			bgp_set_llgr_stale(from, AFI_L2VPN, SAFI_EVPN);
		else
			routes_sent();
		return;
	case SEGMENT:
		if (now[SEGMENT])
			segment_local();
		else
			segment_ends();
		return;
	case NO_L3VNI:
		l3vni_there("RED", RED_ID, L3VNI, !now[NO_L3VNI]);
		return;
	case VPN_IMPORTER_AWAY:
		green_device(!now[VPN_IMPORTER_AWAY]);
		settle();
		return;
	case TENANT_OTHER:
	case TENANT_STRIPS:
	case SHARED_OTHER:
	case BD_OTHER:
	case OWN_SITE:
	case VPN_IMPORTER:
	case VPN_DROPS:
		green_imports = now[VPN_IMPORTER];
		keeps_all = !now[VPN_DROPS];
		tenant_other = now[TENANT_OTHER];
		tenant_strips = now[TENANT_STRIPS];
		shared_other = now[SHARED_OTHER];
		own_site = now[OWN_SITE];
		bd_import_set(now[BD_OTHER] ? other_targets : "");
		settle();
		return;
	case FACTS:
		break;
	}
	assert(!"unknown event");
}

static bool green_takes(void)
{
	return now[VPN_IMPORTER] && !now[VPN_IMPORTER_AWAY];
}

/* The places that have to have a copy of the route of type, by the facts alone. */
static void wanted_now(uint8_t type, bool want[PLACES])
{
	const bool host = type == BGP_EVPN_MAC_IP_ROUTE, prefix = type == BGP_EVPN_IP_PREFIX_ROUTE;
	const bool own = now[OWN_SITE] && (host || type == BGP_EVPN_IMET_ROUTE);
	const bool named = !own && !prefix && type != BGP_EVPN_ES_ROUTE && !now[NO_BD_TARGET];

	memset(want, 0, PLACES * sizeof(*want));
	if (now[GONE] || now[INVALID])
		return;
	want[IP_100] = named && !now[BD_OTHER];
	want[MAC_100] = want[IP_100] && host;
	want[IP_200] = named;
	want[MAC_200] = named && host;
	want[TENANT] = !now[NO_L3VNI] && !now[TENANT_OTHER] &&
		       ((host && !own && !now[TENANT_STRIPS]) || (prefix && !now[NO_VXLAN]));
	want[SHARED] = !now[SHARED_OTHER] && ((host && !own) || (prefix && !now[NO_VXLAN]));
	want[SEGMENT_TABLE] = type == BGP_EVPN_ES_ROUTE && now[SEGMENT];
	want[VPN_TABLE] = prefix && now[NO_VXLAN] && (!now[VPN_DROPS] || green_takes());
}

/* GREEN has to have an import of the VPN table's copy. */
static bool wanted_in_green(void)
{
	return now[NO_VXLAN] && !now[GONE] && !now[INVALID] && green_takes();
}

static enum place place_of(const struct bgp_path_info *copy)
{
	const struct bgp_table *table = bgp_dest_table(copy->net);

	if (table == bd100->mac_table)
		return MAC_100;
	if (table == bd100->ip_table)
		return IP_100;
	if (table == bd200->mac_table)
		return MAC_200;
	if (table == bd200->ip_table)
		return IP_200;
	if (table == base->rib[AFI_IP][SAFI_UNICAST])
		return SHARED;
	if (table->safi == SAFI_MPLS_VPN)
		return VPN_TABLE;
	return table->bgp == red ? TENANT : SEGMENT_TABLE;
}

static uint32_t color_of(const struct bgp_path_info *pi)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(pi->attr);

	return ecom ? ecommunity_select_color(ecom) : 0;
}

static bool long_lived(const struct bgp_path_info *pi)
{
	struct community *com = bgp_attr_get_community(pi->attr);

	return com && community_include(com, COMMUNITY_LLGR_STALE);
}

/* The copy has what a new one would have. */
static bool copy_follows(const struct bgp_path_info *copy, const struct bgp_path_info *route,
			 enum place place)
{
	if (!CHECK_FLAG(copy->flags, BGP_PATH_VALID))
		return false;
	if (place != TENANT && place != SHARED && place != VPN_TABLE && copy->attr != route->attr)
		return false;
	if (place == SEGMENT_TABLE)
		return true;
	return bgp_path_igp_metric(copy) == bgp_path_igp_metric(route) &&
	       (copy->extra ? copy->extra->labels : NULL) ==
		       (route->extra ? route->extra->labels : NULL) &&
	       color_of(copy) == color_of(route) && long_lived(copy) == long_lived(route);
}

/* Each route has its copies in the places that want it, one in each, and no table has another. */
static bool copies_right(void)
{
	const unsigned int found = table_copies(bd100->mac_table) + table_copies(bd100->ip_table) +
				   table_copies(bd200->mac_table) + table_copies(bd200->ip_table) +
				   tenant_copies() + table_copies(base->rib[AFI_IP][SAFI_UNICAST]) +
				   segment_copies() + vpn_copies();
	struct bgp_copy_audit audit;
	unsigned int due = 0;
	bool right = true;

	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		const struct bgp_path_info *route = received(type);
		unsigned int has[PLACES] = {};
		bool want[PLACES];
		struct bgp_copy_link *link;

		wanted_now(type, want);
		if (route && route->copies)
			frr_each (bgp_copy_links, &route->copies->links, link) {
				const enum place place = place_of(link->copy);

				if (CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
					continue;
				has[place]++;
				if (!copy_follows(link->copy, route, place)) {
					printf("  route type %u, place %u: the copy is not as its route\n",
					       type, place);
					right = false;
				}
			}
		for (size_t i = 0; i < PLACES; i++) {
			due += want[i];
			if (has[i] == want[i])
				continue;
			printf("  route type %u, place %zu: %u copies, due %u\n", type, i, has[i],
			       want[i]);
			right = false;
		}
	}
	bgp_copy_audit(&audit, NULL, NULL);
	if (bgp_copy_audit_errors(&audit)) {
		printf("  the audit of the copies: %u errors, %u imported twice, %u of an invalid route\n",
		       bgp_copy_audit_errors(&audit), audit.import_twice, audit.import_invalid);
		right = false;
	}
	if (green_copies() != (wanted_in_green() ? 1 : 0)) {
		printf("  %u imports from the VPN table\n", green_copies());
		right = false;
	}
	if (found == due)
		return right;
	printf("  %u copies in the tables, due %u\n", found, due);
	return false;
}

/* The places that lose their copy with the step from before to now, a place with its next hop. */
static unsigned int places_lost(const bool before[FACTS])
{
	bool after[FACTS], was[PLACES], is[PLACES];
	unsigned int lost;

	memcpy(after, now, sizeof(after));
	memcpy(now, before, sizeof(now));
	lost = wanted_in_green();
	memcpy(now, after, sizeof(now));
	lost = lost && !wanted_in_green();
	for (uint8_t type = BGP_EVPN_AD_ROUTE; type <= BGP_EVPN_IP_PREFIX_ROUTE; type++) {
		wanted_now(type, is);
		memcpy(now, before, sizeof(now));
		wanted_now(type, was);
		memcpy(now, after, sizeof(now));
		for (size_t i = 0; i < VPN_TABLE; i++)
			lost += was[i] && (!is[i] || (type == BGP_EVPN_AD_ROUTE &&
						      before[NEXTHOP] != now[NEXTHOP]));
	}
	return lost;
}

/*
 * The event with all it leads to. No copy is taken away but those of the places that do not
 * want it any more, and no event walks the table twice.
 */
static bool step_right(enum fact event)
{
	bool before[FACTS];
	unsigned int gone, walked;

	memcpy(before, now, sizeof(before));
	listen_anew();
	happens(event);
	settle();
	gone = marked;
	walked = walks + bgp_evpn_import_walks(base) - bd_walks;
	if (walked > 1)
		printf("  %u walks\n", walked);
	/* a segment that ends empties its table, that is no import */
	if (event != SEGMENT && gone != places_lost(before)) {
		printf("  %u copies taken away, due %u\n", gone, places_lost(before));
		return false;
	}
	return walked <= 1 && copies_right();
}

enum mode { SETTLED = 0, QUEUED, HELD, DEFERRED, MODES };

static void never(struct event *event)
{
}

/* This bgpd has restarted: the routes come, and their selections wait for the End-of-RIB. */
static void wait_open(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	SET_FLAG(from->flags, PEER_FLAG_GRACEFUL_RESTART);
	SET_FLAG(from->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
				    PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
	event_add_timer(bm->master, never, NULL, 3600, &evpn->t_select_deferral);
	evpn->af_enabled = true;
	evpn->route_sync_tier2 = false;
}

static void wait_end(void)
{
	struct graceful_restart_info *evpn = &base->gr_info[AFI_L2VPN][SAFI_EVPN];

	event_cancel(&evpn->t_select_deferral);
	evpn->route_sync_tier2 = true;
	bgp_do_deferred_path_selection(base, AFI_L2VPN, SAFI_EVPN);
	bgp_do_deferred_path_selection(base, AFI_IP, SAFI_UNICAST);
	bgp_do_deferred_path_selection(red, AFI_IP, SAFI_UNICAST);
	settle();
	evpn->af_enabled = false;
	UNSET_FLAG(from->flags, PEER_FLAG_GRACEFUL_RESTART);
	UNSET_FLAG(from->cap, PEER_CAP_RESTART_ADV | PEER_CAP_RESTART_RCV |
				      PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
}

/* No destination of table waits, and one with a path has a selected one. */
static bool table_selected(struct bgp_table *table)
{
	for (struct bgp_dest *dest = table ? bgp_table_top(table) : NULL; dest;
	     dest = bgp_route_next(dest)) {
		const struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);

		if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER) ||
		    (pi && !bgp_path_is_selected(pi))) {
			printf("  %pBD is not selected behind the wait\n", dest);
			return false;
		}
	}
	return true;
}

static bool all_selected(void)
{
	return table_selected(bd100->mac_table) && table_selected(bd100->ip_table) &&
	       table_selected(bd200->mac_table) && table_selected(bd200->ip_table) &&
	       table_selected(red->rib[AFI_IP][SAFI_UNICAST]) &&
	       table_selected(base->rib[AFI_IP][SAFI_UNICAST]);
}

/* The two events while the selections of the copies wait. */
static bool order_deferred(enum fact first, enum fact second)
{
	const bool gone = now[GONE];
	bool right = gone || step_right(GONE);

	wait_open();
	right = step_right(GONE) && right;
	given("a selection that waits",
	      now[INVALID] || now[BD_OTHER] || now[NO_BD_TARGET] || now[OWN_SITE] ||
		      CHECK_FLAG(bgp_table_top(bd100->mac_table)->flags, BGP_NODE_SELECT_DEFER));
	right = step_right(first) && right;
	right = step_right(second) && right;
	wait_end();
	return copies_right() && all_selected() && right;
}

/* The two events, each with all it leads to, or in one go, or in one commit. */
static bool order_right(enum mode mode, enum fact first, enum fact second)
{
	static const char *const names[] = { "settled", "queued", "in one hold", "deferred" };
	bool right;

	if (mode == SETTLED) {
		right = step_right(first) && step_right(second);
	} else if (mode == DEFERRED) {
		right = order_deferred(first, second);
	} else {
		queued = true;
		if (mode == HELD)
			bgp_commit_hold_take();
		happens(first);
		happens(second);
		if (mode == HELD)
			bgp_commit_hold_release();
		queued = false;
		settle();
		right = copies_right();
	}
	if (!right)
		printf("  %s, then %s, %s\n", fact_names[first], fact_names[second], names[mode]);
	return right;
}

/* Back to where no event has changed anything. */
static bool taken_back(void)
{
	bool right = true;

	if (now[GONE])
		right = step_right(GONE);
	for (size_t event = 0; event < FACTS; event++)
		if (now[event] && !step_right(event)) {
			printf("  %s taken back\n", fact_names[event]);
			right = false;
		}
	/* the metric takes the color along */
	return now[COLOR] ? step_right(COLOR) && right : right;
}

/* A sequence that is the same in every run. */
static uint32_t next_number(void)
{
	static uint32_t x = 2463534242;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	return x;
}

/* What waits in the queue of the neighbor's clearing. */
static void cleared(void)
{
	struct event ev = { .arg = from->clear_node_queue, .master = bm->master };

	while (!work_queue_empty(from->clear_node_queue)) {
		event_cancel(&from->clear_node_queue->event);
		work_queue_run(&ev);
	}
	settle();
}

/*
 * The neighbor restarts and keeps its forwarding for EVPN alone. Its routes
 * wait for it, and come back as they were. The unicast table of the EVPN
 * instance, whose routes of the neighbor go at once, has copies of them.
 */
static void restart_cases(void)
{
	struct bgp_path_info *host = received(BGP_EVPN_MAC_IP_ROUTE);

	listen_anew();
	SET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 1;
	bgp_clear_route(from, AFI_IP, SAFI_UNICAST);
	bgp_clear_route(from, AFI_L2VPN, SAFI_EVPN);
	cleared();
	check("the neighbor restarts",
	      CHECK_FLAG(host->flags, BGP_PATH_STALE) && !marked && copies_right());

	UNSET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 0;
	routes_sent();
	check("its routes are back as they were",
	      !CHECK_FLAG(host->flags, BGP_PATH_STALE) && !marked && copies_right());
}

static void order_cases(void)
{
	struct in_addr mcast = {};
	struct zapi_evpn_name l2;
	struct ipaddr vtep;
	char name[200];
	bool right;

	keeps_all = two_bds = has_green = true;
	green_imports = false;
	vrf_get(GREEN_ID, "GREEN");
	bd_import_set("");
	green = bgp_lookup_by_vrf_id(GREEN_ID);
	given("the VRF GREEN", !!green);
	str2ipaddr("192.0.2.1", &vtep);
	zapi_evpn_name_l2(&l2, "dc", "bd200", "RED", 200);
	bgp_model_evpn_vni_add(base, &l2, l2_said(&l2, &vtep, RED_ID, mcast, 1200));
	bd200 = evpn_bd_lookup(base, 200);
	given("bd200 live", bd200 && evpn_bd_is_live(bd200));
	l3vni_there("default", VRF_DEFAULT, BASE_VNI, true);
	routes_sent();
	given("the copies of the start", copies_right());

	for (size_t first = 0; first < FACTS; first++) {
		right = true;
		for (size_t second = 0; second < FACTS; second++)
			for (size_t mode = 0; mode < MODES; mode++)
				if (!order_right(mode, first, second) || !taken_back())
					right = false;
		snprintfrr(name, sizeof(name), "each event behind this one: %s", fact_names[first]);
		check(name, right);
	}

	right = true;
	for (size_t i = 0; right && i < LONG_ORDER; i++) {
		const uint32_t number = next_number();

		right = order_right(number % MODES, (number >> 8) % FACTS, (number >> 16) % FACTS);
	}
	check("a long order of events", right);
	check("the long order taken back", taken_back());
	restart_cases();

	now[GONE] = true;
	routes_sent();
	check("no copy is left", copies_right());
	now[GONE] = false;
	l3vni_there("default", VRF_DEFAULT, BASE_VNI, false);
	two_bds = false;
	bd_import_set("");
	settle();
	green_ends();
}

static void start(void)
{
	static struct zclient_options options = { .auxiliary = true };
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
	bgp_model_evpn_vni_add(base, &l2, l2_said(&l2, &vtep, RED_ID, mcast, 1100));
	bd100 = evpn_bd_lookup(base, L2VNI);
	given("bd100 live", bd100 && evpn_bd_is_live(bd100));
	zapi_evpn_name_l3(&l3, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&l3, RED_ID,
				 &(const struct zapi_evpn_l3_said){ .source = vtep, .own = vrr });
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
	vrf_ends("GREEN");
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
	vpn_table_cases();
	target_cases();
	commit_cases();
	site_cases();
	old_instance_cases();
	unresolved_cases();
	order_cases();
	late_default_case();

	stop();
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
