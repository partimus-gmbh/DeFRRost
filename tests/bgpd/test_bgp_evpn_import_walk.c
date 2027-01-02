// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a tenant imports from EVPN, through orders of events: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001, its neighbor 192.0.2.2,
 * the bridge domain bd100 (VNI 100) of the tenant RED, and the IP-VRFs of RED
 * (L3VNI 4000) and of BLUE (L3VNI 4001) with the same import route target.
 *
 * The neighbor has routes of two VTEPs, 192.0.2.2 and 192.0.2.3, for the same
 * hosts and prefixes: MAC/IP routes with two labels and with one, whose hosts
 * are on an Ethernet segment, and IP prefix routes, all for IPv4 and for IPv6.
 * The routes of the first VTEP change, those of the second stay: they are what
 * an event about the first must leave alone. Both VTEPs advertise the segment.
 *
 * An event changes one thing that the import reads: the routes, their next
 * hop, the inbound policy, the settings and the L3VNI of RED, the VRF of RED,
 * the site of origin, the MACs of this node, the groups of the segments, the
 * segment itself (local or not, its port, LACP bypass, with the EVI or
 * without), its bridge domain and hosts of this node on it. Every event undoes itself when it comes
 * again. EVPN can end and come back, and the SVI of the bridge domain be outside
 * of its VRF, for a time or until bgpd ends the bridge domain. From each start every order of one and of two events runs, with the
 * queues run between them, from three of them also without, and two settings
 * also in one hold of a commit. Commits without the queues run from the first
 * start alone: they take the most time. Orders of three take minutes of CPU time and
 * run when they are asked for.
 *
 * After an order:
 * - each IP-VRF has exactly the copies that evpn_vrf_import_judge() gives for
 *   the facts the events left. They come from the record of this program, not
 *   from the routes;
 * - what zebra was told adds up to what it is told by a start that finds this
 *   state: the routes of the tenants, the groups, the router MACs of the
 *   VTEPs, the VTEPs of the segments and the hosts of the bridge domain. No
 *   message names a VTEP or a group that zebra does not have by then. The same routes are selected, and
 *   the neighbor hears the same of this node's hosts;
 * - nothing is left behind: no choice of a router MAC is pending, bgpd has as
 *   many objects of each kind as after that start, and back in the state
 *   before the order it has the memory, the locks and the references of then.
 *
 * An order that holds a shorter one that fails is not reported again.
 *
 * With arguments the program runs one order and prints what zebra is told:
 *   test_bgp_evpn_import_walk START drained|queued|held EVENT...
 * With a length the orders up to it run, from START alone if there is one:
 *   test_bgp_evpn_import_walk 3 [START]
 */

#include <zebra.h>

#include <fcntl.h>

#include "command.h"
#include "frrevent.h"
#include "hash.h"
#include "jhash.h"
#include "memory.h"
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
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vrf_import.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_evpn_zebra.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define RED_ID	    10
#define BLUE_ID	    11
#define L2VNI	    100
#define L3VNI	    4000
#define BLUE_L3VNI  4001
#define OTHER_L3VNI 4002
#define OTHER_LABEL 4010
#define SVI	    1000
#define OTHER_SVI   1001
#define ITSELF	    "192.0.2.1"
#define NEIGHBOR    "192.0.2.2"
#define OTHER_VTEP  "192.0.2.3"
/* the one route target of both tenants */
#define IMPORT_RT                                                                                 \
	"\"route-target\":{\"import\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":4000}]}}"

static struct bgp *base, *red, *blue;
static struct peer *from;
static esi_t segment, local_segment;

/* The router MACs of the routes. */
enum mac { MAC_NONE, MAC_FIRST, MAC_SECOND, MAC_OTHER, MAC_POLICY, MACS };

static const struct ethaddr macs[MACS] = {
	[MAC_FIRST] = { .octet = { 0x02, 0, 0, 0, 3, 1 } },
	[MAC_SECOND] = { .octet = { 0x02, 0, 0, 0, 3, 2 } },
	[MAC_OTHER] = { .octet = { 0x02, 0, 0, 0, 3, 3 } },
	[MAC_POLICY] = { .octet = { 0x02, 0, 0, 0, 3, 4 } },
};
#define POLICY_MAC "02:00:00:00:03:04"

/* The hosts and prefixes, each with a route of both VTEPs. */
enum { HOST_V4, HOST_V6, ONE_LABEL_V4, ONE_LABEL_V6, HOSTS, PREFIX_V4 = HOSTS, PREFIX_V6, ROUTES };

static const char *const addresses[ROUTES] = {
	[HOST_V4] = "10.1.1.1/32",	[HOST_V6] = "2001:db8:1::1/128",
	[ONE_LABEL_V4] = "10.1.1.2/32", [ONE_LABEL_V6] = "2001:db8:1::2/128",
	[PREFIX_V4] = "10.2.1.0/24",	[PREFIX_V6] = "2001:db8:2:1::/64",
};
static struct prefix prefixes[ROUTES];

/* What the neighbor has: the routes of both VTEPs, and their Ethernet A-D routes. */
enum { FIRST, SECOND, VTEPS, FIRST_AD = VTEPS, SECOND_AD, KINDS };

enum policy { NO_POLICY, SETS_MAC, REFUSES };

enum on_segment { ON_SEGMENT, ON_LOCAL_SEGMENT, ON_NONE };

/* What the events made of the process. Bytes alone: it is a key as it stands. */
struct state {
	/* the neighbor's routes: in the EVPN table, stored in front of the policy, stale */
	uint8_t there[KINDS], stored[KINDS], stale[KINDS];
	/* the router MAC behind the policy, of each VTEP */
	uint8_t mac[VTEPS];
	/* the routes of the first VTEP */
	uint8_t med, other_label, no_label, no_prefix_label, sent_mac, foreign, gre, on;
	uint8_t unreachable;
	uint8_t policy;
	/* the first VTEP's address is a tunnel address of this node */
	uint8_t own_tunnel;
	/* RED */
	uint8_t rt_other, strips, no_l3vni, own_mac, other_l3vni, other_svi, no_vrf, ended;
	/* BLUE imports nothing */
	uint8_t one_tenant;
	/* the routes of both VTEPs are paths of the same routes (ADD-PATH) */
	uint8_t one_rd;
	uint8_t own_site, no_groups, mac_local;
	uint8_t local, port_down, bypass, evi, no_domain;
	/* zebra has the SVI of bd100 in the default VRF, and that lasted: bd100 is not published */
	uint8_t svi_outside, doubt_over;
	/* the hosts with two labels are behind this node too, on the segment */
	uint8_t own_hosts;
};

static struct state now;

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

/* Next hop tracking: the first VTEP is reachable while the program says so. */
int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	struct in_addr first;

	inet_pton(AF_INET, NEIGHBOR, &first);
	return !now.unreachable || p->attr->mp_nexthop_global_in.s_addr != first.s_addr;
}

bool __wrap_bgp_mac_exist(const struct ethaddr *mac)
{
	return now.mac_local && !memcmp(mac, &macs[MAC_FIRST], ETH_ALEN);
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printfrr("setup failed: %s\n", what);
	exit(2);
}

/* What zebra was told. */

enum { RED, BLUE, TENANTS };
#define MAX_HOPS    4
#define MAX_GROUPS  8
#define MAX_MEMBERS 4

struct told_hop {
	struct ipaddr gate;
	struct ethaddr rmac;
	ifindex_t ifindex;
	mpls_label_t label;
};

struct told_group {
	uint32_t id;
	uint32_t size;
	struct told_hop hop[MAX_HOPS];
};

struct told_route {
	uint32_t there;
	uint32_t metric;
	/* by the group via, or by its own next hops */
	uint32_t group;
	struct told_group via;
};

struct told_neighbor {
	uint32_t there;
	struct ipaddr vtep;
	struct ethaddr rmac;
};

struct told_host {
	uint32_t there;
	uint32_t flags;
	struct ipaddr vtep;
	esi_t esi;
};

/* A VTEP of a segment in the bridge domain, with what its Ethernet segment route says. */
struct told_member {
	uint32_t there;
	esi_t esi;
	struct ipaddr vtep;
	uint32_t flags;
	uint8_t df_alg;
	uint16_t df_pref;
};

/* A host of this node as the neighbor hears of it: its extended communities. */
struct told_own {
	char communities[256];
};

struct told {
	struct told_route route[TENANTS][ROUTES];
	struct told_neighbor neighbor[TENANTS][MAX_HOPS];
	struct told_host host[HOSTS];
	struct told_group group[MAX_GROUPS];
	struct told_member member[MAX_MEMBERS];
	/* not of zebra: what is read from bgpd at the end of an order */
	struct told_own own[HOSTS];
	uint32_t selected[VTEPS][ROUTES];
};

static struct told told;
/* a message that named something zebra does not have, NULL: none */
static const char *out_of_order;
static bool verbose;

/* TENANTS: a VRF that is gone, zebra drops what is sent about it. */
static int tenant_of(vrf_id_t vrf_id)
{
	given("a message about a tenant",
	      vrf_id == RED_ID || vrf_id == BLUE_ID || vrf_id == VRF_UNKNOWN);
	return vrf_id == RED_ID ? RED : vrf_id == BLUE_ID ? BLUE : TENANTS;
}

static struct told_neighbor *told_neighbor(int tenant, const struct ipaddr *vtep, bool make)
{
	struct told_neighbor *room = NULL;

	for (size_t i = 0; i < MAX_HOPS; i++) {
		struct told_neighbor *n = &told.neighbor[tenant][i];

		if (!n->there)
			room = room ? room : n;
		else if (ipaddr_is_same(&n->vtep, vtep))
			return n;
	}
	given("room for a neighbor", !make || room);
	return make ? room : NULL;
}

static struct told_group *told_group(uint32_t id, bool make)
{
	struct told_group *room = NULL;

	for (size_t i = 0; i < MAX_GROUPS; i++) {
		if (told.group[i].id == id)
			return &told.group[i];
		if (!told.group[i].id && !room)
			room = &told.group[i];
	}
	given("room for a group", !make || room);
	return make ? room : NULL;
}

static void told_hop_set(struct told_hop *hop, const struct zapi_nexthop *nh)
{
	memset(hop, 0, sizeof(*hop));
	if (nh->type == NEXTHOP_TYPE_IPV6 || nh->type == NEXTHOP_TYPE_IPV6_IFINDEX)
		ipaddr_set_v6(&hop->gate, &nh->gate.ipv6);
	else
		ipaddr_set_v4(&hop->gate, nh->gate.ipv4);
	hop->rmac = nh->rmac;
	hop->ifindex = nh->ifindex;
	hop->label = nh->label_num ? nh->labels[0] : 0;
}

/* The groups are RED's: it alone has a bridge domain. */
static void told_groups_check(void)
{
	for (size_t i = 0; i < MAX_GROUPS; i++) {
		if (!told.group[i].id)
			continue;
		if (!told.group[i].size)
			out_of_order = "a group without a member";
		for (size_t j = 0; j < told.group[i].size; j++)
			if (!told_neighbor(RED, &told.group[i].hop[j].gate, false))
				out_of_order = "a group names a VTEP without a router MAC";
	}
}

/* The tenant whose L3VNI a message names: the whole name is that of the configuration. */
static int tenant_named(struct stream *s)
{
	struct zapi_evpn_name name;

	given("the name of an L3VNI", zapi_evpn_name_decode(s, &name));
	if (zapi_evpn_name_same(&name, l3_name("RED", L3VNI)))
		return RED;
	given("the name of a tenant's L3VNI",
	      zapi_evpn_name_same(&name, l3_name("BLUE", BLUE_L3VNI)));
	return BLUE;
}

static void bd_named(struct stream *s)
{
	struct zapi_evpn_name name;

	given("the name of the bridge domain",
	      zapi_evpn_name_decode(s, &name) && zapi_evpn_name_same(&name, bd_name()));
}

static void neighbor_told(struct stream *s, bool add)
{
	int tenant = tenant_named(s);
	struct ipaddr vtep = {};
	struct told_neighbor *n;

	given("the address of a next hop", stream_get_ipaddr(s, &vtep));
	n = told_neighbor(tenant, &vtep, add);
	if (verbose)
		printfrr("  zebra: tenant %d, router MAC of %pIA %s\n", tenant, &vtep,
			 add ? "add" : "delete");
	if (n) {
		memset(n, 0, sizeof(*n));
		if (add) {
			n->there = true;
			n->vtep = vtep;
			stream_get(&n->rmac, s, ETH_ALEN);
		}
	}
	told_groups_check();
}

static void host_told(struct stream *s, bool add)
{
	struct told_host *h = NULL;
	struct prefix host = {};
	uint16_t bytes;

	bd_named(s);
	stream_forward_getp(s, ETH_ALEN);
	bytes = stream_getw(s);
	if (bytes != IPV4_MAX_BYTELEN && bytes != IPV6_MAX_BYTELEN)
		return;
	host.family = bytes == IPV4_MAX_BYTELEN ? AF_INET : AF_INET6;
	host.prefixlen = bytes * 8;
	stream_get(&host.u, s, bytes);
	for (size_t i = 0; i < HOSTS; i++)
		if (prefix_same(&host, &prefixes[i]))
			h = &told.host[i];
	given("a host of the neighbor", !!h);
	memset(h, 0, sizeof(*h));
	if (add) {
		h->there = true;
		/* empty for a host on a segment, whose VTEP comes last */
		given("the VTEP of a host", stream_get_ipaddr(s, &h->vtep));
		h->flags = stream_getc(s);
		stream_getl(s);
		stream_get(&h->esi, s, ESI_BYTES);
		stream_getc(s);
		given("the peer of a host", stream_get_ipaddr(s, &h->vtep));
	}
	if (verbose)
		printfrr("  zebra: host %pFX %s, flags 0x%x\n", &host, add ? "add" : "delete",
			 h->flags);
}

static struct told_member *told_member(const esi_t *esi, const struct ipaddr *vtep)
{
	struct told_member *unused = NULL;

	for (size_t i = 0; i < MAX_MEMBERS; i++) {
		struct told_member *m = &told.member[i];

		if (m->there && !memcmp(&m->esi, esi, sizeof(*esi)) &&
		    ipaddr_is_same(&m->vtep, vtep))
			return m;
		if (!m->there)
			unused = m;
	}
	given("room for a VTEP of a segment", !!unused);
	return unused;
}

static void member_told(struct stream *s, bool add)
{
	struct told_member *m;
	struct ipaddr vtep = {};
	esi_t esi;

	stream_get(&esi, s, sizeof(esi));
	given("the VTEP of a segment", stream_get_ipaddr(s, &vtep));
	if (verbose)
		printfrr("  zebra: segment's VTEP %pIA %s\n", &vtep, add ? "add" : "delete");
	m = told_member(&esi, &vtep);
	memset(m, 0, sizeof(*m));
	if (!add)
		return;
	m->there = true;
	m->esi = esi;
	m->vtep = vtep;
	m->flags = stream_getl(s);
	m->df_alg = stream_getc(s);
	m->df_pref = stream_getw(s);
}

enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient)
{
	struct stream *s = zclient->obuf;
	struct zmsghdr hdr;

	if (!zapi_parse_header(s, &hdr))
		return ZCLIENT_SEND_SUCCESS;
	if (hdr.command == ZEBRA_EVPN_REMOTE_NH_ADD || hdr.command == ZEBRA_EVPN_REMOTE_NH_DEL)
		neighbor_told(s, hdr.command == ZEBRA_EVPN_REMOTE_NH_ADD);
	else if (hdr.command == ZEBRA_REMOTE_MACIP_ADD || hdr.command == ZEBRA_REMOTE_MACIP_DEL)
		host_told(s, hdr.command == ZEBRA_REMOTE_MACIP_ADD);
	else if (hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD || hdr.command == ZEBRA_REMOTE_ES_VTEP_DEL)
		member_told(s, hdr.command == ZEBRA_REMOTE_ES_VTEP_ADD);
	else if (hdr.command == ZEBRA_REMOTE_VTEP_ADD || hdr.command == ZEBRA_REMOTE_VTEP_DEL ||
		 hdr.command == ZEBRA_REMOTE_MACIP_PEERS)
		bd_named(s);
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_zclient_nhg_send(struct zclient *zclient, int cmd,
						 struct zapi_nhg *api_nhg)
{
	struct told_group *g = told_group(api_nhg->id, cmd == ZEBRA_NHG_ADD);

	if (verbose)
		printfrr("  zebra: group %u %s, %u members\n", api_nhg->id,
			 cmd == ZEBRA_NHG_ADD ? "add" : "delete", api_nhg->nexthop_num);
	if (g)
		memset(g, 0, sizeof(*g));
	if (cmd == ZEBRA_NHG_DEL) {
		if (!g)
			out_of_order = "the end of a group zebra does not have";
		return ZCLIENT_SEND_SUCCESS;
	}
	given("room for the members of a group", api_nhg->nexthop_num <= MAX_HOPS);
	g->id = api_nhg->id;
	g->size = api_nhg->nexthop_num;
	for (size_t i = 0; i < g->size; i++)
		told_hop_set(&g->hop[i], &api_nhg->nexthops[i]);
	told_groups_check();
	return ZCLIENT_SEND_SUCCESS;
}

enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	int tenant = tenant_of(api->vrf_id);
	struct told_route *r = NULL;

	if (tenant == TENANTS)
		return ZCLIENT_SEND_SUCCESS;
	for (size_t i = 0; i < ROUTES; i++)
		if (prefix_same(&api->prefix, &prefixes[i]))
			r = &told.route[tenant][i];
	given("a route of the neighbor", !!r);
	if (verbose)
		printfrr("  zebra: tenant %d, route %pFX %s, group %u, %u next hops\n", tenant,
			 &api->prefix, cmd == ZEBRA_ROUTE_ADD ? "add" : "delete",
			 CHECK_FLAG(api->message, ZAPI_MESSAGE_NHG) ? api->nhgid : 0,
			 api->nexthop_num);
	memset(r, 0, sizeof(*r));
	if (cmd != ZEBRA_ROUTE_ADD)
		return ZCLIENT_SEND_SUCCESS;
	r->there = true;
	r->metric = api->metric;
	if (CHECK_FLAG(api->message, ZAPI_MESSAGE_NHG)) {
		r->group = api->nhgid;
		if (!told_group(api->nhgid, false))
			out_of_order = "a route by a group zebra does not have";
		return ZCLIENT_SEND_SUCCESS;
	}
	given("room for the next hops of a route", api->nexthop_num <= MAX_HOPS);
	r->via.size = api->nexthop_num;
	for (size_t i = 0; i < r->via.size; i++)
		told_hop_set(&r->via.hop[i], &api->nexthops[i]);
	return ZCLIENT_SEND_SUCCESS;
}

static int hop_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct told_hop));
}

static int group_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct told_group));
}

static int neighbor_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct told_neighbor));
}

static int member_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct told_member));
}

static void told_of_bgpd(struct told *sum);

/* What zebra has now, without the numbers of groups and the order of the messages. */
static void told_sum(struct told *sum)
{
	*sum = told;
	told_of_bgpd(sum);
	for (size_t i = 0; i < MAX_GROUPS; i++)
		if (sum->group[i].size > 1)
			qsort(sum->group[i].hop, sum->group[i].size, sizeof(struct told_hop),
			      hop_cmp);
	for (int tenant = 0; tenant < TENANTS; tenant++) {
		for (size_t i = 0; i < ROUTES; i++) {
			struct told_route *r = &sum->route[tenant][i];

			if (!r->group)
				continue;
			for (size_t j = 0; j < MAX_GROUPS; j++)
				if (sum->group[j].id == r->group)
					r->via = sum->group[j];
			if (!r->via.id)
				out_of_order = "a route by a group zebra does not have any more";
			r->group = true;
			r->via.id = 0;
		}
		qsort(sum->neighbor[tenant], MAX_HOPS, sizeof(struct told_neighbor), neighbor_cmp);
	}
	for (size_t i = 0; i < MAX_GROUPS; i++)
		sum->group[i].id = !!sum->group[i].id;
	qsort(sum->group, MAX_GROUPS, sizeof(struct told_group), group_cmp);
	qsort(sum->member, MAX_MEMBERS, sizeof(struct told_member), member_cmp);
}

/* The queues. */

static void drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp ? bgp->process_queue : NULL, .master = bm->master };

	while (bgp && bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
	}
}

/* The event of the router MACs, if it is due. The others would end the session. */
static void router_macs_drain(void)
{
	struct event ev;

	if (!bgp_mh_info->t_nh_settle)
		return;
	ev = *bgp_mh_info->t_nh_settle;
	event_cancel(&bgp_mh_info->t_nh_settle);
	ev.func(&ev);
}

static bool queued(const struct bgp *bgp)
{
	return bgp && bgp->process_queue && !work_queue_empty(bgp->process_queue);
}

/* A bridge domain that is there again takes its routes by a timer. */
static void domains_drain(void)
{
	while (event_is_scheduled(bm->t_bgp_zebra_l2_vni)) {
		event_cancel(&bm->t_bgp_zebra_l2_vni);
		bgp_zebra_process_remote_routes_for_l2vni(NULL);
	}
}

/* The RDs of segments, the selections, the router MACs and the messages about routes, to their end. */
static void drain_all(void)
{
	do {
		bgp_model_evpn_rd_pass_due();
		domains_drain();
		drain(base);
		drain(red);
		drain(blue);
		router_macs_drain();
		event_cancel(&bm->t_bgp_zebra_route);
		bgp_zclient->zebra_buffer_write_ready();
	} while (event_is_scheduled(bm->t_bgp_zebra_route) || queued(base) || queued(red) ||
		 queued(blue));
}

/* The routes of a session that ended: nothing comes from the neighbor before that is over. */
static void clearing_drain(void)
{
	struct work_queue *wq = from->clear_node_queue;
	struct event ev = { .arg = wq, .master = bm->master };

	while (wq && !work_queue_empty(wq)) {
		event_cancel(&wq->event);
		work_queue_run(&ev);
	}
}

/* The keys and the wire. */

/* what the routes of the second VTEP are sent with; a start brings what a policy made of it */
static uint8_t second_mac = MAC_SECOND;

static bool is_prefix(size_t route)
{
	return route >= HOSTS;
}

/* The second label of a MAC/IP route, or the one of an IP prefix route. 0: none. */
static vni_t label_of(size_t kind, size_t route)
{
	bool usable = route != ONE_LABEL_V4 && route != ONE_LABEL_V6;

	if (kind == FIRST && (is_prefix(route) ? now.no_prefix_label : now.no_label))
		usable = !usable;
	if (!usable)
		return 0;
	return kind == FIRST && now.other_label ? OTHER_LABEL : L3VNI;
}

static const esi_t *segment_of(size_t kind, size_t route)
{
	if (is_prefix(route) || (kind == FIRST && now.on == ON_NONE))
		return zero_esi;
	return kind == FIRST && now.on == ON_LOCAL_SEGMENT ? &local_segment : &segment;
}

/* 65001:100 or 65001:4000, and another one for the second VTEP */
static void rd_of(size_t kind, bool prefix_route, struct prefix_rd *prd)
{
	uint32_t number = htonl((prefix_route ? L3VNI : L2VNI) +
				10000 * (!now.one_rd && (kind == SECOND || kind == SECOND_AD)));

	memset(prd, 0, sizeof(*prd));
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	prd->val[2] = 65001 >> 8;
	prd->val[3] = 65001 & 0xff;
	memcpy(prd->val + 4, &number, 4);
}

static void key_of(size_t kind, size_t route, struct prefix_evpn *evp, struct prefix_rd *prd)
{
	const struct prefix *p = &prefixes[route];
	struct ipaddr ip = {};

	if (p->family == AF_INET)
		ipaddr_set_v4(&ip, p->u.prefix4);
	else
		ipaddr_set_v6(&ip, &p->u.prefix6);
	memset(evp, 0, sizeof(*evp));
	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	if (is_prefix(route)) {
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip = ip;
		evp->prefix.prefix_addr.ip_prefix_length = p->prefixlen;
	} else {
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac =
			(struct ethaddr){ .octet = { 0x02, 0, 0, 0, 4, route } };
		evp->prefix.macip_addr.ip = ip;
	}
	rd_of(kind, is_prefix(route), prd);
}

static void put_nlri(struct stream *s, size_t kind, size_t route)
{
	const struct prefix *p = &prefixes[route];
	const size_t bytes = p->family == AF_INET ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	const vni_t label = label_of(kind, route);
	const struct in6_addr no_gateway = {};
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(kind, route, &evp, &prd);
	if (now.one_rd)
		stream_putl(s, kind + 1);
	stream_putc(s, evp.prefix.route_type);
	if (is_prefix(route))
		stream_putc(s, 8 + ESI_BYTES + 4 + 1 + bytes + bytes + 3);
	else
		stream_putc(s, 8 + ESI_BYTES + 4 + 1 + ETH_ALEN + 1 + bytes + (label ? 6 : 3));
	stream_put(s, prd.val, 8);
	stream_put(s, segment_of(kind, route), ESI_BYTES);
	stream_putl(s, 0);
	if (is_prefix(route)) {
		stream_putc(s, p->prefixlen);
		stream_put(s, &p->u, bytes);
		stream_put(s, &no_gateway, bytes);
		stream_put3(s, label);
		return;
	}
	stream_putc(s, 48);
	stream_put(s, &evp.prefix.macip_addr.mac, ETH_ALEN);
	stream_putc(s, bytes * 8);
	stream_put(s, &p->u, bytes);
	stream_put3(s, L2VNI);
	if (label)
		stream_put3(s, label);
}

/* An Ethernet A-D route of a VTEP for the segment: per segment, or per EVI. */
static void put_ad_nlri(struct stream *s, size_t kind, bool per_segment)
{
	struct prefix_rd prd;

	rd_of(kind, false, &prd);
	if (now.one_rd)
		stream_putl(s, kind + 1);
	stream_putc(s, BGP_EVPN_AD_ROUTE);
	stream_putc(s, 8 + ESI_BYTES + 4 + 3);
	stream_put(s, prd.val, 8);
	stream_put(s, &segment, ESI_BYTES);
	stream_putl(s, per_segment ? BGP_EVPN_AD_ES_ETH_TAG : 0);
	stream_put3(s, per_segment ? 0 : L2VNI);
}

static void put_nlris(struct stream *s, size_t kind, bool prefix_routes)
{
	if (kind == FIRST_AD || kind == SECOND_AD) {
		put_ad_nlri(s, kind, true);
		put_ad_nlri(s, kind, false);
		return;
	}
	for (size_t i = prefix_routes ? HOSTS : 0; i < (prefix_routes ? ROUTES : HOSTS); i++)
		put_nlri(s, kind, i);
}

static void put_as_community(struct stream *s, uint8_t sub_type, uint32_t number)
{
	stream_putc(s, ECOMMUNITY_ENCODE_AS);
	stream_putc(s, sub_type);
	stream_putw(s, 65001);
	stream_putl(s, number);
}

static uint8_t mac_sent(size_t kind)
{
	return kind == FIRST ? now.sent_mac : second_mac;
}

static void put_communities(struct stream *s, size_t kind, bool prefix_routes)
{
	const bool routes = kind < VTEPS;

	if (!prefix_routes)
		put_as_community(s, ECOMMUNITY_ROUTE_TARGET, L2VNI);
	if (routes && !(kind == FIRST && now.foreign))
		put_as_community(s, ECOMMUNITY_ROUTE_TARGET, L3VNI);
	if (routes)
		put_as_community(s, ECOMMUNITY_SITE_ORIGIN, 77);
	stream_putc(s, ECOMMUNITY_ENCODE_OPAQUE);
	stream_putc(s, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP);
	stream_putl(s, 0);
	stream_putw(s, kind == FIRST && now.gre ? BGP_ENCAP_TYPE_GRE : BGP_ENCAP_TYPE_VXLAN);
	if (routes && mac_sent(kind) != MAC_NONE) {
		stream_putc(s, ECOMMUNITY_ENCODE_EVPN);
		stream_putc(s, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
		stream_put(s, &macs[mac_sent(kind)], ETH_ALEN);
	}
}

static void put_attributes(struct stream *s, size_t kind, bool prefix_routes)
{
	const bool second = kind == SECOND || kind == SECOND_AD;
	size_t at;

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
	stream_putl(s, kind == FIRST && now.med ? 20 : 10);

	/* which of two routes of a host is the best does not depend on their age */
	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_LOCAL_PREF);
	stream_putc(s, 4);
	stream_putl(s, second ? 90 : 100);

	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_EXT_COMMUNITIES);
	at = stream_get_endp(s);
	stream_putc(s, 0);
	put_communities(s, kind, prefix_routes);
	stream_putc_at(s, at, stream_get_endp(s) - at - 1);
}

/* The neighbor sends the hosts or the prefixes of a VTEP, or its A-D routes, in one UPDATE. */
static void update_receive(size_t kind, bool prefix_routes)
{
	const bool second = kind == SECOND || kind == SECOND_AD;
	struct stream *s = from->connection->curr;
	struct bgp_nlri update = {}, withdraw = {};
	struct in_addr nexthop;
	struct attr attr = {};
	size_t at;

	stream_reset(s);
	put_attributes(s, kind, prefix_routes);
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	stream_putw(s, IANA_AFI_L2VPN);
	stream_putc(s, IANA_SAFI_EVPN);
	inet_pton(AF_INET, second ? OTHER_VTEP : NEIGHBOR, &nexthop);
	stream_putc(s, 4);
	stream_put_in_addr(s, &nexthop);
	stream_putc(s, 0);
	put_nlris(s, kind, prefix_routes);
	stream_putw_at(s, at, stream_get_endp(s) - at - 2);

	given("the attributes of an UPDATE parse",
	      bgp_attr_parse(from->connection, &attr, stream_get_endp(s), &update, &withdraw,
			     false) == BGP_ATTR_PARSE_PROCEED);
	given("the EVPN NLRI of an UPDATE parses",
	      update.length && bgp_nlri_parse(from, &attr, &update, false) == BGP_NLRI_PARSE_OK);
	bgp_attr_unintern_sub(&attr);
}

/* What the inbound policy and the next hop make of routes that come, or come again. */
static void taken(size_t kind)
{
	const bool first = kind == FIRST || kind == FIRST_AD;

	now.there[kind] = now.policy != REFUSES && !(first && now.own_tunnel);
	now.stale[kind] = false;
	if (kind < VTEPS)
		now.mac[kind] = now.policy == SETS_MAC ? MAC_POLICY : mac_sent(kind);
}

static void receive(size_t kind)
{
	update_receive(kind, false);
	if (kind < VTEPS)
		update_receive(kind, true);
	now.stored[kind] = true;
	taken(kind);
}

static void withdraw(size_t kind)
{
	struct bgp_nlri nlri = { .afi = AFI_L2VPN, .safi = SAFI_EVPN };
	struct stream *s = from->connection->curr;

	if (!now.there[kind] && !now.stored[kind])
		return;
	/* bgpd takes the withdrawal of a route it has stored */
	if (!now.stored[kind])
		receive(kind);
	for (int prefix_routes = 0; prefix_routes < (kind < VTEPS ? 2 : 1); prefix_routes++) {
		stream_reset(s);
		put_nlris(s, kind, prefix_routes);
		nlri.nlri = STREAM_DATA(s);
		nlri.length = stream_get_endp(s);
		given("the EVPN NLRI of a withdrawal parses",
		      bgp_nlri_parse(from, NULL, &nlri, true) == BGP_NLRI_PARSE_OK);
	}
	now.there[kind] = now.stored[kind] = now.stale[kind] = false;
}

/* The path of kind in the EVPN table that is not removed, NULL for none. */
static struct bgp_path_info *path_at(size_t kind, const struct prefix_evpn *evp,
				     struct prefix_rd *prd)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
						     (const struct prefix *)evp, prd);
	struct bgp_path_info *pi;

	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    (!now.one_rd || pi->addpath_rx_id == kind + 1))
			break;
	if (dest)
		bgp_dest_unlock_node(dest);
	return pi;
}

static struct bgp_path_info *received(size_t kind, size_t route)
{
	struct prefix_evpn evp;
	struct prefix_rd prd;

	key_of(kind, route, &evp, &prd);
	return path_at(kind, &evp, &prd);
}

/* The route of this node's own host: what its neighbor hears. */
static void own_host_read(size_t route, struct told_own *own)
{
	struct evpn_bd *bd100 = evpn_bd_lookup(base, L2VNI);
	struct bgp_path_info *pi;
	struct prefix_evpn evp;
	struct bgp_dest *dest;
	struct prefix_rd prd;
	char *text;

	if (!bd100)
		return;
	key_of(FIRST, route, &evp, &prd);
	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (const struct prefix *)&evp, evpn_bd_held_rd(bd100));
	for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next) {
		if (pi->sub_type != BGP_ROUTE_STATIC || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		text = ecommunity_ecom2str(bgp_attr_get_ecommunity(pi->attr),
					   ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		strlcpy(own->communities, text, sizeof(own->communities));
		ecommunity_strfree(&text);
	}
	if (dest)
		bgp_dest_unlock_node(dest);
}

static void told_of_bgpd(struct told *sum)
{
	const struct bgp_path_info *pi;

	for (size_t i = 0; i < HOSTS; i++)
		own_host_read(i, &sum->own[i]);
	for (size_t kind = 0; kind < VTEPS; kind++)
		for (size_t i = 0; i < ROUTES; i++) {
			pi = received(kind, i);
			sum->selected[kind][i] = pi && bgp_path_is_selected(pi);
		}
}

/* The settings. Each says now what was not so before, and nothing else. */

/* Next hop tracking acts on a path whose next hop goes or comes back. */
static void path_reachable_set(struct bgp_path_info *pi, bool up)
{
	const struct prefix *p = bgp_dest_get_prefix(pi->net);

	if (up)
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	else
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_VALID);
	if (bgp_evpn_is_prefix_nht_supported(p)) {
		if (up)
			bgp_evpn_import_route(base, AFI_L2VPN, SAFI_EVPN, p, pi);
		else
			bgp_evpn_unimport_route(base, AFI_L2VPN, SAFI_EVPN, p, pi);
	}
	bgp_process(base, pi->net, pi, AFI_L2VPN, SAFI_EVPN);
}

static void unreachable_set(uint8_t to)
{
	static const uint32_t tags[] = { BGP_EVPN_AD_ES_ETH_TAG, 0 };
	const struct ipaddr none = { .ipa_type = IPADDR_V4 };
	struct prefix_evpn evp;
	struct prefix_rd prd;

	if (now.unreachable == to)
		return;
	now.unreachable = to;
	for (size_t i = 0; now.there[FIRST] && i < ROUTES; i++) {
		given("a route whose next hop changes", !!received(FIRST, i));
		path_reachable_set(received(FIRST, i), !to);
	}
	rd_of(FIRST_AD, false, &prd);
	for (size_t i = 0; now.there[FIRST_AD] && i < array_size(tags); i++) {
		build_evpn_type1_prefix(&evp, tags[i], &segment, none);
		given("an A-D route whose next hop changes", !!path_at(FIRST_AD, &evp, &prd));
		path_reachable_set(path_at(FIRST_AD, &evp, &prd), !to);
	}
}

/* The neighbor's inbound route-map changes: the stored routes go through it again. */
static void policy_set(uint8_t to)
{
	struct bgp_filter *filter = &from->filter[AFI_L2VPN][SAFI_EVPN];
	static const char name[] = "IMPORT";
	struct route_map_index *index;

	if (now.policy == to)
		return;
	if (ROUTE_MAP_IN(filter)) {
		route_map_delete(ROUTE_MAP_IN(filter));
		ROUTE_MAP_IN(filter) = NULL;
		XFREE(MTYPE_BGP_FILTER_NAME, ROUTE_MAP_IN_NAME(filter));
	}
	if (to != NO_POLICY) {
		ROUTE_MAP_IN(filter) = route_map_get(name);
		/* a commit frees it */
		ROUTE_MAP_IN_NAME(filter) = XSTRDUP(MTYPE_BGP_FILTER_NAME, name);
		index = route_map_index_get(ROUTE_MAP_IN(filter),
					    to == REFUSES ? RMAP_DENY : RMAP_PERMIT, 10);
		if (to == SETS_MAC)
			given("a clause of the route-map",
			      route_map_add_set(index, "extcommunity evpn rmac", POLICY_MAC) ==
				      RMAP_COMPILE_SUCCESS);
	}
	now.policy = to;
	given("the replay", bgp_soft_reconfig_in(from, AFI_L2VPN, SAFI_EVPN));
	for (size_t kind = 0; kind < KINDS; kind++)
		if (now.stored[kind])
			taken(kind);
}

static void import_rt_set(struct bgp *tenant, bool other)
{
	struct bgp_evpn_rt_config *want = bgp_evpn_rt_config_new();
	const struct bgp_evpn_cfgd_rt rt = {
		.type = BGP_EVPN_CFGD_RT_TYPE_AS2,
		.payload.as2_rt = { .as = 65001, .local_admin = other ? 9 : L3VNI },
	};

	bgp_evpn_cfgd_rt_slu_add(&want->cfgd_import, bgp_evpn_cfgd_rt_dup(&rt));
	bgp_evpn_vrf_rt_policy_apply(tenant, want, false, false);
	bgp_evpn_rt_config_free(want);
}

static void rt_other_set(uint8_t to)
{
	if (now.rt_other != to && !now.ended)
		import_rt_set(red, to);
	now.rt_other = to;
}

static void one_tenant_set(uint8_t to)
{
	if (now.one_tenant != to)
		import_rt_set(blue, to);
	now.one_tenant = to;
}

static void strips_set(uint8_t to)
{
	if (now.strips != to && !now.ended)
		bgp_evpn_vrf_rt2_strip_symmetric_set(red, to);
	now.strips = to;
}

static const struct ethaddr *red_mac(void)
{
	static const struct ethaddr own = { .octet = { 0x02, 0, 0, 0, 2, RED_ID } };

	return now.own_mac ? &macs[MAC_FIRST] : &own;
}

/* What zebra says of RED's L3VNI, as the record has it now. */
static void l3vni_message(void)
{
	struct ethaddr svi = { .octet = { 0x02, 0, 0, 0, 1, RED_ID } };
	const ifindex_t ifindex = now.other_svi ? OTHER_SVI : SVI;
	struct ethaddr vrr = *red_mac();
	struct ipaddr itself;

	if (now.no_vrf || now.ended)
		return;
	str2ipaddr(ITSELF, &itself);
	if (now.no_l3vni) {
		if (red->l3vni == OTHER_L3VNI)
			bgp_evpn_local_l3vni_del_bgp(red, OTHER_L3VNI);
		bgp_model_evpn_l3vni_del(l3_name("RED", L3VNI), RED_ID);
		return;
	}
	/* the commit gives RED one L3VNI, another one takes its place without a delete */
	if (!now.other_l3vni && red->l3vni == OTHER_L3VNI)
		bgp_evpn_local_l3vni_add(L3VNI, RED_ID, &svi, &vrr, &itself, 0, ifindex, false);
	if (!now.other_l3vni || !red->l3vni)
		bgp_model_evpn_l3vni_add(l3_name("RED", L3VNI), RED_ID, &svi, &vrr, &itself,
					 ifindex, false);
	if (now.other_l3vni)
		bgp_evpn_local_l3vni_add(OTHER_L3VNI, RED_ID, &svi, &vrr, &itself, 0, ifindex,
					 false);
}

static void l3vni_fact_set(uint8_t *fact, uint8_t to)
{
	if (*fact == to)
		return;
	*fact = to;
	l3vni_message();
}

static void red_there(bool there);
static void domain_said(void);

static void no_vrf_set(uint8_t to)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");

	if (now.no_vrf == to || now.ended)
		return;
	red_there(!to);
	if (to) {
		if (red->l3vni == OTHER_L3VNI)
			bgp_evpn_local_l3vni_del_bgp(red, OTHER_L3VNI);
		bgp_model_evpn_vrf_away(red);
		bgp_instance_down(red);
		bgp_vrf_unlink(red, vrf);
		/* zebra's routes go with the VRF */
		memset(told.route[RED], 0, sizeof(told.route[RED]));
		now.no_vrf = true;
		/* no VRF, no doubt about it: bgpd asks for bd100 again */
		if (now.doubt_over)
			domain_said();
		return;
	}
	bgp_vrf_link(red, vrf);
	bgp_instance_up(red);
	bgp_model_evpn_vrf_back(red);
	now.no_vrf = false;
	if (!now.no_l3vni)
		l3vni_message();
}

/* The tunnel address of BLUE's L3VNI: this node's, or the next hop of the first VTEP. */
static void own_tunnel_set(uint8_t to)
{
	struct ethaddr mac = { .octet = { 0x02, 0, 0, 0, 1, BLUE_ID } };
	struct ipaddr address;

	if (now.own_tunnel == to)
		return;
	now.own_tunnel = to;
	str2ipaddr(to ? NEIGHBOR : ITSELF, &address);
	bgp_model_evpn_l3vni_add(l3_name("BLUE", BLUE_L3VNI), BLUE_ID, &mac, &mac, &address,
				 SVI + 10, false);
	if (!to)
		return;
	now.there[FIRST] = now.there[FIRST_AD] = false;
	now.stale[FIRST] = now.stale[FIRST_AD] = false;
}

static void own_site_set(uint8_t to)
{
	if (now.own_site == to)
		return;
	now.own_site = to;
	bgp_evpn_handle_global_macvrf_soo_change(base,
						 to ? ecommunity_str2com("65001:77",
									 ECOMMUNITY_SITE_ORIGIN, 0)
						    : NULL);
}

static void no_groups_set(uint8_t to)
{
	now.no_groups = to;
	bgp_evpn_mh_use_l3nhg_change(!to);
}

static void mac_local_set(uint8_t to)
{
	if (now.mac_local == to)
		return;
	now.mac_local = to;
	bgp_evpn_self_mac_changed(&macs[MAC_FIRST]);
}

static void segment_message(void)
{
	struct ipaddr itself;

	str2ipaddr(ITSELF, &itself);
	if (now.local)
		bgp_evpn_local_es_add(base, &segment, itself, !now.port_down, 32767, now.bypass);
}

static void segment_evi_message(bool there)
{
	if (!now.local || !now.evi || now.no_domain || now.doubt_over)
		return;
	if (there)
		bgp_evpn_local_es_evi_add(base, &segment, L2VNI);
	else
		bgp_evpn_local_es_evi_del(base, &segment, L2VNI);
}

static void local_set(uint8_t to)
{
	if (now.local == to)
		return;
	if (!to) {
		segment_evi_message(false);
		bgp_evpn_local_es_del(base, &segment);
	}
	now.local = to;
	segment_message();
	if (to)
		segment_evi_message(true);
}

static void segment_fact_set(uint8_t *fact, uint8_t to)
{
	if (*fact == to)
		return;
	*fact = to;
	segment_message();
}

static void evi_set(uint8_t to)
{
	if (now.evi == to)
		return;
	if (!to)
		segment_evi_message(false);
	now.evi = to;
	if (to)
		segment_evi_message(true);
}

/* The hosts of this node, as zebra says them of bd100, and a MAC address without one. */
static void own_hosts_message(bool there)
{
	struct ethaddr alone = { .octet = { 0x02, 0, 0, 0, 5, 1 } };
	struct ipaddr no_address = {};
	struct prefix_evpn evp;
	struct prefix_rd prd;

	if (!now.own_hosts || now.no_domain || now.doubt_over)
		return;
	for (size_t i = HOST_V4; i <= HOST_V6; i++) {
		key_of(FIRST, i, &evp, &prd);
		if (there)
			bgp_evpn_local_macip_add(base, L2VNI, &evp.prefix.macip_addr.mac,
						 &evp.prefix.macip_addr.ip, 0, 0, 0, &segment);
		else
			bgp_evpn_local_macip_del(base, L2VNI, &evp.prefix.macip_addr.mac,
						 &evp.prefix.macip_addr.ip, ZEBRA_NEIGH_ACTIVE);
	}
	if (there)
		bgp_evpn_local_macip_add(base, L2VNI, &alone, &no_address, 0, 0, 0, &segment);
	else
		bgp_evpn_local_macip_del(base, L2VNI, &alone, &no_address, ZEBRA_NEIGH_ACTIVE);
}

static void own_hosts_set(uint8_t to)
{
	if (now.own_hosts == to)
		return;
	if (!to)
		own_hosts_message(false);
	now.own_hosts = to;
	if (to)
		own_hosts_message(true);
}

static void domain_message(void)
{
	struct in_addr mcast = {};
	struct ipaddr vtep;

	str2ipaddr(ITSELF, &vtep);
	bgp_model_evpn_vni_add(base, bd_name(), &vtep, now.svi_outside ? VRF_DEFAULT : RED_ID,
			       mcast, 1100);
}

/* zebra has bd100 no more, or again. Its hosts go with it, and its part of the segments. */
static void no_domain_set(uint8_t to)
{
	if (now.no_domain == to)
		return;
	now.no_domain = to;
	if (to) {
		bgp_model_evpn_vni_del(base, bd_name());
		memset(told.host, 0, sizeof(told.host));
		now.doubt_over = false;
		return;
	}
	domain_said();
}

static bool tree_committed(bool with_red)
{
	static const char red_bgp[] = ",\"frr-bgp:bgp\":{\"autonomous-system\":65001},"
				      "\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\","
				      "\"evpn\":{\"l3vni\":4000," IMPORT_RT "}}]}";
	char tree[2048];

	snprintfrr(tree, sizeof(tree),
		   "{\"frr-services:services\":{\"domain\":[{"
		   "\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{"
		   "}}}],\"vpls\":[{"
		   "\"name\":\"bd100\",\"vrf\":\"RED\",\"domain\":[{"
		   "\"name\":\"dc\",\"evpn\":{\"vni\":100}}]}]},\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"" ITSELF "\",\"neighbor\":[{"
		   "\"address\":\"" NEIGHBOR "\",\"remote-as\":65001,\"address-family\":{"
		   "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}},{"
		   "\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\"%s},{"
		   "\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001},\"frr-services:l3vpn\":{"
		   "\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001," IMPORT_RT "}}]}}]}",
		   with_red ? red_bgp : "");
	return model_committed(tree);
}

/* A commit without the BGP and the L3VPN of RED, or with them again. The settings of this program end with RED. */
static void ended_set(uint8_t to)
{
	if (now.ended == to)
		return;
	if (now.no_vrf)
		red_there(true);
	if (!tree_committed(!to)) {
		printfrr("refused: %s\n", model_refusal());
		exit(2);
	}
	/* what the tree does not have ends with the commit: stored routes, and the settings here */
	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	memset(now.stored, 0, sizeof(now.stored));
	if (!ROUTE_MAP_IN(&from->filter[AFI_L2VPN][SAFI_EVPN])) {
		if (route_map_lookup_by_name("IMPORT"))
			route_map_delete(route_map_lookup_by_name("IMPORT"));
		now.policy = NO_POLICY;
	}
	if (now.one_tenant)
		import_rt_set(blue, true);
	now.own_site = now.own_site && base->evpn_info->soo;
	for (size_t i = KINDS; i-- > 0;)
		if (now.there[i] && !now.stale[i])
			receive(i);
	red = to ? NULL : bgp_lookup_by_vrf_id(RED_ID);
	now.ended = to;
	now.no_vrf = now.rt_other = now.strips = false;
	if (!to)
		l3vni_message();
}

/* The SVI of the bridge domain outside of its VRF, and EVPN as a whole. */

/* The time a bridge domain is held, which runs out when the program says so. */
static struct event **held_time;

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *loop,
			     void (*func)(struct event *), void *arg, long timer,
			     struct event **t_ptr)
{
	if (!strcmp(xref->funcname, "mevpn_held_over"))
		held_time = t_ptr;
	__real__event_add_timer(xref, loop, func, arg, timer, t_ptr);
}

/* What bgpd told of the bridge domain ends in zebra, the tenants keep what they have. */
void __wrap_bgp_zebra_evpn_remote_end(const struct zapi_evpn_name *name)
{
	given("the end of the bridge domain", zapi_evpn_name_same(name, bd_name()));
	memset(told.host, 0, sizeof(told.host));
	if (verbose)
		printfrr("  zebra: the hosts of the bridge domain end\n");
}

/* The VRF RED goes from the kernel or is there again, as bgpd's bridge domains see it. */
static void red_there(bool there)
{
	struct vrf *vrf = vrf_lookup_by_name("RED");

	if (there)
		SET_FLAG(vrf->status, VRF_ACTIVE);
	else
		UNSET_FLAG(vrf->status, VRF_ACTIVE);
	bgp_model_evpn_vrf_changed(vrf);
}

/*
 * zebra says bd100, which is not published, and what is in it. It stays so while
 * its SVI is outside of the VRF, and bgpd drops the rest.
 */
static void domain_said(void)
{
	now.doubt_over = now.svi_outside && !now.no_vrf;
	domain_message();
	if (now.doubt_over)
		return;
	bgp_evpn_local_es_evi_add(base, &local_segment, L2VNI);
	segment_evi_message(true);
	own_hosts_message(true);
}

static void svi_outside_set(uint8_t to)
{
	if (now.svi_outside == to)
		return;
	now.svi_outside = to;
	if (now.doubt_over)
		domain_said();
	else if (!now.no_domain)
		domain_message();
}

/* The time of the doubt about the SVI is over. */
static void doubt_lasts(void)
{
	struct event ev;

	if (!now.svi_outside || now.no_domain || now.doubt_over || now.no_vrf)
		return;
	given("the time of a held bridge domain", held_time && *held_time);
	ev = **held_time;
	event_cancel(held_time);
	ev.func(&ev);
	now.doubt_over = true;
}

static void doubt_set(uint8_t outside, uint8_t over)
{
	/* only the SVI in its VRF brings bd100 back */
	if (now.doubt_over && !over)
		svi_outside_set(false);
	svi_outside_set(outside);
	if (over)
		doubt_lasts();
}

static void PRINTFRR(1, 2) fail(const char *format, ...);

/* The commit that ends EVPN ends all that is made of its routes, no queue has to run. */
static void evpn_ended_check(void)
{
	const esi_t *const segments[] = { &segment, &local_segment };
	const struct bgp_evpn_es *es;

	if (listcount(bgp_mh_info->pend_nh_list) || bgp_mh_info->t_nh_settle)
		fail("  without EVPN: a choice of a router MAC is pending");
	for (size_t i = 0; i < array_size(segments); i++) {
		es = bgp_evpn_es_find(segments[i]);
		if (es && (listcount(es->es_vrf_list) || listcount(es->es_evi_list)))
			fail("  without EVPN: a segment is in a tenant or a bridge domain");
	}
	for (size_t i = 0; i < MAX_GROUPS; i++)
		if (told.group[i].id)
			fail("  without EVPN: zebra has the group %u", told.group[i].id);
	for (size_t tenant = 0; tenant < TENANTS; tenant++)
		for (size_t i = 0; i < MAX_HOPS; i++)
			if (told.neighbor[tenant][i].there)
				fail("  without EVPN: zebra has the router MAC of a VTEP");
	for (size_t i = 0; i < HOSTS; i++)
		if (told.host[i].there)
			fail("  without EVPN: zebra has a host of the bridge domain");
}

/*
 * A commit without EVPN, whose instance stays with its neighbor as those of the
 * tenants do, and one with it again. zebra says all it has again.
 */
static void evpn_again(void)
{
	const uint8_t ended = now.ended;
	char tree[1024];

	no_vrf_set(false);
	snprintfrr(tree, sizeof(tree),
		   "{\"frr-vrf:vrf\":[{"
		   "\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"router-id\":\"" ITSELF "\",\"neighbor\":[{"
		   "\"address\":\"" NEIGHBOR "\",\"remote-as\":65001,\"address-family\":{"
		   "\"l2vpn-evpn\":{\"admin-state\":\"enable\"}}}]}},{"
		   "\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\"%s},{"
		   "\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001}}]}",
		   ended ? "" : ",\"frr-bgp:bgp\":{\"autonomous-system\":65001}");
	if (!model_committed(tree)) {
		printfrr("refused: %s\n", model_refusal());
		exit(2);
	}
	evpn_ended_check();
	/* the whole tree, with its settings, and RED's L3VNI */
	now.ended = !ended;
	ended_set(ended);
	now.no_groups = !bgp_mh_info->host_routes_use_l3nhg;
	now.own_tunnel = !now.own_tunnel;
	own_tunnel_set(!now.own_tunnel);
	segment_message();
	if (!now.no_domain)
		domain_said();
}

/* The events. */

struct happening {
	const char *name;
	void (*act)(void);
	/* a setting of a commit, which can share its hold with another one */
	bool setting;
	/* a commit of the whole tree: not in orders of three */
	bool commit;
};

/* what the start of the order running has, for a session that comes back */
static const struct state *start;

static void same_again(void)
{
	receive(FIRST);
}

#define SENT(name, change)                                                                        \
	static void name(void)                                                                    \
	{                                                                                         \
		change;                                                                           \
		/* RFC 9136 3.2: with neither label nor router MAC it counts as withdrawn */      \
		now.no_prefix_label = now.no_label && now.sent_mac != MAC_NONE;                   \
		receive(FIRST);                                                                   \
	}

SENT(med_sent, now.med = !now.med)
SENT(label_sent, now.other_label = !now.other_label)
SENT(no_label_sent, now.no_label = !now.no_label)
SENT(other_mac_sent, now.sent_mac = now.sent_mac == MAC_OTHER ? MAC_FIRST : MAC_OTHER)
SENT(no_mac_sent, now.sent_mac = now.sent_mac == MAC_NONE ? MAC_FIRST : MAC_NONE)
SENT(foreign_sent, now.foreign = !now.foreign)
SENT(gre_sent, now.gre = !now.gre)
SENT(local_segment_sent, now.on = now.on == ON_LOCAL_SEGMENT ? ON_SEGMENT : ON_LOCAL_SEGMENT)
SENT(no_segment_sent, now.on = now.on == ON_NONE ? ON_SEGMENT : ON_NONE)

/* The neighbor withdraws what it sent in this session: a stale route is none of it. */
static void withdrawn(void)
{
	if (now.stored[FIRST])
		withdraw(FIRST);
	else
		receive(FIRST);
}

static void ad_withdrawn(void)
{
	if (now.stored[FIRST_AD])
		withdraw(FIRST_AD);
	else
		receive(FIRST_AD);
}

/* The session ends, or it is there again with the routes of the start. */
static void session(void)
{
	bool any = false;

	for (size_t kind = 0; kind < KINDS; kind++)
		any |= now.there[kind] || now.stored[kind];
	if (!any) {
		for (size_t kind = 0; kind < KINDS; kind++)
			if (start->there[kind])
				receive(kind);
		return;
	}
	bgp_clear_route_remove(from, AFI_L2VPN, SAFI_EVPN);
	clearing_drain();
	memset(now.there, 0, sizeof(now.there));
	memset(now.stored, 0, sizeof(now.stored));
	memset(now.stale, 0, sizeof(now.stale));
}

/* The session ends in a graceful restart. What is stale from the one before stays. */
static void restarted(void)
{
	SET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 1;
	bgp_clear_route(from, AFI_L2VPN, SAFI_EVPN);
	clearing_drain();
	from->nsf[AFI_L2VPN][SAFI_EVPN] = 0;
	UNSET_FLAG(from->sflags, PEER_STATUS_NSF_WAIT);
	for (size_t kind = 0; kind < KINDS; kind++) {
		now.stale[kind] = now.there[kind];
		now.stored[kind] = false;
	}
}

static void stale_expired(void)
{
	bgp_clear_stale_route(from, AFI_L2VPN, SAFI_EVPN);
	for (size_t kind = 0; kind < KINDS; kind++) {
		now.there[kind] = now.there[kind] && !now.stale[kind];
		now.stale[kind] = false;
	}
}

#define TOGGLED(fact, set)                                                                        \
	static void fact##_toggled(void)                                                          \
	{                                                                                         \
		set;                                                                              \
	}

TOGGLED(unreachable, unreachable_set(!now.unreachable))
TOGGLED(policy_mac, policy_set(now.policy == SETS_MAC ? NO_POLICY : SETS_MAC))
TOGGLED(policy_refuses, policy_set(now.policy == REFUSES ? NO_POLICY : REFUSES))
TOGGLED(own_tunnel, own_tunnel_set(!now.own_tunnel))
TOGGLED(rt_other, rt_other_set(!now.rt_other))
TOGGLED(strips, strips_set(!now.strips))
TOGGLED(no_l3vni, l3vni_fact_set(&now.no_l3vni, !now.no_l3vni))
TOGGLED(own_mac, l3vni_fact_set(&now.own_mac, !now.own_mac))
TOGGLED(other_l3vni, l3vni_fact_set(&now.other_l3vni, !now.other_l3vni))
TOGGLED(other_svi, l3vni_fact_set(&now.other_svi, !now.other_svi))
TOGGLED(no_vrf, no_vrf_set(!now.no_vrf))
TOGGLED(ended, ended_set(!now.ended))
TOGGLED(own_site, own_site_set(!now.own_site))
TOGGLED(no_groups, no_groups_set(!now.no_groups))
TOGGLED(mac_local, mac_local_set(!now.mac_local))
TOGGLED(local, local_set(!now.local))
TOGGLED(port_down, segment_fact_set(&now.port_down, !now.port_down))
TOGGLED(bypass, segment_fact_set(&now.bypass, !now.bypass))
TOGGLED(evi, evi_set(!now.evi))
TOGGLED(no_domain, no_domain_set(!now.no_domain))
TOGGLED(own_hosts, own_hosts_set(!now.own_hosts))
TOGGLED(svi_outside, svi_outside_set(!now.svi_outside))

static const struct happening events[] = {
	{ "same-update", same_again },
	{ "med", med_sent },
	{ "other-label", label_sent },
	{ "label", no_label_sent },
	{ "other-router-mac", other_mac_sent },
	{ "router-mac", no_mac_sent },
	{ "route-target", foreign_sent },
	{ "gre", gre_sent },
	{ "to-local-segment", local_segment_sent },
	{ "off-segment", no_segment_sent },
	{ "withdraw", withdrawn },
	{ "ad-withdraw", ad_withdrawn },
	{ "session", session },
	{ "graceful-restart", restarted },
	{ "stale-expiry", stale_expired },
	{ "next-hop", unreachable_toggled },
	{ "policy-router-mac", policy_mac_toggled },
	{ "policy-refuses", policy_refuses_toggled },
	{ "own-tunnel-address", own_tunnel_toggled },
	{ "import-target", rt_other_toggled, .setting = true },
	{ "strip", strips_toggled, .setting = true },
	{ "l3vni", no_l3vni_toggled },
	{ "own-router-mac", own_mac_toggled },
	{ "other-l3vni", other_l3vni_toggled },
	{ "svi", other_svi_toggled },
	{ "vrf", no_vrf_toggled },
	{ "own-site", own_site_toggled, .setting = true },
	{ "groups", no_groups_toggled, .setting = true },
	{ "local-mac", mac_local_toggled },
	{ "segment-local", local_toggled },
	{ "segment-port", port_down_toggled },
	{ "segment-bypass", bypass_toggled },
	{ "segment-evi", evi_toggled },
	{ "bridge-domain", no_domain_toggled },
	{ "own-hosts", own_hosts_toggled },
	{ "tenant", ended_toggled, .commit = true },
	{ "svi-outside", svi_outside_toggled },
	{ "doubt-lasts", doubt_lasts },
	{ "evpn-again", evpn_again, .commit = true },
};
#define EVENTS array_size(events)

/* From one state to another. */

static bool first_changes(const struct state *to)
{
	return now.med != to->med || now.other_label != to->other_label ||
	       now.no_label != to->no_label || now.no_prefix_label != to->no_prefix_label ||
	       now.sent_mac != to->sent_mac || now.foreign != to->foreign || now.gre != to->gre ||
	       now.on != to->on;
}

/* The process as to says: the settings first, then the routes the neighbor sends. */
static void state_go(const struct state *to)
{
	const uint32_t add_path = PEER_CAP_ADDPATH_AF_RX_ADV | PEER_CAP_ADDPATH_AF_TX_RCV;
	bool changes[KINDS] = { [FIRST] = first_changes(to) };

	if (now.one_rd != to->one_rd) {
		for (size_t i = 0; i < KINDS; i++)
			withdraw(i);
		now.one_rd = to->one_rd;
		if (now.one_rd)
			SET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
		else
			UNSET_FLAG(from->af_cap[AFI_L2VPN][SAFI_EVPN], add_path);
	}
	ended_set(to->ended);
	no_vrf_set(to->no_vrf);
	l3vni_fact_set(&now.other_l3vni, to->other_l3vni);
	l3vni_fact_set(&now.own_mac, to->own_mac);
	l3vni_fact_set(&now.other_svi, to->other_svi);
	l3vni_fact_set(&now.no_l3vni, to->no_l3vni);
	own_tunnel_set(to->own_tunnel);
	rt_other_set(to->rt_other);
	one_tenant_set(to->one_tenant);
	strips_set(to->strips);
	own_site_set(to->own_site);
	no_groups_set(to->no_groups);
	mac_local_set(to->mac_local);
	no_domain_set(to->no_domain);
	doubt_set(to->svi_outside, to->doubt_over);
	own_hosts_set(to->own_hosts);
	segment_fact_set(&now.port_down, to->port_down);
	segment_fact_set(&now.bypass, to->bypass);
	evi_set(to->evi);
	local_set(to->local);
	unreachable_set(to->unreachable);
	policy_set(to->policy);

	now.med = to->med;
	now.other_label = to->other_label;
	now.no_label = to->no_label;
	now.no_prefix_label = to->no_prefix_label;
	now.sent_mac = to->sent_mac;
	now.foreign = to->foreign;
	now.gre = to->gre;
	now.on = to->on;
	/* the A-D routes in front of the hosts, the best route last */
	for (size_t i = KINDS; i-- > 0;) {
		if (!to->there[i])
			withdraw(i);
		else if (!now.there[i] || !now.stored[i] || changes[i] ||
			 (i < VTEPS && now.mac[i] != to->mac[i]))
			receive(i);
	}
	drain_all();
	/* what no route has is what the record of a new process has */
	for (size_t i = 0; i < VTEPS; i++)
		if (!now.there[i])
			now.mac[i] = to->mac[i];
	given("the state asked for", !memcmp(&now, to, sizeof(now)));
}

static const struct state nothing = { .no_l3vni = true, .no_domain = true };

/* What a state is for a start: how the process came to it is left out. */
static void state_key(struct state *key)
{
	*key = now;
	memset(key->stale, 0, sizeof(key->stale));
	memcpy(key->stored, key->there, sizeof(key->stored));
	key->policy = NO_POLICY;
	key->sent_mac = key->mac[FIRST];
	key->own_tunnel = false;
	if (!key->there[FIRST]) {
		key->med = key->other_label = key->no_label = key->no_prefix_label = 0;
		key->sent_mac = key->foreign = key->gre = key->on = key->mac[FIRST] = 0;
	}
	if (!key->there[SECOND])
		key->mac[SECOND] = 0;
	if (!key->there[FIRST] && !key->there[FIRST_AD])
		key->unreachable = false;
	if (key->no_vrf || key->ended)
		key->no_l3vni = true;
	key->no_vrf = false;
	if (key->no_l3vni)
		key->own_mac = key->other_l3vni = key->other_svi = key->ended = 0;
	if (key->no_l3vni)
		key->rt_other = key->strips = 0;
	/* bgpd has no bridge domain, whether zebra has it or not */
	if (key->doubt_over)
		key->no_domain = true;
	if (key->no_domain)
		key->own_hosts = key->svi_outside = key->doubt_over = false;
	if (!key->local)
		key->port_down = key->bypass = key->evi = 0;
}

/* The objects of bgpd that a state decides about, by the names of their memory. */
#define MAX_TYPES   2000
#define MAX_OBJECTS 32

struct count {
	size_t types;
	uint32_t allocated[MAX_TYPES];
	uint64_t locks, references;
};

/* A route that is not imported now can still be on its segment's list from when it was. */
static bool some_left_out(void)
{
	return now.own_site || (now.unreachable && (now.there[FIRST] || now.there[FIRST_AD]));
}

/* The paths on the lists of the segments. */
static uint32_t linked_paths(void)
{
	const esi_t *const segments[] = { &segment, &local_segment };
	const struct bgp_evpn_es *es;
	uint32_t n = 0;

	for (size_t i = 0; !some_left_out() && i < array_size(segments); i++) {
		es = bgp_evpn_es_find(segments[i]);
		if (es)
			n += listcount(es->macip_global_path_list) +
			     listcount(es->macip_evi_path_list);
	}
	return n;
}

static void vtep_count(struct hash_bucket *bucket, void *arg)
{
	const struct bgp_evpn_nh *nh = bucket->data;
	uint32_t *n = arg;

	*n += listcount(nh->pi_list);
}

static uint32_t copies_with_vtep(void)
{
	uint32_t n = 0;

	if (red && red->evpn_nh_table)
		hash_iterate(red->evpn_nh_table, vtep_count, &n);
	return n;
}

static const struct memtype *types[MAX_TYPES];
static size_t objects[MAX_OBJECTS], n_objects, segment_object;

static int count_type(void *arg, struct memgroup *mg, struct memtype *mt)
{
	struct count *count = arg;

	if (!mt)
		return 0;
	given("room for a type of memory", count->types < MAX_TYPES);
	types[count->types] = mt;
	count->allocated[count->types++] = mt->n_alloc;
	return 0;
}

static void objects_find(void)
{
	static struct count all;

	qmem_walk(count_type, &all);
	for (size_t i = 0; i < all.types; i++)
		if (!strncmp(types[i]->name, "BGP EVPN ES", 11) ||
		    !strcmp(types[i]->name, "BGP EVPN Nexthop") ||
		    !strcmp(types[i]->name, "BGP route") ||
		    !strcmp(types[i]->name, "BGP extra info for vrf leaking")) {
			given("room for an object", n_objects < MAX_OBJECTS);
			if (!strcmp(types[i]->name, "BGP EVPN ESI Information"))
				segment_object = n_objects;
			objects[n_objects++] = i;
		}
	given("the objects of a state", n_objects > 8);
}

static void count_table(struct count *count, struct bgp_table *table)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		count->locks += bgp_dest_get_lock_count(dest);
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			count->locks += pi->lock;
			count->references += pi->attr->refcnt;
		}
	}
}

static void count_all(struct count *count)
{
	struct bgp *const tenants[] = { red, blue };
	struct bgp_table *table;
	struct bgp_rd_iter it;

	memset(count, 0, sizeof(*count));
	qmem_walk(count_type, count);
	count->locks = base->lock + from->lock;
	for (table = bgp_rd_first(&it, base->rib[AFI_L2VPN][SAFI_EVPN]); table;
	     table = bgp_rd_next(&it))
		count_table(count, table);
	for (size_t i = 0; i < array_size(tenants); i++) {
		if (!tenants[i])
			continue;
		count->locks += tenants[i]->lock;
		count_table(count, tenants[i]->rib[AFI_IP][SAFI_UNICAST]);
		count_table(count, tenants[i]->rib[AFI_IP6][SAFI_UNICAST]);
	}
}

/* What a start that finds a state tells zebra, and the objects it makes. */
struct made {
	uint32_t objects[MAX_OBJECTS];
	uint32_t linked, with_vtep;
};

struct due {
	bool known;
	struct state key;
	struct told told;
	struct made made;
};

DEFINE_MGROUP(TEST_WALK, "walk of the EVPN import");
DEFINE_MTYPE_STATIC(TEST_WALK, DUE, "what a start does");

#define MAX_DUE (1 << 17)
static struct due **dues;
static size_t n_dues;

static struct due *due_find(const struct state *key)
{
	uint32_t at = jhash(key, sizeof(*key), 0) % MAX_DUE;

	while (dues[at] && memcmp(&dues[at]->key, key, sizeof(*key)))
		at = (at + 1) % MAX_DUE;
	if (!dues[at]) {
		given("room for the states", ++n_dues < MAX_DUE);
		dues[at] = XCALLOC(MTYPE_DUE, sizeof(*dues[at]));
		dues[at]->key = *key;
	}
	return dues[at];
}

static char failure[2048];

static void PRINTFRR(1, 2) fail(const char *format, ...)
{
	size_t at = strlen(failure);
	va_list ap;

	va_start(ap, format);
	vsnprintfrr(failure + at, sizeof(failure) - at, format, ap);
	va_end(ap);
	strlcat(failure, "\n", sizeof(failure));
}

static void objects_count(struct made *made)
{
	static struct count all;

	memset(&all, 0, sizeof(all));
	qmem_walk(count_type, &all);
	for (size_t i = 0; i < n_objects; i++)
		made->objects[i] = all.allocated[objects[i]];
	/* and the segment with it */
	if (some_left_out())
		made->objects[segment_object] = 0;
	made->linked = linked_paths();
	made->with_vtep = copies_with_vtep();
}

static bool zebra_empty(void)
{
	static const struct told empty;

	return !memcmp(&told, &empty, sizeof(told));
}

/* A start of the process, as far as the EVPN of this program goes. */
static void due_learn(struct due *due)
{
	const char *before = out_of_order;
	const bool talks = verbose;

	verbose = false;
	state_go(&nothing);
	if (!zebra_empty())
		fail("  zebra keeps something when there is nothing");
	memset(&told, 0, sizeof(told));
	out_of_order = NULL;
	second_mac = due->key.there[SECOND] ? due->key.mac[SECOND] : MAC_SECOND;
	state_go(&due->key);
	told_sum(&due->told);
	objects_count(&due->made);
	if (out_of_order)
		fail("  a start: %s", out_of_order);
	second_mac = MAC_SECOND;
	out_of_order = before;
	due->known = true;
	verbose = talks;
}

/* The checks. */

static bool imports(int tenant, size_t kind, size_t route, struct ethaddr *rmac)
{
	const bool of_red = tenant == RED, first = kind == FIRST;
	const uint8_t on = first ? now.on : ON_SEGMENT;
	const struct ethaddr blue_mac = { .octet = { 0x02, 0, 0, 0, 1, BLUE_ID } };
	struct evpn_vrf_import_facts facts = {
		.macip = !is_prefix(route),
		.strips = of_red && now.strips,
		.own_site = !is_prefix(route) && now.own_site,
		.local_segment = !is_prefix(route) &&
				 (on == ON_LOCAL_SEGMENT ||
				  (on == ON_SEGMENT && now.local && !now.bypass)),
		.rmac = macs[now.mac[kind]],
		.encap_named = true,
		.encap_vxlan = !(first && now.gre),
		.vni = label_of(kind, route),
	};

	if (of_red ? now.rt_other || now.no_l3vni || now.no_vrf || now.ended : now.one_tenant)
		return false;
	if (!now.there[kind] || (first && (now.unreachable || now.foreign)))
		return false;
	facts.own_rmac = (now.mac_local && now.mac[kind] == MAC_FIRST) ||
			 !memcmp(&facts.rmac, of_red ? red_mac() : &blue_mac, ETH_ALEN);
	return evpn_vrf_import_judge(&facts, rmac) == EVPN_VRF_IMPORT;
}

static bool copy_right(const struct bgp_path_info *copy, size_t kind, size_t route,
		       const struct ethaddr *rmac)
{
	const uint8_t labels = BGP_PATH_INFO_NUM_LABELS(copy);
	struct in6_addr mapped;
	struct in_addr nexthop;

	inet_pton(AF_INET, kind == FIRST ? NEIGHBOR : OTHER_VTEP, &nexthop);
	ipv4_to_ipv4_mapped_ipv6(&mapped, nexthop);
	if (prefixes[route].family == AF_INET
		    ? !IPV4_ADDR_SAME(&copy->attr->nexthop, &nexthop)
		    : !IPV6_ADDR_SAME(&copy->attr->mp_nexthop_global, &mapped))
		return false;
	return labels &&
	       label2vni(&copy->extra->labels->label[labels - 1]) == label_of(kind, route) &&
	       !memcmp(bgp_attr_get_rmac(copy->attr), rmac, ETH_ALEN) &&
	       CHECK_FLAG(copy->flags, BGP_PATH_VALID) &&
	       copy->attr->med == (kind == FIRST && now.med ? 20 : 10);
}

/* Each tenant has the copies the judge gives, each of its own route, and no other path. */
static void copies_check(int tenant)
{
	static const char *const names[] = { [RED] = "RED", [BLUE] = "BLUE" };
	struct bgp *bgp = tenant == RED ? red : blue;
	unsigned int due = 0, n = 0;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct ethaddr rmac;

	if (!bgp)
		return;
	for (size_t i = 0; i < ROUTES; i++)
		for (size_t kind = 0; kind < VTEPS; kind++) {
			const struct bgp_path_info *parent = received(kind, i);
			const struct bgp_path_info *copy = NULL;
			bool want = imports(tenant, kind, i, &rmac);

			if (!!parent != now.there[kind])
				fail("  the EVPN table: %s of VTEP %zu %s", addresses[i], kind + 1,
				     parent ? "is there" : "is not there");
			dest = bgp_node_lookup(bgp->rib[family2afi(prefixes[i].family)][SAFI_UNICAST],
					       &prefixes[i]);
			for (pi = dest ? bgp_dest_get_bgp_path_info(dest) : NULL; pi; pi = pi->next)
				if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && pi->extra &&
				    pi->extra->vrfleak && parent &&
				    pi->extra->vrfleak->parent == parent)
					copy = pi;
			if (dest)
				bgp_dest_unlock_node(dest);
			due += want;
			if (want != !!copy)
				fail("  %s: %s of VTEP %zu: %s", names[tenant], addresses[i],
				     kind + 1, copy ? "a copy too much" : "no copy");
			else if (copy && !copy_right(copy, kind, i, &rmac))
				fail("  %s: %s of VTEP %zu: another copy", names[tenant],
				     addresses[i], kind + 1);
		}
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (dest = bgp_table_top(bgp->rib[afi][SAFI_UNICAST]); dest;
		     dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
				n++;
	if (n != due)
		fail("  %s: %u paths, not %u", names[tenant], n, due);
}

static void told_group_print(char *text, size_t size, const struct told_group *g)
{
	size_t at = strlen(text);

	for (size_t i = 0; i < g->size; i++)
		at += snprintfrr(text + at, size - at, " %pIA %pEA label %u dev %u",
				 &g->hop[i].gate, &g->hop[i].rmac, g->hop[i].label,
				 g->hop[i].ifindex);
}

static void route_print(char *text, size_t size, const struct told_route *r)
{
	snprintfrr(text, size,
		   !r->there  ? "none"
		   : r->group ? "metric %u, by the group"
			      : "metric %u, by",
		   r->metric);
	told_group_print(text, size, &r->via);
}

static void members_compare(const struct told *has, const struct told *due)
{
	for (size_t i = 0; i < MAX_MEMBERS; i++) {
		const struct told_member *m = &has->member[i];
		const struct told_member *d = &due->member[i];

		if (memcmp(m, d, sizeof(*m)))
			fail("  zebra: a segment's VTEP %pIA %s flags 0x%x. A start: %pIA %s flags 0x%x",
			     &m->vtep, m->there ? "there" : "none", m->flags, &d->vtep,
			     d->there ? "there" : "none", d->flags);
	}
}

static void told_compare(const struct told *has, const struct told *due)
{
	char a[400], b[400];

	for (int tenant = 0; tenant < TENANTS; tenant++) {
		for (size_t i = 0; i < ROUTES; i++) {
			if (!memcmp(&has->route[tenant][i], &due->route[tenant][i],
				    sizeof(struct told_route)))
				continue;
			route_print(a, sizeof(a), &has->route[tenant][i]);
			route_print(b, sizeof(b), &due->route[tenant][i]);
			fail("  zebra: tenant %d, %s: %s. A start: %s", tenant, addresses[i], a, b);
		}
		for (size_t i = 0; i < MAX_HOPS; i++) {
			const struct told_neighbor *n = &has->neighbor[tenant][i];
			const struct told_neighbor *d = &due->neighbor[tenant][i];

			if (memcmp(n, d, sizeof(*n)))
				fail("  zebra: tenant %d, VTEP %pIA %pEA. A start: %pIA %pEA",
				     tenant, &n->vtep, &n->rmac, &d->vtep, &d->rmac);
		}
	}
	for (size_t i = 0; i < HOSTS; i++)
		if (memcmp(&has->host[i], &due->host[i], sizeof(has->host[i])))
			fail("  zebra: the host %s: %s flags 0x%x %pIA. A start: %s flags 0x%x %pIA",
			     addresses[i], has->host[i].there ? "there" : "none",
			     has->host[i].flags, &has->host[i].vtep,
			     due->host[i].there ? "there" : "none", due->host[i].flags,
			     &due->host[i].vtep);
	for (size_t i = 0; i < HOSTS; i++)
		if (strcmp(has->own[i].communities, due->own[i].communities))
			fail("  this node's host %s: [%s]. A start: [%s]", addresses[i],
			     has->own[i].communities, due->own[i].communities);
	for (size_t kind = 0; kind < VTEPS; kind++)
		for (size_t i = 0; i < ROUTES; i++)
			if (has->selected[kind][i] != due->selected[kind][i])
				fail("  %s of VTEP %zu is %s", addresses[i], kind + 1,
				     has->selected[kind][i] ? "selected, not after a start"
							    : "not selected, after a start it is");
	for (size_t i = 0; i < MAX_GROUPS; i++) {
		if (!memcmp(&has->group[i], &due->group[i], sizeof(has->group[i])))
			continue;
		a[0] = b[0] = '\0';
		told_group_print(a, sizeof(a), &has->group[i]);
		told_group_print(b, sizeof(b), &due->group[i]);
		fail("  zebra: a group:%s. A start:%s", a, b);
	}
	members_compare(has, due);
}

/* The state before the orders: what it has is what each order has to come back to. */
static struct count at_start;
/* what the first start of all had */
static struct made at_first;

static void objects_compare(const char *when, const struct made *due)
{
	struct made made;

	objects_count(&made);
	for (size_t i = 0; i < n_objects; i++)
		if (made.objects[i] != due->objects[i])
			fail("  %s: %u of \"%s\", %u at first", when, made.objects[i],
			     types[objects[i]]->name, due->objects[i]);
	if (made.linked != due->linked || made.with_vtep != due->with_vtep)
		fail("  %s: %u paths on their segment, %u at first, %u with a VTEP, %u at first",
		     when, made.linked, due->linked, made.with_vtep, due->with_vtep);
}

static void start_again(void)
{
	const bool talks = verbose;

	verbose = false;
	out_of_order = NULL;
	state_go(&nothing);
	memset(&told, 0, sizeof(told));
	state_go(start);
	/* the memory of a second time: what is kept for good is there */
	state_go(&nothing);
	state_go(start);
	count_all(&at_start);
	if (!at_first.with_vtep && !at_first.objects[segment_object])
		objects_count(&at_first);
	objects_compare("a start again", &at_first);
	out_of_order = NULL;
	verbose = talks;
}

/*
 * This program's own, by chance how a list of the library is made, whether a
 * hash has an entry (its entries count themselves, and the hash of a table's
 * paths has one of two local paths of a route that wait for the reap of the
 * other), and events that no loop runs here.
 */
static bool type_kept(const struct memtype *type)
{
	return type == MTYPE_DUE || !strcmp(type->name, "Skiplist overflow") ||
	       !strcmp(type->name, "Typed-hash bucket") || !strcmp(type->name, "Thread");
}

/* What is made once and kept, a queue or a table, is no leak: more each time is one. */
static bool start_grows(void)
{
	static struct count count;

	count_all(&count);
	if (count.locks != at_start.locks || count.references != at_start.references)
		return true;
	for (size_t i = 0; i < count.types; i++)
		if (count.allocated[i] != at_start.allocated[i] && !type_kept(types[i]))
			return true;
	return false;
}

static void start_check(void)
{
	static struct count count;

	count_all(&count);
	for (size_t i = 0; i < count.types; i++)
		if (count.allocated[i] != at_start.allocated[i] && !type_kept(types[i]))
			fail("  back at the start: %u of \"%s\", %u before", count.allocated[i],
			     types[i]->name, at_start.allocated[i]);
	if (count.locks != at_start.locks)
		fail("  back at the start: %" PRIu64 " locks, %" PRIu64 " before", count.locks,
		     at_start.locks);
	if (count.references != at_start.references)
		fail("  back at the start: %" PRIu64 " references, %" PRIu64 " before",
		     count.references, at_start.references);
}

/* The orders. */

enum mode {
	/* the queues run after each event */
	DRAINED,
	/* after the last one */
	QUEUED,
	/* and the first two settings of an order in one hold */
	HELD,
	MODES,
};

static const char *const mode_names[] = {
	[DRAINED] = "the queues run after each",
	[QUEUED] = "the queues run after the last",
	[HELD] = "two settings in one hold",
};
static const char *const mode_words[] = {
	[DRAINED] = "drained",
	[QUEUED] = "queued",
	[HELD] = "held",
};

/* What an event marked in the bridge domains it has selected too, before it ends. */
static void none_owed(size_t event)
{
	unsigned int owed = bgp_path_dest_selections_pending();

	if (owed)
		fail("  %u selections of bridge domains owed behind: %s", owed, events[event].name);
}

static void order_act(enum mode mode, const size_t *order, size_t n)
{
	bool held = false;

	for (size_t i = 0; i < n; i++) {
		if (mode == HELD && !held && events[order[i]].setting && i + 1 < n &&
		    events[order[i + 1]].setting && (i || n == 2 || !events[order[2]].setting)) {
			bgp_evpn_hold_take();
			held = true;
			if (verbose)
				printfrr(" (hold)\n");
			events[order[i]].act();
			events[order[++i]].act();
			bgp_evpn_hold_release();
		} else {
			if (verbose)
				printfrr(" %s\n", events[order[i]].name);
			events[order[i]].act();
		}
		none_owed(order[i]);
		if (mode == DRAINED)
			drain_all();
	}
	if (verbose)
		printfrr(" (the queues)\n");
	drain_all();
}

/* Runs an order and comes back to the start. Returns whether all holds. */
static bool order_runs(enum mode mode, const size_t *order, size_t n)
{
	static struct told sum;
	struct made made = {};
	struct state key;
	struct due *due;
	bool holds;

	failure[0] = '\0';
	order_act(mode, order, n);
	if (listcount(bgp_mh_info->pend_nh_list) || bgp_mh_info->t_nh_settle)
		fail("  a choice of a router MAC is pending");
	copies_check(RED);
	copies_check(BLUE);
	told_sum(&sum);
	if (out_of_order)
		fail("  zebra: %s", out_of_order);
	out_of_order = NULL;
	objects_count(&made);
	state_key(&key);
	due = due_find(&key);

	if (verbose)
		printfrr(" (back to the start)\n");
	state_go(start);
	if (out_of_order)
		fail("  back at the start: zebra: %s", out_of_order);
	objects_compare("back at the start", &at_first);
	if (start_grows()) {
		count_all(&at_start);
		order_act(mode, order, n);
		state_go(start);
		start_check();
	}
	if (!due->known) {
		due_learn(due);
		start_again();
	}
	told_compare(&sum, &due->told);
	for (size_t i = 0; i < n_objects; i++)
		if (made.objects[i] != due->made.objects[i])
			fail("  %u of \"%s\", %u after a start", made.objects[i],
			     types[objects[i]]->name, due->made.objects[i]);
	if (made.linked != due->made.linked)
		fail("  %u paths on their segment, %u after a start", made.linked,
		     due->made.linked);
	if (made.with_vtep != due->made.with_vtep)
		fail("  %u copies with the router MAC of a VTEP, %u after a start", made.with_vtep,
		     due->made.with_vtep);
	holds = !failure[0];
	if (!holds)
		start_again();
	return holds;
}

static const struct {
	const char *name;
	struct state state;
	/* orders of two also run without the queues between them */
	bool queued;
} starts[] = {
	{ "remote-segment",
	  { .there = { 1, 1, 1, 1 }, .mac = { MAC_FIRST, MAC_SECOND }, .sent_mac = MAC_FIRST },
	  .queued = true },
	{ "one-vtep-one-tenant",
	  { .there = { [FIRST] = 1, [FIRST_AD] = 1 },
	    .mac = { MAC_FIRST, MAC_SECOND },
	    .sent_mac = MAC_FIRST,
	    .one_tenant = true } },
	{ "local-segment",
	  { .there = { 1, 1, 1, 1 },
	    .mac = { MAC_FIRST, MAC_SECOND },
	    .sent_mac = MAC_FIRST,
	    .local = true,
	    .evi = true },
	  .queued = true },
	/* the segment stays in RED by its EVI here when its only VTEP goes, and its group ends */
	{ "bypass",
	  { .there = { [FIRST] = 1, [FIRST_AD] = 1 },
	    .mac = { MAC_FIRST, MAC_SECOND },
	    .sent_mac = MAC_FIRST,
	    .local = true,
	    .evi = true,
	    .bypass = true } },
	{ "one-route-two-paths",
	  { .there = { 1, 1, 1, 1 },
	    .mac = { MAC_FIRST, MAC_SECOND },
	    .sent_mac = MAC_FIRST,
	    .one_rd = true },
	  .queued = true },
	{ "no-routes",
	  { .mac = { MAC_FIRST, MAC_SECOND }, .sent_mac = MAC_FIRST, .one_tenant = true } },
};

static struct state start_state;

static void start_at(size_t i)
{
	start_state = starts[i].state;
	memcpy(start_state.stored, start_state.there, sizeof(start_state.stored));
	start = &start_state;
	memset(&at_first, 0, sizeof(at_first));
	start_again();
}

static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * A start with routes says something about the groups only if RED has them:
 * a group with a member, copies whose next hop is linked, and routes by it.
 */
static void start_holds_check(size_t at)
{
	unsigned int groups = 0, members = 0, by_group = 0, routes_there = 0, vteps = 0;
	uint32_t linked = copies_with_vtep();
	char name[200];

	for (size_t i = 0; i < MAX_GROUPS; i++) {
		groups += !!told.group[i].size;
		members += told.group[i].size;
	}
	for (size_t i = 0; i < MAX_MEMBERS; i++)
		vteps += told.member[i].there;
	for (size_t i = 0; i < ROUTES; i++) {
		routes_there += told.route[RED][i].there;
		by_group += !!told.route[RED][i].group;
	}
	printfrr("  %s: %u groups, %u members, %u linked copies, %u routes in RED, %u by a group, %u VTEPs of segments\n",
		 starts[at].name, groups, members, linked, routes_there, by_group, vteps);
	/* RED takes no host of a segment that is local here */
	if (!start_state.there[FIRST] || (start_state.local && !start_state.bypass))
		return;
	snprintfrr(name, sizeof(name), "%s, the tenant has groups with members", starts[at].name);
	check(name, groups && members && linked && routes_there && by_group && vteps);
}

/* The orders that failed, by their events. */
static bool red_one[EVENTS], red_two[EVENTS][EVENTS];
static size_t n_orders;

static bool order_check(enum mode mode, const size_t *order, size_t n)
{
	n_orders++;
	if (order_runs(mode, order, n))
		return true;
	for (size_t i = 0; i < n; i++)
		if (n > 1 && red_one[order[i]])
			return true;
	if (n == 3 && (red_two[order[0]][order[1]] || red_two[order[1]][order[2]] ||
		       red_two[order[0]][order[2]]))
		return true;
	if (n == 1)
		red_one[order[0]] = true;
	if (n == 2)
		red_two[order[0]][order[1]] = true;
	printfrr("  %s", mode_words[mode]);
	for (size_t i = 0; i < n; i++)
		printfrr(" %s", events[order[i]].name);
	printfrr("\n%s", failure);
	return false;
}

static void walk(size_t at, enum mode mode, size_t n)
{
	static const char *const lengths[] = { "", "one event", "two events", "three events" };
	size_t order[3];
	char name[200];
	bool ok = true;

	for (order[0] = 0; order[0] < EVENTS; order[0]++)
		for (order[1] = 0; order[1] < (n > 1 ? EVENTS : 1); order[1]++)
			for (order[2] = 0; order[2] < (n > 2 ? EVENTS : 1); order[2]++) {
				const struct happening *a = &events[order[0]];
				const struct happening *b = &events[order[1]];
				const struct happening *c = &events[order[2]];

				if (n > 2 && (a->commit || b->commit || c->commit))
					continue;
				if (mode == QUEUED && at && n < 3 &&
				    (a->commit || (n > 1 && b->commit)))
					continue;
				if (mode == HELD && !(a->setting && b->setting) &&
				    !(n > 2 && b->setting && c->setting))
					continue;
				ok &= order_check(mode, order, n);
			}
	snprintfrr(name, sizeof(name), "%s, %s, %s", starts[at].name, lengths[n], mode_names[mode]);
	check(name, ok);
}

/* The process. */

static void process_start(void)
{
	union sockunion su;

	for (size_t i = 0; i < ROUTES; i++)
		given("an address", str2prefix(addresses[i], &prefixes[i]) == 1);
	str_to_esi("03:00:00:5e:00:53:00:00:00:01", &segment);
	str_to_esi("03:00:00:5e:00:53:00:00:00:02", &local_segment);
	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	if (!tree_committed(true)) {
		printfrr("refused: %s\n", model_refusal());
		exit(2);
	}
	base = bgp_get_default();
	red = bgp_lookup_by_vrf_id(RED_ID);
	blue = bgp_lookup_by_vrf_id(BLUE_ID);
	given("the instances", base && red && blue);
	bgp_zclient->sock = open("/dev/null", O_WRONLY | O_CLOEXEC);
	given("a zebra", bgp_zclient->sock >= 0);
	bgp_evpn_mh_nhg_window_told((struct nhg_window){ .first = 1001, .last = 1999 });

	str2sockunion(NEIGHBOR, &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session would have brought */
	from->connection->status = Established;
	from->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(from->cap, PEER_CAP_AS4_ADV);
	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);

	/* off by default */
	bgp_evpn_mh_use_l3nhg_change(true);
	now.own_tunnel = true;
	own_tunnel_set(false);
	{
		struct ipaddr itself;

		str2ipaddr(ITSELF, &itself);
		bgp_evpn_local_es_add(base, &local_segment, itself, true, 32767, false);
	}
	domain_said();
	l3vni_message();
	/* its queue is made once */
	bgp_clear_route_remove(from, AFI_L2VPN, SAFI_EVPN);
	clearing_drain();
	given("the tenants hold their L3VNIs", red->l3vni == L3VNI && blue->l3vni == BLUE_L3VNI);
	drain_all();
	dues = XCALLOC(MTYPE_DUE, MAX_DUE * sizeof(*dues));
	objects_find();
}

static void vrf_end(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *held = vrf->info;

	vrf_delete(vrf);
	if (held)
		bgp_unlock(held);
}

static void process_stop(void)
{
	state_go(&nothing);
	for (size_t i = 0; i < MAX_DUE; i++)
		XFREE(MTYPE_DUE, dues[i]);
	XFREE(MTYPE_DUE, dues);
	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	model_committed(NULL);
	vrf_end("BLUE");
	vrf_end("RED");
	close(bgp_zclient->sock);
	bgp_zclient->sock = -1;
}

/* One order, by the words that a failure is printed with. */
static void one_order(int argc, char **argv)
{
	size_t at = 0, n = 0, order[3] = {};
	enum mode mode = DRAINED;

	while (at < array_size(starts) && strcmp(starts[at].name, argv[1]))
		at++;
	while (mode < MODES && strcmp(mode_words[mode], argv[2]))
		mode++;
	given("a start and a mode", at < array_size(starts) && mode < MODES);
	for (; n < 3 && n + 3 < (size_t)argc; n++) {
		while (order[n] < EVENTS && strcmp(events[order[n]].name, argv[n + 3]))
			order[n]++;
		given("an event", order[n] < EVENTS);
	}
	start_at(at);
	verbose = true;
	check("the order", order_check(mode, order, n));
	verbose = false;
}

int main(int argc, char **argv)
{
	const size_t longest = argc > 1 ? strtoul(argv[1], NULL, 10) : 2;

	model_process_startup();
	process_start();

	if (argc > 3) {
		one_order(argc, argv);
	} else {
		for (size_t at = 0; at < array_size(starts); at++) {
			if (argc == 3 && strcmp(starts[at].name, argv[2]))
				continue;
			start_at(at);
			start_holds_check(at);
			for (enum mode mode = DRAINED; mode < MODES; mode++) {
				if (mode == QUEUED && !starts[at].queued && argc == 1)
					continue;
				memset(red_one, 0, sizeof(red_one));
				memset(red_two, 0, sizeof(red_two));
				for (size_t n = mode == DRAINED ? 1 : 2; n <= longest; n++)
					walk(at, mode, n);
			}
		}
		printfrr("%zu orders, %zu states\n", n_orders, n_dues);
	}

	process_stop();
	printfrr("end.\n");
	model_process_shutdown();
	return failed;
}
