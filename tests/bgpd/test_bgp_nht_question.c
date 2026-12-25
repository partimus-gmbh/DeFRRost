// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the next-hop cache entries of one address ask zebra, and which of
 * them an answer reaches. Entries of the two cache trees share one
 * registration when they ask the same question (the prefix, whether a
 * connected route has to resolve it, whether the default route may) and
 * have one each when they do not.
 *
 * The process is a model bgpd (test_bgp_model_process.h) whose zebra
 * connection is one end of a socket pair nobody reads. Two functions have
 * a stand-in (linker option --wrap, see tests/bgpd/subdir.am):
 * - zclient_send_rnh_id(): records each register and unregister and sends
 *   nothing, or reports a failure,
 * - bgp_zebra_num_connects(): a number apart from the socket, so that a
 *   case has bgpd before its first connection.
 * Every case commits a tree with the instance RED at VRF id 42. Networks
 * come by commit, routes through bgp_update(), a neighbor's entry through
 * the call bgp_start() makes, a lost and a new connection through the
 * calls of the zebra callbacks. After each step the requests of the
 * association are compared with the entries: each entry of the two trees
 * gives its question, and a request has to have as many holders as
 * entries ask it.
 *
 * Not seen here: zebra's resolution (an answer is made by hand), the
 * session, the selection after an answer.
 */

#include <zebra.h>

#include <fcntl.h>

#include "if.h"
#include "mpls.h"
#include "network.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "zclient.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_zebra_assoc.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_question.h"

#define RED_ID	   42
#define RED_ID_2   43
#define RED_ID_3   44
#define BLUE_ID	   50
#define NEIGHBOR   "192.0.2.2"
#define NEIGHBOR_6 "2001:db8::2"
#define HOP	   "10.9.9.9"
#define HOP_LOCAL  "fe80::99"
#define COLOR	   100

static int failed;
static const char *title;
static bool bad;

static struct bgp *red;
static int zebra_sock;
static int peer_sock;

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
/* the connection                                                     */
/* ------------------------------------------------------------------ */

/* a question as the cases name it */
enum q { PLAIN, VIA_DEFAULT, CONNECTED };

struct rnh_sent {
	int command;
	struct prefix prefix;
	enum q q;
	vrf_id_t vrf_id;
	uint64_t id;
};

#define SENT_KEPT 32
static struct rnh_sent sent[SENT_KEPT];
static int nsent;
static int connects;
static bool send_fails;

enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
						    const struct prefix *p, safi_t safi,
						    bool connected, bool resolve_via_default,
						    vrf_id_t vrf_id, uint64_t id)
{
	if (send_fails)
		return ZCLIENT_SEND_FAILURE;
	assert(nsent < SENT_KEPT);
	assert(!connected || !resolve_via_default);
	sent[nsent].command = command;
	prefix_copy(&sent[nsent].prefix, p);
	sent[nsent].q = connected ? CONNECTED : resolve_via_default ? VIA_DEFAULT : PLAIN;
	sent[nsent].vrf_id = vrf_id;
	sent[nsent].id = id;
	nsent++;
	return ZCLIENT_SEND_SUCCESS;
}

int __wrap_bgp_zebra_num_connects(void)
{
	return connects;
}

static bool is_message(int i, int command, const char *prefix, enum q q)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return i < nsent && sent[i].command == command && prefix_same(&sent[i].prefix, &p) &&
	       sent[i].q == q;
}

/* message number i is a register, or an unregister, of the question */
static bool registers(int i, const char *prefix, enum q q)
{
	return is_message(i, ZEBRA_NEXTHOP_REGISTER, prefix, q);
}

static bool unregisters(int i, const char *prefix, enum q q)
{
	return is_message(i, ZEBRA_NEXTHOP_UNREGISTER, prefix, q);
}

/* how many registers of the question were sent */
static int registered(const char *prefix, enum q q)
{
	int n = 0;

	for (int i = 0; i < nsent; i++)
		n += registers(i, prefix, q);
	return n;
}

/* what the socket pair holds is of no interest and would fill it */
static void socket_emptied(void)
{
	char buf[4096];

	while (read(peer_sock, buf, sizeof(buf)) > 0)
		;
}

/* an instance's part of bgp_zebra_connected(): the id opens, the entries ask */
static void instance_registers(struct bgp *bgp)
{
	bgp_nht_assoc_open(bgp);
	bgp_nht_register_nexthops(bgp);
}

static void zebra_connects(void)
{
	struct listnode *node;
	struct bgp *bgp;

	bgp_zclient->sock = zebra_sock;
	connects++;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		bgp_nht_assoc_conn(bgp, BGP_ZA_CONN_UP);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
			instance_registers(bgp);
}

/* the next-hop part of the disconnect callback */
static void zebra_goes(void)
{
	struct listnode *node;
	struct bgp *bgp;

	bgp_zclient->sock = -1;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bgp_nht_registrations_lost(bgp);
		bgp_nht_assoc_conn(bgp, BGP_ZA_CONN_DOWN);
	}
}

/* ------------------------------------------------------------------ */
/* the tree                                                           */
/* ------------------------------------------------------------------ */

/* what a case sets of RED: leaves of its BGP, its networks, its leaking */
static const char *red_leaves;
static const char *networks;
static const char *networks6;
static const char *leaking;

#define RIB_ROUTE "\"network-requires-rib-route\":true"
#define MARTIAN	  ",\"accept-martian-next-hop\":true"
#define FAMILIES                                                                                  \
	"\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"},"                      \
	"\"ipv6-unicast\":{\"admin-state\":\"enable\"}}"

/* RED: its leaves, IPv4 networks, leaking, IPv6 networks */
#define RED_TENANT                                                                                \
	",{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\","                           \
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001,%s,\"neighbor\":["                          \
	"{\"address\":\"" NEIGHBOR "\",\"remote-as\":65001," FAMILIES "},"                        \
	"{\"address\":\"" NEIGHBOR_6 "\",\"remote-as\":65001," FAMILIES "}],"                     \
	"\"address-family\":{\"ipv4-unicast\":{\"network\":[%s]%s},"                              \
	"\"ipv6-unicast\":{\"network\":[%s]}}}}"

/* the whole tree: RED, or nothing, and what a case adds */
#define TREE                                                                                      \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"neighbor\":[{\"address\":\"198.51.100.2\","                \
	"\"remote-as\":65001,\"address-family\":{\"ipv4-vpn\":{\"admin-state\":"                  \
	"\"enable\"}}}]}}%s%s]}"

static bool committed(bool with_red, const char *more)
{
	static char text[4096], tenant[3072];

	tenant[0] = '\0';
	if (with_red)
		snprintfrr(tenant, sizeof(tenant), RED_TENANT, red_leaves, networks, leaking,
			   networks6);
	snprintfrr(text, sizeof(text), TREE, tenant, more);
	if (model_committed(text))
		return true;
	printf("  the commit refused: %s\n", model_refusal());
	return false;
}

/* RED anew: what a case left goes with the instance */
static void fixture(const char *leaves)
{
	red_leaves = leaves;
	networks = networks6 = leaking = "";
	socket_emptied();
	assert(committed(false, ""));
	assert(!bgp_lookup_by_name("RED"));
	send_fails = false;
	assert(committed(true, ""));
	red = bgp_lookup_by_name("RED");
	assert(red && red->vrf_id == RED_ID);
	nsent = 0;
}

static void networks_are(const char *list)
{
	networks = list;
	check("the commit of the networks", committed(true, ""));
}

static struct peer *neighbor(const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(address, &su) == 0);
	peer = peer_lookup(red, &su);
	assert(peer);
	return peer;
}

/* a neighbor asks as its start does, a single-hop external one for a connected route */
static void neighbor_starts(struct peer *peer, bool connected)
{
	enum bgp_peer_sort sort = peer->sort;
	int ttl = peer->ttl;

	if (connected) {
		peer->sort = BGP_PEER_EBGP;
		peer->ttl = BGP_DEFAULT_TTL;
	}
	bgp_peer_nht_sync(peer, BGP_PEER_NHT_START);
	peer->sort = sort;
	peer->ttl = ttl;
}

/* ------------------------------------------------------------------ */
/* routes, entries and answers                                        */
/* ------------------------------------------------------------------ */

/* a route of peer through hop, with a color or without */
static void route(struct peer *peer, const char *prefix, const char *hop, uint32_t color)
{
	struct ecommunity_val val = { .val = { ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_COLOR } };
	struct ecommunity *ecom;
	struct attr attr;
	struct bgp_attr_section section;
	struct prefix p;
	afi_t afi;

	assert(str2prefix(prefix, &p));
	afi = family2afi(p.family);
	bgp_attr_default_set(&attr, peer->bgp, BGP_ORIGIN_IGP);
	if (afi == AFI_IP) {
		assert(inet_pton(AF_INET, hop, &attr.nexthop) == 1);
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		/* the default attributes have the length of an IPv6 next hop */
		attr.mp_nexthop_len = 0;
	} else {
		assert(inet_pton(AF_INET6, hop, &attr.mp_nexthop_global) == 1);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	if (color) {
		val.val[7] = color;
		ecom = ecommunity_new();
		ecommunity_add_val(ecom, &val, false, false);
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(ecom));
	}
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	bgp_update(peer, &p, 0, &attr, afi, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL,
		   NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

/* the first path of a prefix in RED that is not removed */
static struct bgp_path_info *path(const char *prefix)
{
	struct bgp_path_info *pi = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* the prefix has a path, valid or not as due */
static bool path_is(const char *prefix, bool valid)
{
	struct bgp_path_info *pi = path(prefix);

	return pi && !!CHECK_FLAG(pi->flags, BGP_PATH_VALID) == valid;
}

/* an entry of the next-hop table, or of a network */
static struct bgp_nexthop_cache *entry(struct bgp *bgp, const char *prefix, uint32_t color,
				       ifindex_t ifindex)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return bnc_find(&bgp->nexthop_cache_table[family2afi(p.family)], &p, color, ifindex, false);
}

/* the one of a next hop that has to be connected */
static struct bgp_nexthop_cache *connected_entry(const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return bnc_find_need(&red->nexthop_cache_table[family2afi(p.family)], &p, 0, 0, false,
			     true);
}

static struct bgp_nexthop_cache *network_entry(const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return bnc_find(&red->import_check_table[family2afi(p.family)], &p, 0, 0, false);
}

static bool marked(const struct bgp_nexthop_cache *bnc)
{
	return bnc && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
}

/* the entry has taken an answer with a next hop */
static bool resolved(const struct bgp_nexthop_cache *bnc)
{
	return bnc && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) && bnc->nexthop_num == 1;
}

/* there, and without one */
static bool unresolved(const struct bgp_nexthop_cache *bnc)
{
	return bnc && !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) && bnc->nexthop_num == 0;
}

/* zebra's answer to RED's question, resolved by a route or, NULL, by none */
static void answer(const char *prefix, enum q q, const char *by)
{
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = { .safi = SAFI_UNICAST };
	struct prefix match;

	assert(str2prefix(prefix, &match));
	header.id = red->zassoc.id;
	if (q == CONNECTED)
		header.flags = ZAPI_NHT_CONNECTED;
	else if (q == VIA_DEFAULT)
		header.flags = ZAPI_NHT_RESOLVE_VIA_DEFAULT;
	nhr.prefix = match;
	if (by) {
		assert(str2prefix(by, &nhr.prefix));
		nhr.type = ZEBRA_ROUTE_STATIC;
		nhr.nexthop_num = 1;
		nhr.nexthops[0].type = NEXTHOP_TYPE_IFINDEX;
		nhr.nexthops[0].ifindex = 5;
		nhr.nexthops[0].vrf_id = red->vrf_id;
	}
	bgp_nexthop_update(vrf_lookup_by_id(red->vrf_id), &match, &nhr, &header);
}

/* ------------------------------------------------------------------ */
/* the requests against the entries                                   */
/* ------------------------------------------------------------------ */

struct want {
	struct bgp_nht_question q;
	uint32_t holders;
};

struct wants {
	struct want want[16];
	unsigned int n;
	/* the requests: how many, and whether one is not wanted as it is */
	unsigned int requests;
	bool differ;
};

static struct want *want_find(struct wants *w, const struct bgp_nht_question *q)
{
	for (unsigned int i = 0; i < w->n; i++)
		if (prefix_same(&w->want[i].q.prefix, &q->prefix) &&
		    w->want[i].q.connected == q->connected &&
		    w->want[i].q.resolve_via_default == q->resolve_via_default)
			return &w->want[i];
	return NULL;
}

/* one entry of a tree: one holder more of its question, whose request it holds and no other */
static void want_entry(struct wants *w, const struct bgp *bgp, const struct bgp_nexthop_cache *bnc,
		       bool import)
{
	struct bgp_nht_entry_facts facts = {
		.scoped = bnc->ifindex_ipv6_ll,
		.unspecified = is_default_host_route(&bnc->prefix),
		.import = import,
		.connected = CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED),
		.exact = CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH),
	};
	struct bgp_nht_question q;
	struct want *want;

	if (!bgp_nht_question(&facts, &bnc->prefix, &q)) {
		w->differ = w->differ || bnc->request;
		return;
	}
	if (!bnc->request || bnc->request != bgp_zebra_assoc_request(&bgp->zassoc, &q))
		w->differ = true;
	want = want_find(w, &q);
	if (!want) {
		assert(w->n < array_size(w->want));
		want = &w->want[w->n++];
		want->q = q;
	}
	want->holders++;
}

static void request_compared(const struct bgp_nht_request *request, void *arg)
{
	struct wants *w = arg;
	struct want *want = want_find(w, &request->question);

	w->requests++;
	if (!want || want->holders != request->holders)
		w->differ = true;
}

static bool requests_match(struct bgp *bgp)
{
	struct wants w = {};
	struct bgp_nexthop_cache *bnc;

	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
			want_entry(&w, bgp, bnc, false);
		frr_each (bgp_nexthop_cache, &bgp->import_check_table[afi], bnc)
			want_entry(&w, bgp, bnc, true);
	}
	bgp_zebra_assoc_requests_each(&bgp->zassoc, request_compared, &w);
	return !w.differ && w.requests == w.n;
}

/*
 * every instance's requests are its entries' questions, each held by the entries that ask it, and
 * each entry holds the one of its question
 */
static void check_requests(const char *when)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (requests_match(bgp))
			continue;
		printf("  not as due: the requests of %s are its entries' questions with their holders, %s\n",
		       bgp->name_pretty, when);
		bad = true;
	}
}

/* the number of entries that hold a question of an instance */
static uint32_t holders(const struct bgp *bgp, const char *prefix, enum q q)
{
	struct bgp_nht_question question = {
		.connected = q == CONNECTED,
		.resolve_via_default = q == VIA_DEFAULT,
	};
	const struct bgp_nht_request *request;

	assert(str2prefix(prefix, &question.prefix));
	request = bgp_zebra_assoc_request(&bgp->zassoc, &question);
	return request ? request->holders : 0;
}

/* ------------------------------------------------------------------ */
/* the cases                                                          */
/* ------------------------------------------------------------------ */

#define NETWORK(prefix) "{\"prefix\":\"" prefix "\"}"
#define NEIGHBOR_HOST	NEIGHBOR "/32"
#define HOP_HOST	HOP "/32"
#define LOCAL_HOST	HOP_LOCAL "/128"
#define DEFAULT_ROUTE	"0.0.0.0/0"

static void neighbor_and_network_case(void)
{
	struct bgp_nexthop_cache *peers, *network;

	begin("a neighbor and a network of one address");
	fixture(RIB_ROUTE);
	networks_are(NETWORK(NEIGHBOR_HOST));
	neighbor_starts(neighbor(NEIGHBOR), false);
	check("a register of either question",
	      nsent == 2 && registered(NEIGHBOR_HOST, VIA_DEFAULT) == 1 &&
		      registered(NEIGHBOR_HOST, PLAIN) == 1);
	check_requests("two questions");
	peers = entry(red, NEIGHBOR_HOST, 0, 0);
	network = network_entry(NEIGHBOR_HOST);

	/* a network needs a route of its own prefix, the default route is none */
	answer(NEIGHBOR_HOST, VIA_DEFAULT, DEFAULT_ROUTE);
	check("the neighbor's entry does not take the network's answer", unresolved(peers));
	answer(NEIGHBOR_HOST, VIA_DEFAULT, NEIGHBOR_HOST);
	check("the network takes its own", resolved(network));
	check("the neighbor's entry does not take that one either", unresolved(peers));
	answer(NEIGHBOR_HOST, PLAIN, "192.0.2.0/24");
	check("the neighbor's entry takes its own", resolved(peers));
	check("the network keeps its own", resolved(network));
	answer(NEIGHBOR_HOST, VIA_DEFAULT, NULL);
	check("the network loses its route", unresolved(network));
	check("the neighbor's entry keeps its own", resolved(peers));
	end();
}

/* what waits for its selection has it, and removed paths leave their tables */
static void selections_run(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	struct listnode *node;
	struct bgp *bgp;

	monotime(&ev.real);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		ev.arg = bgp->process_queue;
		while (bgp->process_queue && !work_queue_empty(bgp->process_queue))
			work_queue_run(&ev);
	}
}

static void network_goes_case(void)
{
	begin("a network goes beside a colored next hop");
	fixture(RIB_ROUTE);
	route(neighbor(NEIGHBOR), "10.1.0.0/24", HOP, COLOR);
	networks_are(NETWORK(HOP_HOST));
	check("a register of either question",
	      nsent == 2 && registers(0, HOP_HOST, PLAIN) && registers(1, HOP_HOST, VIA_DEFAULT));
	check("the colored entry", entry(red, HOP_HOST, COLOR, 0) != NULL);
	check_requests("both there");

	nsent = 0;
	networks_are("");
	check("the network keeps its entry until it is out of its table",
	      nsent == 0 && network_entry(HOP_HOST));
	selections_run();
	check("the network's entry is gone", !network_entry(HOP_HOST));
	check("one unregister, of the network's question",
	      nsent == 1 && unregisters(0, HOP_HOST, VIA_DEFAULT));
	check_requests("the network gone");
	end();
}

static struct interface link_ifp = { .name = "link", .ifindex = 5 };

static void scoped_stays_case(void)
{
	struct peer *peer;

	begin("the last entry that asks goes beside a scoped one");
	fixture(RIB_ROUTE);
	peer = neighbor(NEIGHBOR_6);
	peer->nexthop.ifp = &link_ifp;
	peer->nexthop.ifindex = link_ifp.ifindex;
	route(peer, "2001:db8:1::/48", HOP_LOCAL, 0);
	check("the scoped entry asks nothing",
	      nsent == 0 && marked(entry(red, LOCAL_HOST, 0, link_ifp.ifindex)));
	route(neighbor(NEIGHBOR), "2001:db8:2::/48", HOP_LOCAL, 0);
	check("the other one asks", nsent == 1 && registers(0, LOCAL_HOST, PLAIN));
	check_requests("both there");

	nsent = 0;
	route(neighbor(NEIGHBOR), "2001:db8:2::/48", "2001:db8::9", 0);
	check("the route has left it", !entry(red, LOCAL_HOST, 0, 0));
	check("a register of the new next hop, then the old one's unregister",
	      nsent == 2 && registers(0, "2001:db8::9/128", PLAIN) &&
		      unregisters(1, LOCAL_HOST, PLAIN));
	check_requests("the last one gone");
	peer->nexthop.ifp = NULL;
	peer->nexthop.ifindex = 0;
	end();
}

static void connected_case(void)
{
	struct peer *peer;

	begin("a connected route required and no longer");
	fixture(RIB_ROUTE);
	peer = neighbor(NEIGHBOR);
	neighbor_starts(peer, false);
	check("registered without", nsent == 1 && registers(0, NEIGHBOR_HOST, PLAIN));

	nsent = 0;
	neighbor_starts(peer, true);
	check("required: the new question, then the end of the old one",
	      nsent == 2 && registers(0, NEIGHBOR_HOST, CONNECTED) &&
		      unregisters(1, NEIGHBOR_HOST, PLAIN));
	check_requests("required");

	nsent = 0;
	neighbor_starts(peer, true);
	check("the same again asks nothing", nsent == 0);
	neighbor_starts(peer, false);
	check("no longer: the same the other way",
	      nsent == 2 && registers(0, NEIGHBOR_HOST, PLAIN) &&
		      unregisters(1, NEIGHBOR_HOST, CONNECTED));
	check("marked", marked(entry(red, NEIGHBOR_HOST, 0, 0)));
	check_requests("no longer required");
	end();
}

/* a neighbor asks for less, and a route of another one still needs a connected route */
static void connected_route_case(void)
{
	enum bgp_peer_sort sort;
	struct peer *peer, *other;
	int ttl;

	begin("a connected route that a route requires, and a neighbor no longer");
	fixture(RIB_ROUTE);
	UNSET_FLAG(red->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	peer = neighbor(NEIGHBOR);
	other = neighbor(NEIGHBOR_6);
	sort = other->sort;
	ttl = other->ttl;
	other->sort = BGP_PEER_EBGP;
	other->ttl = BGP_DEFAULT_TTL;

	neighbor_starts(peer, true);
	route(other, "203.0.113.0/24", NEIGHBOR, 0);
	check("the route is on the neighbor's entry",
	      path("203.0.113.0/24") &&
		      path("203.0.113.0/24")->nexthop == connected_entry(NEIGHBOR_HOST));
	nsent = 0;
	neighbor_starts(peer, false);
	check("the neighbor asks for itself, the question of the route stays",
	      nsent == 1 && registers(0, NEIGHBOR_HOST, PLAIN));
	check("an entry for each",
	      peer->nht_entry == entry(red, NEIGHBOR_HOST, 0, 0) &&
		      path("203.0.113.0/24")->nexthop == connected_entry(NEIGHBOR_HOST));
	check_requests("two needs of one address");

	nsent = 0;
	route(other, "203.0.113.0/24", "203.0.113.9", 0);
	check("the route has left: its question ends",
	      nsent == 2 && registers(0, "203.0.113.9/32", CONNECTED) &&
		      unregisters(1, NEIGHBOR_HOST, CONNECTED) && !connected_entry(NEIGHBOR_HOST));

	other->sort = BGP_PEER_IBGP;
	nsent = 0;
	route(other, "203.0.113.0/24", NEIGHBOR, 0);
	check("a route of an internal neighbor joins the neighbor",
	      nsent == 1 && unregisters(0, "203.0.113.9/32", CONNECTED) &&
		      path("203.0.113.0/24")->nexthop == peer->nht_entry);
	check_requests("nobody requires it");
	other->sort = sort;
	other->ttl = ttl;
	end();
}

/*
 * An entry with a color has one question. A second one at that address makes
 * zebra evaluate a policy's endpoint anew.
 */
static void colored_need_case(void)
{
	struct bgp_nexthop_cache *colored;
	enum bgp_peer_sort sort;
	struct peer *peer, *other;
	int ttl;

	begin("two needs of one next hop, with a color and without");
	fixture(RIB_ROUTE);
	UNSET_FLAG(red->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	peer = neighbor(NEIGHBOR);
	other = neighbor(NEIGHBOR_6);
	sort = other->sort;
	ttl = other->ttl;
	other->sort = BGP_PEER_EBGP;
	other->ttl = BGP_DEFAULT_TTL;

	route(peer, "10.1.0.0/24", HOP, COLOR);
	colored = entry(red, HOP_HOST, COLOR, 0);
	check("one question", nsent == 1 && registers(0, HOP_HOST, PLAIN));
	nsent = 0;
	route(other, "10.2.0.0/24", HOP, COLOR);
	check("the second need changes the question of both",
	      nsent == 2 && registers(0, HOP_HOST, CONNECTED) && unregisters(1, HOP_HOST, PLAIN));
	nsent = 0;
	route(peer, "10.3.0.0/24", HOP, COLOR);
	check("one that does not need it joins them, zebra hears nothing", nsent == 0);
	check("all on one entry", colored && path("10.1.0.0/24")->nexthop == colored &&
					  path("10.2.0.0/24")->nexthop == colored &&
					  path("10.3.0.0/24")->nexthop == colored);
	check_requests("with a color");

	route(peer, "10.4.0.0/24", HOP, 0);
	route(other, "10.5.0.0/24", HOP, 0);
	check("without a color each need has its entry",
	      path("10.4.0.0/24")->nexthop == entry(red, HOP_HOST, 0, 0) &&
		      path("10.5.0.0/24")->nexthop == connected_entry(HOP_HOST));
	check("and its question",
	      holders(red, HOP_HOST, PLAIN) == 1 && holders(red, HOP_HOST, CONNECTED) == 2);
	check_requests("with a color and without");
	other->sort = sort;
	other->ttl = ttl;
	end();
}

/* two entries that share a request: a path goes from the one to the other */
static void color_goes_case(void)
{
	begin("a route loses its color");
	fixture(RIB_ROUTE);
	route(neighbor(NEIGHBOR), "10.1.0.0/24", HOP, COLOR);
	nsent = 0;
	route(neighbor(NEIGHBOR), "10.1.0.0/24", HOP, 0);
	check("the request of both goes on", registered(HOP_HOST, PLAIN) == 1 && nsent == 1);
	check("on the entry without a color, alone",
	      !entry(red, HOP_HOST, COLOR, 0) &&
		      path("10.1.0.0/24")->nexthop == entry(red, HOP_HOST, 0, 0));
	check_requests("without a color");
	end();
}

#define UNSPECIFIED   "0.0.0.0/32"
#define UNSPECIFIED_6 "::/128"

/* bgpd before its first connection: neither a socket nor a connection counted */
static void unconnected(void)
{
	zebra_goes();
	connects = 0;
}

static void unspecified_before_case(void)
{
	begin("the unspecified address before the first connection");
	unconnected();
	fixture(RIB_ROUTE MARTIAN);
	networks6 = NETWORK(UNSPECIFIED_6);
	networks_are(NETWORK(UNSPECIFIED));
	route(neighbor(NEIGHBOR), "10.1.0.0/24", "0.0.0.0", 0);
	check("nothing sent", nsent == 0);
	check("a path through it is not valid", path_is("10.1.0.0/24", false));
	check("the networks are valid", path_is(UNSPECIFIED, true) && path_is(UNSPECIFIED_6, true));
	check_requests("before the connection");

	zebra_connects();
	check("each network registers once", registered(UNSPECIFIED, VIA_DEFAULT) == 1 &&
						     registered(UNSPECIFIED_6, VIA_DEFAULT) == 1);
	check("the path's next hop does not", registered(UNSPECIFIED, PLAIN) == 0);
	check("nor is it marked", !marked(entry(red, UNSPECIFIED, 0, 0)));
	check("the path is not valid", path_is("10.1.0.0/24", false));
	answer(UNSPECIFIED, PLAIN, DEFAULT_ROUTE);
	check("an answer through a default route does not make it so",
	      path_is("10.1.0.0/24", false));
	answer(UNSPECIFIED, VIA_DEFAULT, NULL);
	check("the empty answer makes the network invalid", path_is(UNSPECIFIED, false));
	check_requests("connected");
	end();
}

static void unspecified_after_case(void)
{
	begin("the unspecified address while connected");
	fixture(RIB_ROUTE MARTIAN);
	networks6 = NETWORK(UNSPECIFIED_6);
	networks_are(NETWORK(UNSPECIFIED));
	check("each network registers at its first ask",
	      nsent == 2 && registered(UNSPECIFIED, VIA_DEFAULT) == 1 &&
		      registered(UNSPECIFIED_6, VIA_DEFAULT) == 1);
	check("not valid without an answer", path_is(UNSPECIFIED, false));
	answer(UNSPECIFIED, VIA_DEFAULT, UNSPECIFIED);
	check("valid with one through a route of its prefix", path_is(UNSPECIFIED, true));

	nsent = 0;
	route(neighbor(NEIGHBOR), "10.1.0.0/24", "0.0.0.0", 0);
	check("a path through it asks nothing", nsent == 0);
	check("and is not valid", path_is("10.1.0.0/24", false));
	check_requests("connected");

	zebra_goes();
	zebra_connects();
	check("each network registers once at a replay",
	      registered(UNSPECIFIED, VIA_DEFAULT) == 1 &&
		      registered(UNSPECIFIED_6, VIA_DEFAULT) == 1);
	check("the path's next hop does not", registered(UNSPECIFIED, PLAIN) == 0);
	check_requests("replayed");
	end();
}

/* a VPN route of the default instance's neighbor, its next hop ::, for RED */
static void vpn_route(const char *prefix)
{
	struct bgp *def = bgp_get_default();
	struct prefix_rd rd;
	union sockunion su;
	struct prefix p;
	struct attr attr;
	struct bgp_attr_section section;
	mpls_label_t label;

	assert(str2prefix(prefix, &p));
	assert(str2prefix_rd("65001:9", &rd));
	assert(str2sockunion("198.51.100.2", &su) == 0);
	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL;
	bgp_attr_set_ecommunity(&attr,
				ecommunity_intern(ecommunity_str2com("65001:1",
								     ECOMMUNITY_ROUTE_TARGET, 0)));
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_update(peer_lookup(def, &su), &p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &rd, &label, 1, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
}

#define IMPORTS                                                                                   \
	",\"vpn-leaking\":{\"import-route-target\":{\"as2\":[{\"global-admin\":65001,"            \
	"\"local-admin\":1}]},\"import-from-vpn\":true}"

static void unspecified_import_case(void)
{
	begin("an import whose next hop is the unspecified address");
	unconnected();
	fixture(RIB_ROUTE);
	leaking = IMPORTS;
	networks_are("");
	vpn_route("10.2.0.0/24");
	check("not valid before the first connection", path_is("10.2.0.0/24", false));
	check_requests("before the connection");
	zebra_connects();
	check("not valid after it", path_is("10.2.0.0/24", false));
	check("its next hop is not registered", registered(UNSPECIFIED_6, PLAIN) == 0);
	check_requests("connected");
	end();
}

static void martian_refused_case(void)
{
	begin("a route through the unspecified address without the leaf that accepts it");
	fixture(RIB_ROUTE);
	route(neighbor(NEIGHBOR), "10.1.0.0/24", "0.0.0.0", 0);
	check("refused", !path("10.1.0.0/24") && nsent == 0);
	end();
}

static void colored_local_case(void)
{
	struct bgp_nexthop_cache *scoped, *plain;
	struct peer *peer;

	begin("a colored next hop that its interface tracks");
	fixture(RIB_ROUTE);
	peer = neighbor(NEIGHBOR_6);
	peer->nexthop.ifp = &link_ifp;
	peer->nexthop.ifindex = link_ifp.ifindex;
	route(peer, "2001:db8:1::/48", HOP_LOCAL, COLOR);
	route(neighbor(NEIGHBOR), "2001:db8:2::/48", HOP_LOCAL, 0);
	scoped = entry(red, LOCAL_HOST, COLOR, link_ifp.ifindex);
	plain = entry(red, LOCAL_HOST, 0, 0);
	check("one register, of the other route's",
	      nsent == 1 && registers(0, LOCAL_HOST, PLAIN) && marked(scoped) && marked(plain));
	answer(LOCAL_HOST, PLAIN, "fe80::/64");
	check("the other route's takes the answer", resolved(plain));
	check("this one takes none of zebra", unresolved(scoped));
	check_requests("both there");
	peer->nexthop.ifp = NULL;
	peer->nexthop.ifindex = 0;
	end();
}

static void replayed_twice_case(void)
{
	begin("one entry, the connection lost and replayed twice");
	fixture(RIB_ROUTE);
	neighbor_starts(neighbor(NEIGHBOR), false);
	for (int i = 0; i < 2; i++) {
		nsent = 0;
		zebra_goes();
		check("nothing sent at the loss",
		      nsent == 0 && !marked(entry(red, NEIGHBOR_HOST, 0, 0)));
		check_requests("disconnected");
		zebra_connects();
		check("one register, no unregister",
		      nsent == 1 && registers(0, NEIGHBOR_HOST, PLAIN) &&
			      marked(entry(red, NEIGHBOR_HOST, 0, 0)));
		check("one holder", holders(red, NEIGHBOR_HOST, PLAIN) == 1);
	}
	end();
}

#define BLUE                                                                                      \
	",{\"name\":\"BLUE\",\"type\":\"tenant\",\"linux-vrf\":\"BLUE\",\"frr-bgp:bgp\":{"        \
	"\"autonomous-system\":65001,\"neighbor\":[{\"address\":\"" NEIGHBOR                      \
	"\",\"remote-as\":65001}]}}"

static void vrf_unknown_case(void)
{
	struct bgp *blue;
	union sockunion su;
	struct vrf *vrf;

	begin("an entry made before zebra knows the VRF");
	fixture(RIB_ROUTE);
	check("the commit of BLUE", committed(true, BLUE));
	blue = bgp_lookup_by_name("BLUE");
	assert(blue && blue->vrf_id == VRF_UNKNOWN);
	assert(str2sockunion(NEIGHBOR, &su) == 0);
	nsent = 0;
	neighbor_starts(peer_lookup(blue, &su), false);
	check("nothing sent, not marked", nsent == 0 && entry(blue, NEIGHBOR_HOST, 0, 0) &&
						  !marked(entry(blue, NEIGHBOR_HOST, 0, 0)));
	check("its question is held", holders(blue, NEIGHBOR_HOST, PLAIN) == 1);
	check_requests("without a VRF");

	vrf = vrf_get(BLUE_ID, "BLUE");
	bgp_vrf_link(blue, vrf);
	instance_registers(blue);
	check("the VRF's arrival registers it", nsent == 1 && registers(0, NEIGHBOR_HOST, PLAIN) &&
							sent[0].vrf_id == BLUE_ID &&
							marked(entry(blue, NEIGHBOR_HOST, 0, 0)));
	check("one holder", holders(blue, NEIGHBOR_HOST, PLAIN) == 1);
	end();
}

static void change_fails_case(void)
{
	struct peer *peer;

	begin("a register that fails at a change of question");
	fixture(RIB_ROUTE);
	peer = neighbor(NEIGHBOR);
	neighbor_starts(peer, false);
	nsent = 0;
	send_fails = true;
	neighbor_starts(peer, true);
	check("not marked", !marked(connected_entry(NEIGHBOR_HOST)));
	check("the old question is released, the new one held",
	      holders(red, NEIGHBOR_HOST, PLAIN) == 0 &&
		      holders(red, NEIGHBOR_HOST, CONNECTED) == 1);
	check_requests("after the failure");
	zebra_goes();
	send_fails = false;
	zebra_connects();
	check("the next connection registers the new question alone",
	      nsent == 1 && registers(0, NEIGHBOR_HOST, CONNECTED) &&
		      marked(connected_entry(NEIGHBOR_HOST)));
	check_requests("replayed");
	end();
}

/* lib renames RED's object and makes another at the id, as zebra's inventory can */
static struct vrf *renumbered(const char *old_name, vrf_id_t vrf_id)
{
	struct vrf *old = vrf_lookup_by_id(red->vrf_id), *next;

	vrf_get(old->vrf_id, old_name);
	next = vrf_get(vrf_id, "RED");
	bgp_vrf_link(red, next);
	return old;
}

/* the hold a renamed object keeps on RED, given back by hand */
static void hold_given_back(struct vrf *vrf)
{
	if (vrf->info != red)
		return;
	vrf->info = NULL;
	bgp_unlock(red);
}

/* the last case with RED: it leaves RED's object at another id */
static void unsent_first_case(void)
{
	struct bgp_nexthop_cache *peers, *network;
	struct vrf *first, *second;

	begin("an id change with a request that was not sent");
	fixture(RIB_ROUTE);
	neighbor_starts(neighbor(NEIGHBOR), false);
	first = renumbered("OTHER", RED_ID_2);
	nsent = 0;
	instance_registers(red);
	peers = entry(red, NEIGHBOR_HOST, 0, 0);
	check("the neighbor's entry kept its mark and is not asked for again",
	      nsent == 0 && marked(peers));
	networks_are(NETWORK(NEIGHBOR_HOST));
	network = network_entry(NEIGHBOR_HOST);
	check("the network registers", nsent == 1 && registers(0, NEIGHBOR_HOST, VIA_DEFAULT) &&
					       sent[0].vrf_id == RED_ID_2);
	check("the neighbor's entry shows no id", bgp_nht_registration_id(peers) == 0);
	check("the network's shows the living one",
	      network && red->zassoc.id && bgp_nht_registration_id(network) == red->zassoc.id);
	check_requests("one sent, one not");

	nsent = 0;
	second = renumbered("ANOTHER", RED_ID_3);
	check("one unregister, of the network's question",
	      nsent == 1 && unregisters(0, NEIGHBOR_HOST, VIA_DEFAULT) &&
		      sent[0].vrf_id == RED_ID_2);
	check_requests("after the end");
	hold_given_back(first);
	hold_given_back(second);
	end();
}

int main(void)
{
	int sv[2];

	model_process_startup();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	set_nonblocking(sv[0]);
	set_nonblocking(sv[1]);
	zebra_sock = sv[0];
	peer_sock = sv[1];
	bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = zebra_sock;
	connects = 1;
	vrf_get(RED_ID, "RED");

	neighbor_and_network_case();
	network_goes_case();
	scoped_stays_case();
	connected_case();
	connected_route_case();
	colored_need_case();
	color_goes_case();
	unspecified_before_case();
	unspecified_after_case();
	martian_refused_case();
	colored_local_case();
	replayed_twice_case();
	vrf_unknown_case();
	change_fails_case();
	/* leaves its VPN route in the default instance, so no replay is counted after it */
	unspecified_import_case();
	unsent_first_case();

	/* bgp_zebra_destroy() stops the connection and closes its socket */
	model_process_shutdown();
	close(peer_sock);
	return failed;
}
