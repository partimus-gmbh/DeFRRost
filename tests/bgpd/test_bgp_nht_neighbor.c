// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a neighbor of bgpd is told about the next hop it is reached
 * through: by which rule it is tracked beside other users of the address,
 * when it asks again, and which changes reach its connections.
 *
 * The process is a model bgpd (test_bgp_model_process.h) without a session
 * and without zebra. In zebra's place a table says how an address is
 * reached, and a registration is answered by its own question, in the
 * order they came: a connected route has to be one. A start goes through
 * the state machine up to the attempt to connect, which is counted and
 * refused, so a neighbor that dialed waits in Active for its connect
 * timer. No timer fires here: a neighbor that dials was told to, or
 * started by the case.
 * An established session, and one that is about to be, is only the state
 * of the connection. What the state machine is told is recorded, and in
 * these cases its events are not run.
 *
 * Not seen here: zebra's own resolution, sockets, what a neighbor's
 * session does after a loss.
 */

#include <zebra.h>
#include <signal.h>

#include "frrevent.h"
#include "if.h"
#include "network.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_neighbor.h"

#define RED_ID 42

/* the neighbors of RED: one whose rule a case sets, the others single-hop */
#define NEIGHBOR "192.0.2.2"
#define EXTERNAL "192.0.2.3"
#define INTERNAL "192.0.2.4"
#define LEARNED	 "192.0.2.5"

#define MULTIHOP  ",\"ebgp-multihop\":5"
#define UNCHECKED ",\"connected-check\":false"
#define NO_CHECK  "\"ebgp-next-hop-connected-check\":false,"

static int failed;
static const char *title;
static bool bad;

static struct bgp *red;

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
/* zebra                                                              */
/* ------------------------------------------------------------------ */

enum reach { NO_ROUTE, CONNECTED_ROUTE, OTHER_ROUTE, BLACKHOLE_ROUTE };

struct question {
	struct prefix prefix;
	bool connected;
	/* an answer is due */
	bool due;
};

static struct question questions[256];
static unsigned int nquestions;

/* how the addresses are reached, those not named by a connected route */
static struct {
	struct prefix prefix;
	enum reach reach;
} routes[4];
static unsigned int nroutes;

static struct question *question_find(const struct prefix *p, bool connected)
{
	for (unsigned int i = 0; i < nquestions; i++)
		if (prefix_same(&questions[i].prefix, p) && questions[i].connected == connected)
			return &questions[i];
	return NULL;
}

enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
						    const struct prefix *p, safi_t safi,
						    bool connected, bool resolve_via_default,
						    vrf_id_t vrf_id, uint64_t id)
{
	struct question *q = question_find(p, connected);

	if (vrf_id != RED_ID)
		return ZCLIENT_SEND_SUCCESS;
	if (command == ZEBRA_NEXTHOP_UNREGISTER) {
		if (q)
			*q = questions[--nquestions];
		return ZCLIENT_SEND_SUCCESS;
	}
	if (!q) {
		assert(nquestions < array_size(questions));
		q = &questions[nquestions++];
		prefix_copy(&q->prefix, p);
		q->connected = connected;
	}
	q->due = true;
	return ZCLIENT_SEND_SUCCESS;
}

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

static bool asked(const char *address, bool connected)
{
	struct prefix p;

	assert(str2prefix(address, &p));
	return question_find(&p, connected) != NULL;
}

static enum reach reach_of(const struct prefix *p)
{
	for (unsigned int i = 0; i < nroutes; i++)
		if (prefix_same(&routes[i].prefix, p))
			return routes[i].reach;
	return CONNECTED_ROUTE;
}

static void answered(const struct question *q)
{
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = { .safi = SAFI_UNICAST };
	enum reach reach = reach_of(&q->prefix);
	struct prefix match = q->prefix;

	header.id = red->zassoc.id;
	if (q->connected)
		header.flags = ZAPI_NHT_CONNECTED;
	nhr.prefix = match;
	if (reach != NO_ROUTE && (!q->connected || reach == CONNECTED_ROUTE)) {
		nhr.type = reach == CONNECTED_ROUTE ? ZEBRA_ROUTE_CONNECT : ZEBRA_ROUTE_OSPF;
		nhr.nexthop_num = 1;
		nhr.nexthops[0].vrf_id = red->vrf_id;
		if (reach == BLACKHOLE_ROUTE) {
			nhr.nexthops[0].type = NEXTHOP_TYPE_BLACKHOLE;
		} else {
			nhr.nexthops[0].type = NEXTHOP_TYPE_IFINDEX;
			nhr.nexthops[0].ifindex = 5;
		}
	}
	bgp_nexthop_update(vrf_lookup_by_id(red->vrf_id), &match, &nhr, &header);
}

/* zebra answers what is due */
static void zebra_answers(void)
{
	struct question q;

	for (unsigned int i = 0; i < nquestions; i++) {
		if (!questions[i].due)
			continue;
		questions[i].due = false;
		q = questions[i];
		answered(&q);
		/* an answer can add and remove questions */
		i = -1;
	}
}

/* the way to address is another, and all who ask about it hear of it */
static void reached_by(const char *address, enum reach reach)
{
	struct prefix p;
	unsigned int i;

	assert(str2prefix(address, &p));
	for (i = 0; i < nroutes; i++)
		if (prefix_same(&routes[i].prefix, &p))
			break;
	if (i == nroutes) {
		assert(nroutes < array_size(routes));
		prefix_copy(&routes[nroutes++].prefix, &p);
	}
	routes[i].reach = reach;
	for (i = 0; i < nquestions; i++)
		if (prefix_same(&questions[i].prefix, &p))
			questions[i].due = true;
	zebra_answers();
}

/* ------------------------------------------------------------------ */
/* what the connections are told, and what they do                    */
/* ------------------------------------------------------------------ */

static struct {
	const struct peer_connection *connection;
	bool up;
} told[256];
static unsigned int ntold;

void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
			       bool has_valid_nexthops, bool was_up)
{
	assert(ntold < array_size(told));
	told[ntold].connection = connection;
	told[ntold].up = has_valid_nexthops;
	ntold++;
	__real_bgp_fsm_nht_update(connection, peer, has_valid_nexthops, was_up);
}

/* how often the connection was told that its next hop is up, or lost */
static unsigned int told_of(const struct peer *peer, bool up)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < ntold; i++)
		n += told[i].connection == peer->connection && told[i].up == up;
	return n;
}

static const struct peer_connection *dialed_by[256];
static unsigned int ndialed;

enum connect_result __wrap_bgp_connect(struct peer_connection *connection)
{
	assert(ndialed < array_size(dialed_by));
	dialed_by[ndialed++] = connection;
	return connect_error;
}

static unsigned int dials(const struct peer *peer)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < ndialed; i++)
		n += dialed_by[i] == peer->connection;
	return n;
}

/* the kernel refuses the hop limit of a socket */
static bool ttl_refused;

int __wrap_bgp_set_socket_ttl(struct peer_connection *connection)
{
	return ttl_refused ? -1 : __real_bgp_set_socket_ttl(connection);
}

/* no address of a socket is known, and no next hop to derive from it */
int __wrap_bgp_getsockname(struct peer_connection *connection)
{
	return 0;
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

/* a VRF copy is as valid as its next hop only while the VRF's device is up */
struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	static struct interface device = { .name = "vrf-dev", .ifindex = 100, .flags = IFF_UP };

	return vrf_id == RED_ID ? &device : __real_if_get_vrf_loopback(vrf_id);
}

static void mark_reached(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* the event loop, until the events queued now and those they queue have run */
static void events_run(void)
{
	struct event event;
	bool reached;

	for (int round = 0; round < 6; round++) {
		reached = false;
		event_add_event(bm->master, mark_reached, &reached, 0, NULL);
		while (!reached) {
			assert(event_fetch(bm->master, &event));
			event_call(&event);
		}
	}
}

/* ------------------------------------------------------------------ */
/* the tree                                                           */
/* ------------------------------------------------------------------ */

#define FAMILY	   ",\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}"
#define VPN_FAMILY ",\"address-family\":{\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}"
#define EXPORTS                                                                                   \
	"\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"      \
	"\"assigned-number\":7}},\"export-route-target\":{\"as2\":[{\"global-admin\":65001,"      \
	"\"local-admin\":9}]},\"export-label\":100,\"export-to-vpn\":true}"

/* RED: leaves of its BGP, the leaves of NEIGHBOR, and more neighbors */
#define AS_65002 "\"remote-as\":65002"
#define RED_TENANT                                                                                \
	",{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001,\"ebgp-requires-policy\":false,%s\"neighbor\":["             \
	"{\"address\":\"" NEIGHBOR "\",%s" FAMILY ",%s"                                           \
	"{\"address\":\"" EXTERNAL "\",\"remote-as\":65003" FAMILY ","                            \
	"{\"address\":\"" INTERNAL "\",\"remote-as\":65001" FAMILY ","                            \
	"{\"address\":\"" LEARNED "\",\"remote-as\":\"auto\"" FAMILY "],"                         \
	"\"address-family\":{\"ipv4-unicast\":{" EXPORTS "}}}}"

#define VIEW                                                                                      \
	",\"frr-bgp:bgp\":{\"view\":[{\"name\":\"V\",\"autonomous-system\":65001,\"neighbor\":["  \
	"{\"address\":\"198.51.100.9\",\"remote-as\":65009" FAMILY "]}]}"

#define TREE                                                                                      \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"neighbor\":[{\"address\":\"198.51.100.2\","                \
	"\"remote-as\":65001" VPN_FAMILY "]}}%s]%s}"

static void committed(const char *tenant, const char *view)
{
	static char text[32768];
	bool taken;

	snprintfrr(text, sizeof(text), TREE, tenant, view);
	taken = model_committed(text);
	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	assert(taken);
}

/* what a commit queued has run, and the cases start the neighbors themselves */
static void start_timers_off(void)
{
	struct listnode *node, *inner;
	struct bgp *bgp;
	struct peer *peer;

	events_run();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, inner, peer))
			event_cancel(&peer->connection->t_start);
}

/* a commit, before what it queued runs */
static void changed(const char *leaves, const char *neighbor_leaves, const char *more)
{
	static char tenant[30000];

	snprintfrr(tenant, sizeof(tenant), RED_TENANT, leaves, neighbor_leaves, more);
	committed(tenant, "");
}

static void configured(const char *leaves, const char *neighbor_leaves)
{
	changed(leaves, neighbor_leaves, "");
	start_timers_off();
}

/* RED anew: what a case left goes with the instance */
static void fixture_as(const char *leaves, const char *neighbor_leaves)
{
	committed("", "");
	assert(!bgp_lookup_by_name("RED"));
	nquestions = 0;
	nroutes = 0;
	configured(leaves, neighbor_leaves);
	red = bgp_lookup_by_name("RED");
	assert(red && red->vrf_id == RED_ID);
	ntold = 0;
	ndialed = 0;
}

static void fixture(const char *neighbor_leaves)
{
	char leaves[80];

	snprintfrr(leaves, sizeof(leaves), AS_65002 "%s", neighbor_leaves);
	fixture_as("", leaves);
}

static struct peer *neighbor_in(struct bgp *bgp, const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(address, &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);
	return peer;
}

static struct peer *neighbor(const char *address)
{
	return neighbor_in(red, address);
}

/* a start as the start timer makes it, without zebra's answer */
static void start_begins(struct peer *peer)
{
	peer->connection->status = Idle;
	bgp_event_update(peer->connection, BGP_Start);
}

/* a start, what zebra says to it, and all that follows at once */
static void starts(struct peer *peer)
{
	start_begins(peer);
	events_run();
	zebra_answers();
	events_run();
}

/* the session is up, by its state only */
static void session_up(struct peer *peer)
{
	event_cancel(&peer->connection->t_connect);
	peer->connection->status = Established;
	ntold = 0;
}

/* a new or changed route of peer through hop, and zebra's answers */
static void route(struct peer *peer, const char *prefix, const char *hop, uint32_t med)
{
	struct bgp_attr_section section;
	struct attr attr;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_attr_default_set(&attr, peer->bgp, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, hop, &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	/* the default attributes have the length of an IPv6 next hop */
	attr.mp_nexthop_len = 0;
	attr.med = med;
	bgp_attr_set(&attr, BGP_ATTR_MULTI_EXIT_DISC);
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	bgp_update(peer, &p, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
	zebra_answers();
}

/* the first path of a prefix in RED */
static struct bgp_path_info *path(const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(red->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	pi = bgp_dest_get_bgp_path_info(dest);
	bgp_dest_unlock_node(dest);
	return pi;
}

static bool path_is(const char *prefix, bool valid)
{
	struct bgp_path_info *pi = path(prefix);

	return pi && !!CHECK_FLAG(pi->flags, BGP_PATH_VALID) == valid;
}

/* ------------------------------------------------------------------ */
/* two users of one address                                           */
/* ------------------------------------------------------------------ */

#define PREFIX "172.16.1.0/24"

static void other_route_case(void)
{
	struct peer *peer, *single;

	begin("a single-hop neighbor's route through a multihop neighbor");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	single = neighbor(EXTERNAL);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	check("the neighbor dials", dials(peer) == 1);
	session_up(peer);
	session_up(single);
	route(single, PREFIX, NEIGHBOR, 1);
	check("the route needs a connected next hop", path_is(PREFIX, false));
	check("the neighbor lost no next hop", told_of(peer, false) == 0);
	end();
}

static void other_start_case(void)
{
	struct peer *peer, *single;

	begin("a multihop neighbor starts beside a single-hop neighbor's route");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	single = neighbor(EXTERNAL);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	session_up(single);
	route(single, PREFIX, NEIGHBOR, 1);
	check("the route needs a connected next hop", path_is(PREFIX, false));
	starts(peer);
	check("the neighbor dials", dials(peer) == 1);
	check("the route still needs a connected next hop", path_is(PREFIX, false));
	end();
}

static void internal_route_case(void)
{
	struct peer *peer, *internal;

	begin("an internal route through a single-hop neighbor");
	fixture("");
	peer = neighbor(NEIGHBOR);
	internal = neighbor(INTERNAL);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	check("the neighbor waits for a connected route", dials(peer) == 0);
	session_up(internal);
	route(internal, PREFIX, NEIGHBOR, 1);
	check("the route takes any next hop that resolves", path_is(PREFIX, true));
	events_run();
	check("the neighbor still waits", dials(peer) == 0);
	end();
}

static void copy_case(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	struct bgp_path_info *source, *copy = NULL;
	struct bgp *def;
	struct listnode *node;
	struct bgp *bgp;
	struct bgp_dest *dest;
	struct peer *single;
	struct prefix_rd rd;
	struct prefix p;

	begin("a VPN copy and its source, a single-hop neighbor's route");
	fixture("");
	single = neighbor(EXTERNAL);
	session_up(single);
	route(single, PREFIX, EXTERNAL, 1);
	source = path(PREFIX);
	assert(source);
	def = bgp_get_default();
	assert(def);
	monotime(&ev.real);
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		ev.arg = bgp->process_queue;
		while (bgp->process_queue && !work_queue_empty(bgp->process_queue))
			work_queue_run(&ev);
	}
	assert(str2prefix(PREFIX, &p) && str2prefix_rd("65001:7", &rd));
	dest = bgp_safi_node_lookup(def->rib[AFI_IP][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p, &rd);
	if (dest) {
		copy = bgp_dest_get_bgp_path_info(dest);
		bgp_dest_unlock_node(dest);
	}
	check("the copy is there", copy != NULL);
	check("both follow one entry", copy && source->nexthop && copy->nexthop == source->nexthop);
	check("that asks for a connected route only",
	      asked(EXTERNAL, true) && !asked(EXTERNAL, false));
	end();
}

/* ------------------------------------------------------------------ */
/* the neighbor's rule changes                                        */
/* ------------------------------------------------------------------ */

static void unchecked_case(void)
{
	struct peer *peer;

	begin("the connected check ends for a neighbor on a connected route");
	fixture("");
	peer = neighbor(NEIGHBOR);
	starts(peer);
	check("the neighbor dials", dials(peer) == 1);
	configured("", AS_65002 UNCHECKED);
	check("the neighbor is the same", neighbor(NEIGHBOR) == peer);
	ndialed = 0;
	starts(peer);
	check("it asks for any route", asked(NEIGHBOR, false) && !asked(NEIGHBOR, true));
	check("the start after it dials", dials(peer) > 0);
	end();
}

static void instance_check_case(void)
{
	struct peer *peer;

	begin("the instance's connected check ends while a neighbor waits");
	fixture("");
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	check("the neighbor waits for a connected route",
	      dials(peer) == 0 && asked(NEIGHBOR, true));
	configured(NO_CHECK, AS_65002);
	zebra_answers();
	events_run();
	check("it asks for any route", asked(NEIGHBOR, false) && !asked(NEIGHBOR, true));
	check("the neighbor dials", dials(peer) > 0);
	end();
}

#define GROUP(leaves) "\"group\":[{\"name\":\"G\"" leaves "}],"
#define IN_GROUP      ",\"group\":\"G\""
#define LOCAL_AS(as)  ",\"local-as\":{\"as-number\":" as "}"
#define SECURITY      ",\"ttl-security-hops\":1"

/*
 * Each setting that decides whether the neighbor needs a connected route, as
 * it is before and after a commit: leaves of the instance, and of the
 * neighbor.
 */
static const struct {
	const char *name;
	const char *instance, *neighbor;
	bool connected;
	const char *instance_after, *neighbor_after;
	bool connected_after;
} rules[] = {
	{ "remote-as to internal", "", AS_65002, true, "", "\"remote-as\":65001", false },
	{ "remote-as to external", "", "\"remote-as\":65001", false, "", AS_65002, true },
	{ "local-as set", "", AS_65002, true, "", AS_65002 LOCAL_AS("65002"), false },
	{ "local-as unset", "", AS_65002 LOCAL_AS("65002"), false, "", AS_65002, true },
	{ "a member of the confederation", "", AS_65002, true,
	  "\"confederation\":{\"identifier\":64500,\"member-as\":[65002]},", AS_65002, false },
	{ "ebgp-multihop set", "", AS_65002, true, "", AS_65002 MULTIHOP, false },
	{ "ebgp-multihop unset", "", AS_65002 MULTIHOP, false, "", AS_65002, true },
	{ "ttl-security set", "", AS_65002, true, "", AS_65002 SECURITY, false },
	{ "ttl-security unset", "", AS_65002 SECURITY, false, "", AS_65002, true },
	{ "ttl-security in place of ebgp-multihop", "", AS_65002 MULTIHOP, false, "",
	  AS_65002 SECURITY, false },
	{ "connected-check off", "", AS_65002, true, "", AS_65002 UNCHECKED, false },
	{ "connected-check on", "", AS_65002 UNCHECKED, false, "", AS_65002, true },
	{ "ebgp-multihop of the group set", GROUP(""), AS_65002 IN_GROUP, true, GROUP(MULTIHOP),
	  AS_65002 IN_GROUP, false },
	{ "ttl-security of the group set", GROUP(""), AS_65002 IN_GROUP, true, GROUP(SECURITY),
	  AS_65002 IN_GROUP, false },
	{ "connected-check of the group off", GROUP(""), AS_65002 IN_GROUP, true, GROUP(UNCHECKED),
	  AS_65002 IN_GROUP, false },
	{ "a group joined", GROUP(UNCHECKED), AS_65002, true, GROUP(UNCHECKED), AS_65002 IN_GROUP,
	  false },
	{ "a group left", GROUP(MULTIHOP), AS_65002 IN_GROUP, false, GROUP(MULTIHOP), AS_65002,
	  true },
	{ "the instance's check off", "", AS_65002, true, NO_CHECK, AS_65002, false },
	{ "the instance's check on", NO_CHECK, AS_65002, false, "", AS_65002, true },
};

/* no start comes between: the setting alone makes the neighbor ask again */
static void rules_case(void)
{
	char what[80];

	begin("each setting that says whether the route must be connected");
	for (unsigned int i = 0; i < array_size(rules); i++) {
		fixture_as(rules[i].instance, rules[i].neighbor);
		starts(neighbor(NEIGHBOR));
		snprintfrr(what, sizeof(what), "%s, before", rules[i].name);
		check(what, asked(NEIGHBOR, rules[i].connected) &&
				    !asked(NEIGHBOR, !rules[i].connected));
		configured(rules[i].instance_after, rules[i].neighbor_after);
		snprintfrr(what, sizeof(what), "%s, after", rules[i].name);
		check(what, asked(NEIGHBOR, rules[i].connected_after) &&
				    !asked(NEIGHBOR, !rules[i].connected_after));
	}
	end();
}

/*
 * The same settings on a session, over a route that is good before and after.
 * One that resets the session leaves the next attempt to the start timer:
 * that the next hop is still up is no news for a neighbor that did not wait
 * for it.
 */
static void rules_on_session_case(void)
{
	struct peer_connection *connection;
	struct peer *peer;
	char what[80];
	int after;

	begin("each of these settings on a session that is up");
	for (unsigned int i = 0; i < array_size(rules); i++) {
		fixture_as(rules[i].instance, rules[i].neighbor);
		peer = neighbor(NEIGHBOR);
		starts(peer);
		session_up(peer);
		ndialed = 0;
		changed(rules[i].instance_after, rules[i].neighbor_after, "");
		events_run();
		zebra_answers();
		events_run();
		connection = neighbor(NEIGHBOR)->connection;
		after = connection->status;
		snprintfrr(what, sizeof(what), "%s, it asks by the new rule", rules[i].name);
		check(what, asked(NEIGHBOR, rules[i].connected_after));
		snprintfrr(what, sizeof(what), "%s, no dial before the start timer", rules[i].name);
		check(what, ndialed == 0);
		snprintfrr(what, sizeof(what), "%s, it stays or the start timer runs",
			   rules[i].name);
		check(what, after == Established ||
				    (after == Idle && event_is_scheduled(connection->t_start)));
	}
	end();
}

/*
 * The same next hop by another rule: the attempt under way goes on, and its
 * failure waits for the connect timer. Only another address owes it a new one
 * at once.
 */
static void rule_in_attempt_case(void)
{
	struct peer_connection *connection;
	struct peer *peer;

	begin("the instance's connected check ends in an attempt");
	fixture("");
	peer = neighbor(NEIGHBOR);
	connection = peer->connection;
	starts(peer);
	check("the neighbor dials, and no other attempt is owed",
	      dials(peer) == 1 && !connection->nht_ask_again);
	/* the attempt is under way, by its state only */
	event_cancel(&connection->t_connect);
	connection->status = Connect;
	configured(NO_CHECK, AS_65002);
	events_run();
	zebra_answers();
	events_run();
	check("it asks for any route", asked(NEIGHBOR, false) && !asked(NEIGHBOR, true));
	check("the attempt goes on, no other one is made",
	      dials(peer) == 1 && connection->status == Connect);
	bgp_event_update(connection, TCP_connection_open_failed);
	check("its failure is followed by no attempt at once",
	      !event_is_scheduled(connection->t_nht_retry));
	end();
}

#define MANY 100

/* neighbors 192.0.3.1 on, from to MANY */
static const char *many(unsigned int from)
{
	static char text[MANY * 128];
	size_t at = 0;

	text[0] = '\0';
	for (unsigned int i = from; i <= MANY; i++)
		at += snprintfrr(text + at, sizeof(text) - at,
				 "{\"address\":\"192.0.3.%u\"," AS_65002 FAMILY ",", i);
	assert(at < sizeof(text));
	return text;
}

static unsigned int many_asked(bool connected)
{
	unsigned int n = 0;
	char address[16];

	for (unsigned int i = 1; i <= MANY; i++) {
		snprintfrr(address, sizeof(address), "192.0.3.%u", i);
		n += asked(address, connected);
	}
	return n;
}

static void many_start(void)
{
	char address[16];

	fixture("");
	changed("", AS_65002, many(1));
	start_timers_off();
	for (unsigned int i = 1; i <= MANY; i++) {
		snprintfrr(address, sizeof(address), "192.0.3.%u", i);
		start_begins(neighbor(address));
	}
	events_run();
	zebra_answers();
	events_run();
	check("all ask for a connected route", many_asked(true) == MANY);
}

static void instance_many_case(void)
{
	begin("the instance's connected check ends with many neighbors");
	many_start();
	changed(NO_CHECK, AS_65002, many(1));
	start_timers_off();
	check("all ask for any route", many_asked(false) == MANY && many_asked(true) == 0);
	end();
}

/*
 * The routes of a neighbor that is deleted go behind it, and their peer is
 * read until then. Its interface can go first: it is not in the list any more
 * by which bgp_ifp_destroy() finds who points to one.
 */
static void deleted_neighbor_case(void)
{
	struct interface *ifp;
	struct peer *peer;

	begin("a deleted neighbor points to no interface");
	fixture("");
	peer = peer_lock(neighbor(NEIGHBOR));
	ifp = if_get_by_name("eth8", RED_ID, "RED");
	if_set_index(ifp, 88);
	peer->ifp = ifp;
	peer->nexthop.ifp = ifp;
	peer->nexthop.link_ifp = ifp;
	committed("", "");
	check("the interface of its configuration", !peer->ifp);
	check("that of its session", !peer->nexthop.ifp);
	check("that of its link", !peer->nexthop.link_ifp);
	peer_unlock(peer);
	if_set_index(ifp, IFINDEX_INTERNAL);
	if_delete(&ifp);
	end();
}

static void instance_delete_case(void)
{
	begin("the instance's connected check ends in the commit that deletes neighbors");
	many_start();
	changed(NO_CHECK, AS_65002, many(MANY / 2 + 1));
	start_timers_off();
	check("the others ask for any route", many_asked(false) == MANY / 2);
	check("nobody asks for those deleted", many_asked(true) == 0);
	end();
}

static void answer_read(struct event *event);

/* the loss answers the question of before the commit */
static void loss_beside_change_case(void)
{
	struct peer *peer;
	int fds[2];

	begin("the connected route is lost in the round that ends the check");
	fixture_as("\"fast-convergence\":true,", AS_65002);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	session_up(peer);
	assert(pipe(fds) == 0);
	assert(write(fds[1], "x", 1) == 1);
	event_add_read(bm->master, answer_read, NULL, fds[0], NULL);
	changed("\"fast-convergence\":true," NO_CHECK, AS_65002, "");
	events_run();
	check("zebra's message was read", reach_of(&questions[0].prefix) == OTHER_ROUTE);
	zebra_answers();
	events_run();
	check("no loss is told", told_of(peer, false) == 0);
	check("the session stays", peer->connection->status == Established);
	check("it asks for any route", asked(NEIGHBOR, false) && !asked(NEIGHBOR, true));
	close(fds[0]);
	close(fds[1]);
	end();
}

static void learned_case(as_t as, bool connected, const char *name)
{
	struct peer *peer;

	begin(name);
	fixture("");
	peer = neighbor(LEARNED);
	starts(peer);
	check("the neighbor asks for a connected route before its AS is known",
	      asked(LEARNED, true));
	session_up(peer);
	peer_remote_as_learn(peer, as);
	events_run();
	zebra_answers();
	check("it asks by the rule of its AS",
	      asked(LEARNED, connected) && !asked(LEARNED, !connected));
	check("the neighbor lost no next hop", told_of(peer, false) == 0);
	end();
}

/* ------------------------------------------------------------------ */
/* which changes are told                                             */
/* ------------------------------------------------------------------ */

static void blackhole_start_case(void)
{
	struct peer *peer;

	begin("a neighbor behind a blackhole");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, BLACKHOLE_ROUTE);
	starts(peer);
	check("the first start does not dial", dials(peer) == 0);
	starts(peer);
	check("the next one does not either", dials(peer) == 0);
	ndialed = 0;
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("it dials when the route has a next hop", dials(peer) == 1);
	end();
}

static void blackhole_turn_case(void)
{
	struct peer *peer;

	begin("the route to a neighbor turns into a blackhole and back");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	session_up(peer);
	reached_by(NEIGHBOR, BLACKHOLE_ROUTE);
	check("the blackhole is told as a loss", told_of(peer, false) == 1);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	check("the next hop is told as up again", told_of(peer, true) == 1);
	end();
}

static void repeated_loss_case(void)
{
	struct peer *peer;

	begin("the same loss answered twice");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	session_up(peer);
	reached_by(NEIGHBOR, NO_ROUTE);
	check("the loss is told", told_of(peer, false) == 1);
	reached_by(NEIGHBOR, NO_ROUTE);
	check("the repetition is not", told_of(peer, false) == 1);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	check("the return is", told_of(peer, true) == 1);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	check("its repetition is not", told_of(peer, true) == 1);
	end();
}

/* ------------------------------------------------------------------ */
/* an incoming connection                                             */
/* ------------------------------------------------------------------ */

/* the peer of an accepted connection, as bgp_accept() makes it, no socket */
static struct peer *accepted(struct peer *peer, enum bgp_fsm_status status)
{
	union sockunion su = peer->connection->su;
	struct peer *incoming;

	incoming = peer_create(&su, NULL, red, peer->as, peer->as_type, NULL, false, NULL,
			       CONNECTION_INCOMING);
	peer_xfer_config(incoming, peer);
	incoming->doppelganger = peer;
	peer->doppelganger = incoming;
	event_cancel(&incoming->connection->t_start);
	incoming->connection->status = status;
	incoming->connection->open_local_as = incoming->change_local_as;
	zebra_answers();
	return incoming;
}

static void incoming_loss_case(void)
{
	struct peer *peer, *incoming;

	begin("a loss while an incoming connection opens");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	starts(peer);
	incoming = accepted(peer, OpenConfirm);
	ntold = 0;
	reached_by(NEIGHBOR, NO_ROUTE);
	check("the neighbor's own connection is told", told_of(peer, false) == 1);
	check("the incoming one is told", told_of(incoming, false) == 1);
	ntold = 0;
	reached_by(NEIGHBOR, OTHER_ROUTE);
	check("the return is told to the neighbor's own", told_of(peer, true) == 1);
	check("and not to the incoming one", told_of(incoming, true) == 0);
	end();
}

static void incoming_ends_case(void)
{
	struct peer *peer, *incoming;

	begin("an incoming connection before the first start ends");
	fixture("");
	peer = neighbor(NEIGHBOR);
	incoming = accepted(peer, Active);
	peer_delete(incoming);
	check("nobody asks about the address", !asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	peer_delete(peer);
	check("nor after the neighbor is deleted",
	      !asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	end();
}

/* ------------------------------------------------------------------ */
/* what a session teaches                                             */
/* ------------------------------------------------------------------ */

#define DUAL_AS ",\"local-as\":{\"as-number\":65009,\"dual-as\":true}"

static int hop_limit_of(int fd)
{
	socklen_t size = sizeof(int);
	int ttl = -1;

	assert(getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &size) == 0);
	return ttl;
}

/* the hop limit of the socket the connection has */
static int hop_limit(const struct peer *peer)
{
	return hop_limit_of(peer->connection->fd);
}

/* a socket as bgp_connect() and bgp_accept() leave it, with nobody at its other end */
static void socket_made(struct peer *peer)
{
	peer->connection->fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(peer->connection->fd >= 0);
	assert(bgp_set_socket_ttl(peer->connection) == 0);
}

static void socket_gone(struct peer *peer)
{
	if (peer->connection->fd >= 0)
		close(peer->connection->fd);
	peer->connection->fd = -1;
}

/* the neighbor's message, processed */
static void receives(struct peer *peer, uint8_t type, const uint8_t *body, size_t size)
{
	struct event event = { .master = bm->master, .yield = EVENT_YIELD_TIME_SLOT };
	struct stream *s = stream_new(BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE);

	bgp_packet_set_marker(s, type);
	stream_put(s, body, size);
	bgp_packet_set_size(s);
	stream_fifo_push(peer->connection->ibuf, s);
	if (!peer_connection_fifo_member(&bm->connection_fifo, peer->connection))
		peer_connection_fifo_add_tail(&bm->connection_fifo, peer->connection);
	monotime(&event.real);
	bgp_process_packet(&event);
}

/* "Bad Peer AS": the neighbor refuses the AS of our OPEN. The peer of an incoming one goes */
static void refusal_received(struct peer *peer, enum bgp_fsm_status status)
{
	static const uint8_t body[] = { BGP_NOTIFY_OPEN_ERR, BGP_NOTIFY_OPEN_BAD_PEER_AS };

	event_cancel(&peer->connection->t_connect);
	peer->connection->status = status;
	receives(peer, BGP_MSG_NOTIFY, body, sizeof(body));
}

/* the same on the neighbor's own connection: true when the start timer runs after it */
static bool refuses_as_in(struct peer *peer, enum bgp_fsm_status status)
{
	bool waits;

	peer->connection->open_local_as = peer->change_local_as;
	refusal_received(peer, status);
	waits = event_is_scheduled(peer->connection->t_start) && peer->connection->status == Idle;
	event_cancel(&peer->connection->t_start);
	return waits;
}

static bool refuses_as(struct peer *peer)
{
	return refuses_as_in(peer, OpenSent);
}

/* an OPEN of as with the identifier 192.0.2.id and a hold time */
static void opens(struct peer *peer, as_t as, uint8_t id, uint8_t hold)
{
	const uint8_t body[] = { BGP_VERSION_4, as >> 8, as & 0xff, 0, hold, 192, 0, 2, id, 0 };

	event_cancel(&peer->connection->t_connect);
	peer->connection->status = OpenSent;
	peer->notify.code = 0;
	receives(peer, BGP_MSG_OPEN, body, sizeof(body));
}

static bool holds(const struct peer *peer, enum bgp_peer_sort sort, as_t local_as, int ttl)
{
	return peer->sort == sort && peer->change_local_as == local_as && peer->ttl == ttl;
}

static void open_socket_case(void)
{
	struct peer *peer;

	begin("the hop limit of the open socket follows the AS of the neighbor");
	fixture("");
	peer = neighbor(LEARNED);
	starts(peer);
	session_up(peer);
	socket_made(peer);
	check("one hop before the AS is known", hop_limit(peer) == BGP_DEFAULT_TTL);
	peer_remote_as_learn(peer, 65001);
	check("any number for an internal one", hop_limit(peer) == MAXTTL);
	peer_remote_as_learn(peer, 65009);
	check("one hop for an external one", hop_limit(peer) == BGP_DEFAULT_TTL);
	socket_gone(peer);
	end();
}

/* an internal neighbor over several hops turns external */
static void turned_external_case(void)
{
	struct peer *peer;

	begin("a neighbor that turns external needs a connected route");
	fixture("");
	peer = neighbor(LEARNED);
	starts(peer);
	session_up(peer);
	peer_remote_as_learn(peer, 65001);
	events_run();
	reached_by(LEARNED, OTHER_ROUTE);
	check("an internal one takes any route", told_of(peer, false) == 0);
	peer_remote_as_learn(peer, 65009);
	events_run();
	zebra_answers();
	check("it asks for a connected one", asked(LEARNED, true) && !asked(LEARNED, false));
	check("it is told once that there is none", told_of(peer, false) == 1);
	end();
}

static void local_as_class_case(void)
{
	struct peer *peer;

	begin("automatic AS beside a local AS");
	fixture_as("", "\"remote-as\":\"auto\"" LOCAL_AS("65009"));
	peer = neighbor(NEIGHBOR);
	starts(peer);
	peer_remote_as_learn(peer, 65001);
	check("the instance's AS is external to it", holds(peer, BGP_PEER_EBGP, 65009, 1));
	peer_remote_as_learn(peer, 65009);
	check("the local AS is internal to it", holds(peer, BGP_PEER_IBGP, 65009, MAXTTL));
	end();
}

static void refused_as_case(const char *remote_as, const char *name)
{
	struct peer *peer;
	unsigned int before;

	begin(name);
	fixture_as("", remote_as);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	/* its OPEN comes together with its refusal of ours */
	peer_remote_as_learn(peer, 65001);
	check("external with the configured AS", holds(peer, BGP_PEER_EBGP, 65009, 1));
	before = dials(peer);
	refuses_as(peer);
	check("internal with the instance's AS", holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
	events_run();
	zebra_answers();
	events_run();
	check("the next attempt waits for the start timer", dials(peer) == before);
	starts(peer);
	check("the next attempt asks for any route",
	      asked(NEIGHBOR, false) && !asked(NEIGHBOR, true) && dials(peer) > before);
	before = dials(peer);
	peer_remote_as_learn(peer, 65001);
	refuses_as(peer);
	check("external again with the configured one", holds(peer, BGP_PEER_EBGP, 65009, 1));
	events_run();
	zebra_answers();
	events_run();
	check("and waits for the start timer again", dials(peer) == before);
	starts(peer);
	check("the attempt after it asks for a connected route",
	      asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	end();
}

/* each attempt ends with a refusal, on one connection or on both */
static void both_refused_case(void)
{
	struct peer *peer, *incoming;
	unsigned int before, wait;

	begin("a neighbor refuses both ASes");
	fixture_as("", "\"remote-as\":\"auto\"" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	for (int i = 0; i < 4; i++) {
		starts(peer);
		peer_remote_as_learn(peer, 65001);
		before = dials(peer);
		wait = peer->v_start;
		/* its own OPEN was good, ours is refused */
		check("the start timer runs", refuses_as_in(peer, OpenConfirm));
		check("and longer than before", peer->v_start == 2 * wait);
		events_run();
		zebra_answers();
		events_run();
		check("nothing starts before it", dials(peer) == before);
	}
	check("the configured AS is in use again", holds(peer, BGP_PEER_EBGP, 65009, 1));

	/* the refusal of the incoming connection, which had the same AS, comes second */
	starts(peer);
	incoming = accepted(peer, OpenSent);
	before = dials(peer);
	check("the start timer runs beside an incoming connection", refuses_as(peer));
	refusal_received(incoming, OpenSent);
	check("the incoming connection goes", !peer->doppelganger);
	check("the AS changes once for both", holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
	events_run();
	zebra_answers();
	events_run();
	check("nothing starts before the timer then", dials(peer) == before);
	starts(peer);
	check("the next attempt asks for any route",
	      asked(NEIGHBOR, false) && !asked(NEIGHBOR, true) && dials(peer) > before);
	end();
}

static bool refused_hold_time(const struct peer *peer)
{
	return peer->notify.code == BGP_NOTIFY_OPEN_ERR &&
	       peer->notify.subcode == BGP_NOTIFY_OPEN_UNACEP_HOLDTIME;
}

/* the AS of an OPEN is written before its hold time is looked at */
static void refused_open_case(void)
{
	struct peer *peer;
	unsigned int before;

	begin("an OPEN that is refused after its AS was taken");
	fixture("");
	peer = neighbor(LEARNED);
	for (int i = 0; i < 3; i++) {
		starts(peer);
		before = dials(peer);
		socket_made(peer);
		opens(peer, 65001, 9, 1);
		check("it is refused", refused_hold_time(peer));
		events_run();
		zebra_answers();
		events_run();
		check("the neighbor is internal",
		      peer->sort == BGP_PEER_IBGP && peer->ttl == MAXTTL);
		check("and asked for by any route", asked(LEARNED, false) && !asked(LEARNED, true));
		/* the answer to the new question may start it once */
		check("nothing starts before the start timer again", dials(peer) <= before + !i);
		event_cancel(&peer->connection->t_start);
		socket_gone(peer);
	}
	end();
}

static void refused_open_incoming_case(void)
{
	struct peer *peer, *incoming;
	unsigned int before;
	int fd;

	begin("the OPEN of an incoming connection that is refused after its AS was taken");
	fixture("");
	peer = neighbor(LEARNED);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	before = dials(peer);
	incoming = accepted(peer, OpenSent);
	socket_made(incoming);
	/* the socket is all that is left of it after the refusal */
	fd = dup(incoming->connection->fd);
	opens(incoming, 65001, 9, 1);
	check("it was internal", hop_limit_of(fd) == MAXTTL);
	close(fd);
	events_run();
	zebra_answers();
	events_run();
	check("it goes", !peer->doppelganger);
	check("the neighbor is as before", peer->sort == BGP_PEER_EBGP && peer->ttl == 1);
	check("and asks as before", asked(LEARNED, true) && !asked(LEARNED, false));
	check("and nothing starts", dials(peer) == before);
	end();
}

/* the neighbor's own connection is closed at the collision, or it never dials */
static void incoming_refused_case(void)
{
	struct peer *peer, *incoming;

	begin("only the OPEN of an incoming connection is refused");
	fixture_as("", "\"remote-as\":\"auto\"" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	peer_remote_as_learn(peer, 65001);
	for (int i = 0; i < 2; i++) {
		event_cancel(&peer->connection->t_connect);
		peer->connection->status = i ? Active : Idle;
		incoming = accepted(peer, OpenSent);
		refusal_received(incoming, OpenSent);
		check("the incoming connection goes", !peer->doppelganger);
		if (!i)
			check("the next attempt is internal",
			      holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
		else
			check("and external after the next refusal",
			      holds(peer, BGP_PEER_EBGP, 65009, 1));
		events_run();
		zebra_answers();
		events_run();
	}
	check("a neighbor that waits for a connection asks by the rule of now",
	      asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	end();
}

/* the refusal of one attempt comes when the next one has begun */
static void late_refusal_case(void)
{
	struct peer *peer, *incoming;

	begin("a refusal comes after the next attempt has begun");
	fixture_as("", "\"remote-as\":\"auto\"" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	peer_remote_as_learn(peer, 65001);
	incoming = accepted(peer, OpenSent);
	refuses_as(peer);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	refusal_received(incoming, OpenSent);
	check("the attempt keeps its AS", holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
	end();
}

/* its own connection is kept, the refusal of the other one comes before its KEEPALIVE */
static void own_kept_case(void)
{
	struct peer *peer, *incoming;

	begin("the neighbor's own connection is kept after a refusal on the other");
	fixture_as("", "\"remote-as\":65001" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	incoming = accepted(peer, OpenSent);
	peer->connection->status = OpenConfirm;
	peer->connection->open_local_as = 65009;
	socket_made(peer);
	refusal_received(incoming, OpenSent);
	check("the next attempt would be internal", holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
	bgp_event_update(peer->connection, Receive_KEEPALIVE_message);
	check("the neighbor has what it opened with",
	      peer->connection->status == Established && holds(peer, BGP_PEER_EBGP, 65009, 1));
	check("its hop limit", hop_limit(peer) == BGP_DEFAULT_TTL);
	events_run();
	zebra_answers();
	check("its question", asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	socket_gone(peer);
	end();
}

/* the connection that is kept opened with the configured AS, the other one was refused with it */
static void kept_connection_case(void)
{
	struct peer *peer, *incoming;

	begin("the AS in use is that of the connection that is kept");
	fixture_as("", "\"remote-as\":65001" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	incoming = accepted(peer, OpenConfirm);
	socket_made(incoming);
	refuses_as(peer);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	check("the next attempt is internal", holds(peer, BGP_PEER_IBGP, 65001, MAXTTL));
	bgp_event_update(incoming->connection, Receive_KEEPALIVE_message);
	check("the neighbor has the kept connection",
	      peer->connection->status == Established && peer->connection->fd >= 0);
	check("and what it opened with", holds(peer, BGP_PEER_EBGP, 65009, 1));
	check("its hop limit", hop_limit(peer) == BGP_DEFAULT_TTL);
	zebra_answers();
	check("its question", asked(NEIGHBOR, true) && !asked(NEIGHBOR, false));
	socket_gone(peer);
	end();
}

static void changed_beside_accept_case(void)
{
	struct peer *peer, *incoming;

	begin("a local AS set since the accept stays");
	fixture_as("", "\"remote-as\":65010" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	incoming = accepted(peer, OpenConfirm);
	socket_made(incoming);
	peer->change_local_as = 65010;
	peer->change_local_as_cfg = 65010;
	bgp_event_update(incoming->connection, Receive_KEEPALIVE_message);
	check("the takeover leaves it", holds(peer, BGP_PEER_IBGP, 65010, MAXTTL));
	check("and the kept connection has its hop limit", hop_limit(peer) == MAXTTL);
	socket_gone(peer);
	end();
}

static bool refused_identifier(const struct peer *peer)
{
	return peer->notify.code == BGP_NOTIFY_OPEN_ERR &&
	       peer->notify.subcode == BGP_NOTIFY_OPEN_BAD_BGP_IDENT;
}

static void equal_identifier_case(void)
{
	struct peer *peer;

	begin("our identifier in the OPEN of a neighbor with automatic AS");
	fixture_as("\"router-id\":\"192.0.2.1\",", AS_65002);
	peer = neighbor(LEARNED);
	starts(peer);
	socket_made(peer);
	opens(peer, 65001, 1, 180);
	check("an internal one is refused at its first OPEN", refused_identifier(peer));
	bgp_event_update(peer->connection, BGP_Stop);
	events_run();
	starts(peer);
	socket_made(peer);
	opens(peer, 65009, 1, 180);
	check("an external one is not, though it was internal before",
	      !peer->notify.code && peer->sort == BGP_PEER_EBGP);
	events_run();
	socket_gone(peer);
	end();
}

static void refused_hop_limit_case(void)
{
	struct peer *peer, *incoming;

	begin("the kernel refuses the hop limit of the neighbor's AS");
	fixture("");
	peer = neighbor(LEARNED);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	incoming = accepted(peer, OpenSent);
	socket_made(incoming);
	ttl_refused = true;
	opens(incoming, 65001, 9, 180);
	ttl_refused = false;
	check("its connection ends at the OPEN", !peer->doppelganger);
	events_run();

	fixture_as("", "\"remote-as\":65010" DUAL_AS);
	peer = neighbor(NEIGHBOR);
	starts(peer);
	event_cancel(&peer->connection->t_connect);
	incoming = accepted(peer, OpenConfirm);
	socket_made(incoming);
	peer->change_local_as = 65010;
	peer->change_local_as_cfg = 65010;
	ttl_refused = true;
	bgp_event_update(incoming->connection, Receive_KEEPALIVE_message);
	ttl_refused = false;
	/* at once: a socket that is not connected ends each session at its first read */
	check("no session is taken over with it", peer->connection->status != Established);
	events_run();
	socket_gone(peer);
	end();
}

/* ------------------------------------------------------------------ */
/* a start in progress                                                */
/* ------------------------------------------------------------------ */

static void answer_read(struct event *event)
{
	char c;

	assert(read(EVENT_FD(event), &c, 1) == 1);
	reached_by(NEIGHBOR, OTHER_ROUTE);
}

static void start_timer_out(struct event *event)
{
	start_begins(EVENT_ARG(event));
}

static void lost_answer_case(void)
{
	struct peer *peer;
	int fds[2];

	begin("the next hop comes back in the round of the loop that starts");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	check("the neighbor waits", dials(peer) == 0 && peer->connection->status == Active);
	event_cancel(&peer->connection->t_connect);

	/* the start and zebra's message are ready in one round, the start first */
	assert(pipe(fds) == 0);
	assert(write(fds[1], "x", 1) == 1);
	event_add_read(bm->master, answer_read, NULL, fds[0], NULL);
	event_add_event(bm->master, start_timer_out, peer, 0, NULL);
	events_run();
	check("zebra's message was read", reach_of(&questions[0].prefix) == OTHER_ROUTE);
	check("the neighbor dials", dials(peer) == 1);
	close(fds[0]);
	close(fds[1]);
	end();
}

static void retry_time_case(void)
{
	struct peer_connection *connection;
	struct peer *peer;

	begin("the next hop comes back in an attempt: the next one has its whole time");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	connection = peer->connection;
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	event_cancel(&connection->t_connect);
	start_begins(peer);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	zebra_answers();
	bgp_event_update(connection, TCP_connection_open_failed);
	check("the next attempt is queued",
	      connection->status == Active && event_is_scheduled(connection->t_nht_retry));
	check("no connect timer runs in front of it", !event_is_scheduled(connection->t_connect));
	events_run();
	check("the neighbor dials", dials(peer) == 1);
	check("the connect timer runs behind it", event_is_scheduled(connection->t_connect));
	end();
}

/* the event loop for some milliseconds */
static void time_passes(unsigned long ms)
{
	struct event event;
	bool reached = false;

	event_add_timer_msec(bm->master, mark_reached, &reached, ms, NULL);
	while (!reached) {
		assert(event_fetch(bm->master, &event));
		event_call(&event);
	}
}

/* the event loop until peer has dialled count times, for ten seconds at most */
static bool dialled_by_then(const struct peer *peer, unsigned int count)
{
	struct timeval begin;

	monotime(&begin);
	while (dials(peer) < count && monotime_since(&begin, NULL) < 10 * 1000000LL)
		time_passes(20);
	return dials(peer) == count;
}

/* the time to the next dial or start, none is due: 0 */
static unsigned long next_dial(const struct peer *peer)
{
	const struct peer_connection *connection = peer->connection;

	return event_timer_remain_msec(connection->status == Idle ? connection->t_start
								  : connection->t_connect);
}

/*
 * The time between two dials has doubled while there was no way to the neighbor.
 * idle: its connection is, else it waits in Active.
 */
static void wait_anew_case(bool idle)
{
	struct peer *peer;
	uint32_t first;

	begin(idle ? "an idle neighbor is reachable again: the time between dials starts anew"
		   : "a neighbor is reachable again: the time between dials starts anew");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	first = peer_cfg_connect_retry(peer);
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	check("the neighbor waits", !dials(peer) && peer->connection->status == Active);
	if (idle) {
		event_cancel(&peer->connection->t_connect);
		peer->connection->status = Idle;
	}
	peer->v_connect = BGP_MAX_CONNECT_RETRY;
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("it dials at once", dials(peer) == 1);
	check("the time is the first one",
	      first < BGP_MAX_CONNECT_RETRY && peer->v_connect == first);
	check("the next dial is due by then",
	      next_dial(peer) > 0 && next_dial(peer) <= first * 1000UL);
	end();
}

/* A route that flaps is no reason for a dial each time. */
static void flapping_route_case(bool idle)
{
	struct timeval dialled;
	struct peer *peer;

	begin(idle ? "an idle neighbor's route flaps: one dial for each first wait"
		   : "a neighbor's route flaps: one dial for each first wait");
	fixture(MULTIHOP ",\"timers\":{\"connect-retry\":2}");
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("the neighbor dials", dials(peer) == 1);
	monotime(&dialled);
	for (int i = 0; i < 5; i++) {
		reached_by(NEIGHBOR, NO_ROUTE);
		if (idle) {
			event_cancel(&peer->connection->t_connect);
			event_cancel(&peer->connection->t_start);
			peer->connection->status = Idle;
		}
		reached_by(NEIGHBOR, OTHER_ROUTE);
		events_run();
	}
	check("it does not for the flaps", dials(peer) == 1);
	check("the next dial is due", next_dial(peer) > 0 && next_dial(peer) <= 2000);
	check("it comes", dialled_by_then(peer, 2));
	check("the first wait behind the one before", monotime_since(&dialled, NULL) >= 1900000);
	check("the time is still the first one", peer->v_connect == 2);
	end();
}

/*
 * The next hop comes back a moment after a dial and is lost before the next one is
 * due, and that time passes. The neighbor is dialled as soon as it comes again.
 */
static void deadline_without_dial_case(bool idle)
{
	struct peer *peer;

	begin(idle ? "an idle neighbor's dial is due without a route: the next route is a dial at once"
		   : "a neighbor's dial is due without a route: the next route is a dial at once");
	fixture(MULTIHOP ",\"timers\":{\"connect-retry\":2}");
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("the neighbor dials", dials(peer) == 1);
	reached_by(NEIGHBOR, NO_ROUTE);
	if (idle) {
		event_cancel(&peer->connection->t_connect);
		event_cancel(&peer->connection->t_start);
		peer->connection->status = Idle;
	}
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("the next dial is due", next_dial(peer) > 0 && next_dial(peer) <= 2000);
	reached_by(NEIGHBOR, NO_ROUTE);
	time_passes(2500);
	check("it is not made without a route", dials(peer) == 1);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("the next route is a dial at once", dials(peer) == 2);
	reached_by(NEIGHBOR, NO_ROUTE);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("which counts for the one behind it",
	      dials(peer) == 2 && next_dial(peer) > 0 && next_dial(peer) <= 2000);
	end();
}

/* The next hop is lost again before the start that it has queued. */
static void word_without_dial_case(bool idle)
{
	struct peer *peer;

	begin(idle ? "an idle neighbor's route is gone before the start: the next one is a dial at once"
		   : "a neighbor's route is gone before the dial: the next one is a dial at once");
	fixture(MULTIHOP);
	peer = neighbor(NEIGHBOR);
	reached_by(NEIGHBOR, NO_ROUTE);
	starts(peer);
	if (idle) {
		event_cancel(&peer->connection->t_connect);
		peer->connection->status = Idle;
	}
	reached_by(NEIGHBOR, OTHER_ROUTE);
	reached_by(NEIGHBOR, NO_ROUTE);
	events_run();
	check("it is not dialled without a route", dials(peer) == 0);
	reached_by(NEIGHBOR, OTHER_ROUTE);
	events_run();
	check("the next route is a dial at once", dials(peer) == 1);
	end();
}

/*
 * A link-local next hop is known from its interface, first when the neighbor
 * asks and then by the interface's events.
 */
static void link_local_case(void)
{
	static char device[IFNAMSIZ] = "swp7";
	union sockunion before, su;
	struct interface *ifp;
	struct peer *peer;

	begin("a link-local neighbor asks before its interface is there");
	fixture("");
	peer = neighbor(NEIGHBOR);
	before = peer->connection->su;
	assert(str2sockunion("fe80::7", &su) == 0);
	su.sin6.sin6_scope_id = 77;
	peer->conf_if = device;
	peer->connection->su = su;
	bgp_peer_nht_sync(peer, BGP_PEER_NHT_START);
	session_up(peer);
	events_run();
	check("zebra is not asked", nquestions == 0);
	check("nothing is told while nothing is known", ntold == 0);
	ifp = if_get_by_name(device, RED_ID, "RED");
	if_set_index(ifp, 77);
	SET_FLAG(ifp->flags, IFF_UP | IFF_RUNNING);
	bgp_nht_ifp_up(ifp);
	bgp_nht_ifp_up(ifp);
	check("the interface is told once as up", told_of(peer, true) == 1);
	bgp_nht_ifp_down(ifp);
	bgp_nht_ifp_down(ifp);
	check("and once as lost", told_of(peer, false) == 1);
	bgp_nht_peer_release(peer);
	peer->conf_if = NULL;
	peer->connection->su = before;
	if_set_index(ifp, IFINDEX_INTERNAL);
	if_delete(&ifp);
	end();
}

/* ------------------------------------------------------------------ */
/* a view                                                             */
/* ------------------------------------------------------------------ */

static void view_case(void)
{
	struct peer *peer;

	begin("a neighbor of a view");
	fixture("");
	committed("", VIEW);
	start_timers_off();
	peer = neighbor_in(bgp_lookup_by_name("V"), "198.51.100.9");
	ndialed = 0;
	start_begins(peer);
	check("its start dials without an answer", dials(peer) == 1);
	events_run();
	end();
}

int main(void)
{
	int sv[2];

	/* as bgpd: a NOTIFICATION into a socket with nobody at its other end */
	signal(SIGPIPE, SIG_IGN);
	model_process_startup();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	set_nonblocking(sv[0]);
	set_nonblocking(sv[1]);
	bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = sv[0];
	vrf_get(RED_ID, "RED");

	other_route_case();
	other_start_case();
	internal_route_case();
	copy_case();
	unchecked_case();
	instance_check_case();
	rules_case();
	rules_on_session_case();
	rule_in_attempt_case();
	instance_many_case();
	instance_delete_case();
	deleted_neighbor_case();
	loss_beside_change_case();
	learned_case(65001, false, "a neighbor with automatic AS that is internal");
	learned_case(65009, true, "a neighbor with automatic AS that is external");
	blackhole_start_case();
	blackhole_turn_case();
	repeated_loss_case();
	incoming_loss_case();
	incoming_ends_case();
	open_socket_case();
	turned_external_case();
	local_as_class_case();
	refused_as_case("\"remote-as\":65001" DUAL_AS, "a neighbor refuses the AS of our OPEN");
	refused_as_case("\"remote-as\":\"auto\"" DUAL_AS,
			"a neighbor with automatic AS refuses the AS of our OPEN");
	both_refused_case();
	incoming_refused_case();
	late_refusal_case();
	own_kept_case();
	refused_open_case();
	refused_open_incoming_case();
	kept_connection_case();
	changed_beside_accept_case();
	equal_identifier_case();
	refused_hop_limit_case();
	lost_answer_case();
	retry_time_case();
	for (int idle = 0; idle < 2; idle++) {
		wait_anew_case(idle);
		flapping_route_case(idle);
		deadline_without_dial_case(idle);
		word_without_dial_case(idle);
	}
	link_local_case();
	view_case();

	/* bgp_zebra_destroy() stops the connection and closes its socket */
	model_process_shutdown();
	close(sv[1]);
	return failed;
}
