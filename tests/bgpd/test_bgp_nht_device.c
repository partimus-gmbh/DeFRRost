// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A next hop that zebra resolves through one device, and what the events of
 * that device do to it. zebra owns the answer, bgpd sees the device go down
 * before zebra has a new one: until the device is back or zebra answers
 * again the next hop is not reachable, and what zebra said stays known.
 *
 * The orders of the events are compared with a model written apart from the
 * code: what zebra said last, whether it said it to the present question,
 * whether the device was lost since.
 *
 * The process is a model bgpd without zebra (test_bgp_model_process.h) with
 * the stand-ins of test_bgp_nht_device.h. A route comes through
 * bgp_update(), an answer through bgp_nexthop_update(), an event of a device
 * through bgp_nht_ifp_up() and bgp_nht_ifp_down().
 *
 * Not seen here: when zebra answers (an answer is made by hand), and a
 * link-local next hop, which bgpd follows by its device alone.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "mpls.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_ra_pass.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_device.h"

#define PEER	       "10.9.9.9"
#define PEER_V6	       "2001:db8:9::9"
#define ROUTE	       "10.1.0.0/24"
#define NETWORK	       "172.16.9.0/24"
#define VPN_ROUTE      "10.2.0.0/24"
#define LATE_VPN_ROUTE "10.3.0.0/24"
#define RED_ID	       42
#define ON_X	       5
#define ON_Y	       6
#define ON_Z	       7
#define VIA_X	       "10.0.1.1"
#define VIA_Y	       "10.0.2.1"
#define METRIC	       20
#define LABEL	       200

static int failed;
static const char *title;
static bool bad;

static struct bgp *def;
static struct bgp *red;
static struct interface *to_x, *to_y, *to_z;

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
/* zebra and the neighbor                                             */
/* ------------------------------------------------------------------ */

static bool told_reachable;
static unsigned int advertisements;

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
			       bool has_valid_nexthops, bool was_up)
{
	told_reachable = has_valid_nexthops;
}

enum zclient_send_status __wrap_zclient_send_interface_radv_req(struct zclient *zclient,
								vrf_id_t vrf_id,
								struct interface *ifp, int enable,
								uint32_t ra_interval)
{
	if (enable)
		advertisements++;
	return ZCLIENT_SEND_SUCCESS;
}

static void settle(void)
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

struct reply {
	const char *address;
	uint8_t flags;
	bool label;
	/* the devices of the route, none for no route */
	ifindex_t via[2];
};

/* zebra's answer, to a question with the flags */
static void answer(const struct reply *reply)
{
	struct zapi_nht_answer header = {
		.producer = ZAPI_NHT_PRODUCER_RIB,
		.flags = reply->flags,
	};
	struct zapi_route nhr = { .safi = SAFI_UNICAST };
	struct prefix match;

	assert(str2prefix(reply->address, &match));
	nhr.prefix = match;
	for (size_t i = 0; i < array_size(reply->via) && reply->via[i]; i++) {
		struct zapi_nexthop *hop = &nhr.nexthops[nhr.nexthop_num++];

		nhr.type = ZEBRA_ROUTE_STATIC;
		nhr.metric = METRIC;
		hop->ifindex = reply->via[i];
		hop->vrf_id = VRF_DEFAULT;
		hop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		assert(inet_pton(AF_INET, reply->via[i] == ON_X ? VIA_X : VIA_Y,
				 &hop->gate.ipv4) == 1);
		if (reply->label) {
			SET_FLAG(hop->flags, ZAPI_NEXTHOP_FLAG_LABEL);
			hop->label_num = 1;
			hop->labels[0] = LABEL + 1;
		}
	}
	bgp_nexthop_update(vrf_lookup_by_id(VRF_DEFAULT), &match, &nhr, &header);
	settle();
}

static void device(struct interface *ifp, bool up)
{
	if (up)
		bgp_nht_ifp_up(ifp);
	else
		bgp_nht_ifp_down(ifp);
	settle();
}

/* ------------------------------------------------------------------ */
/* the tree and the routes                                            */
/* ------------------------------------------------------------------ */

#define TREE                                                                                      \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"ebgp-requires-policy\":false,\"neighbor\":["               \
	"{\"address\":\"" PEER "\",\"remote-as\":65002,\"ebgp-multihop\":4,"                      \
	"\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"},"                      \
	"\"ipv4-vpn\":{\"admin-state\":\"enable\"}}},"                                            \
	"{\"address\":\"" PEER_V6 "\",\"remote-as\":65002,\"ebgp-multihop\":4}],"                 \
	"\"address-family\":{\"ipv4-unicast\":{\"network\":[{\"prefix\":\"" NETWORK "\"}]}}}},"   \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{"                      \
	"\"vpn-leaking\":{\"import-route-target\":{\"as2\":[{\"global-admin\":65001,"             \
	"\"local-admin\":1}]},\"import-from-vpn\":true}}}}}]}"

static struct peer *neighbor(const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(address, &su) == 0);
	peer = peer_lookup(def, &su);
	assert(peer);
	return peer;
}

static void tree_made(void)
{
	bool taken = model_committed(TREE);

	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	assert(taken);
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	neighbor(PEER)->connection->status = Established;
	settle();
}

/* the route prefix of the neighbor. vpn: labelled, RED imports it */
static void route_received(const char *prefix, bool vpn)
{
	struct bgp_attr_section section;
	struct prefix_rd rd;
	struct attr attr;
	struct prefix p;
	mpls_label_t label;

	assert(str2prefix(prefix, &p));
	assert(str2prefix_rd("65002:1", &rd));
	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, PEER, &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	attr.mp_nexthop_len = 0;
	if (vpn) {
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
		bgp_attr_set_ecommunity(&attr,
					ecommunity_intern(
						ecommunity_str2com("65001:1",
								   ECOMMUNITY_ROUTE_TARGET, 0)));
	}
	encode_label(LABEL, &label);
	bgp_set_valid_label(&label);
	/* as bgp_nlri_parse() does around the parser of the family */
	bgp_attr_section_begin(&section, &attr);
	bgp_update(neighbor(PEER), &p, 0, &attr, AFI_IP, vpn ? SAFI_MPLS_VPN : SAFI_UNICAST,
		   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, vpn ? &rd : NULL, vpn ? &label : NULL,
		   vpn ? 1 : 0, 0, NULL, NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);
	settle();
}

/* the first path of a unicast destination of bgp */
static struct bgp_path_info *path_in(struct bgp *bgp, const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	pi = bgp_dest_get_bgp_path_info(dest);
	bgp_dest_unlock_node(dest);
	assert(pi);
	return pi;
}

static struct bgp_path_info *path(const char *prefix)
{
	return path_in(def, prefix);
}

static bool valid(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_VALID);
}

static uint32_t igp_metric(const struct bgp_path_info *pi)
{
	return pi->extra ? pi->extra->igpmetric : 0;
}

/* the neighbor asks for its own address, as its start does */
static void neighbor_asks(const char *address, bool connected)
{
	struct peer *peer = neighbor(address);
	int ttl = peer->ttl;

	if (connected)
		peer->ttl = BGP_DEFAULT_TTL;
	bgp_peer_nht_sync(peer, BGP_PEER_NHT_START);
	peer->ttl = ttl;
	settle();
}

static bool now_connected(void)
{
	return CHECK_FLAG(path(ROUTE)->nexthop->flags, BGP_NEXTHOP_CONNECTED);
}

/* the neighbor asks by another rule, and its route is written again */
static void both_ask(bool connected)
{
	struct peer *peer = neighbor(PEER);
	int ttl = peer->ttl;

	neighbor_asks(PEER, connected);
	if (connected)
		peer->ttl = BGP_DEFAULT_TTL;
	bgp_path_nht_sync(path(ROUTE));
	peer->ttl = ttl;
	check("the neighbor and its route have one entry", peer->nht_entry == path(ROUTE)->nexthop);
}

/* the answer to what the neighbor's address asks now */
static void peer_answer(ifindex_t one, ifindex_t two)
{
	struct reply reply = {
		.address = PEER,
		.flags = now_connected() ? ZAPI_NHT_CONNECTED : 0,
		.via = { one, two },
	};

	answer(&reply);
}

/* ------------------------------------------------------------------ */
/* the function alone                                                 */
/* ------------------------------------------------------------------ */

#define NONE	    BGP_NHT_REACH_NONE
#define ANSWERED    BGP_NHT_REACH_ANSWERED
#define DEVICE_LOST BGP_NHT_REACH_DEVICE_DOWN

/* what is due of every state and event */
static const struct bgp_nht_reach_step due_step[BGP_NHT_REACH_MAX][BGP_NHT_EV_MAX] = {
	[NONE] = {
		[BGP_NHT_EV_ANSWER_ROUTE] = { .next = ANSWERED },
		[BGP_NHT_EV_ANSWER_NONE] = { .next = NONE },
		[BGP_NHT_EV_DEVICE_DOWN] = { .next = NONE, .drop = true, .changed = true },
		[BGP_NHT_EV_DEVICE_UP] = { .next = NONE },
		[BGP_NHT_EV_ANSWER_ENDED] = { .next = NONE },
	},
	[ANSWERED] = {
		[BGP_NHT_EV_ANSWER_ROUTE] = { .next = ANSWERED },
		[BGP_NHT_EV_ANSWER_NONE] = { .next = NONE },
		[BGP_NHT_EV_DEVICE_DOWN] = { .next = DEVICE_LOST, .changed = true },
		[BGP_NHT_EV_DEVICE_UP] = { .next = ANSWERED },
		[BGP_NHT_EV_ANSWER_ENDED] = { .next = NONE },
	},
	[DEVICE_LOST] = {
		[BGP_NHT_EV_ANSWER_ROUTE] = { .next = ANSWERED, .drop = true },
		[BGP_NHT_EV_ANSWER_NONE] = { .next = NONE, .drop = true },
		[BGP_NHT_EV_DEVICE_DOWN] = { .next = DEVICE_LOST },
		[BGP_NHT_EV_DEVICE_UP] = { .next = ANSWERED, .changed = true },
		[BGP_NHT_EV_ANSWER_ENDED] = { .next = NONE, .drop = true },
	},
};

static void every_step_case(void)
{
	begin("every state with every event");
	for (int reach = 0; reach < BGP_NHT_REACH_MAX; reach++)
		for (int ev = 0; ev < BGP_NHT_EV_MAX; ev++) {
			struct bgp_nht_reach_step due = due_step[reach][ev];
			struct bgp_nht_reach_step step = bgp_nht_reach_step(reach, ev);

			if (step.next == due.next && step.drop == due.drop &&
			    step.changed == due.changed)
				continue;
			printf("  state %d, event %d: next %d, drop %d, changed %d\n", reach, ev,
			       step.next, step.drop, step.changed);
			check("the step", false);
		}
	end();
}

#define STEPS 6

/*
 * Reachable is what the last answer says, if no "ended" came after it and no
 * "down" that no "up" follows. A resolution that an answer brought is there
 * for the "up" as long as the device is all that is missing.
 */
static void every_order_of_steps_case(void)
{
	unsigned int orders = 1, wrong = 0;

	begin("every order of the events, by the function alone");
	for (int i = 0; i < STEPS; i++)
		orders *= BGP_NHT_EV_MAX;

	for (unsigned int order = 0; order < orders; order++) {
		enum bgp_nht_reach reach = NONE;
		bool route = false, down = false, held = false;
		unsigned int left = order;

		for (int i = 0; i < STEPS; i++, left /= BGP_NHT_EV_MAX) {
			enum bgp_nht_reach_event ev = left % BGP_NHT_EV_MAX;
			bool before = reach == ANSWERED;
			struct bgp_nht_reach_step step = bgp_nht_reach_step(reach, ev);
			bool of_device = ev == BGP_NHT_EV_DEVICE_DOWN || ev == BGP_NHT_EV_DEVICE_UP;

			reach = step.next;
			if (step.drop)
				held = false;
			if (of_device) {
				down = ev == BGP_NHT_EV_DEVICE_DOWN;
			} else {
				route = ev == BGP_NHT_EV_ANSWER_ROUTE;
				down = false;
				if (route)
					held = true;
			}
			if ((reach == ANSWERED) != (route && !down) || (route && !held) ||
			    (of_device && before != (reach == ANSWERED) && !step.changed)) {
				wrong++;
				break;
			}
		}
	}
	printf("  %u orders of %d events, %u not as due\n", orders, STEPS, wrong);
	check("every order", wrong == 0);
	end();
}

/* ------------------------------------------------------------------ */
/* the cases                                                          */
/* ------------------------------------------------------------------ */

static void short_flap_case(void)
{
	begin("a device goes down and comes back, zebra says nothing");
	peer_answer(ON_X, 0);
	check("reachable by the answer", valid(path(ROUTE)) && told_reachable);
	check("with the metric of the answer", igp_metric(path(ROUTE)) == METRIC);
	device(to_x, false);
	check("not reachable once the device is down", !valid(path(ROUTE)) && !told_reachable);
	device(to_x, true);
	check("reachable again once the device is back", valid(path(ROUTE)));
	check("the neighbor is told so", told_reachable);
	check("with the metric of the answer again", igp_metric(path(ROUTE)) == METRIC);
	end();
}

enum happens {
	X_DOWN,
	X_UP,
	Y_DOWN,
	Y_UP,
	SAID_NONE,
	SAID_X,
	SAID_Y,
	SAID_BOTH,
	ASKED_ANEW,
	HAPPENS_MAX,
};

static const char *const happens_text[] = {
	[X_DOWN] = "x-down", [X_UP] = "x-up",		[Y_DOWN] = "y-down",
	[Y_UP] = "y-up",     [SAID_NONE] = "said-none", [SAID_X] = "said-x",
	[SAID_Y] = "said-y", [SAID_BOTH] = "said-both", [ASKED_ANEW] = "asked-anew",
};

#define LENGTH 4

/* what is due: written without a look at the code */
struct due {
	bool answered; /* zebra answered the present question */
	bool x, y;     /* the route of the last answer goes through it */
	bool lost;     /* its only device went down since, and is not back */
	bool asked;    /* a new question was asked in this order */
};

static bool due_reachable(const struct due *due)
{
	return due->answered && (due->x || due->y) && !due->lost;
}

static void due_device(struct due *due, bool this_one, bool other, bool up)
{
	if (due->answered && this_one && !other)
		due->lost = !up;
}

static void due_said(struct due *due, bool x, bool y)
{
	due->answered = true;
	due->x = x;
	due->y = y;
	due->lost = false;
}

static void happen(enum happens what, struct due *due)
{
	switch (what) {
	case X_DOWN:
	case X_UP:
		due_device(due, due->x, due->y, what == X_UP);
		device(to_x, what == X_UP);
		break;
	case Y_DOWN:
	case Y_UP:
		due_device(due, due->y, due->x, what == Y_UP);
		device(to_y, what == Y_UP);
		break;
	case SAID_NONE:
		due_said(due, false, false);
		peer_answer(0, 0);
		break;
	case SAID_X:
		due_said(due, true, false);
		peer_answer(ON_X, 0);
		break;
	case SAID_Y:
		due_said(due, false, true);
		peer_answer(ON_Y, 0);
		break;
	case SAID_BOTH:
		due_said(due, true, true);
		peer_answer(ON_X, ON_Y);
		break;
	case ASKED_ANEW:
		due->answered = false;
		due->lost = false;
		due->asked = true;
		both_ask(!now_connected());
		break;
	case HAPPENS_MAX:
		break;
	}
}

/*
 * The path follows the entry at each answer and each event of the device
 * the entry goes through. A new question alone leaves the path as it is
 * until its answer, so only the entry is compared then.
 */
static bool as_due(const struct due *due)
{
	const struct bgp_path_info *pi = path(ROUTE);
	bool reachable = due_reachable(due);

	if (!!CHECK_FLAG(pi->nexthop->flags, BGP_NEXTHOP_VALID) != reachable)
		return false;
	if (!due->answered)
		return true;
	if (valid(pi) != reachable || igp_metric(pi) != (reachable ? METRIC : 0))
		return false;
	return due->asked || told_reachable == reachable;
}

static void every_order_case(void)
{
	unsigned int orders = 1, wrong = 0;

	begin("every order of a device's events, answers and a new question");
	for (int i = 0; i < LENGTH; i++)
		orders *= HAPPENS_MAX;

	for (unsigned int order = 0; order < orders; order++) {
		struct due due = {};
		unsigned int left = order;

		/* each order starts reachable through x, a not connected question */
		if (now_connected())
			both_ask(false);
		happen(SAID_NONE, &due);
		happen(SAID_X, &due);
		assert(as_due(&due));

		for (int i = 0; i < LENGTH; i++, left /= HAPPENS_MAX) {
			happen(left % HAPPENS_MAX, &due);
			if (as_due(&due))
				continue;
			if (wrong++ < 5) {
				unsigned int shown = order;

				printf("  not as due, expected %s:",
				       due_reachable(&due) ? "reachable" : "not reachable");
				for (int j = 0; j <= i; j++, shown /= HAPPENS_MAX)
					printf(" %s", happens_text[shown % HAPPENS_MAX]);
				printf("\n");
			}
			break;
		}
	}
	printf("  %u orders of %d events, %u not as due\n", orders, LENGTH, wrong);
	check("every order", wrong == 0);
	if (now_connected())
		both_ask(false);
	end();
}

static void renamed_case(void)
{
	begin("a device goes down and comes back under another name");
	peer_answer(ON_X, 0);
	device(to_x, false);
	/* zebra tells a new name as a new interface with the same index */
	if_set_index(to_x, IFINDEX_INTERNAL);
	if_set_index(to_z, ON_X);
	check("not reachable while it is down", !valid(path(ROUTE)));
	device(to_z, true);
	check("reachable once it is back", valid(path(ROUTE)) && told_reachable);
	if_set_index(to_z, ON_Z);
	if_set_index(to_x, ON_X);
	end();
}

static void gone_case(void)
{
	begin("a device is gone, its index comes to another device");
	peer_answer(ON_X, 0);
	device(to_x, false);
	if_set_index(to_x, IFINDEX_INTERNAL);
	device(to_z, true);
	check("another device brings nothing back", !valid(path(ROUTE)));
	peer_answer(0, 0);
	if_set_index(to_z, ON_X);
	device(to_z, true);
	check("nor the index, once zebra has no route", !valid(path(ROUTE)));
	check("the neighbor was told no better", !told_reachable);
	peer_answer(ON_X, 0);
	check("a new answer does", valid(path(ROUTE)) && told_reachable);
	if_set_index(to_z, ON_Z);
	if_set_index(to_x, ON_X);
	end();
}

static void network_case(void)
{
	struct reply reply = {
		.address = NETWORK,
		.flags = ZAPI_NHT_RESOLVE_VIA_DEFAULT,
		.via = { ON_X },
	};

	begin("a network whose route goes through a device");
	check("not announced before the answer", !valid(path(NETWORK)));
	answer(&reply);
	check("announced by the answer", valid(path(NETWORK)));
	device(to_x, false);
	check("not announced once the device is down", !valid(path(NETWORK)));
	device(to_x, true);
	check("announced again once the device is back", valid(path(NETWORK)));
	end();
}

static void labelled_case(void)
{
	struct reply reply = { .address = PEER, .label = true, .via = { ON_X } };

	begin("a labelled VPN route through a device");
	route_received(VPN_ROUTE, true);
	answer(&reply);
	check("valid by the labelled answer", valid(path_in(red, VPN_ROUTE)));
	device(to_x, false);
	check("not valid once the device is down", !valid(path_in(red, VPN_ROUTE)));
	route_received(LATE_VPN_ROUTE, true);
	check("nor a route that comes then", !valid(path_in(red, LATE_VPN_ROUTE)));
	device(to_x, true);
	check("valid again once the device is back", valid(path_in(red, VPN_ROUTE)));
	check("so is the route that came then", valid(path_in(red, LATE_VPN_ROUTE)));
	end();
}

static void mark_reached(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

/* the events that are queued now have run */
static void events_run(void)
{
	struct event event;
	bool reached = false;

	event_add_event(bm->master, mark_reached, &reached, 0, NULL);
	while (!reached) {
		assert(event_fetch(bm->master, &event));
		event_call(&event);
	}
}

static void late_neighbor_case(void)
{
	struct reply reply = { .address = PEER_V6, .via = { ON_X } };
	struct peer *peer = neighbor(PEER_V6);

	begin("a neighbor asks while the device is down");
	neighbor_asks(PEER_V6, false);
	answer(&reply);
	device(to_x, false);
	/*
	 * IPv4 routes over IPv6 next hops need advertisements on the device.
	 * zebra keeps the request while it is down, and sends once it is up.
	 */
	bgp_ra_interface_reported(to_x);
	SET_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE);
	neighbor_asks(PEER_V6, false);
	events_run();
	check("its advertisements are asked for", advertisements == 1);
	device(to_x, true);
	events_run();
	check("the neighbor is told once the device is back", told_reachable);
	check("and they are not asked for again", advertisements == 1);
	end();
}

/*
 * Whether the next hop must be connected tells the entries of an address
 * apart. A neighbor and a route through its address have one entry only as
 * long as both need the same, else each has its own question and answer.
 */
static void own_needs_case(void)
{
	struct reply reply = { .address = PEER, .flags = ZAPI_NHT_CONNECTED, .via = { ON_X } };
	struct peer *peer = neighbor(PEER);

	begin("a neighbor that needs a connected route, its route that does not");
	/* an answer passes over the routes of a session that is down */
	assert(peer_established(peer->connection));
	check("one entry while neither needs it", peer->nht_entry == path(ROUTE)->nexthop);
	peer_answer(0, 0);
	neighbor_asks(PEER, true);
	check("two entries", peer->nht_entry && peer->nht_entry != path(ROUTE)->nexthop);
	check("the neighbor's must be connected, the route's not",
	      peer->nht_entry->must_be_connected && !now_connected());
	answer(&reply);
	check("the answer for a connected route is the neighbor's alone",
	      told_reachable && !valid(path(ROUTE)));
	neighbor_asks(PEER, false);
	check("one entry again", peer->nht_entry == path(ROUTE)->nexthop);
	peer_answer(ON_X, 0);
	check("one answer for both, the neighbor told", told_reachable);
	check("and the route valid", valid(path(ROUTE)));
	end();
}

int main(void)
{
	every_step_case();
	every_order_of_steps_case();

	model_process_startup();
	bgp_if_init();
	to_x = if_get_by_name("to-x", VRF_DEFAULT, VRF_DEFAULT_NAME);
	to_y = if_get_by_name("to-y", VRF_DEFAULT, VRF_DEFAULT_NAME);
	to_z = if_get_by_name("to-z", VRF_DEFAULT, VRF_DEFAULT_NAME);
	if_set_index(to_x, ON_X);
	if_set_index(to_y, ON_Y);
	if_set_index(to_z, ON_Z);
	vrf_get(RED_ID, "RED");
	tree_made();
	route_received(ROUTE, false);
	neighbor_asks(PEER, false);

	short_flap_case();
	every_order_case();
	renamed_case();
	gone_case();
	network_case();
	labelled_case();
	own_needs_case();
	/* its events end the session of the neighbor */
	late_neighbor_case();
	assert(!peer_established(neighbor(PEER)->connection));

	neighbor(PEER)->connection->status = Idle;
	model_process_shutdown();
	return failed;
}
