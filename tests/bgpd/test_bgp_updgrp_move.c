// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a neighbor has after it moved to another update group: all that its old
 * group had not sent yet goes with it.
 *
 * One or two neighbors share a group that has every kind of route in its queue:
 * a new one, a changed one, one that is gone, and one that is asked for again as
 * it was sent. Or the group waits for the end of its coalesce time and has nothing
 * queued. Then the neighbors move, and nobody announces the table again. Each
 * neighbor is a table that is filled from the octets of the packets its group
 * packs: it has to be what the RIB and the policies say, and the packets have to
 * name a route once for what was queued and not at all for what was sent.
 *
 * And what is sent as it was sent before: nothing, unless a neighbor asks for all
 * routes again. Then it has each one once, and only this neighbor.
 *
 * And which sessions are of one group by their links, in each family.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "privs.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define NEIGHBORS   2
#define COALESCE_MS 20
/* the advertise-policy names the routes with the first tag, the others have the second */
#define TAG_CONDITIONAL 50
#define TAG_OTHER	40

enum route_state {
	SENT,
	QUEUED_NEW,
	QUEUED_CHANGE,
	QUEUED_WITHDRAWAL,
	QUEUED_AGAIN,
	ROUTE_STATES
};

static const char *const state_names[ROUTE_STATES] = {
	[SENT] = "sent",
	[QUEUED_NEW] = "new",
	[QUEUED_CHANGE] = "changed",
	[QUEUED_WITHDRAWAL] = "gone",
	[QUEUED_AGAIN] = "asked for again",
};

/* The first route of each state is of no advertise-policy, the second one is. */
#define ROUTES (2 * ROUTE_STATES)

static struct {
	struct bgp_dest *dest;
	/* with the metric 1 and 2 */
	struct bgp_path_info *paths[2];
} routes[ROUTES];

/*
 * Two routes with a path of each metric from 1 on, for the neighbors with additional
 * paths: 10.1.0.0/24 is of no advertise-policy, 10.2.0.0/24 is.
 */
#define PATHS 3
static struct many {
	struct bgp_dest *dest;
	struct bgp_path_info *paths[PATHS];
} many, many_conditional;

static struct neighbor {
	struct peer *peer;
	struct peer_af *paf;
	/* the metric it has a route with, 0 for none */
	uint32_t metric[ROUTES];
	/* how often the packets named it since they were counted from 0 */
	unsigned int named[ROUTES];
	/* how often the packets announced a path with the metric, less how often one went */
	int paths[PATHS + 1];
} neighbors[NEIGHBORS];

static as_t asn = 65000;
static struct bgp *bgp;
static bool failed;

static bool conditional(size_t route)
{
	return route >= ROUTE_STATES;
}

static void result(const char *name, bool ok)
{
	printf("update group move, %s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static struct bgp_path_info *path_make(struct bgp_dest *dest, uint32_t metric, route_tag_t tag)
{
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_med(&attr, metric);
	attr.tag = tag;
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	return pi;
}

/* The selection of route ends with the path of metric, 0 for none, and tells the groups. */
static void route_becomes(size_t route, uint32_t metric)
{
	struct bgp_path_info *pi = metric ? routes[route].paths[metric - 1] : NULL;

	bgp_dest_select(routes[route].dest, pi);
	group_announce_route(bgp, AFI_IP, SAFI_UNICAST, routes[route].dest, pi);
}

static void route_named(struct neighbor *neighbor, struct stream *s, uint32_t metric)
{
	/* or the first octet of a path ID */
	uint8_t length = stream_getc(s);
	struct in_addr prefix = {};
	size_t route;

	if (bgp_addpath_encode_tx(neighbor->peer, AFI_IP, SAFI_UNICAST)) {
		/* the three octets behind the first one of the path ID, and the length */
		stream_forward_getp(s, 4);
		stream_get(&prefix, s, 3);
		assert(metric <= PATHS);
		if ((ntohl(prefix.s_addr) >> 16) & 0xff)
			neighbor->paths[metric]++;
		return;
	}
	assert(length == 24);
	stream_get(&prefix, s, 3);
	/* 10.0.N.0/24 */
	route = (ntohl(prefix.s_addr) >> 8) & 0xff;
	assert(route < ROUTES);
	neighbor->metric[route] = metric;
	neighbor->named[route]++;
}

/* An UPDATE of IPv4 unicast as neighbor reads it. */
static void packet_read(struct neighbor *neighbor, const struct stream *packet)
{
	struct stream *s = stream_dup(packet);
	uint32_t metric = 0;
	size_t end;

	stream_set_getp(s, BGP_HEADER_SIZE);
	end = stream_getw(s);
	for (end += stream_get_getp(s); stream_get_getp(s) < end;)
		route_named(neighbor, s, 0);
	end = stream_getw(s);
	for (end += stream_get_getp(s); stream_get_getp(s) < end;) {
		uint8_t flags = stream_getc(s), type = stream_getc(s);
		size_t length = CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN) ? stream_getw(s)
									: stream_getc(s);

		if (type == BGP_ATTR_MULTI_EXIT_DISC)
			metric = stream_getl(s);
		else
			stream_forward_getp(s, length);
	}
	while (STREAM_READABLE(s))
		route_named(neighbor, s, metric);
	stream_free(s);
}

/* All that is queued for the neighbor goes out. */
static void send_queued(struct neighbor *neighbor)
{
	struct peer_af *paf = neighbor->paf;

	while (true) {
		if (!paf->next_pkt_to_send->buffer && !subgroup_withdraw_packet(PAF_SUBGRP(paf)))
			subgroup_update_packet(PAF_SUBGRP(paf));
		if (!paf->next_pkt_to_send->buffer)
			return;
		packet_read(neighbor, paf->next_pkt_to_send->buffer);
		bpacket_queue_advance_peer(paf);
	}
}

static void send_all(size_t count)
{
	for (size_t i = 0; i < count; i++)
		send_queued(&neighbors[i]);
}

static void counts_from_0(void)
{
	for (size_t i = 0; i < NEIGHBORS; i++)
		memset(neighbors[i].named, 0, sizeof(neighbors[i].named));
}

static bool stop;

static void stop_now(struct event *e)
{
	stop = true;
}

/* What is asked for runs, for so many milliseconds. */
static void run_for(long ms)
{
	struct event event;

	stop = false;
	event_add_timer_msec(master, stop_now, NULL, ms, NULL);
	while (!stop && event_fetch(master, &event))
		event_call(&event);
}

/* The scan of conditional advertisement behind a change of the table, as its event runs it. */
static void scan(void)
{
	struct event ev = { .master = master, .arg = bgp };
	void (*scanner)(struct event *) = bgp->t_condition_check->func;

	neighbors[0].peer->advmap_table_change = true;
	event_cancel(&bgp->t_condition_check);
	scanner(&ev);
	walks_end();
}

/* The route that the condition asks for is there or not. The scan finds it. */
static void condition_becomes(bool met)
{
	policy_put("CONDITION", met ? "accept" : "reject");
}

/* The first count neighbors, without a route, in one group whose condition is met or not. */
static void begin(size_t count, bool met)
{
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer = neighbors[i].peer;

		update_group_remove_peer_afs(peer);
		bgp_stop_announce_route_timer(neighbors[i].paf);
		SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SEND_COMMUNITY);
		peer->advmap_config_change[AFI_IP][SAFI_UNICAST] = false;
		/* as for a session that is up: its routes wait for no End-of-RIB */
		UNSET_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_GR_WAIT_EOR);
		peer->filter[AFI_IP][SAFI_UNICAST].advmap.update_type = met ? UPDATE_TYPE_ADVERTISE
									    : UPDATE_TYPE_WITHDRAW;
		peer->connection->status = i < count ? Established : Idle;
		memset(neighbors[i].metric, 0, sizeof(neighbors[i].metric));
	}
	condition_becomes(met);
	for (size_t i = 0; i < ROUTES; i++)
		bgp_dest_select(routes[i].dest, NULL);
	for (size_t i = 0; i < count; i++)
		update_group_adjust_peer(neighbors[i].paf);
	assert((size_t)PAF_SUBGRP(neighbors[0].paf)->peer_count == count);
	counts_from_0();
}

/* All neighbors have the routes that were there before the change of each. */
static void table_sent(size_t count)
{
	for (size_t i = 0; i < ROUTES; i++)
		if (i % ROUTE_STATES != QUEUED_NEW)
			bgp_dest_select(routes[i].dest, routes[i].paths[0]);
	subgroup_announce_route(PAF_SUBGRP(neighbors[0].paf), false);
	walks_end();
	send_all(count);
	counts_from_0();
}

/* The changes, which stay in the queue. */
static void changes_queued(void)
{
	struct update_subgroup *subgrp = PAF_SUBGRP(neighbors[0].paf);

	for (size_t i = 0; i < ROUTES; i++)
		switch ((enum route_state)(i % ROUTE_STATES)) {
		case QUEUED_NEW:
			route_becomes(i, 1);
			break;
		case QUEUED_CHANGE:
			route_becomes(i, 2);
			break;
		case QUEUED_WITHDRAWAL:
			route_becomes(i, 0);
			break;
		case QUEUED_AGAIN:
			SET_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
			route_becomes(i, 1);
			UNSET_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
			break;
		case SENT:
		case ROUTE_STATES:
			break;
		}
}

/* The metric the neighbors are to have route with, 0 for none. */
static uint32_t metric_due(size_t route, bool met)
{
	if (conditional(route) && !met)
		return 0;
	switch ((enum route_state)(route % ROUTE_STATES)) {
	case SENT:
	case QUEUED_NEW:
	case QUEUED_AGAIN:
		return 1;
	case QUEUED_CHANGE:
		return 2;
	case QUEUED_WITHDRAWAL:
	case ROUTE_STATES:
		break;
	}
	return 0;
}

static bool tables_right(size_t count, bool met)
{
	bool ok = true;

	for (size_t i = 0; i < count; i++)
		for (size_t route = 0; route < ROUTES; route++) {
			uint32_t due = metric_due(route, met);

			if (neighbors[i].metric[route] == due)
				continue;
			ok = false;
			printf("  neighbor %zu, route %zu (%s%s): metric %u, not %u\n", i, route,
			       state_names[route % ROUTE_STATES],
			       conditional(route) ? ", conditional" : "",
			       neighbors[i].metric[route], due);
		}
	return ok;
}

/* The packets named each route of no advertise-policy as often as it was queued. */
static bool named_once(size_t count)
{
	bool ok = true;

	for (size_t i = 0; i < count; i++)
		for (size_t route = 0; route < ROUTE_STATES; route++) {
			unsigned int due = route != SENT;

			if (neighbors[i].named[route] == due)
				continue;
			ok = false;
			printf("  neighbor %zu, route %zu (%s): named %u times, not %u\n", i,
			       route, state_names[route], neighbors[i].named[route], due);
		}
	return ok;
}

/* The condition flips from met to !met with a full queue. */
static bool condition_flips(size_t count, bool met)
{
	begin(count, met);
	table_sent(count);
	changes_queued();
	condition_becomes(!met);
	scan();
	send_all(count);
	return tables_right(count, !met) & named_once(count);
}

/* The first neighbor alone moves, by a setting that changes nothing of these routes. */
static bool one_moves(size_t count)
{
	struct update_group *before;

	begin(count, true);
	table_sent(count);
	changes_queued();
	before = PAF_SUBGRP(neighbors[0].paf)->update_group;
	UNSET_FLAG(neighbors[0].peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SEND_COMMUNITY);
	update_group_adjust_peer(neighbors[0].paf);
	assert(PAF_SUBGRP(neighbors[0].paf)->update_group != before);
	send_all(count);
	return tables_right(count, true) & named_once(count);
}

/*
 * The first of two neighbors moves to a group whose export policy refuses the
 * routes that are not conditional: of these nothing that was queued goes out, and what the
 * neighbor has of them it loses. The route that was only sent stays, it is the
 * announcement of the table that takes it.
 */
static bool new_policy_refuses(void)
{
	struct bgp_filter *filter = &neighbors[0].peer->filter[AFI_IP][SAFI_UNICAST];
	bool ok = true;

	begin(2, true);
	table_sent(2);
	changes_queued();
	policy_put("EXPORT", "reject tag " STRINGIFY(TAG_OTHER) " accept");
	bgp_rmap_bind(&filter->map[RMAP_OUT], "EXPORT");
	update_group_adjust_peer(neighbors[0].paf);
	send_all(2);
	for (size_t route = 0; route < ROUTES; route++) {
		bool refused = !conditional(route) && route != SENT;

		if (neighbors[0].metric[route] != (refused ? 0 : metric_due(route, true)) ||
		    neighbors[1].metric[route] != metric_due(route, true)) {
			printf("  route %zu (%s%s): metrics %u and %u\n", route,
			       state_names[route % ROUTE_STATES], refused ? ", refused" : "",
			       neighbors[0].metric[route], neighbors[1].metric[route]);
			ok = false;
		}
	}
	if (neighbors[0].named[QUEUED_NEW]) {
		printf("  the new route was announced against the policy\n");
		ok = false;
	}
	bgp_rmap_bind(&filter->map[RMAP_OUT], NULL);
	return ok;
}

/* Both neighbors get so many of the best paths beside the best one, or 0 for all, up to limit. */
static void paths_wanted(struct neighbor *neighbor, uint16_t best, uint16_t limit)
{
	struct peer *peer = neighbor->peer;
	enum bgp_addpath_strat kind = best ? BGP_ADDPATH_BEST_SELECTED : BGP_ADDPATH_ALL;

	peer->addpath_type[AFI_IP][SAFI_UNICAST] = kind;
	peer->addpath_best_selected[AFI_IP][SAFI_UNICAST] = best;
	peer->addpath_paths_limit[AFI_IP][SAFI_UNICAST].receive = limit;
}

/* The neighbors have additional paths, and a group for a condition that is met or not. */
static void paths_begin(uint16_t best, uint16_t limit, bool met)
{
	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		SET_FLAG(neighbors[i].peer->af_cap[AFI_IP][SAFI_UNICAST],
			 PEER_CAP_ADDPATH_AF_TX_ADV | PEER_CAP_ADDPATH_AF_RX_RCV);
		paths_wanted(&neighbors[i], best, limit);
		memset(neighbors[i].paths, 0, sizeof(neighbors[i].paths));
	}
	bgp_addpath_type_changed(bgp);
	bgp_addpath_update_ids(bgp, many.dest, AFI_IP, SAFI_UNICAST);
	bgp_addpath_update_ids(bgp, many_conditional.dest, AFI_IP, SAFI_UNICAST);
	begin(NEIGHBORS, met);
}

static void paths_end(void)
{
	bgp_dest_select(many.dest, NULL);
	bgp_dest_select(many_conditional.dest, NULL);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer = neighbors[i].peer;

		update_group_remove_peer_afs(peer);
		paths_wanted(&neighbors[i], 0, 0);
		peer->addpath_type[AFI_IP][SAFI_UNICAST] = BGP_ADDPATH_NONE;
		UNSET_FLAG(peer->af_cap[AFI_IP][SAFI_UNICAST],
			   PEER_CAP_ADDPATH_AF_TX_ADV | PEER_CAP_ADDPATH_AF_RX_RCV);
	}
	bgp_addpath_type_changed(bgp);
}

/*
 * The best path went to the neighbor and so many others that it has due paths, each
 * once, and none was withdrawn. Which others a limit takes is the order of the table.
 */
static bool paths_right(size_t i, int due)
{
	const int *paths = neighbors[i].paths;
	bool ok = !paths[0] && paths[1] == 1 && paths[2] <= 1 && paths[3] <= 1 &&
		  paths[1] + paths[2] + paths[3] == due;

	if (!ok)
		printf("  neighbor %zu: %d withdrawn, announced %d, %d and %d times\n", i,
		       paths[0], paths[1], paths[2], paths[3]);
	return ok;
}

/*
 * Three paths of one route wait in the queue of two neighbors. The first one moves,
 * for it wants fewer paths now: by its limit, or by the number of best paths.
 */
static bool fewer_paths(uint16_t best, uint16_t limit, uint16_t new_best, uint16_t new_limit,
			int due)
{
	struct update_group *before;
	bool ok;

	paths_begin(best, limit, true);
	bgp_dest_select(many.dest, many.paths[0]);
	group_announce_route(bgp, AFI_IP, SAFI_UNICAST, many.dest, many.paths[0]);
	before = PAF_SUBGRP(neighbors[0].paf)->update_group;
	paths_wanted(&neighbors[0], new_best, new_limit);
	update_group_adjust_peer(neighbors[0].paf);
	assert(PAF_SUBGRP(neighbors[0].paf)->update_group != before);
	send_all(NEIGHBORS);
	ok = paths_right(0, due) & paths_right(1, PATHS);
	paths_end();
	return ok;
}

/* The condition becomes met: of the conditional route so many paths go out as are wanted. */
static bool conditional_paths(uint16_t best, uint16_t limit, int due)
{
	bool ok;

	paths_begin(best, limit, false);
	bgp_dest_select(many_conditional.dest, many_conditional.paths[0]);
	condition_becomes(true);
	scan();
	send_all(NEIGHBORS);
	ok = paths_right(0, due) & paths_right(1, due);
	paths_end();
	return ok;
}

/* The group still waits for the end of its coalesce time: it has not announced the table. */
static bool flips_while_coalescing(size_t count, bool met)
{
	bool ok;

	begin(count, met);
	for (size_t i = 0; i < ROUTES; i++)
		if (metric_due(i, true))
			bgp_dest_select(routes[i].dest, routes[i].paths[metric_due(i, true) - 1]);
	for (size_t i = 0; i < count; i++)
		subgroup_announce_all(PAF_SUBGRP(neighbors[i].paf));
	assert(event_is_scheduled(PAF_SUBGRP(neighbors[0].paf)->t_coalesce));
	condition_becomes(!met);
	scan();
	ok = true;
	for (size_t i = 0; i < count; i++)
		if (!event_is_scheduled(PAF_SUBGRP(neighbors[i].paf)->t_coalesce)) {
			printf("  neighbor %zu waits for no announcement of the table\n", i);
			ok = false;
		}
	run_for(5 * COALESCE_MS);
	send_all(count);
	return ok & tables_right(count, !met);
}

/* Every route is announced as it is, which changes nothing. */
static void announced_as_they_are(void)
{
	for (size_t i = 0; i < ROUTES; i++)
		if (bgp_dest_selected(routes[i].dest))
			group_announce_route(bgp, AFI_IP, SAFI_UNICAST, routes[i].dest,
					     bgp_dest_selected(routes[i].dest));
}

/* The packets named each route that was sent due[neighbor] times. */
static bool named_right(size_t count, const unsigned int due[NEIGHBORS], const char *when)
{
	bool ok = true;

	for (size_t i = 0; i < count; i++)
		for (size_t route = 0; route < ROUTES; route++) {
			unsigned int wanted = neighbors[i].metric[route] ? due[i] : 0;

			if (neighbors[i].named[route] == wanted)
				continue;
			ok = false;
			printf("  %s: neighbor %zu, route %zu named %u times, not %u\n", when, i,
			       route, neighbors[i].named[route], wanted);
		}
	counts_from_0();
	return ok;
}

static const unsigned int none[NEIGHBORS] = {};

/* Behind a flip of the condition, and behind a scan that finds it as it was. */
static bool nothing_again(size_t count, bool met)
{
	bool ok;

	begin(count, met);
	table_sent(count);
	scan();
	announced_as_they_are();
	send_all(count);
	ok = named_right(count, none, "a scan without a flip");
	condition_becomes(!met);
	scan();
	send_all(count);
	counts_from_0();
	announced_as_they_are();
	send_all(count);
	ok &= named_right(count, none, "behind the flip");
	scan();
	send_all(count);
	return ok & named_right(count, none, "a scan behind the flip");
}

/* The first asking neighbors ask for all routes again (ROUTE-REFRESH). */
static bool asked_for_again(size_t asking)
{
	const unsigned int due[NEIGHBORS] = { 1, asking == NEIGHBORS };
	bool ok;

	begin(NEIGHBORS, true);
	table_sent(NEIGHBORS);
	for (size_t i = 0; i < asking; i++)
		bgp_announce_route(neighbors[i].peer, AFI_IP, SAFI_UNICAST, true);
	announced_as_they_are();
	send_all(NEIGHBORS);
	ok = named_right(NEIGHBORS, none, "before the announcement");
	run_for(BGP_ANNOUNCE_ROUTE_DELAY_MS + 100);
	send_all(NEIGHBORS);
	ok &= named_right(NEIGHBORS, due, "the announcement");
	announced_as_they_are();
	send_all(NEIGHBORS);
	return ok & named_right(NEIGHBORS, none, "behind the announcement");
}

/*
 * The one that asks moves before its announcement, which stays its own: the group
 * it leaves is not asked for anything.
 */
static bool asks_and_moves(void)
{
	const unsigned int due[NEIGHBORS] = { 1, 0 };
	bool ok;

	begin(NEIGHBORS, true);
	table_sent(NEIGHBORS);
	bgp_announce_route(neighbors[0].peer, AFI_IP, SAFI_UNICAST, true);
	UNSET_FLAG(neighbors[0].peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SEND_COMMUNITY);
	update_group_adjust_peer(neighbors[0].paf);
	run_for(BGP_ANNOUNCE_ROUTE_DELAY_MS + 100);
	send_all(NEIGHBORS);
	ok = named_right(NEIGHBORS, due, "the announcement");
	announced_as_they_are();
	send_all(NEIGHBORS);
	return ok & named_right(NEIGHBORS, none, "behind the announcement");
}

/* A changed configuration announces the table to each of two neighbors: they share a subgroup again. */
static bool shared_after_configuration(void)
{
	begin(NEIGHBORS, true);
	table_sent(NEIGHBORS);
	for (size_t i = 0; i < NEIGHBORS; i++)
		neighbors[i].peer->advmap_config_change[AFI_IP][SAFI_UNICAST] = true;
	scan();
	send_all(NEIGHBORS);
	run_for(COALESCE_MS);
	return named_right(NEIGHBORS, none, "the announcement") &
	       (PAF_SUBGRP(neighbors[0].paf) == PAF_SUBGRP(neighbors[1].paf));
}

/* ---- the links of two neighbors ---- */

/* The two sessions with these links are in one update group of the family. NULL: on no link. */
static bool one_group(afi_t afi, safi_t safi, const char *first, const char *second)
{
	const char *const links[NEIGHBORS] = { first, second };
	const struct update_group *groups[NEIGHBORS];

	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer = neighbors[i].peer;
		struct peer_af *paf = peer_af_find(peer, afi, safi);

		memset(&peer->nexthop.link, 0, sizeof(peer->nexthop.link));
		if (links[i])
			assert(str2prefix(links[i], &peer->nexthop.link));
		update_group_adjust_peer(paf);
		groups[i] = PAF_SUBGRP(paf)->update_group;
	}
	return groups[0] == groups[1];
}

/*
 * The link of a session tells groups apart where it decides which routes the neighbor
 * gets: that of an external neighbor of a VPN family without a setting for the next hop.
 * A session whose link changes while it is up moves.
 */
static bool links_tell_apart(void)
{
	static const struct {
		afi_t afi;
		safi_t safi;
	} families[] = {
		{ AFI_IP, SAFI_UNICAST },	  { AFI_IP6, SAFI_UNICAST },
		{ AFI_IP, SAFI_LABELED_UNICAST }, { AFI_IP6, SAFI_LABELED_UNICAST },
		{ AFI_IP, SAFI_MPLS_VPN },	  { AFI_IP6, SAFI_MPLS_VPN },
	};
	static const uint64_t settings[] = { 0, PEER_FLAG_NEXTHOP_SELF,
					     PEER_FLAG_FORCE_NEXTHOP_SELF,
					     PEER_FLAG_NEXTHOP_UNCHANGED };
	/* one longer than the other, one of the other family, none */
	static const char *const others[] = { "10.0.2.0/24", "10.0.1.0/25", "2001:db8:1::/64",
					      NULL };
	bool ok = true;

	/* unicast and labeled unicast exclude each other */
	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		neighbors[i].peer->connection->status = Idle;
		peer_deactivate(neighbors[i].peer, AFI_IP, SAFI_UNICAST);
	}
	for (size_t n = 0; n < 2 * array_size(families) * array_size(settings); n++) {
		const afi_t afi = families[n % array_size(families)].afi;
		const safi_t safi = families[n % array_size(families)].safi;
		const size_t setting = n / array_size(families) % array_size(settings);
		const bool external = n < array_size(families) * array_size(settings);
		const bool decides = safi == SAFI_MPLS_VPN && !settings[setting] && external;
		uint64_t flags_before[NEIGHBORS];
		bool right;

		for (size_t i = 0; i < NEIGHBORS; i++) {
			struct peer *peer = neighbors[i].peer;

			update_group_remove_peer_afs(peer);
			peer->connection->status = Idle;
			peer_activate(peer, afi, safi);
			event_cancel(&peer->connection->t_start);
			peer->afc_nego[afi][safi] = 1;
			flags_before[i] = peer->af_flags[afi][safi];
			UNSET_FLAG(peer->af_flags[afi][safi], PEER_FLAG_NEXTHOP_UNCHANGED);
			SET_FLAG(peer->af_flags[afi][safi], settings[setting]);
			peer->as = external ? asn + 1 : asn;
			peer_sort(peer);
			peer->connection->status = Established;
		}
		right = one_group(afi, safi, "10.0.1.0/24", "10.0.1.0/24");
		for (size_t i = 0; i < array_size(others); i++)
			right &= one_group(afi, safi, "10.0.1.0/24", others[i]) != decides;
		/* they were apart, and come together on the other link and on none */
		right &= one_group(afi, safi, "10.0.2.0/24", "10.0.2.0/24");
		right &= one_group(afi, safi, NULL, NULL);
		if (!right) {
			printf("  %s %s, setting %zu, %s\n", afi2str(afi), safi2str(safi), setting,
			       external ? "external" : "internal");
			ok = false;
		}
		for (size_t i = 0; i < NEIGHBORS; i++) {
			struct peer *peer = neighbors[i].peer;

			update_group_remove_peer_afs(peer);
			peer->as = asn;
			peer_sort(peer);
			peer->af_flags[afi][safi] = flags_before[i];
			peer->connection->status = Idle;
			peer->afc_nego[afi][safi] = 0;
			peer_deactivate(peer, afi, safi);
		}
	}
	return ok;
}

static void many_make(struct many *route, const char *text, route_tag_t tag)
{
	struct prefix p;

	str2prefix(text, &p);
	route->dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	for (size_t i = 0; i < PATHS; i++)
		route->paths[i] = path_make(route->dest, i + 1, tag);
}

static void start(void)
{
	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	bgp->heuristic_coalesce = false;
	bgp->coalesce_time = COALESCE_MS;
	/* the packets are packed here, not by the event of a session */
	bgp->main_peers_update_hold = 1;

	policy_put("ADVERTISE", "accept tag " STRINGIFY(TAG_CONDITIONAL));
	policy_put("CONDITION", "accept");
	for (size_t i = 0; i < ROUTES; i++) {
		struct prefix p;

		str2prefix("10.0.0.0/24", &p);
		p.u.prefix4.s_addr |= htonl(i << 8);
		routes[i].dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
		for (size_t path = 0; path < 2; path++)
			routes[i].paths[path] = path_make(routes[i].dest, path + 1,
							  conditional(i) ? TAG_CONDITIONAL
									 : TAG_OTHER);
	}
	many_make(&many, "10.1.0.0/24", TAG_OTHER);
	many_make(&many_conditional, "10.2.0.0/24", TAG_CONDITIONAL);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer;
		char address[16];
		union sockunion su;

		snprintfrr(address, sizeof(address), "192.0.2.%zu", i + 2);
		str2sockunion(address, &su);
		peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
				   CONNECTION_OUTGOING);
		assert(peer);
		peer_activate(peer, AFI_IP, SAFI_UNICAST);
		peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
		peer_advertise_map_set(peer, AFI_IP, SAFI_UNICAST, "ADVERTISE", "CONDITION",
				       CONDITION_EXIST);
		neighbors[i].peer = peer;
		neighbors[i].paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);
		assert(neighbors[i].paf);
	}
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
	start();

	result("one neighbor, the condition is not met any more", condition_flips(1, true));
	result("one neighbor, the condition becomes met", condition_flips(1, false));
	result("two neighbors, the condition is not met any more", condition_flips(2, true));
	result("two neighbors, the condition becomes met", condition_flips(2, false));
	result("one neighbor, a setting", one_moves(1));
	result("one of two neighbors, a setting", one_moves(2));
	result("one of two neighbors, a policy that refuses", new_policy_refuses());
	result("one of two neighbors, its limit of paths goes from 3 to 1",
	       fewer_paths(0, 3, 0, 1, 1));
	result("one of two neighbors, a limit of paths is set", fewer_paths(0, 0, 0, 2, 2));
	result("one of two neighbors, fewer of the best paths", fewer_paths(2, 0, 1, 0, 2));
	result("the condition becomes met, a limit of 1 path", conditional_paths(0, 1, 1));
	result("the condition becomes met, one path beside the best", conditional_paths(1, 0, 2));
	result("the condition becomes met, all paths", conditional_paths(0, 0, PATHS));
	result("one neighbor, the table not announced yet", flips_while_coalescing(1, true));
	result("two neighbors, the table not announced yet", flips_while_coalescing(2, true));
	result("two neighbors, the table not announced yet, the condition becomes met",
	       flips_while_coalescing(2, false));

	result("nothing again, one neighbor, the condition was met", nothing_again(1, true));
	result("nothing again, one neighbor, it becomes met", nothing_again(1, false));
	result("nothing again, two neighbors, the condition was met", nothing_again(2, true));
	result("nothing again, two neighbors, it becomes met", nothing_again(2, false));
	result("one of two neighbors asks for all again", asked_for_again(1));
	result("both neighbors ask for all again", asked_for_again(2));
	result("one of two neighbors asks for all again and moves", asks_and_moves());
	result("two neighbors, the configuration changes, one subgroup",
	       shared_after_configuration());
	result("the link of a session, where it decides which routes go out", links_tell_apart());

	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		neighbors[i].peer->connection->status = Idle;
	}
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
