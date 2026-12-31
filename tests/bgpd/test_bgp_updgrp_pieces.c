// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The table goes to a group of receivers in pieces, and bgpd does something else
 * between two of them. Each neighbor is a table that is filled from the octets
 * of what bgpd writes to it, in the order it writes it: the updates, End-of-RIB
 * and EoRR. Of L2VPN EVPN the updates are counted alone.
 *
 * An event that asks for its next turn at once stands for a socket or a terminal
 * that has something to say. It looks at the walks each time it runs, and in the
 * middle of one it does what the case is about: a route changes before and behind
 * the place of the walk, a neighbor leaves or asks for all routes again.
 *
 * The case of an address of this router goes through each order of what can happen,
 * without the events: the address decides about the label beside it, and the routes
 * go out again, or are withdrawn, when it comes or goes.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "privs.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_eor_refresh.h"
#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define NEIGHBORS   4
#define ROUTES	    12000
#define COALESCE_MS 20
/* the most a case takes, also on a slow host */
#define LIMIT_MS 120000

static struct {
	struct bgp_dest *dest;
	/* with the metric 1 and 2 */
	struct bgp_path_info *paths[2];
} routes[ROUTES];

static struct neighbor {
	struct peer *peer;
	struct peer_af *paf;
	/* the metric it has a route with, 0 for none, and how often it was named */
	uint32_t metric[ROUTES];
	unsigned int named[ROUTES];
	size_t updates;
	/* End-of-RIB and EoRR, and the routes that were named by then */
	unsigned int eors, eorrs;
	size_t before_eor, before_eorr;
} neighbors[NEIGHBORS];

static as_t asn = 65000;
static struct bgp *bgp;
static bool failed;

/* there is no socket: what is queued for a neighbor stays there until it is read here */
void __wrap_bgp_writes_on(struct peer_connection *connection)
{
}

static void result(const char *name, bool ok)
{
	printf("table in pieces, %s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static bool wrong(const char *what)
{
	printf("  %s\n", what);
	return false;
}

/* The family for a neighbor whose session is down: the state alone says when it comes up. */
static void activate(struct peer *peer, afi_t afi, safi_t safi)
{
	peer_activate(peer, afi, safi);
	event_cancel(&peer->connection->t_start);
	peer->afc_nego[afi][safi] = 1;
}

static struct update_subgroup *subgroup(size_t neighbor)
{
	return PAF_SUBGRP(neighbors[neighbor].paf);
}

static struct bgp_path_info *path_make(struct bgp_dest *dest, uint32_t metric)
{
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_med(&attr, metric);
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

static uint32_t metric_now(size_t route)
{
	struct bgp_path_info *pi = bgp_dest_selected(routes[route].dest);

	return pi ? pi->attr->med : 0;
}

/* ---- what a neighbor reads ---- */

static void routes_named(struct neighbor *neighbor, struct stream *s, size_t end, uint32_t metric)
{
	while (stream_get_getp(s) < end) {
		uint8_t length = stream_getc(s);
		struct in_addr prefix = {};
		size_t route;

		assert(length == 24);
		stream_get(&prefix, s, 3);
		/* 10.X.Y.0/24 */
		route = (ntohl(prefix.s_addr) >> 8) & 0xffff;
		assert(route < ROUTES);
		neighbor->metric[route] = metric;
		neighbor->named[route]++;
	}
}

static size_t named_routes(const struct neighbor *neighbor)
{
	size_t count = 0;

	for (size_t i = 0; i < ROUTES; i++)
		count += !!neighbor->named[i];
	return count;
}

static void update_read(struct neighbor *neighbor, struct stream *s, size_t length)
{
	uint32_t metric = 0;
	size_t end;

	if (length == BGP_HEADER_SIZE + 4) {
		neighbor->eors++;
		neighbor->before_eor = named_routes(neighbor);
		return;
	}
	neighbor->updates++;
	end = stream_getw(s);
	routes_named(neighbor, s, stream_get_getp(s) + end, 0);
	end = stream_getw(s);
	for (end += stream_get_getp(s); stream_get_getp(s) < end;) {
		uint8_t flags = stream_getc(s), type = stream_getc(s);
		size_t octets = CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN) ? stream_getw(s)
									: stream_getc(s);

		if (type == BGP_ATTR_MULTI_EXIT_DISC)
			metric = stream_getl(s);
		else
			stream_forward_getp(s, octets);
	}
	routes_named(neighbor, s, length, metric);
}

/* What was written to the neighbor since it read last. */
static void reads(struct neighbor *neighbor)
{
	struct peer_connection *connection = neighbor->peer->connection;
	struct stream *s;

	while (true) {
		size_t length;
		uint8_t type;

		frr_with_mutex (&connection->io_mtx) {
			s = stream_fifo_pop(connection->obuf);
		}
		if (!s)
			return;
		stream_set_getp(s, BGP_MARKER_SIZE);
		length = stream_getw(s);
		type = stream_getc(s);
		if (type == BGP_MSG_UPDATE) {
			update_read(neighbor, s, length);
		} else if (type == BGP_MSG_ROUTE_REFRESH) {
			stream_getw(s);
			if (stream_getc(s) == BGP_ROUTE_REFRESH_EORR) {
				neighbor->eorrs++;
				neighbor->before_eorr = named_routes(neighbor);
			}
		}
		stream_free(s);
	}
}

/* ---- the event that wants to run all the time ---- */

static struct event *t_look;
static bool time_over;
/* the routes that were announced to all neighbors between two of its turns, the most and the last */
static size_t most, announced_before;
/* a neighbor was told of routes while the walk of its table went on */
static bool told_on_the_way[NEIGHBORS];
/* what the case does in the middle of the walk of neighbor 0, once */
static void (*in_the_middle)(void);

static size_t announced(size_t neighbor)
{
	return subgroup(neighbor) ? subgroup(neighbor)->adj_count : 0;
}

static void look(struct event *event)
{
	size_t now = 0;

	event_add_event(master, look, NULL, 0, &t_look);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		now += announced(i);
		reads(&neighbors[i]);
		told_on_the_way[i] |= subgroup(i) && bgp_walk_owes(&subgroup(i)->walk) &&
				      neighbors[i].updates;
	}
	if (now > announced_before)
		most = MAX(most, now - announced_before);
	announced_before = now;
	if (in_the_middle && announced(0) > ROUTES / 8 && announced(0) < ROUTES) {
		void (*act)(void) = in_the_middle;

		in_the_middle = NULL;
		act();
	}
}

static void time_is_over(struct event *event)
{
	time_over = true;
}

/* The events run until done(), false when it does not come. */
static bool run_until(bool (*done)(void))
{
	struct event *t_over = NULL;
	struct event event;

	time_over = false;
	event_add_timer_msec(master, time_is_over, NULL, LIMIT_MS, &t_over);
	event_add_event(master, look, NULL, 0, &t_look);
	while (!time_over && !done() && event_fetch(master, &event))
		event_call(&event);
	event_cancel(&t_over);
	event_cancel(&t_look);
	for (size_t i = 0; i < NEIGHBORS; i++)
		reads(&neighbors[i]);
	return !time_over;
}

/* ---- */

static void counts_from_0(void)
{
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct neighbor *neighbor = &neighbors[i];

		reads(neighbor);
		memset(neighbor->named, 0, sizeof(neighbor->named));
		neighbor->updates = neighbor->eors = neighbor->eorrs = 0;
		neighbor->before_eor = neighbor->before_eorr = 0;
	}
	most = 0;
	memset(told_on_the_way, 0, sizeof(told_on_the_way));
	announced_before = 0;
	for (size_t i = 0; i < NEIGHBORS; i++)
		announced_before += announced(i);
}

/*
 * The first count sessions come up. shared: the first two neighbors are of one update
 * group, the others are of one each.
 */
static void begin(size_t count, bool shared)
{
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer = neighbors[i].peer;

		update_group_remove_peer_afs(peer);
		reads(&neighbors[i]);
		UNSET_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST],
			   PEER_STATUS_EOR_SEND | PEER_STATUS_BORR_SEND | PEER_STATUS_EORR_SEND |
				   /* a session that is up waits for no End-of-RIB */
				   PEER_STATUS_GR_WAIT_EOR);
		peer->max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE -
					(shared && i < 2 ? 0 : i);
		peer->connection->status = i < count ? Established : Idle;
		memset(neighbors[i].metric, 0, sizeof(neighbors[i].metric));
	}
	for (size_t i = 0; i < ROUTES; i++)
		bgp_dest_select(routes[i].dest, routes[i].paths[0]);
	for (size_t i = 0; i < count; i++)
		update_group_adjust_peer(neighbors[i].paf);
	counts_from_0();
	for (size_t i = 0; i < count; i++)
		bgp_announce_peer(neighbors[i].peer);
}

static size_t up;

static bool all_have_eor(void)
{
	for (size_t i = 0; i < up; i++)
		if (!neighbors[i].eors)
			return false;
	return true;
}

/* The neighbors that are up have what the table says. */
static bool tables_right(void)
{
	bool ok = true;

	for (size_t i = 0; i < up; i++)
		for (size_t route = 0; route < ROUTES && ok; route++)
			if (neighbors[i].metric[route] != metric_now(route)) {
				printf("  neighbor %zu has route %zu with metric %u, the table with %u\n",
				       i, route, neighbors[i].metric[route], metric_now(route));
				ok = false;
			}
	return ok;
}

/* All sessions come up at once. */
static bool others_have_their_turn(void)
{
	bool ok;

	up = NEIGHBORS;
	begin(up, false);
	ok = run_until(all_have_eor) || wrong("no End-of-RIB");
	ok &= tables_right();
	if (most >= ROUTES) {
		printf("  %zu routes were announced before anything else had its turn\n", most);
		ok = false;
	}
	for (size_t i = 0; i < up; i++)
		if (neighbors[i].before_eor < ROUTES)
			ok = wrong("End-of-RIB came before the last route");
	return ok;
}

static bool acted;

/* One route the walk was at already, one it has before it, and one of each that goes. */
static void routes_change(void)
{
	const size_t changed[] = { 1, ROUTES - 2 }, gone[] = { 2, ROUTES - 3 };

	acted = true;
	for (size_t i = 0; i < array_size(changed); i++) {
		route_becomes(changed[i], 2);
		route_becomes(gone[i], 0);
	}
	/* the changed ones wait in the queue, whether the walk was there or not */
	for (size_t i = 0; i < array_size(changed); i++) {
		struct bgp_adj_out *adj;
		bool queued = false;

		RB_FOREACH (adj, bgp_adj_out_rb, &routes[changed[i]].dest->adj_out)
			if (adj->subgroup == subgroup(0))
				queued = adj->adv && adj->adv->baa && adj->adv->baa->attr->med == 2;
		acted &= queued || wrong("a changed route is left to the walk");
	}
}

static bool changes_go_out(void)
{
	bool ok;

	up = NEIGHBORS;
	acted = false;
	in_the_middle = routes_change;
	begin(up, false);
	ok = run_until(all_have_eor) || wrong("no End-of-RIB");
	ok &= acted || wrong("no change in the middle of a walk");
	in_the_middle = NULL;
	return ok & tables_right();
}

static bool writer_waits(size_t neighbor)
{
	return event_is_scheduled(neighbors[neighbor].peer->connection->t_generate_updgrp_packets);
}

/* The writer has its turns as long as it asks for one. */
static void writer_runs(size_t neighbor)
{
	struct peer_connection *connection = neighbors[neighbor].peer->connection;

	while (writer_waits(neighbor)) {
		struct event event = { .master = bm->master, .arg = connection, .yield = LONG_MAX };

		monotime(&event.real);
		event_cancel(&connection->t_generate_updgrp_packets);
		bgp_generate_updgrp_packets(&event);
	}
	reads(&neighbors[neighbor]);
}

#define PIECES 64

/*
 * Pieces of one route, and each route has the attributes of the one before the last. The
 * writer comes behind piece 1, 2, 4 and so on: two updates each time but for the first two.
 * It takes what is there by then and does not follow the walk. A route that changes does
 * not wait for the next of them, and a neighbor that asks again has it count anew.
 */
static bool packed_on_the_way(void)
{
	bool ok = true;

	begin(1, false);
	for (size_t i = 0; i < PIECES; i++)
		bgp_dest_select(routes[i].dest, routes[i].paths[i % 2]);
	subgroup_walk_now(subgroup(0));
	for (size_t i = 0; i < PIECES; i++) {
		walks_turn(true);
		writer_runs(0);
	}
	if (named_routes(&neighbors[0]) != PIECES)
		ok = wrong("the writer did not come behind the last of these pieces");
	if (neighbors[0].updates > 12) {
		printf("  %zu updates for %d routes with two sets of attributes\n",
		       neighbors[0].updates, PIECES);
		ok = false;
	}
	walks_turn(true);
	if (writer_waits(0))
		ok = wrong("the writer comes behind a piece that is not its turn");
	/* one that comes for something else, or is still at work */
	subgroup_trigger_write(subgroup(0));
	writer_runs(0);
	if (named_routes(&neighbors[0]) != PIECES)
		ok = wrong("the writer takes what waits for more routes");
	route_becomes(1, 1);
	if (!writer_waits(0))
		ok = wrong("a changed route waits for the walk");
	writer_runs(0);
	if (neighbors[0].metric[1] != 1)
		ok = wrong("the change is not out");
	/* asked again: as with a walk that begins, the first routes go out at once */
	subgroup_announce_route_now(subgroup(0), true);
	walks_turn(true);
	if (!writer_waits(0))
		ok = wrong("the first routes behind another request wait");
	writer_runs(0);

	up = 1;
	ok &= run_until(all_have_eor) || wrong("no End-of-RIB");
	return ok & tables_right();
}

/*
 * Behind piece 4 the writer may take four routes, all alike. It comes late: routes 4 and
 * 6, with other attributes, and route 5, like the first four, are queued by then. No
 * update begins with one of these three, but route 5 goes along with its like. The other
 * two wait for more routes, until one is withdrawn: they go out with it.
 */
static bool withdrawn_with_what_waits(void)
{
	const struct neighbor *neighbor = &neighbors[0];
	bool ok = true;

	begin(1, false);
	bgp_dest_select(routes[4].dest, routes[4].paths[1]);
	bgp_dest_select(routes[6].dest, routes[6].paths[1]);
	subgroup_walk_now(subgroup(0));
	for (size_t i = 0; i < 7; i++)
		walks_turn(true);
	writer_runs(0);
	if (neighbor->named[4] || neighbor->named[6])
		ok = wrong("an update begins with a route that waits for more");
	if (!neighbor->named[5] || named_routes(neighbor) != 5 || neighbor->updates != 1)
		ok = wrong("the routes that are alike are not in one update");

	route_becomes(1, 0);
	if (!writer_waits(0))
		ok = wrong("a withdrawn route waits for the walk");
	writer_runs(0);
	if (neighbor->metric[1])
		ok = wrong("the withdrawn route is still there");
	if (neighbor->metric[4] != 2 || neighbor->metric[6] != 2)
		ok = wrong("what is queued does not go out with a withdrawn route");

	up = 1;
	ok &= run_until(all_have_eor) || wrong("no End-of-RIB");
	return ok & tables_right();
}

static void first_leaves(void)
{
	acted = true;
	update_group_remove_peer_afs(neighbors[0].peer);
	neighbors[0].peer->connection->status = Idle;
}

static bool others_have_eor(void)
{
	for (size_t i = 1; i < up; i++)
		if (!neighbors[i].eors)
			return false;
	return true;
}

/* A session ends in the middle of the walk for it. */
static bool leaves_in_the_middle(void)
{
	bool ok;

	up = NEIGHBORS;
	acted = false;
	in_the_middle = first_leaves;
	begin(up, false);
	ok = run_until(others_have_eor) || wrong("no End-of-RIB");
	ok &= acted || wrong("the neighbor left in no walk");
	in_the_middle = NULL;
	memcpy(neighbors[0].metric, neighbors[1].metric, sizeof(neighbors[0].metric));
	return ok & tables_right();
}

static void second_moves(void)
{
	acted = subgroup(0) == subgroup(1) || wrong("the neighbors shared no subgroup");
	neighbors[1].peer->max_packet_size -= NEIGHBORS;
	update_group_adjust_peer(neighbors[1].paf);
	acted &= subgroup(0) != subgroup(1) || wrong("the neighbor did not move");
}

/* One of two neighbors comes to another update group in the middle of the walk for both. */
static bool moves_in_the_middle(void)
{
	bool ok;

	up = 2;
	acted = false;
	in_the_middle = second_moves;
	begin(up, true);
	ok = run_until(all_have_eor) || wrong("no End-of-RIB");
	ok &= acted || wrong("the neighbor moved in no walk");
	in_the_middle = NULL;
	for (size_t i = 0; i < up; i++)
		if (neighbors[i].before_eor < ROUTES)
			ok = wrong("End-of-RIB came before the last route");
	return ok & tables_right();
}

static bool refreshed(void)
{
	return neighbors[1].eorrs;
}

/* A neighbor that has the table asks for it again: EoRR is behind the last route of it. */
static bool refresh_ends_behind_the_walk(void)
{
	struct peer *peer = neighbors[1].peer;
	bool ok;

	up = NEIGHBORS;
	begin(up, true);
	ok = run_until(all_have_eor) || wrong("no End-of-RIB");
	counts_from_0();
	SET_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_BORR_SEND);
	bgp_announce_route(peer, AFI_IP, SAFI_UNICAST, true);
	ok &= run_until(refreshed) || wrong("no EoRR");
	if (neighbors[1].before_eorr != ROUTES) {
		printf("  EoRR came behind %zu of %d routes\n", neighbors[1].before_eorr, ROUTES);
		ok = false;
	}
	for (size_t route = 0; route < ROUTES && ok; route++)
		ok &= (neighbors[1].named[route] == 1 && !neighbors[0].named[route]) ||
		      wrong("a route goes out twice, or to the neighbor that did not ask");
	if (most >= ROUTES)
		ok = wrong("nothing else had its turn");
	/* there is no other walk that takes a turn in between */
	if (!told_on_the_way[1])
		ok = wrong("no route goes out before the walk is over");
	return ok & tables_right();
}

static bool shared_again(void)
{
	return subgroup(0) == subgroup(1);
}

/* The newest route is one of the first: the versions agree long before the walk ends. */
static void newest_is_first(void)
{
	route_becomes(1, 2);
}

static bool newest_is_out(void)
{
	return neighbors[0].metric[1] == 2 && neighbors[1].metric[1] == 2;
}

/* Both neighbors of an update group ask for the table again, at different times. */
static bool merge_behind_the_walk(void)
{
	bool ok;

	up = 2;
	begin(up, true);
	ok = run_until(all_have_eor) || wrong("no End-of-RIB");
	ok &= shared_again() || wrong("the neighbors share no subgroup");
	newest_is_first();
	run_until(newest_is_out);
	counts_from_0();
	bgp_announce_route(neighbors[1].peer, AFI_IP, SAFI_UNICAST, true);
	event_cancel(&neighbors[1].paf->t_announce_route);
	peer_af_announce_route(neighbors[1].paf, 0);
	if (shared_again())
		ok = wrong("the walk was over before anything else had its turn");
	route_becomes(ROUTES - 2, 2);
	ok &= run_until(shared_again) || wrong("they never share a subgroup again");
	if (named_routes(&neighbors[1]) != ROUTES) {
		printf("  they merged behind %zu of %d routes\n", named_routes(&neighbors[1]),
		       ROUTES);
		ok = false;
	}
	return ok & tables_right();
}

/* ---- the place of the walk and its mark, one destination at a time ---- */

#define PLACES 9

/* The destinations of a family without a path, in the order bgp_family_tables_walk() has them. */
static struct place {
	uint8_t rib;
	struct prefix_rd rd;
	struct bgp_dest *dest;
} places[PLACES];
static size_t places_count;

static void place_make(struct bgp_table *rib, uint8_t number, const char *text)
{
	struct prefix p;

	str2prefix(text, &p);
	assert(places_count < PLACES);
	places[places_count++] = (struct place){ .rib = number, .dest = bgp_node_get(rib, &p) };
}

static bool rib_places(struct bgp_table *table, safi_t rib_safi, void *arg)
{
	const safi_t *safi = arg;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		assert(places_count < PLACES);
		places[places_count++] = (struct place){
			.rib = *safi == SAFI_LABELED_UNICAST && rib_safi == *safi,
			.rd = table->rd,
			.dest = dest,
		};
	}
	return false;
}

/* The walk of subgrp has turns of one destination. false: it was not at the one that is due. */
static bool stands_at(const struct update_subgroup *subgrp, const struct place *due)
{
	const struct subgroup_walk_place *now = &subgrp->walk_place;

	return now->key.set && now->rib == due->rib &&
	       !memcmp(now->key.rd.val, due->rd.val, sizeof(due->rd.val)) &&
	       prefix_same(&now->key.p, bgp_dest_get_prefix(due->dest));
}

/* The table is asked for again behind asked destinations: the rest, then those once more. */
static bool walk_with_mark(struct update_subgroup *subgrp, size_t asked)
{
	size_t at;

	subgroup_announce_route(subgrp, false);
	for (at = 0; at < asked; at++) {
		walks_turn(true);
		if (!stands_at(subgrp, &places[at]))
			return false;
	}
	subgroup_announce_route(subgrp, false);
	for (; at < places_count; at++) {
		walks_turn(true);
		if (!stands_at(subgrp, &places[at]))
			return false;
	}
	/* the end of the table */
	walks_turn(true);
	for (at = 0; at < asked; at++) {
		if (!bgp_walk_owes(&subgrp->walk))
			return false;
		walks_turn(true);
		if (!stands_at(subgrp, &places[at]))
			return false;
	}
	/* the first one behind the mark, or the end again */
	if (asked)
		walks_turn(true);
	return !bgp_walk_owes(&subgrp->walk) && !subgrp->walk_place.key.set &&
	       !subgrp->walk_mark.key.set;
}

static bool places_right(afi_t afi, safi_t safi)
{
	struct peer *peer = neighbors[0].peer;
	struct peer_af *paf;
	bool ok = true;

	peer->connection->status = Established;
	peer_activate(peer, afi, safi);
	peer->afc_nego[afi][safi] = 1;
	paf = peer_af_find(peer, afi, safi);
	update_group_adjust_peer(paf);
	places_count = 0;
	bgp_family_tables_walk(bgp, afi, safi, rib_places, &safi);
	ok = places_count > 3;
	for (size_t asked = 0; asked <= places_count; asked++)
		if (!walk_with_mark(PAF_SUBGRP(paf), asked)) {
			printf("  asked again behind %zu of %zu destinations\n", asked,
			       places_count);
			ok = false;
		}
	update_group_remove_peer_afs(peer);
	peer->afc_nego[afi][safi] = 0;
	peer_deactivate(peer, afi, safi);
	peer->connection->status = Idle;
	return ok;
}

static bool labeled_unicast_places(void)
{
	struct bgp_table *const unicast = bgp->rib[AFI_IP6][SAFI_UNICAST];
	struct bgp_table *const labeled = bgp->rib[AFI_IP6][SAFI_LABELED_UNICAST];
	struct bgp_dest *made[6];
	bool ok;

	places_count = 0;
	place_make(unicast, 0, "2001:db8::/32");
	place_make(unicast, 0, "2001:db8:1::/48");
	place_make(unicast, 0, "2001:db8:2::/48");
	place_make(labeled, 1, "2001:db8::/32");
	place_make(labeled, 1, "2001:db8:1:1::/64");
	place_make(labeled, 1, "2001:db8:3::/48");
	for (size_t i = 0; i < array_size(made); i++)
		made[i] = places[i].dest;
	ok = places_right(AFI_IP6, SAFI_LABELED_UNICAST);
	for (size_t i = 0; i < array_size(made); i++)
		bgp_dest_unlock_node(made[i]);
	return ok;
}

static bool vpn_places(void)
{
	struct bgp_dest *made[6];
	bool ok;

	for (size_t i = 0; i < array_size(made); i++) {
		static const char *const texts[] = { "10.0.0.0/8", "10.0.1.0/24" };
		struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64 };
		struct prefix p;

		/* the RDs come in another order than they go */
		rd.val[7] = 3 - i / 2;
		str2prefix(texts[i % 2], &p);
		made[i] = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN,
					   &p, &rd);
	}
	ok = places_right(AFI_IP, SAFI_MPLS_VPN);
	for (size_t i = 0; i < array_size(made); i++)
		bgp_dest_unlock_node(made[i]);
	return ok;
}

static struct peer *evpn_neighbor(void)
{
	return neighbors[0].peer;
}

static bool evpn_said, evpn_said_early;

/* The EVPN routes are read and the writer rests. */
static bool evpn_written(void)
{
	const struct peer_connection *connection = evpn_neighbor()->connection;

	if (connection->evpn_routes_out && !evpn_said) {
		evpn_said = true;
		reads(&neighbors[0]);
		evpn_said_early = neighbors[0].updates < 2;
	}
	return neighbors[0].updates >= 2 &&
	       !event_is_scheduled(connection->t_generate_updgrp_packets);
}

/*
 * The first EVPN routes go to a neighbor that has End-of-RIB already, as where EVPN
 * comes to an instance whose sessions are up. The writer hands over one packet and
 * stops: behind the last one it finds out that there is no other.
 */
static bool evpn_routes_out_behind_the_last(void)
{
	struct peer *peer = evpn_neighbor();
	uint32_t quanta = bgp->wpkt_quanta;
	struct bgp_dest *made[2];
	struct peer_af *paf;
	bool ok = true;

	for (size_t i = 0; i < array_size(made); i++) {
		struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64 };
		struct prefix p = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };

		rd.val[7] = i + 1;
		p.u.prefix_evpn.route_type = BGP_EVPN_IMET_ROUTE;
		str2ipaddr("192.0.2.1", &p.u.prefix_evpn.imet_addr.ip);
		made[i] = bgp_afi_node_get(bgp->rib[AFI_L2VPN][SAFI_EVPN], AFI_L2VPN, SAFI_EVPN,
					   &p, &rd);
		/* another MED, so a packet of its own */
		bgp_dest_select(made[i], path_make(made[i], i + 1));
	}
	bgp->wpkt_quanta = 1;
	/* another family on a session that is up ends it */
	update_group_remove_peer_afs(peer);
	peer->connection->status = Idle;
	activate(peer, AFI_L2VPN, SAFI_EVPN);
	peer->connection->status = Established;
	peer->connection->evpn_routes_out = false;
	UNSET_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_GR_WAIT_EOR);
	SET_FLAG(peer->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_EOR_SEND);
	paf = peer_af_find(peer, AFI_L2VPN, SAFI_EVPN);
	counts_from_0();
	update_group_adjust_peer(paf);
	bgp_announce_peer(peer);

	ok = run_until(evpn_written) || wrong("the EVPN routes do not go out");
	if (!peer->connection->evpn_routes_out)
		ok = wrong("nobody is told that they are out");
	if (evpn_said_early)
		ok = wrong("they are said to be out before the last one is");

	bgp->wpkt_quanta = quanta;
	update_group_remove_peer_afs(peer);
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	peer_deactivate(peer, AFI_L2VPN, SAFI_EVPN);
	peer->connection->status = Idle;
	for (size_t i = 0; i < array_size(made); i++)
		bgp_dest_unlock_node(made[i]);
	return ok;
}

/* ---- an address of this router comes and goes between two pieces ---- */

#define PAIR_V4	       "192.0.2.77"
#define PAIR_V6	       "2001:db8:77::1"
#define OWN_LABEL      1000
#define RECEIVED_LABEL 2000

/*
 * What the routes have to do with the address: a policy names it as their next hop, it
 * is the one they came with, or neither. The policy knows them by their metric.
 */
enum pair_route { NAMED, OTHER, NAMED_TOO, CAME_WITH_IT, PAIR_ROUTES };

#define METRIC_NAMED	  1
#define METRIC_NAMED_TOO  2
#define METRIC_AS_IT_CAME 3

/* A route as a neighbor has it, all 0 for none. */
struct pair {
	/* its next hop is the address that comes and goes */
	bool address;
	uint32_t label;
	uint32_t metric;
	/* BoRR came, and the route has not come again since */
	bool stale;
};

/* What happens, one after the other, in each order there is. */
enum pair_event {
	/* the address becomes one of this router, or is one no more */
	ADDRESS,
	/* the time that the first or the second neighbor waits for its table is over */
	FIRST_ASKS,
	SECOND_ASKS,
	/* the walk that has its turn is at one destination more, or all walks end */
	PIECE,
	WALKS,
	WRITERS,
	/* the best path of a route is another one */
	CHANGE,
	/* the session of the second neighbor ends and comes up again */
	SESSION,
	/* the first neighbor asks for a refresh */
	REFRESH,
	/* the stored routes of the first neighbor are read again, and that is over */
	REPLAY,
	REPLAY_ENDS,
};

static const enum pair_event address_events[] = {
	ADDRESS, FIRST_ASKS, SECOND_ASKS, PIECE, WALKS, WRITERS, CHANGE, SESSION,
};
static const enum pair_event replay_events[] = {
	ADDRESS, FIRST_ASKS, SECOND_ASKS, WALKS, WRITERS, REFRESH, REPLAY, REPLAY_ENDS,
};

/* each order of so many events, those without one that finds nothing to do */
#define PAIR_DEPTH 5

static struct pairs {
	const char *name;
	afi_t afi;
	safi_t safi;
	const char *address;
	struct bgp_dest *dests[PAIR_ROUTES];
	/* of the first route, with two metrics that the policy names */
	struct bgp_path_info *paths[2];
	struct peer_af *pafs[2];
	/* what the two neighbors have */
	struct pair has[2][PAIR_ROUTES];
	/* the first one was owed the table since the reads of its stored routes began */
	bool waits;
	/* and EoRR came before they ended */
	bool early;
	bool is_own;
	bool second_writes_first;
} pair_families[] = {
	{ "VPN", AFI_IP, SAFI_MPLS_VPN, PAIR_V4 },
	{ "labeled unicast", AFI_IP6, SAFI_LABELED_UNICAST, PAIR_V6 },
};

static struct bgp_path_info *pair_path(const struct pairs *pairs, struct peer *from, size_t route,
				       uint32_t metric)
{
	struct bgp_labels labels = { .num_labels = 1 };
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	if (pairs->afi == AFI_IP) {
		inet_pton(AF_INET, route == CAME_WITH_IT ? PAIR_V4 : "192.0.2.7",
			  &attr.mp_nexthop_global_in);
		attr.nexthop = attr.mp_nexthop_global_in;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	} else {
		inet_pton(AF_INET6, route == CAME_WITH_IT ? PAIR_V6 : "2001:db8::7",
			  &attr.mp_nexthop_global);
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	bgp_attr_set_med(&attr, metric);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, from, bgp_attr_intern(&attr),
		       pairs->dests[route]);
	encode_label(RECEIVED_LABEL, &labels.label[0]);
	bgp_set_valid_label(&labels.label[0]);
	bgp_path_info_extra_get(pi)->labels = bgp_labels_intern(&labels);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(pairs->dests[route], pi);
	return pi;
}

static uint32_t pair_metric(const struct pairs *pairs, size_t route)
{
	return bgp_dest_selected(pairs->dests[route])->attr->med;
}

/* The table that each neighbor is due by now, from RFC 8277, section 3.2. */
static struct pair pair_due(const struct pairs *pairs, size_t route)
{
	struct pair due = { .label = RECEIVED_LABEL, .metric = pair_metric(pairs, route) };

	if (route == OTHER)
		return due;
	due.address = true;
	if (!pairs->is_own)
		return due;
	/* no label of this router is bound to a VPN route: nothing goes out */
	if (pairs->safi == SAFI_MPLS_VPN)
		return (struct pair){};
	due.label = OWN_LABEL;
	return due;
}

static void pairs_named(const struct pairs *pairs, struct pair *has, struct stream *s, size_t end,
			struct pair pair)
{
	const bool vpn = pairs->safi == SAFI_MPLS_VPN;

	while (stream_get_getp(s) < end) {
		mpls_label_t label;
		uint8_t route;

		stream_getc(s);
		stream_get(&label, s, BGP_LABEL_BYTES);
		/* 10.9.X.0/24 behind the RD, or 2001:db8:X::/48 */
		stream_forward_getp(s, vpn ? RD_BYTES + 2 : 5);
		route = stream_getc(s);
		assert(route < PAIR_ROUTES);
		if (pair.metric)
			pair.label = decode_label(&label);
		has[route] = pair;
	}
}

static void pairs_update_read(const struct pairs *pairs, struct pair *has, struct stream *s)
{
	struct pair pair = {};
	size_t reach = 0, reach_end = 0, end;

	stream_forward_getp(s, stream_getw(s));
	end = stream_getw(s);
	for (end += stream_get_getp(s); stream_get_getp(s) < end;) {
		uint8_t flags = stream_getc(s), type = stream_getc(s);
		size_t octets = CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN) ? stream_getw(s)
									: stream_getc(s);
		size_t next = stream_get_getp(s) + octets;

		if (type == BGP_ATTR_MULTI_EXIT_DISC) {
			pair.metric = stream_getl(s);
		} else if (type == BGP_ATTR_MP_UNREACH_NLRI) {
			stream_forward_getp(s, 3);
			pairs_named(pairs, has, s, next, (struct pair){});
		} else if (type == BGP_ATTR_MP_REACH_NLRI) {
			reach = stream_get_getp(s);
			reach_end = next;
		}
		stream_set_getp(s, next);
	}
	if (reach) {
		const size_t length = pairs->afi == AFI_IP ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
		uint8_t hop[IPV6_MAX_BYTELEN], address[IPV6_MAX_BYTELEN];
		uint8_t hop_length;

		inet_pton(afi2family(pairs->afi), pairs->address, address);
		stream_set_getp(s, reach + 3);
		hop_length = stream_getc(s);
		stream_forward_getp(s, pairs->safi == SAFI_MPLS_VPN ? RD_BYTES : 0);
		stream_get(hop, s, length);
		pair.address = !memcmp(hop, address, length);
		stream_set_getp(s, reach + 4 + hop_length + 1);
		pairs_named(pairs, has, s, reach_end, pair);
	}
}

static void pairs_read(struct pairs *pairs, size_t neighbor)
{
	struct peer_connection *connection = neighbors[neighbor].peer->connection;
	struct pair *has = pairs->has[neighbor];
	struct stream *s;

	while ((s = stream_fifo_pop(connection->obuf))) {
		uint8_t type = stream_getc_from(s, BGP_HEADER_SIZE - 1);

		stream_set_getp(s, BGP_HEADER_SIZE);
		if (type == BGP_MSG_UPDATE)
			pairs_update_read(pairs, has, s);
		/* EoRR: what did not come again goes (RFC 7313, section 4) */
		if (type == BGP_MSG_ROUTE_REFRESH &&
		    stream_getc_from(s, BGP_HEADER_SIZE + 2) == BGP_ROUTE_REFRESH_EORR) {
			for (size_t route = 0; route < PAIR_ROUTES; route++)
				if (has[route].stale)
					has[route] = (struct pair){};
			pairs->early |= pairs->waits;
		}
		stream_free(s);
	}
}

/* What waits for a time has it now. false: nothing waits. */
static bool time_comes(struct event **waits)
{
	struct event event;

	if (!event_is_scheduled(*waits))
		return false;
	event = **waits;
	event.yield = LONG_MAX;
	event_cancel(waits);
	event_call(&event);
	return true;
}

/* The neighbor is written what is queued for it. */
static bool pairs_written(struct pairs *pairs, size_t neighbor)
{
	struct peer_connection *connection = neighbors[neighbor].peer->connection;
	bool any = false;

	while (time_comes(&connection->t_routeadv) ||
	       time_comes(&connection->t_generate_updgrp_packets))
		any = true;
	pairs_read(pairs, neighbor);
	return any;
}

static bool pairs_merge(struct pairs *pairs)
{
	bool any = false;

	/* a subgroup that merges is gone behind it */
	for (size_t i = 0; i < array_size(pairs->pafs); i++)
		any |= time_comes(&PAF_SUBGRP(pairs->pafs[i])->t_merge_check);
	return any;
}

static bool pairs_writers(struct pairs *pairs)
{
	const size_t first = pairs->second_writes_first;
	bool any = pairs_written(pairs, first);

	any |= pairs_written(pairs, !first);
	return any | pairs_merge(pairs);
}

static void address_turns(struct pairs *pairs)
{
	struct interface link = { .name = "link" };
	struct prefix p;
	struct connected on = { .ifp = &link, .address = &p };

	assert(str2prefix(pairs->address, &p));
	pairs->is_own = !pairs->is_own;
	if (pairs->is_own)
		bgp_connected_add(bgp, &on);
	else
		bgp_connected_delete(bgp, &on);
}

/* false: there was nothing to do. */
static bool pair_event_comes(struct pairs *pairs, enum pair_event event)
{
	struct peer *first = neighbors[0].peer, *second = neighbors[1].peer;
	struct bgp_table *rib = bgp->rib[pairs->afi][bgp_rib_safi(pairs->safi)];

	pairs->waits |= event_is_scheduled(rib->soft_reconfig_thread) &&
			pairs->pafs[0]->owed.what != BGP_OWED_NOTHING;
	switch (event) {
	case ADDRESS:
		address_turns(pairs);
		return true;
	case FIRST_ASKS:
		return time_comes(&pairs->pafs[0]->t_announce_route);
	case SECOND_ASKS:
		return time_comes(&pairs->pafs[1]->t_announce_route);
	case PIECE:
		if (!bgp_walk_turns_count(&bm->walk_turns))
			return false;
		walks_turn(true);
		return true;
	case WALKS:
		if (!bgp_walk_turns_count(&bm->walk_turns))
			return false;
		walks_end();
		return true;
	case WRITERS:
		return pairs_writers(pairs);
	case CHANGE:
		bgp_dest_select(pairs->dests[NAMED],
				pairs->paths[pair_metric(pairs, NAMED) == METRIC_NAMED]);
		bgp_bump_version(pairs->dests[NAMED]);
		group_announce_route(bgp, pairs->afi, pairs->safi, pairs->dests[NAMED],
				     bgp_dest_selected(pairs->dests[NAMED]));
		return true;
	case SESSION:
		bgp_announce_route_end(pairs->pafs[1]);
		update_group_remove_peer_afs(second);
		pairs_written(pairs, 1);
		memset(pairs->has[1], 0, sizeof(pairs->has[1]));
		update_group_adjust_peer(pairs->pafs[1]);
		bgp_announce_peer(second);
		return true;
	case REFRESH:
		for (size_t route = 0; route < PAIR_ROUTES; route++)
			pairs->has[0][route].stale = !!pairs->has[0][route].metric;
		SET_FLAG(first->af_sflags[pairs->afi][pairs->safi], PEER_STATUS_BORR_SEND);
		bgp_announce_route(first, pairs->afi, pairs->safi, true);
		return true;
	case REPLAY:
		assert(bgp_soft_reconfig_in(first, pairs->afi, pairs->safi));
		return true;
	case REPLAY_ENDS:
		if (!event_is_scheduled(rib->soft_reconfig_thread))
			return false;
		pairs->waits = false;
		while (time_comes(&rib->soft_reconfig_thread))
			;
		return true;
	}
	assert(!"no such event");
	return false;
}

/* one defect makes many orders wrong: how many routes are written of them */
static unsigned int faults_said;

/* All that waits is done. What the neighbors have by then is what they are due. */
static bool pairs_right(struct pairs *pairs)
{
	bool ok, any;

	do {
		any = false;
		for (enum pair_event event = FIRST_ASKS; event <= WRITERS; event++)
			any |= pair_event_comes(pairs, event);
		any |= pair_event_comes(pairs, REPLAY_ENDS);
	} while (any);
	ok = !pairs->early;
	if (pairs->early && faults_said++ < 5)
		printf("  %s, EoRR came before the stored routes were read\n", pairs->name);
	pairs->early = false;
	for (size_t i = 0; i < array_size(pairs->has); i++)
		for (size_t route = 0; route < PAIR_ROUTES; route++) {
			const struct pair *has = &pairs->has[i][route];
			const struct pair due = pair_due(pairs, route);

			if (has->address == due.address && has->label == due.label &&
			    has->metric == due.metric && !has->stale)
				continue;
			ok = false;
			if (faults_said++ < 5)
				printf("  %s, neighbor %zu, route %zu: label %u metric %u%s%s, due is label %u metric %u%s\n",
				       pairs->name, i, route, has->label, has->metric,
				       has->address ? " beside the address" : "",
				       has->stale ? " from before BoRR" : "", due.label,
				       due.metric, due.address ? " beside the address" : "");
		}
	return ok;
}

/* Each order of the events in so many, number has them as its digits, the first one in front. */
static bool pair_orders(struct pairs *pairs, const enum pair_event *so_many, size_t kinds)
{
	static const char *const texts[] = {
		[ADDRESS] = "address",
		[FIRST_ASKS] = "first asks",
		[SECOND_ASKS] = "second asks",
		[PIECE] = "piece",
		[WALKS] = "walks",
		[WRITERS] = "writers",
		[CHANGE] = "other route",
		[SESSION] = "session",
		[REFRESH] = "refresh for the first",
		[REPLAY] = "stored routes of the first",
		[REPLAY_ENDS] = "end of the stored routes",
	};
	unsigned int faults = 0, apart = 0, orders = 0, all = 1;

	for (size_t i = 0; i < PAIR_DEPTH; i++)
		all *= kinds;
	for (unsigned int number = 0; number < all;) {
		unsigned int place = all / kinds, step = 1;
		enum pair_event events[PAIR_DEPTH];
		size_t count = 0;

		while (count < PAIR_DEPTH) {
			events[count] = so_many[number / place % kinds];
			/* no order that begins like this one is another one than a shorter one */
			if (!pair_event_comes(pairs, events[count++])) {
				step = place;
				break;
			}
			place /= kinds;
		}
		number += step - number % step;
		orders++;
		if (pairs_right(pairs)) {
			apart += PAF_SUBGRP(pairs->pafs[0]) != PAF_SUBGRP(pairs->pafs[1]);
			continue;
		}
		if (faults++ < 5) {
			printf("  %s, the address is %s now, behind:", pairs->name,
			       pairs->is_own ? "this router's" : "another router's");
			for (size_t i = 0; i < count; i++)
				printf(" %s,", texts[events[i]]);
			printf(" the neighbors %s\n",
			       PAF_SUBGRP(pairs->pafs[0]) == PAF_SUBGRP(pairs->pafs[1])
				       ? "share a subgroup"
				       : "have one each");
		}
		/* from a right table on */
		for (size_t i = 0; i < array_size(pairs->pafs); i++)
			bgp_announce_route(neighbors[i].peer, pairs->afi, pairs->safi, true);
		pairs_right(pairs);
	}
	if (faults)
		printf("  %s: %u of %u orders\n", pairs->name, faults, orders);
	if (apart)
		printf("  %s: the neighbors share no subgroup behind %u of %u orders\n",
		       pairs->name, apart, orders);
	return !faults && !apart && orders > all / 100;
}

/* The same while the first neighbor asks for a refresh and has its stored routes read again. */
static bool replays_hold;

/* The two neighbors, internal ones, are of one update group. */
static bool pairs_of_family(struct pairs *pairs, struct peer *from)
{
	const uint32_t coalesce_time = bgp->coalesce_time;
	const uint32_t metrics[PAIR_ROUTES] = { METRIC_NAMED, METRIC_AS_IT_CAME, METRIC_NAMED_TOO,
						METRIC_AS_IT_CAME };
	struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64, .val = { [7] = 9 } };
	struct bgp_nexthop_cache *entry;
	struct bgp_path_info *path;
	struct prefix p;
	bool ok;

	bgp->coalesce_time = 0;
	policy_put("PAIR", pairs->afi == AFI_IP
				   ? "accept metric 3 accept next-hop-and-label " PAIR_V4
				   : "accept metric 3 accept next-hop-and-label " PAIR_V6);
	/* in front of the routes: all that are there wait for the best path behind it */
	for (size_t i = 0; i < array_size(pairs->pafs); i++) {
		struct peer *peer = neighbors[i].peer;

		peer->max_packet_size = BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE;
		peer->connection->status = Idle;
		activate(peer, pairs->afi, pairs->safi);
		bgp_rmap_bind(&peer->filter[pairs->afi][pairs->safi].map[RMAP_OUT], "PAIR");
		pairs->pafs[i] = peer_af_find(peer, pairs->afi, pairs->safi);
	}
	assert(str2prefix(pairs->address, &p));
	entry = bnc_new(&bgp->nexthop_cache_table[pairs->afi], &p, 0, 0, false, false);
	entry->bgp = bgp;
	for (size_t i = 0; i < PAIR_ROUTES; i++) {
		assert(str2prefix(pairs->afi == AFI_IP ? "10.9.0.0/24" : "2001:db8::/48", &p));
		if (pairs->afi == AFI_IP)
			p.u.prefix4.s_addr |= htonl(i << 8);
		else
			p.u.prefix6.s6_addr[5] = i;
		pairs->dests[i] = bgp_afi_node_get(bgp->rib[pairs->afi][pairs->safi], pairs->afi,
						   pairs->safi, &p, &rd);
		encode_label(OWN_LABEL, &pairs->dests[i]->local_label);
		bgp_set_valid_label(&pairs->dests[i]->local_label);
		path = pair_path(pairs, from, i, metrics[i]);
		bgp_dest_select(pairs->dests[i], path);
		/* a subgroup that has the table is told from a new one by it */
		bgp_bump_version(pairs->dests[i]);
		if (i == NAMED) {
			pairs->paths[0] = path;
			pairs->paths[1] = pair_path(pairs, from, i, METRIC_NAMED_TOO);
		} else if (i == CAME_WITH_IT) {
			path_nh_map(path, entry, true);
		}
	}
	for (size_t i = 0; i < array_size(pairs->pafs); i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		reads(&neighbors[i]);
		neighbors[i].peer->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
		neighbors[i].peer->connection->status = Established;
	}
	for (size_t i = 0; i < array_size(pairs->pafs); i++) {
		update_group_adjust_peer(pairs->pafs[i]);
		bgp_announce_peer(neighbors[i].peer);
	}

	ok = pairs_right(pairs) || wrong("the first table is wrong");
	for (size_t i = 0; i < 2 && ok; i++) {
		pairs->second_writes_first = i;
		ok = pair_orders(pairs, address_events, array_size(address_events));
	}
	/* the stored routes of the VPN are read in one go, nothing comes in between */
	if (pairs->safi != SAFI_MPLS_VPN) {
		SET_FLAG(neighbors[0].peer->af_flags[pairs->afi][pairs->safi],
			 PEER_FLAG_SOFT_RECONFIG);
		replays_hold = ok;
		for (size_t i = 0; i < 2 && replays_hold; i++) {
			pairs->second_writes_first = i;
			replays_hold = pair_orders(pairs, replay_events, array_size(replay_events));
		}
		UNSET_FLAG(neighbors[0].peer->af_flags[pairs->afi][pairs->safi],
			   PEER_FLAG_SOFT_RECONFIG);
	}

	if (pairs->is_own)
		address_turns(pairs);
	for (size_t i = 0; i < array_size(pairs->pafs); i++) {
		struct peer *peer = neighbors[i].peer;

		bgp_announce_route_end(pairs->pafs[i]);
		update_group_remove_peer_afs(peer);
		pairs_read(pairs, i);
		bgp_rmap_bind(&peer->filter[pairs->afi][pairs->safi].map[RMAP_OUT], NULL);
		peer->afc_nego[pairs->afi][pairs->safi] = 0;
		peer->connection->status = Idle;
		peer_deactivate(peer, pairs->afi, pairs->safi);
		peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	}
	for (size_t i = 0; i < PAIR_ROUTES; i++) {
		pairs->dests[i]->local_label = MPLS_INVALID_LABEL;
		bgp_dest_unlock_node(pairs->dests[i]);
	}
	path_nh_map(path, entry, false);
	bnc_free(entry);
	policy_gone("PAIR");
	bgp->coalesce_time = coalesce_time;
	return ok;
}

/*
 * An address is the next hop beside the label of a route, and becomes one of this router
 * or is one no more, also more than once in one walk of the table.
 */
static bool pairs_hold(size_t family)
{
	static struct peer *from;
	as_t external = asn + 1;
	union sockunion su;

	if (!from) {
		str2sockunion("192.0.2.7", &su);
		from = peer_create(&su, NULL, bgp, external, AS_SPECIFIED, NULL, true, NULL,
				   CONNECTION_OUTGOING);
		assert(from);
	}
	return pairs_of_family(&pair_families[family], from);
}

static void start(void)
{
	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	bgp->heuristic_coalesce = false;
	bgp->coalesce_time = COALESCE_MS;
	/* the work of bgp_init() for the neighbors is done */
	bgp->main_peers_update_hold = 0;

	for (size_t i = 0; i < ROUTES; i++) {
		struct prefix p;

		str2prefix("10.0.0.0/24", &p);
		p.u.prefix4.s_addr |= htonl(i << 8);
		routes[i].dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
		for (size_t path = 0; path < 2; path++)
			routes[i].paths[path] = path_make(routes[i].dest, path + 1);
	}
	for (size_t i = 0; i < NEIGHBORS; i++) {
		struct peer *peer;
		char address[16];
		union sockunion su;

		snprintfrr(address, sizeof(address), "192.0.2.%zu", i + 2);
		str2sockunion(address, &su);
		peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
				   CONNECTION_OUTGOING);
		assert(peer);
		activate(peer, AFI_IP, SAFI_UNICAST);
		peer->synctime = monotime(NULL);
		SET_FLAG(peer->cap, PEER_CAP_REFRESH_RCV);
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

	result("other events have their turn while all sessions come up", others_have_their_turn());
	result("a change on the way goes out at once", changes_go_out());
	result("routes are packed on the way and a change does not wait", packed_on_the_way());
	result("a withdrawn route takes along what waits for more", withdrawn_with_what_waits());
	result("a neighbor leaves in the middle", leaves_in_the_middle());
	result("a neighbor moves to another group in the middle", moves_in_the_middle());
	result("EoRR is behind the last route", refresh_ends_behind_the_walk());
	result("two subgroups merge behind the walk", merge_behind_the_walk());
	result("the first EVPN routes are out behind the last packet",
	       evpn_routes_out_behind_the_last());
	result("the mark in the two tables of labeled unicast", labeled_unicast_places());
	result("the mark in the tables of the RDs", vpn_places());
	result("an own address comes and goes between the pieces, VPN", pairs_hold(0));
	result("an own address comes and goes between the pieces, labeled unicast", pairs_hold(1));
	result("the stored routes of a neighbor are read while it is owed the table", replays_hold);

	for (size_t i = 0; i < NEIGHBORS; i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		reads(&neighbors[i]);
		neighbors[i].peer->connection->status = Idle;
	}
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
