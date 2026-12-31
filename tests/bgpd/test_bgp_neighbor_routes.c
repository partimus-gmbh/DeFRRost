// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The routes a neighbor has, read from the UPDATEs that bgpd made for it:
 * once all is sent it has none that is not selected, and none in a form that
 * an UPDATE changed since.
 *
 * One prefix with two paths goes through every sequence of PATH_STEPS
 * events. The neighbor is set to get additional paths and can not take them,
 * so it gets the selected one:
 *
 * - a path is selected, or the prefix loses its paths;
 * - the selected path changes;
 * - the selected path is announced again;
 * - what is queued is sent.
 *
 * Three routes and two neighbors that are configured alike and may have two
 * routes each: the first neighbor has route 3 and route 1, for it was up when
 * they came in this order, and has no room for route 2. The second one is not
 * up. Which routes a neighbor has at its maximum depends on what it had
 * before, so the two have an update group each. This goes through every
 * sequence of MAX_STEPS events:
 *
 * - a route changes, or comes, or goes;
 * - the second neighbor comes up, once more too, and gets the table;
 * - what is queued is sent.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "sockunion.h"
#include "stream.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define ROUTES	   3
#define PATHS	   2
#define PATH_STEPS 5
#define MAX_STEPS  4
#define MAX_OUT	   2

enum path_step { P_FIRST, P_SECOND, P_NONE, P_CHANGE, P_AGAIN, P_SEND, P_COUNT };

enum max_step { S_CHANGE, S_GO = S_CHANGE + ROUTES, S_UP = S_GO + ROUTES, S_SENT, S_COUNT };

struct neighbor {
	struct peer *peer;
	/* the MED of each route it has, 0 for a route it has not */
	uint32_t has[ROUTES];
};

static as_t asn = 65000;
static struct bgp *bgp;
static struct neighbor neighbors[2];
static struct bgp_dest *dests[ROUTES];
static struct bgp_path_info *paths[ROUTES][PATHS];
static uint32_t med;
static char bad[512];
/* how often a route was selected and the neighbor had none */
static size_t lost;

static void due(const char *what, unsigned long got, unsigned long want)
{
	size_t len = strlen(bad);

	if (got != want)
		snprintfrr(bad + len, sizeof(bad) - len, " %s: %lu, not %lu.", what, got, want);
}

static struct update_subgroup *subgroup(struct neighbor *n)
{
	return PAF_SUBGRP(peer_af_find(n->peer, AFI_IP, SAFI_UNICAST));
}

/* the routes in the len bytes at p of an UPDATE get the MED, 0: they go */
static void routes_read(struct neighbor *n, const uint8_t *p, size_t len, uint32_t value)
{
	for (const uint8_t *end = p + len; p < end; p += 1 + PSIZE(p[0])) {
		assert(p[0] == 24 && p[3] >= 1 && p[3] <= ROUTES);
		n->has[p[3] - 1] = value;
	}
}

/* the neighbor reads an UPDATE */
static void update_read(struct neighbor *n, struct stream *s)
{
	const uint8_t *p = STREAM_DATA(s) + BGP_HEADER_SIZE;
	const uint8_t *end = STREAM_DATA(s) + stream_get_endp(s);
	uint32_t value = 0;
	size_t len;

	len = p[0] << 8 | p[1];
	p += 2;
	routes_read(n, p, len, 0);
	p += len;
	len = p[0] << 8 | p[1];
	p += 2;
	for (const uint8_t *attr = p; attr < p + len;) {
		bool wide = CHECK_FLAG(attr[0], BGP_ATTR_FLAG_EXTLEN);
		size_t size = wide ? attr[2] << 8 | attr[3] : attr[2];
		const uint8_t *data = attr + (wide ? 4 : 3);

		if (attr[1] == BGP_ATTR_MULTI_EXIT_DISC)
			value = (uint32_t)data[0] << 24 | data[1] << 16 | data[2] << 8 | data[3];
		attr = data + size;
	}
	p += len;
	assert(p == end || value);
	routes_read(n, p, end - p, value);
}

/* everything queued goes out, and every neighbor reads what was made for it */
static void send_queued(void)
{
	for (size_t i = 0; i < array_size(neighbors); i++) {
		struct peer_af *paf = peer_af_find(neighbors[i].peer, AFI_IP, SAFI_UNICAST);

		if (!PAF_SUBGRP(paf))
			continue;
		while (subgroup_withdraw_packet(PAF_SUBGRP(paf)))
			;
		while (subgroup_update_packet(PAF_SUBGRP(paf)))
			;
	}
	for (size_t i = 0; i < array_size(neighbors); i++) {
		struct peer_af *paf = peer_af_find(neighbors[i].peer, AFI_IP, SAFI_UNICAST);

		while (PAF_SUBGRP(paf) && paf->next_pkt_to_send->buffer) {
			update_read(&neighbors[i], paf->next_pkt_to_send->buffer);
			bpacket_queue_advance_peer(paf);
		}
	}
}

/* path of route i with an attribute it did not have before */
static void path_make(size_t i, size_t path)
{
	struct attr attr = {};

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_med(&attr, ++med);
	if (paths[i][path]) {
		bgp_path_attr_set(dests[i], paths[i][path], bgp_attr_intern(&attr),
				  BGP_PATH_ATTR_SET_ROUTE);
		return;
	}
	paths[i][path] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, path, bgp->peer_self,
				   bgp_attr_intern(&attr), dests[i]);
	bgp_path_info_flags_init(paths[i][path], BGP_PATH_VALID);
	bgp_path_info_add(dests[i], paths[i][path]);
	bgp_addpath_update_ids(bgp, dests[i], AFI_IP, SAFI_UNICAST);
}

/* the selection of route i ran: every update group hears of its path */
static void selection(size_t i, struct bgp_path_info *path)
{
	bgp_dest_select(dests[i], path);
	bgp_bump_version(dests[i]);
	group_announce_route(bgp, AFI_IP, SAFI_UNICAST, dests[i], path);
}

static uint32_t selected_med(size_t i)
{
	struct bgp_path_info *path = bgp_dest_selected(dests[i]);

	return path ? path->attr->med : 0;
}

/* a neighbor comes up: it has no route and an update group of its own */
static void neighbor_up(struct neighbor *n, uint32_t maximum)
{
	struct peer_af *paf = peer_af_find(n->peer, AFI_IP, SAFI_UNICAST);

	memset(n->has, 0, sizeof(n->has));
	update_group_remove_peer_afs(n->peer);
	if (maximum)
		peer_maximum_prefix_out_set(n->peer, AFI_IP, SAFI_UNICAST, maximum);
	else
		peer_maximum_prefix_out_unset(n->peer, AFI_IP, SAFI_UNICAST);
	update_group_adjust_peer(paf);
	assert(subgroup(n));
	subgroup_walk_stop(subgroup(n));
}

static void path_step_do(enum path_step step, bool counted)
{
	struct neighbor *n = &neighbors[0];
	struct bgp_path_info *now = bgp_dest_selected(dests[0]);

	switch (step) {
	case P_FIRST:
	case P_SECOND:
		selection(0, paths[0][step - P_FIRST]);
		break;
	case P_NONE:
		selection(0, NULL);
		break;
	case P_CHANGE:
		if (now)
			path_make(0, now == paths[0][1]);
		selection(0, now);
		break;
	case P_AGAIN:
		subgroup_announce_route(subgroup(n), false);
		walks_end();
		break;
	case P_SEND:
		send_queued();
		due("the MED the neighbor has", n->has[0], selected_med(0));
		lost += !n->has[0] && selected_med(0);
		break;
	case P_COUNT:
		break;
	}
	if (counted)
		due("the count", subgroup(n)->pscount, !!bgp_dest_selected(dests[0]));
}

/* counted: whether the count of the routes the neighbor has is asked for too */
static bool path_steps(uint32_t maximum, bool counted)
{
	static const char *const names[] = { "the first path",	 "the second path", "no path",
					     "the path changes", "announced again", "sent" };
	size_t total = 1, wrong = 0;
	char text[1024] = "";

	lost = 0;
	for (size_t i = 0; i < PATH_STEPS; i++)
		total *= P_COUNT;
	for (size_t number = 0; number < total; number++) {
		enum path_step steps[PATH_STEPS];
		size_t rest = number, done = 0;

		for (size_t i = 0; i < PATH_STEPS; i++, rest /= P_COUNT)
			steps[i] = rest % P_COUNT;

		bgp_dest_select(dests[0], NULL);
		neighbor_up(&neighbors[0], maximum);
		path_step_do(P_FIRST, counted);
		path_step_do(P_SEND, counted);
		assert(!bad[0] && neighbors[0].has[0]);

		while (done < PATH_STEPS && !bad[0])
			path_step_do(steps[done++], counted);
		if (!bad[0])
			path_step_do(P_SEND, counted);
		if (bad[0] && !wrong++) {
			for (size_t i = 0; i < done; i++) {
				strlcat(text, names[steps[i]], sizeof(text));
				strlcat(text, i + 1 < done ? ", " : ":", sizeof(text));
			}
			strlcat(text, bad, sizeof(text));
		}
		bad[0] = '\0';
	}
	if (wrong)
		printf("  %zu of %zu sequences, %zu without the route. The first: %s\n", wrong,
		       total, lost, text);
	return !wrong;
}

/* the routes a neighbor has are selected ones, as many as it may have */
static void max_sent(struct neighbor *n, const char *who)
{
	char what[64];
	size_t have = 0;

	for (size_t i = 0; i < ROUTES; i++) {
		have += !!n->has[i];
		if (!n->has[i])
			continue;
		snprintfrr(what, sizeof(what), "the MED of route %zu at the %s neighbor", i + 1,
			   who);
		due(what, n->has[i], selected_med(i));
	}
	snprintfrr(what, sizeof(what), "the count of the %s neighbor", who);
	due(what, subgroup(n)->pscount, have);
	if (have > MAX_OUT)
		due("too many routes", have, MAX_OUT);
}

static void max_step_do(enum max_step step)
{
	struct neighbor *second = &neighbors[1];

	if (step < S_GO) {
		path_make(step - S_CHANGE, 0);
		selection(step - S_CHANGE, paths[step - S_CHANGE][0]);
	} else if (step < S_UP) {
		selection(step - S_GO, NULL);
	} else if (step == S_UP) {
		neighbor_up(second, MAX_OUT);
		subgroup_announce_route(subgroup(second), false);
		walks_end();
		due("a shared update group",
		    subgroup(second)->update_group == subgroup(&neighbors[0])->update_group, false);
	} else {
		send_queued();
		max_sent(&neighbors[0], "first");
		if (subgroup(second))
			max_sent(second, "second");
	}
}

static void max_step_name(char *buf, size_t len, enum max_step step)
{
	size_t at = strlen(buf);

	if (step < S_GO)
		snprintfrr(buf + at, len - at, "%u changes", step - S_CHANGE + 1);
	else if (step < S_UP)
		snprintfrr(buf + at, len - at, "%u goes", step - S_GO + 1);
	else
		strlcat(buf, step == S_UP ? "the second neighbor comes up" : "sent", len);
}

static bool max_steps(void)
{
	size_t total = 1, wrong = 0;
	char text[1024] = "";

	for (size_t i = 0; i < MAX_STEPS; i++)
		total *= S_COUNT;
	for (size_t number = 0; number < total; number++) {
		enum max_step steps[MAX_STEPS];
		size_t rest = number, done = 0;

		for (size_t i = 0; i < MAX_STEPS; i++, rest /= S_COUNT)
			steps[i] = rest % S_COUNT;

		for (size_t i = 0; i < ROUTES; i++)
			bgp_dest_select(dests[i], NULL);
		update_group_remove_peer_afs(neighbors[1].peer);
		neighbor_up(&neighbors[0], MAX_OUT);
		max_step_do(S_CHANGE + 2);
		max_step_do(S_CHANGE);
		max_step_do(S_SENT);
		max_step_do(S_CHANGE + 1);
		assert(!bad[0] && neighbors[0].has[0] && neighbors[0].has[2]);

		while (done < MAX_STEPS && !bad[0])
			max_step_do(steps[done++]);
		if (!bad[0])
			max_step_do(S_SENT);
		if (bad[0] && !wrong++) {
			for (size_t i = 0; i < done; i++) {
				max_step_name(text, sizeof(text), steps[i]);
				strlcat(text, i + 1 < done ? ", " : ":", sizeof(text));
			}
			strlcat(text, bad, sizeof(text));
		}
		bad[0] = '\0';
	}
	for (size_t i = 0; i < ROUTES; i++)
		bgp_dest_select(dests[i], NULL);
	if (wrong)
		printf("  %zu of %zu sequences. The first: %s\n", wrong, total, text);
	return !wrong;
}

static void sessions(enum bgp_fsm_status status)
{
	for (size_t i = 0; i < array_size(neighbors); i++) {
		update_group_remove_peer_afs(neighbors[i].peer);
		neighbors[i].peer->afc_nego[AFI_IP][SAFI_UNICAST] = status == Established;
		neighbors[i].peer->connection->status = status;
	}
}

static void start(void)
{
	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	for (size_t i = 0; i < array_size(neighbors); i++) {
		struct peer *peer;
		union sockunion su;
		char address[INET_ADDRSTRLEN];

		snprintfrr(address, sizeof(address), "192.0.2.%zu", i + 2);
		str2sockunion(address, &su);
		peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
				   CONNECTION_OUTGOING);
		assert(peer);
		peer_activate(peer, AFI_IP, SAFI_UNICAST);
		neighbors[i].peer = peer;
	}
	for (size_t i = 0; i < ROUTES; i++) {
		struct prefix p;

		str2prefix("10.0.0.0/24", &p);
		p.u.prefix4.s_addr |= htonl((i + 1) << 8);
		dests[i] = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	}
}

static bool result(const char *name, bool ok)
{
	printf("neighbor routes, %s: %s\n", name, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	bool ok = true;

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

	sessions(Established);
	ok &= result("two neighbors with a maximum of 2", max_steps());
	sessions(Idle);

	/* set before the session is up: a change resets it */
	bgp_addpath_set_peer_type(neighbors[0].peer, AFI_IP, SAFI_UNICAST, BGP_ADDPATH_ALL, 0);
	sessions(Established);
	path_make(0, 0);
	path_make(0, 1);
	ok &= result("two paths, the neighbor takes one", path_steps(0, false));
	/* as configured by default */
	SET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	ok &= result("two paths, the neighbor takes one, no repeated UPDATE", path_steps(0, false));
	ok &= result("two paths, the neighbor takes one, the count", path_steps(0, true));
	ok &= result("two paths, the neighbor takes one, a maximum of 1", path_steps(1, false));

	sessions(Idle);
	for (size_t i = 0; i < ROUTES; i++)
		bgp_dest_unlock_node(dests[i]);
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return !ok;
}
