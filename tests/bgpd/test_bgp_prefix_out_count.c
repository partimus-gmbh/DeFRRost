// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The outbound maximum of a neighbor (advertised-prefix-limit) and the count
 * it is held against: the routes the neighbor has or gets by what is queued,
 * after every step. The maximum keeps out a route the neighbor does not
 * have, never the change of one that it has. Only a neighbor that has more,
 * since its maximum was lowered, loses routes, down to the maximum.
 *
 * ROUTES routes are taken through every sequence of STEPS events. At its
 * begin the maximum is 2 and the neighbor has the first two:
 *
 * - a route changes, or comes;
 * - a route goes, or is withdrawn once more;
 * - what is queued is sent;
 * - all routes are announced again;
 * - the maximum becomes 1, 2 or none. The neighbor changes its update
 *   group with it.
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define ROUTES 3
#define STEPS  4

enum step {
	S_CHANGE,
	S_GO = S_CHANGE + ROUTES,
	S_SEND = S_GO + ROUTES,
	S_AGAIN,
	S_MAX_1,
	S_MAX_2,
	S_NO_MAX,
	S_COUNT
};

static as_t asn = 65000;
static struct bgp *bgp;
static struct peer *peer;
static struct bgp_dest *dests[ROUTES];
static struct bgp_path_info *paths[ROUTES];
static uint32_t med;

/* What there is: the maximum (0 for none), the routes, and those of the neighbor. */
static uint32_t maximum;
static bool there[ROUTES], has[ROUTES];
static char bad[512];

static void due(const char *what, long got, long want)
{
	size_t len = strlen(bad);

	if (got != want)
		snprintfrr(bad + len, sizeof(bad) - len, " %s: %ld, not %ld.", what, got, want);
}

static struct update_subgroup *subgroup(void)
{
	return PAF_SUBGRP(peer_af_find(peer, AFI_IP, SAFI_UNICAST));
}

static size_t count(const bool *of)
{
	size_t n = 0;

	for (size_t i = 0; i < ROUTES; i++)
		n += of[i];
	return n;
}

/* Whether the neighbor has route i once the queue is sent. */
static bool recorded(size_t i)
{
	struct bgp_adj_out *adj;

	RB_FOREACH (adj, bgp_adj_out_rb, &dests[i]->adj_out)
		if (adj->subgroup == subgroup())
			return adj->adv ? !!adj->adv->baa : !!adj->attr;
	return false;
}

static void announce(size_t i, bool withdraw)
{
	subgroup_process_announce_selected(subgroup(), withdraw ? NULL : paths[i], dests[i],
					   AFI_IP, SAFI_UNICAST, 0);
}

/* Route i with an attribute it did not have before. */
static void route_make(size_t i)
{
	struct attr attr = {};

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.1", &attr.nexthop);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_med(&attr, ++med);
	if (paths[i]) {
		bgp_path_attr_set(dests[i], paths[i], bgp_attr_intern(&attr),
				  BGP_PATH_ATTR_SET_ROUTE);
	} else {
		paths[i] = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp->peer_self,
				     bgp_attr_intern(&attr), dests[i]);
		bgp_path_info_flags_init(paths[i], BGP_PATH_VALID);
		bgp_path_info_add(dests[i], paths[i]);
	}
	bgp_dest_select(dests[i], paths[i]);
	there[i] = true;
}

static void send_queued(void)
{
	while (subgroup_withdraw_packet(subgroup()))
		;
	while (subgroup_update_packet(subgroup()))
		;
}

static void maximum_set(uint32_t max)
{
	maximum = max;
	if (max)
		peer_maximum_prefix_out_set(peer, AFI_IP, SAFI_UNICAST, max);
	else
		peer_maximum_prefix_out_unset(peer, AFI_IP, SAFI_UNICAST);
}

/* The routes the neighbor has after all were announced again. */
static void announced_again(void)
{
	size_t fits = maximum && maximum < count(there) ? maximum : count(there);
	size_t had = count(has);
	size_t now = 0, kept = 0;

	for (size_t i = 0; i < ROUTES; i++) {
		bool holds = recorded(i);

		now += holds;
		kept += holds && has[i];
		has[i] = holds;
	}
	due("routes of the neighbor", now, fits);
	due("routes it had before", kept, maximum && had > maximum ? maximum : had);
}

static void step_do(enum step step)
{
	if (step < S_GO) {
		size_t i = step - S_CHANGE;

		route_make(i);
		announce(i, false);
		if (!has[i])
			has[i] = !maximum || count(has) < maximum;
		else if (maximum && count(has) > maximum)
			has[i] = false;
	} else if (step < S_SEND) {
		size_t i = step - S_GO;

		announce(i, true);
		if (there[i])
			bgp_dest_select(dests[i], NULL);
		there[i] = has[i] = false;
	} else if (step == S_SEND) {
		send_queued();
	} else if (step == S_AGAIN) {
		subgroup_announce_route(subgroup(), false);
		walks_end();
		announced_again();
	} else {
		maximum_set(step == S_MAX_1 ? 1 : step == S_MAX_2 ? 2 : 0);
	}
	for (size_t i = 0; i < ROUTES; i++)
		due(i == 0 ? "route 1" : i == 1 ? "route 2" : "route 3", recorded(i), has[i]);
	due("the count", subgroup()->pscount, count(has));
}

static void step_name(char *buf, size_t len, enum step step)
{
	size_t at = strlen(buf);

	if (step < S_GO)
		snprintfrr(buf + at, len - at, "%u changes", step - S_CHANGE + 1);
	else if (step < S_SEND)
		snprintfrr(buf + at, len - at, "%u goes", step - S_GO + 1);
	else
		snprintfrr(buf + at, len - at, "%s",
			   step == S_SEND    ? "sent"
			   : step == S_AGAIN ? "announced again"
			   : step == S_MAX_1 ? "maximum 1"
			   : step == S_MAX_2 ? "maximum 2"
					     : "no maximum");
}

/* Every sequence that begins with the event first. */
static bool run_all(enum step first)
{
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);
	size_t total = 1, wrong = 0;
	char text[1024] = "";

	for (size_t i = 1; i < STEPS; i++)
		total *= S_COUNT;
	for (size_t number = 0; number < total; number++) {
		enum step steps[STEPS] = { first };
		size_t rest = number, done = 0;

		for (size_t i = 1; i < STEPS; i++, rest /= S_COUNT)
			steps[i] = rest % S_COUNT;

		/* a new subgroup, and the first two routes sent */
		update_group_remove_peer_afs(peer);
		for (size_t i = 0; i < ROUTES; i++) {
			bgp_dest_select(dests[i], NULL);
			there[i] = has[i] = false;
		}
		maximum_set(2);
		update_group_adjust_peer(paf);
		assert(subgroup());
		step_do(S_CHANGE);
		step_do(S_CHANGE + 1);
		step_do(S_SEND);
		assert(!bad[0] && has[0] && has[1]);

		while (done < STEPS && !bad[0])
			step_do(steps[done++]);
		if (!bad[0])
			continue;
		if (!wrong++) {
			for (size_t i = 0; i < done; i++) {
				step_name(text, sizeof(text), steps[i]);
				strlcat(text, i + 1 < done ? ", " : ":", sizeof(text));
			}
			strlcat(text, bad, sizeof(text));
		}
		bad[0] = '\0';
	}
	if (wrong)
		printf("  %zu of %zu sequences. The first: %s\n", wrong, total, text);
	return !wrong;
}

static void start(void)
{
	union sockunion su;

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	str2sockunion("192.0.2.2", &su);
	peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	peer_activate(peer, AFI_IP, SAFI_UNICAST);
	peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	peer->connection->status = Established;
	for (size_t i = 0; i < ROUTES; i++) {
		struct prefix p;

		str2prefix("10.0.0.0/24", &p);
		p.u.prefix4.s_addr |= htonl((i + 1) << 8);
		dests[i] = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	}
}

int main(int argc, char **argv)
{
	int failed = 0;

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

	for (enum step first = 0; first < S_COUNT; first++) {
		char name[64] = "";
		bool ok = run_all(first);

		step_name(name, sizeof(name), first);
		printf("prefix out count, every sequence that begins with \"%s\": %s\n", name,
		       ok ? "OK" : "failed");
		if (!ok)
			failed = 1;
	}

	update_group_remove_peer_afs(peer);
	peer->connection->status = Idle;
	for (size_t i = 0; i < ROUTES; i++)
		bgp_dest_unlock_node(dests[i]);
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
