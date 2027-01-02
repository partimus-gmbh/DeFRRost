// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra is told of a remote VTEP of an Ethernet segment
 * (bgpd/bgp_evpn_es_told.h).
 *
 * The message is checked against a table written by hand, of whether the ES
 * route of the VTEP is there and whether it is a next hop, and so is every change
 * from one of the four to another. Then the events of a VTEP run in every order
 * of five, zebra away for a time in between: its ES route comes, says something
 * else and goes, bridge domains with its Ethernet A-D routes come and go. What
 * a model of zebra holds has to be what a start tells it that finds this state.
 * The same runs with a part of bgpd wrong have to find that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"
#include "zclient.h"

#include "bgpd/bgp_evpn_es_told.h"

static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define PREF 2 /* the algorithm of the DF election */

static const struct evpn_es_vtep_known pairs[] = {
	{},
	{ .active = true },
	{ .es_route = true, .df_alg = PREF, .df_pref = 100 },
	{ .es_route = true, .df_alg = PREF, .df_pref = 100, .active = true },
};

/* the same four */
static const struct evpn_es_vtep_told messages[] = {
	{},
	{ .there = true, .flags = ZAPI_ES_VTEP_FLAG_NEXT_HOP },
	{ .there = true, .flags = ZAPI_ES_VTEP_FLAG_ESR_RXED, .df_alg = PREF, .df_pref = 100 },
	{ .there = true,
	  .flags = ZAPI_ES_VTEP_FLAG_ESR_RXED | ZAPI_ES_VTEP_FLAG_NEXT_HOP,
	  .df_alg = PREF,
	  .df_pref = 100 },
};

static bool same(const struct evpn_es_vtep_told *a, const struct evpn_es_vtep_told *b)
{
	return a->there == b->there && a->flags == b->flags && a->df_alg == b->df_alg &&
	       a->df_pref == b->df_pref;
}

static bool message_of(size_t pair)
{
	struct evpn_es_vtep_told told = evpn_es_vtep_to_tell(&pairs[pair]);

	return same(&told, &messages[pair]);
}

/* An end goes only when nothing is left, all else is an add, and no change is no message. */
static bool every_change(void)
{
	bool ok = true;

	for (size_t from = 0; from < array_size(pairs); from++) {
		for (size_t to = 0; to < array_size(pairs); to++) {
			struct evpn_es_vtep_told before = evpn_es_vtep_to_tell(&pairs[from]);
			struct evpn_es_vtep_told now = evpn_es_vtep_to_tell(&pairs[to]);
			enum evpn_es_vtep_word want = EVPN_ES_VTEP_NO_NEWS;

			if (from != to)
				want = to ? EVPN_ES_VTEP_ADD : EVPN_ES_VTEP_DEL;
			if (evpn_es_vtep_news(&before, &now) == want)
				continue;
			printfrr("  from %zu to %zu\n", from, to);
			ok = false;
		}
	}
	return ok;
}

/* What the ES route says is news as long as it is there. */
static bool other_election(void)
{
	struct evpn_es_vtep_known other_pref = pairs[2], other_alg = pairs[2];
	struct evpn_es_vtep_told before, pref, alg;
	bool ok = true;

	for (int active = 0; active < 2; active++) {
		other_pref.df_pref = 200;
		other_alg.df_alg = 0;
		other_pref.active = other_alg.active = active;
		before = evpn_es_vtep_to_tell(&pairs[2 + active]);
		pref = evpn_es_vtep_to_tell(&other_pref);
		alg = evpn_es_vtep_to_tell(&other_alg);
		ok = ok && evpn_es_vtep_news(&before, &pref) == EVPN_ES_VTEP_ADD &&
		     evpn_es_vtep_news(&before, &alg) == EVPN_ES_VTEP_ADD &&
		     evpn_es_vtep_news(&pref, &alg) == EVPN_ES_VTEP_ADD;
	}
	return ok;
}

/* The mode of the segment is said of each VTEP that zebra has, and of no other. */
static bool other_mode(void)
{
	bool ok = true;

	for (size_t pair = 0; pair < array_size(pairs); pair++) {
		struct evpn_es_vtep_known single = pairs[pair];
		struct evpn_es_vtep_told before = evpn_es_vtep_to_tell(&pairs[pair]), now;
		struct evpn_es_vtep_told want = messages[pair];

		single.single_active = true;
		if (want.there)
			SET_FLAG(want.flags, ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE);
		now = evpn_es_vtep_to_tell(&single);
		ok = ok && same(&now, &want) &&
		     evpn_es_vtep_news(&before, &now) ==
			     (want.there ? EVPN_ES_VTEP_ADD : EVPN_ES_VTEP_NO_NEWS) &&
		     evpn_es_vtep_news(&now, &before) ==
			     (want.there ? EVPN_ES_VTEP_ADD : EVPN_ES_VTEP_NO_NEWS);
	}
	return ok;
}

/* ---- every order of what happens to a VTEP ---- */

enum fault {
	FAULT_NONE,
	FAULT_ONLY_NEXT_HOPS,
	FAULT_END_WITH_THE_NEXT_HOP,
	FAULT_NO_REPLAY,
	FAULT_REPLAY_OF_NEXT_HOPS,
	FAULT_ELECTION_IS_NO_NEWS,
};

static enum fault fault;

enum happens {
	ES_ROUTE,
	ES_ROUTE_OTHER,
	ES_ROUTE_GOES,
	EVI_COMES,
	EVI_GOES,
	ZEBRA_GOES,
	ZEBRA_COMES,
	EVENTS,
};

struct node {
	struct evpn_es_vtep_known known;
	unsigned int evis;
	bool zebra_away;
	/* what zebra holds, and how often it lost the VTEP or its next hop */
	struct evpn_es_vtep_told zebra;
	unsigned int ends;
};

static void hear(struct node *n, const struct evpn_es_vtep_told *told)
{
	if (n->zebra_away)
		return;
	if ((n->zebra.there && !told->there) ||
	    (CHECK_FLAG(n->zebra.flags, ZAPI_ES_VTEP_FLAG_NEXT_HOP) &&
	     !CHECK_FLAG(told->flags, ZAPI_ES_VTEP_FLAG_NEXT_HOP)))
		n->ends++;
	n->zebra = *told;
}

static struct evpn_es_vtep_told bgpd_tells(const struct node *n)
{
	struct evpn_es_vtep_told told = evpn_es_vtep_to_tell(&n->known);

	if (fault == FAULT_ONLY_NEXT_HOPS && !n->known.active)
		told = (struct evpn_es_vtep_told){};
	return told;
}

static bool can(const struct node *n, enum happens what)
{
	switch (what) {
	case ES_ROUTE:
		return !n->known.es_route;
	case ES_ROUTE_OTHER:
	case ES_ROUTE_GOES:
		return n->known.es_route;
	case EVI_COMES:
		return n->evis < 2;
	case EVI_GOES:
		return n->evis;
	case ZEBRA_GOES:
		return !n->zebra_away;
	case ZEBRA_COMES:
		return n->zebra_away;
	case EVENTS:
		break;
	}
	return false;
}

static void node_step(struct node *n, enum happens what)
{
	struct evpn_es_vtep_told before = bgpd_tells(n), now;
	enum evpn_es_vtep_word word;

	switch (what) {
	case ES_ROUTE:
		n->known.es_route = true;
		n->known.df_alg = PREF;
		n->known.df_pref = 100;
		break;
	case ES_ROUTE_OTHER:
		n->known.df_pref++;
		break;
	case ES_ROUTE_GOES:
		n->known.es_route = false;
		n->known.df_alg = 0;
		n->known.df_pref = 0;
		break;
	case EVI_COMES:
		n->evis++;
		break;
	case EVI_GOES:
		n->evis--;
		break;
	case ZEBRA_GOES:
		n->zebra_away = true;
		n->zebra = (struct evpn_es_vtep_told){};
		return;
	case ZEBRA_COMES:
		n->zebra_away = false;
		if (fault == FAULT_NO_REPLAY ||
		    (fault == FAULT_REPLAY_OF_NEXT_HOPS && !n->known.active))
			return;
		if (before.there)
			hear(n, &before);
		return;
	case EVENTS:
		return;
	}
	n->known.active = n->evis;
	now = bgpd_tells(n);
	word = evpn_es_vtep_news(&before, &now);
	if (fault == FAULT_ELECTION_IS_NO_NEWS && before.flags == now.flags)
		return;
	if (fault == FAULT_END_WITH_THE_NEXT_HOP && what == EVI_GOES && !n->evis)
		now = (struct evpn_es_vtep_told){};
	if (word != EVPN_ES_VTEP_NO_NEWS)
		hear(n, &now);
}

/* What zebra holds is right by the facts alone, not by what bgpd would say. */
static bool holds(const struct node *n)
{
	const struct evpn_es_vtep_told *z = &n->zebra;

	if (n->zebra_away)
		return true;
	return z->there == (n->known.es_route || n->evis) &&
	       !!CHECK_FLAG(z->flags, ZAPI_ES_VTEP_FLAG_ESR_RXED) == n->known.es_route &&
	       !!CHECK_FLAG(z->flags, ZAPI_ES_VTEP_FLAG_NEXT_HOP) == !!n->evis &&
	       z->df_alg == n->known.df_alg && z->df_pref == n->known.df_pref;
}

static unsigned long orders;

static bool orders_from(const struct node *from, unsigned int depth)
{
	for (int event = 0; depth && event < EVENTS; event++) {
		struct node n = *from;
		bool last;

		if (!can(&n, event))
			continue;
		orders++;
		/* nothing ends for zebra but the last one of a kind */
		last = event == EVI_GOES ? n.evis == 1 : event == ES_ROUTE_GOES && !n.evis;
		node_step(&n, event);
		if (!holds(&n) || n.ends != from->ends + (last && !n.zebra_away) ||
		    !orders_from(&n, depth - 1)) {
			if (fault == FAULT_NONE)
				printfrr("  event %d, %u to come\n", event, depth - 1);
			return false;
		}
	}
	return true;
}

static bool every_order(void)
{
	const struct node start = {};

	return orders_from(&start, 5);
}

static void check_fault(const char *name, enum fault what)
{
	fault = what;
	check(name, !every_order());
	fault = FAULT_NONE;
}

int main(void)
{
	check("neither: nothing", message_of(0));
	check("a next hop without an ES route", message_of(1));
	check("an ES route without a next hop", message_of(2));
	check("both", message_of(3));
	check("every change between the four", every_change());
	check("the ES route says something else", other_election());
	check("the segment is single-active or not", other_mode());
	check("every order of five events", every_order());
	printfrr("  %lu orders\n", orders);
	check_fault("found: only next hops are told", FAULT_ONLY_NEXT_HOPS);
	check_fault("found: the VTEP ends with its next hop", FAULT_END_WITH_THE_NEXT_HOP);
	check_fault("found: a new zebra is told nothing", FAULT_NO_REPLAY);
	check_fault("found: a new zebra is told of next hops alone", FAULT_REPLAY_OF_NEXT_HOPS);
	check_fault("found: another preference is no news", FAULT_ELECTION_IS_NO_NEWS);
	return failed;
}
