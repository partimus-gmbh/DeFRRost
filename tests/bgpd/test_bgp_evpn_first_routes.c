// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When the first routes of the EVPN neighbors are in (bgp_evpn_first_routes_look()),
 * for up to three neighbors with graceful restart and without: every sequence of
 * EVENTS events, each a session that comes up or goes down, an End-of-RIB, a neighbor
 * that is configured or removed, or time: a second, up to one step before the next
 * limit, and up to it. In shorter sequences a neighbor passes on routes of others too, the
 * route to it goes and comes, and zebra names another startup delay. Behind each the promises of the header are checked by
 * the history that the program keeps itself, for both waits.
 *
 * The program runs once more for each planted fault and has to find it.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_first_routes.h"

struct zebra_privs_t bgpd_privs = {};

#define NEIGHBORS 3
#define EVENTS	  6
/* with those that move the long wait alone */
#define EVENTS_ALL 5
#define WAITS	   BGP_EVPN_ABSENT_WAITS

enum fault {
	NO_FAULT,
	DOWN_NOT_ASKED,
	LOSS_NOT_SEEN,
	STAYS_IN,
	OWED_LIKE_PLAIN,
	NOBODY_LOOKS,
	STARTS_OVER,
	NEW_IS_KNOWN,
	ALL_BEGIN_AGAIN,
	DELAY_NOT_ASKED,
	DELAY_FOR_ALL,
	DELAY_WHERE_IT_RUNS,
	DELAY_MOVES_UNSEEN,
	PASSING_NOT_HEARD,
	PASSING_COUNTS_AT_ONCE,
	PASSING_OUTLIVES,
	ROUTE_NOT_ASKED,
	ROUTE_BACK_UNSEEN,
	ROUTE_BREAK_UNSEEN,
	OVER_IS_NAMED,
	FAULTS,
};

static const char *const fault_text[] = {
	[DOWN_NOT_ASKED] = "a neighbor that is not up is not waited for",
	[LOSS_NOT_SEEN] = "a session goes down, and nobody looks",
	[STAYS_IN] = "the answer stays behind the last session",
	[OWED_LIKE_PLAIN] = "an End-of-RIB that is owed has the short limit",
	[NOBODY_LOOKS] = "nobody looks when a limit is over",
	[STARTS_OVER] = "a second session that comes back is waited for again",
	[NEW_IS_KNOWN] = "a new neighbor is taken for one that gave its routes",
	[ALL_BEGIN_AGAIN] = "all neighbors begin again with a new one",
	[DELAY_NOT_ASKED] = "a missing neighbor has the short time where one node may be open",
	[DELAY_FOR_ALL] = "a missing neighbor has the startup delay for all",
	[DELAY_WHERE_IT_RUNS] = "a new neighbor has the startup delay on a node that runs",
	[DELAY_MOVES_UNSEEN] = "zebra names another startup delay, and nobody looks",
	[PASSING_NOT_HEARD] = "a neighbor passes on routes of others, and it does not count",
	[PASSING_COUNTS_AT_ONCE] = "a neighbor that passes on counts before it gave its routes",
	[PASSING_OUTLIVES] = "a neighbor that passed on counts behind its session",
	[ROUTE_NOT_ASKED] = "a neighbor that can not be reached has the startup delay",
	[ROUTE_BACK_UNSEEN] = "a route that comes back leaves the wait short",
	[ROUTE_BREAK_UNSEEN] = "the ten seconds go on over a break of the route",
	[OVER_IS_NAMED] = "a neighbor whose time is over is named",
};

static enum fault fault;
static const char *found;
static unsigned long looks;
/* whom the last answer waits for, a bit for each neighbor */
static unsigned int named;

struct neighbor {
	bool there, graceful, up, end_of_rib, passes_on;
	uint64_t since;
	/* it gave its first routes in this session, or had the time to */
	bool gave;
	/* it was there when all was in, and one that gave its own was up all the time since */
	bool heard[WAITS];
	uint64_t configured;
	/* since when there is no route to it, 0: there is one */
	uint64_t no_route;
	/* for the faults: when the last one went, and the first one */
	uint64_t route_went, route_went_first;
};

struct world {
	struct neighbor neighbors[NEIGHBORS];
	uint64_t now;
	/* the startup delay of zebra, in ms */
	uint64_t delay;
	/* also what moves the long wait alone happens */
	bool all_events;
	struct bgp_evpn_first_routes answer[WAITS];
	/* it was in, and one that gave its own was up all the time since */
	bool was_in[WAITS];
	/* when the daemon looks again by itself, 0: not */
	uint64_t due;
};

static void bad(const char *what)
{
	if (!found)
		found = what;
}

static uint64_t own_limit(const struct neighbor *n)
{
	return n->graceful ? 120000 : 10000;
}

static bool in(const struct bgp_evpn_first_routes *answer)
{
	return answer->state == EVPN_FIRST_ROUTES_IN;
}

static bool neighbor_gave(const struct neighbor *n)
{
	return n->there && n->up && n->gave;
}

static struct bgp_evpn_first_routes ask(const struct world *w, enum bgp_evpn_absent wait,
					uint64_t now)
{
	const struct bgp_evpn_first_routes *was = &w->answer[wait];
	uint64_t absent = bgp_evpn_absent_ms(wait, w->delay), heard = was->heard;
	struct bgp_evpn_session sessions[NEIGHBORS];
	struct bgp_evpn_first_routes answer;
	unsigned int count = 0;
	bool passes_on, gave = false;
	uint64_t no_route;

	looks++;
	if (fault == DELAY_NOT_ASKED)
		absent = BGP_EVPN_FIRST_ROUTES_DOWN_MS;
	else if (fault == DELAY_FOR_ALL)
		absent = MAX(absent, w->delay);
	for (const struct neighbor *n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
		if (!n->there || (fault == DOWN_NOT_ASKED && !n->up))
			continue;
		gave |= neighbor_gave(n);
		passes_on = n->passes_on && fault != PASSING_NOT_HEARD;
		if (passes_on &&
		    (fault == PASSING_COUNTS_AT_ONCE || (fault == PASSING_OUTLIVES && !n->up)))
			absent = BGP_EVPN_FIRST_ROUTES_DOWN_MS;
		no_route = fault == ROUTE_NOT_ASKED			? 0
			   : fault == ROUTE_BACK_UNSEEN			? n->route_went
			   : fault == ROUTE_BREAK_UNSEEN && n->no_route ? n->route_went_first
									: n->no_route;
		sessions[count++] = (struct bgp_evpn_session){
			.up = n->up,
			.end_of_rib = n->end_of_rib,
			.graceful = n->graceful && fault != OWED_LIKE_PLAIN,
			.passes_on = passes_on,
			.since = n->since,
			.counted = n->configured,
			.unreachable = no_route,
		};
	}
	if (fault == STARTS_OVER || (fault == ALL_BEGIN_AGAIN && !in(was)) ||
	    fault == DELAY_WHERE_IT_RUNS)
		heard = 0;
	if (fault == NEW_IS_KNOWN && in(was))
		heard = now + 1;
	answer = bgp_evpn_first_routes_look(sessions, count, absent, heard, now);
	named = 0;
	count = 0;
	for (unsigned int i = 0; i < NEIGHBORS; i++) {
		const struct neighbor *n = &w->neighbors[i];

		if (!n->there || (fault == DOWN_NOT_ASKED && !n->up))
			continue;
		if (sessions[count++].awaited || (fault == OVER_IS_NAMED && !n->end_of_rib))
			named |= 1U << i;
	}
	if (fault == STAYS_IN && in(was))
		answer.state = EVPN_FIRST_ROUTES_IN;
	if (fault == DELAY_WHERE_IT_RUNS && was->heard && gave && !in(&answer)) {
		answer.state = EVPN_FIRST_ROUTES_HEARD;
		answer.heard = was->heard;
	}
	return answer;
}

/* What the last look said is still right at now, or it is late. */
static void check_kept(const struct world *w, uint64_t now, const char *what)
{
	for (unsigned int wait = 0; wait < WAITS; wait++)
		if (ask(w, wait, now).state != w->answer[wait].state)
			bad(what);
}

/*
 * When the time of a neighbor is over that has no session, by the promise: 10 seconds from
 * the first session or from its own beginning. Where one node may be open it is the startup
 * delay from the first session, but for a node that heard all once, and with a neighbor that
 * passes on what others say. One without a route has 10 seconds from the time it went too,
 * and never more than one that has a route.
 */
static uint64_t absent_until(const struct world *w, const struct neighbor *n, uint64_t first,
			     bool short_one)
{
	const uint64_t own = MAX(first, n->configured) + 10000;
	const uint64_t all = MAX(own, first + w->delay);

	if (short_one)
		return own;
	return n->no_route ? MIN(all, MAX(own, n->no_route + 10000)) : all;
}

/* Behind an event: the daemon looks, and the history says what may be answered. */
static void look(struct world *w)
{
	unsigned int up = 0, gave = 0, open, late, whom;
	uint64_t first = UINT64_MAX, last, until;
	struct bgp_evpn_first_routes *answer;
	bool passes_on = false, runs;
	struct neighbor *n;

	for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
		if (!n->there || !n->up)
			continue;
		n->gave |= n->end_of_rib || w->now >= n->since + own_limit(n);
		up++;
		gave += n->gave;
		passes_on |= n->gave && n->passes_on;
		first = MIN(first, n->since);
	}

	w->due = 0;
	for (unsigned int wait = 0; wait < WAITS; wait++) {
		runs = w->was_in[wait] && gave;
		open = late = whom = 0;
		last = 0;
		for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
			n->heard[wait] &= gave && n->there;
			if (!n->there || !up || neighbor_gave(n))
				continue;
			until = n->up ? n->since + own_limit(n)
				      : absent_until(w, n, first,
						     wait == BGP_EVPN_ABSENT_SHORT || runs ||
							     passes_on);
			if (w->now >= until)
				continue;
			late++;
			whom |= 1U << (n - w->neighbors);
			open += !n->heard[wait];
			last = MAX(last, until);
		}

		answer = &w->answer[wait];
		*answer = ask(w, wait, w->now);
		if (answer->rest && (!w->due || w->now + answer->rest < w->due))
			w->due = w->now + answer->rest;
		if (in(answer) && !gave)
			bad("in, and no session is up that gave its first routes");
		if (in(answer) && open)
			bad("in, and a neighbor still has time");
		if ((answer->state == EVPN_FIRST_ROUTES_NONE) != !answer->heard)
			bad("the state is another one than the time says");
		if (gave && !open && !in(answer))
			bad("nobody is waited for, and it is not in");
		if (up && !answer->awaited != !answer->rest)
			bad("one is waited for without an end");
		if (up && answer->awaited != late)
			bad("another number of neighbors is waited for");
		if (up && named != whom)
			bad("another neighbor is named than the one that is waited for");
		if (answer->over != last)
			bad("the wait is over at another time");
		w->was_in[wait] = runs || (gave && !open);
		for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++)
			n->heard[wait] |= n->there && gave && !open;
	}
	if (in(&w->answer[BGP_EVPN_ABSENT_LONG]) && !in(&w->answer[BGP_EVPN_ABSENT_SHORT]))
		bad("in for one open node, and not in for the others");
	if (w->was_in[BGP_EVPN_ABSENT_LONG] &&
	    w->answer[BGP_EVPN_ABSENT_LONG].state != w->answer[BGP_EVPN_ABSENT_SHORT].state)
		bad("two answers on a node that runs");
}

/* Time goes by until to. The daemon looks when it was told to. */
static void time_goes(struct world *w, uint64_t to)
{
	while (w->due && w->due <= to) {
		/* nothing changes before the time that was named */
		check_kept(w, w->due - 1, "the answer changes before anybody looks");
		w->now = w->due;
		if (fault == NOBODY_LOOKS)
			w->due = 0;
		else
			look(w);
	}
	w->now = to;
	/* and until the next look */
	check_kept(w, to, "the answer is another one, and nobody looked");
}

enum what_happens {
	COMES_UP,
	GOES_DOWN,
	GIVES_END_OF_RIB,
	IS_CONFIGURED,
	IS_REMOVED,
	OF_A_NEIGHBOR,
	A_SECOND = NEIGHBORS * OF_A_NEIGHBOR,
	BEFORE_THE_LIMIT,
	TO_THE_LIMIT,
	ALL,
	/* these move the long wait alone */
	NO_DELAY = ALL,
	DELAY_OF_30_S,
	DELAY_OF_180_S,
	PASSES_ON,
	/* it goes, or it comes */
	ROUTE_TURNS = PASSES_ON + NEIGHBORS,
	ALL_WITH_THE_LONG = ROUTE_TURNS + NEIGHBORS,
};

static uint64_t delay_of(unsigned int event)
{
	return event == NO_DELAY ? 0 : event == DELAY_OF_30_S ? 30000 : 180000;
}

static bool happens(struct world *w, unsigned int event)
{
	struct neighbor *n;

	if (event == A_SECOND) {
		time_goes(w, w->now + 1000);
		return true;
	}
	if (event == BEFORE_THE_LIMIT || event == TO_THE_LIMIT) {
		if (!w->due)
			return false;
		time_goes(w, w->due - (event == BEFORE_THE_LIMIT));
		return true;
	}

	/* no two of them in one step */
	time_goes(w, w->now + 1);
	if (event >= ROUTE_TURNS) {
		n = &w->neighbors[event - ROUTE_TURNS];
		if (!n->there)
			return false;
		n->no_route = n->no_route ? 0 : w->now;
		if (n->no_route)
			n->route_went = w->now;
		if (!n->route_went_first)
			n->route_went_first = w->now;
		look(w);
		return true;
	}
	if (event >= PASSES_ON) {
		n = &w->neighbors[event - PASSES_ON];
		if (!n->up || n->passes_on)
			return false;
		n->passes_on = true;
		look(w);
		return true;
	}
	if (event >= NO_DELAY) {
		if (w->delay == delay_of(event))
			return false;
		w->delay = delay_of(event);
		if (fault != DELAY_MOVES_UNSEEN)
			look(w);
		return true;
	}
	n = &w->neighbors[event / OF_A_NEIGHBOR];
	switch (event % OF_A_NEIGHBOR) {
	case COMES_UP:
		if (!n->there || n->up)
			return false;
		n->up = true;
		n->since = w->now;
		break;
	case GOES_DOWN:
		if (!n->up)
			return false;
		n->up = n->end_of_rib = n->gave = false;
		if (fault != PASSING_OUTLIVES)
			n->passes_on = false;
		if (fault == LOSS_NOT_SEEN)
			return true;
		break;
	case GIVES_END_OF_RIB:
		if (!n->up || n->end_of_rib)
			return false;
		n->end_of_rib = true;
		break;
	case IS_CONFIGURED:
		if (n->there)
			return false;
		n->there = true;
		n->configured = w->now;
		n->no_route = n->route_went = n->route_went_first = 0;
		break;
	case IS_REMOVED:
		/* one that is up goes down first */
		if (!n->there || n->up)
			return false;
		n->there = false;
		break;
	}
	look(w);
	return true;
}

/* From here nothing more happens: it is in when all limits are over, or nobody is up. */
static void check_end(const struct world *from)
{
	struct world w = *from;
	bool up = false;

	for (const struct neighbor *n = w.neighbors; n < w.neighbors + NEIGHBORS; n++)
		up |= n->up;
	time_goes(&w, w.now + MAX(120000, w.delay));
	for (unsigned int wait = 0; wait < WAITS; wait++)
		if (in(&w.answer[wait]) != up)
			bad(up ? "it is never in" : "in without a neighbor");
}

static void walk(const struct world *from, unsigned int events)
{
	struct world w;

	check_end(from);
	if (!events)
		return;
	for (unsigned int event = 0;
	     event < (from->all_events ? ALL_WITH_THE_LONG : ALL) && !found; event++) {
		w = *from;
		if (happens(&w, event))
			walk(&w, events - 1);
	}
}

static void walk_all(void)
{
	/* the only one that gave its routes goes while a new one is awaited */
	static const unsigned int loss[] = {
		COMES_UP,
		GIVES_END_OF_RIB,
		TO_THE_LIMIT,
		2 * OF_A_NEIGHBOR + IS_CONFIGURED,
		2 * OF_A_NEIGHBOR + COMES_UP,
		GOES_DOWN,
	};
	struct world w, lost;

	/* two neighbors are there from the start, a third can come */
	for (unsigned int graceful = 0; graceful < 1 << NEIGHBORS && !found; graceful++) {
		w = (struct world){ .now = 500000, .delay = 180000 };
		for (unsigned int i = 0; i < NEIGHBORS; i++) {
			w.neighbors[i].there = i < 2;
			w.neighbors[i].graceful = graceful >> i & 1;
			w.neighbors[i].configured = w.now;
		}
		look(&w);
		lost = w;
		walk(&w, EVENTS);
		/* that is as deep as the walk, so what comes behind it is one of its own */
		for (unsigned int i = 0; i < array_size(loss); i++)
			if (!happens(&lost, loss[i]) && !fault)
				bad("the loss is not what it was");
		walk(&lost, EVENTS - 2);
		w.all_events = true;
		walk(&w, EVENTS_ALL);
	}
}

/*
 * What zebra hears (bgp_evpn_word_step()): every sequence of WORD_EVENTS events. One
 * event can change several facts and queue routes in any order, and a look comes
 * behind it. Each route is numbered when it is queued, so that the program can say
 * which of them "in" was in front of.
 */
#define WORD_EVENTS 6

enum word_fault {
	NO_WORD_FAULT,
	TOLD_IN_THE_EVENT,
	SELECTION_NOT_ASKED,
	OTHERS_NOT_ASKED,
	SENDING_NOT_ASKED,
	SELECTED_NOT_HEARD,
	WAITS_FOR_ALL_LATER,
	LAST_RANGE_NOT_HEARD,
	NOBODY_AT_ONCE,
	NEW_ZEBRA_NOT_TOLD,
	TABLE_NOT_ASKED,
	TAKEN_BACK_NOT_HEARD,
	LEAF_NOT_ASKED,
	OLD_ANSWER_COUNTS,
	LEAF_LIMIT_UNSEEN,
	LEAF_BEGINS_AGAIN,
	LEAF_ROUTE_NOT_HEARD,
	LEAF_GOES_UNHEARD,
	TAKEN_BEFORE_THE_LEAF,
	SAID_IS_TAKEN_BACK,
	WORD_FAULTS,
};

static const char *const word_fault_text[] = {
	[TOLD_IN_THE_EVENT] = "a fact is told in the middle of its event",
	[SELECTION_NOT_ASKED] = "a route that is not selected yet is passed",
	[OTHERS_NOT_ASKED] = "a route on its way to another instance is passed",
	[SENDING_NOT_ASKED] = "a route that is not sent yet is passed",
	[SELECTED_NOT_HEARD] = "nobody looks when all is selected",
	[WAITS_FOR_ALL_LATER] = "the word waits for each route that comes later",
	[LAST_RANGE_NOT_HEARD] = "the last range goes, and nobody looks",
	[NOBODY_AT_ONCE] = "the configuration has nobody for a moment",
	[NEW_ZEBRA_NOT_TOLD] = "a new zebra is not told",
	[TAKEN_BACK_NOT_HEARD] = "a selection that was due is put off, and nobody looks",
	[TABLE_NOT_ASKED] = "the table waits for a restart, and nobody asks",
	[LEAF_NOT_ASKED] = "a leaf without a next hop is passed",
	[OLD_ANSWER_COUNTS] = "what the zebra before said of a next hop counts",
	[LEAF_LIMIT_UNSEEN] = "the time of a leaf without a route is over, and nobody looks",
	[LEAF_BEGINS_AGAIN] = "a leaf whose route comes and goes has its time each time",
	[LEAF_ROUTE_NOT_HEARD] = "the route to a leaf is there, and nobody looks",
	[LEAF_GOES_UNHEARD] = "a leaf without a next hop goes, and nobody looks",
	[TAKEN_BEFORE_THE_LEAF] = "the routes of a leaf that has its next hop are passed",
	[SAID_IS_TAKEN_BACK] = "in is taken back when a leaf loses its next hop",
};

static enum word_fault word_fault;
static unsigned long word_looks;

/* the EVPN instance, and one that imports from it */
enum { OWN, OTHER, INSTANCES };

/*
 * The next hop of another node's routes of the segments, which come over a neighbor that is
 * not that node. zebra is asked for it anew in each connection.
 */
enum leaf {
	LEAF_IS_NOT_THERE,
	LEAF_IS_ASKED_FOR,
	LEAF_WITHOUT_ROUTE,
	LEAF_WITH_ROUTE,
};

/* so long a leaf without a route holds "in" back */
#define LEAF_MS 10000
/* more than what waits in the queues needs */
#define SOON_MS 100

struct speaker {
	struct bgp_evpn_word word;
	struct bgp_evpn_word_facts facts;
	uint64_t now;
	/* the number of the oldest route that waits to be selected, and to be sent. 0: none does */
	unsigned int queued[INSTANCES], sending;
	bool waits[INSTANCES];
	unsigned int routes;
	/* a look is asked for behind this event, or by the clock */
	bool marked;
	uint64_t due;
	/* the last route there was behind the event that made "in" true */
	unsigned int in_at;
	bool was_in, says_in;
	/* zebra: what it heard in this connection, 0: nothing */
	bool heard;
	enum zapi_evpn_first_routes hears;
	uint64_t nobody_from;
	/* the connections to zebra that there were */
	int connections;
	enum leaf leaf;
	/* since when "in" was held back for the leaf in this connection, 0: it was not */
	uint64_t leaf_from;
	bool was_told;
	uint64_t told_at;
};

static bool speaker_in(const struct speaker *s)
{
	return s->facts.state == EVPN_FIRST_ROUTES_IN && s->facts.reachable &&
	       !s->facts.table_waits;
}

static bool leaf_open(const struct speaker *s)
{
	return s->leaf == LEAF_IS_ASKED_FOR || s->leaf == LEAF_WITHOUT_ROUTE;
}

/* "In" is so, and nothing is to come of the leaf, or not in its time. */
static bool speaker_may(const struct speaker *s)
{
	return speaker_in(s) &&
	       (!leaf_open(s) || (s->leaf_from && s->now - s->leaf_from >= LEAF_MS));
}

/* The older of two, 0 is none. */
static unsigned int older(unsigned int a, unsigned int b)
{
	return a && b ? MIN(a, b) : MAX(a, b);
}

/* Behind an event in which zebra was told: it has all that the word speaks of. */
static void speaker_check_in(const struct speaker *s)
{
	const unsigned int oldest = older(older(s->queued[OWN], s->queued[OTHER]), s->sending);

	if (s->says_in && oldest && oldest <= s->in_at)
		bad("in, in front of a route that it speaks of");
}

static void speaker_send(struct speaker *s, enum zapi_evpn_first_routes word)
{
	if (word == ZAPI_EVPN_FIRST_ROUTES_IN && !speaker_in(s))
		bad("in, and it is not so");
	else if (word == ZAPI_EVPN_FIRST_ROUTES_IN && !speaker_may(s))
		bad("in, and a leaf has no next hop yet");
	if (word == ZAPI_EVPN_FIRST_ROUTES_AWAITED && speaker_in(s) && s->was_told)
		bad("in is taken back, and the neighbors are there");
	if (word == ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR &&
	    (!s->facts.nobody || !s->facts.loaded || s->now - s->nobody_from < 1000))
		bad("no neighbor, and it is not known");
	s->says_in = s->was_told = word == ZAPI_EVPN_FIRST_ROUTES_IN;
	s->told_at = s->now;
	s->hears = word;
	s->heard = true;
}

static void speaker_take(struct speaker *s, unsigned int from)
{
	for (unsigned int i = from; i < INSTANCES; i++)
		s->waits[i] |= !!s->queued[i];
}

static void speaker_look(struct speaker *s)
{
	const int goes = s->word.goes_conn;
	struct bgp_evpn_word_answer answer;
	unsigned int turns = 0;

	s->marked = false;
	if (word_fault == LEAF_BEGINS_AGAIN && !leaf_open(s))
		s->word.hop_since = 0;
	if (word_fault == SAID_IS_TAKEN_BACK && leaf_open(s) && s->was_told)
		s->word.told_conn = 0;
	s->due = 0;
	do {
		struct bgp_evpn_word_facts facts = s->facts;

		word_looks++;
		facts.selects = s->waits[OWN] || s->waits[OTHER];
		facts.sends = s->sending;
		facts.hop_open = leaf_open(s);
		if (word_fault == LEAF_NOT_ASKED ||
		    (word_fault == OLD_ANSWER_COUNTS && s->leaf == LEAF_IS_ASKED_FOR))
			facts.hop_open = false;
		if (word_fault == SELECTION_NOT_ASKED)
			facts.selects = false;
		if (word_fault == OTHERS_NOT_ASKED)
			facts.selects = s->waits[OWN];
		if (word_fault == SENDING_NOT_ASKED)
			facts.sends = false;
		if (word_fault == WAITS_FOR_ALL_LATER)
			facts.selects = s->queued[OWN] || s->queued[OTHER];
		if (word_fault == TABLE_NOT_ASKED)
			facts.table_waits = false;
		if (word_fault == NOBODY_AT_ONCE && s->word.nobody_since)
			s->word.nobody_since = 1;
		if (word_fault == NEW_ZEBRA_NOT_TOLD && s->word.told_conn)
			s->word.told_conn = facts.conn;
		answer = bgp_evpn_word_step(&s->word, &facts, s->now);
		if (answer.op == BGP_EVPN_WORD_TAKE)
			speaker_take(s, OWN);
		else if (answer.op == BGP_EVPN_WORD_SEND)
			speaker_send(s, answer.word);
	} while (answer.op != BGP_EVPN_WORD_NOTHING && ++turns < 4);
	if (turns >= 4)
		bad("the look comes to no end");
	if (word_fault == TAKEN_BEFORE_THE_LEAF && leaf_open(s) && !s->word.goes_conn)
		s->word.goes_conn = goes ? goes : s->facts.conn;
	if (answer.rest && (word_fault != LEAF_LIMIT_UNSEEN || answer.rest <= 1000))
		s->due = s->now + answer.rest;
}

static void speaker_mark(struct speaker *s)
{
	s->marked = true;
	if (word_fault == TOLD_IN_THE_EVENT)
		speaker_look(s);
}

static void speaker_queues(struct speaker *s, unsigned int instance)
{
	s->queued[instance] = older(s->queued[instance], ++s->routes);
}

/* An instance selects all that it has: it is sent, and the EVPN one gives the other its imports. */
static void speaker_selects(struct speaker *s, unsigned int instance)
{
	const unsigned int oldest = s->queued[instance];

	s->queued[instance] = 0;
	s->sending = older(s->sending, oldest);
	/* an import is as old as the route that it is made of */
	if (instance == OWN)
		s->queued[OTHER] = older(s->queued[OTHER], oldest);
	if (!s->waits[instance] || word_fault == SELECTED_NOT_HEARD)
		return;
	s->waits[instance] = false;
	if (instance == OWN)
		speaker_take(s, OTHER);
	speaker_mark(s);
}

enum word_event {
	/* zebra answers for a next hop: a neighbor and paths stand on one entry */
	THE_HOP_IS_BACK,
	THE_HOP_IS_LOST,
	ROUTES_ARE_IN,
	ROUTES_ARE_OUT,
	A_ROUTE_COMES,
	/* the routes of another node of a segment, and what zebra answers for their next hop */
	THE_LEAF_COMES,
	THE_LEAF_GOES,
	THE_LEAF_HAS_A_ROUTE,
	THE_LEAF_HAS_NONE,
	/* the wait of a graceful restart: its end selects, and a tenant gets its share */
	THE_TABLE_IS_THERE,
	OWN_SELECTS,
	OTHER_SELECTS,
	/* a tenant begins to wait for a neighbor of its own */
	OTHER_PUTS_IT_OFF,
	ALL_IS_SENT,
	/* the last neighbor or range goes, and one comes */
	NOBODY_IS_LEFT,
	SOMEBODY_COMES,
	THE_CONFIGURATION_IS_READ,
	ZEBRA_GOES,
	ZEBRA_COMES,
	THE_CLOCK,
	ALL_WORD_EVENTS,
};

static bool speaker_event(struct speaker *s, enum word_event event)
{
	const bool nobody = s->facts.nobody;

	s->now++;
	s->says_in = false;
	switch (event) {
	case THE_HOP_IS_BACK:
		if (s->facts.reachable)
			return false;
		/* the neighbor is first, its paths are taken up behind it */
		s->facts.reachable = true;
		speaker_mark(s);
		speaker_queues(s, OWN);
		break;
	case THE_HOP_IS_LOST:
		if (!s->facts.reachable)
			return false;
		s->facts.reachable = false;
		speaker_mark(s);
		speaker_queues(s, OWN);
		break;
	case ROUTES_ARE_IN:
	case ROUTES_ARE_OUT:
		if ((s->facts.state == EVPN_FIRST_ROUTES_IN) == (event == ROUTES_ARE_IN) || nobody)
			return false;
		s->facts.state = event == ROUTES_ARE_IN ? EVPN_FIRST_ROUTES_IN
							: EVPN_FIRST_ROUTES_NONE;
		speaker_mark(s);
		break;
	case A_ROUTE_COMES:
		speaker_queues(s, OWN);
		break;
	case THE_LEAF_COMES:
		if (s->leaf != LEAF_IS_NOT_THERE)
			return false;
		s->leaf = LEAF_IS_ASKED_FOR;
		speaker_queues(s, OWN);
		break;
	case THE_LEAF_GOES:
		if (s->leaf == LEAF_IS_NOT_THERE)
			return false;
		s->leaf = LEAF_IS_NOT_THERE;
		if (word_fault != LEAF_GOES_UNHEARD)
			speaker_mark(s);
		speaker_queues(s, OWN);
		break;
	case THE_LEAF_HAS_A_ROUTE:
		if (!s->facts.conn || !leaf_open(s))
			return false;
		s->leaf = LEAF_WITH_ROUTE;
		if (word_fault != LEAF_ROUTE_NOT_HEARD)
			speaker_mark(s);
		speaker_queues(s, OWN);
		break;
	case THE_LEAF_HAS_NONE:
		if (!s->facts.conn || s->leaf == LEAF_IS_NOT_THERE || s->leaf == LEAF_WITHOUT_ROUTE)
			return false;
		s->leaf = LEAF_WITHOUT_ROUTE;
		speaker_mark(s);
		speaker_queues(s, OWN);
		break;
	case THE_TABLE_IS_THERE:
		if (!s->facts.table_waits)
			return false;
		s->facts.table_waits = false;
		speaker_mark(s);
		s->sending = older(s->sending, ++s->routes);
		speaker_queues(s, OTHER);
		break;
	case OWN_SELECTS:
	case OTHER_SELECTS:
		if (!s->queued[event == OTHER_SELECTS])
			return false;
		speaker_selects(s, event == OTHER_SELECTS);
		break;
	case OTHER_PUTS_IT_OFF:
		if (!s->queued[OTHER])
			return false;
		s->queued[OTHER] = 0;
		if (s->waits[OTHER] && word_fault != TAKEN_BACK_NOT_HEARD) {
			s->waits[OTHER] = false;
			speaker_mark(s);
		}
		break;
	case ALL_IS_SENT:
		if (!s->sending || !s->facts.conn)
			return false;
		s->sending = 0;
		break;
	case NOBODY_IS_LEFT:
		if (nobody || s->facts.state != EVPN_FIRST_ROUTES_NONE)
			return false;
		s->facts.nobody = true;
		if (word_fault != LAST_RANGE_NOT_HEARD)
			speaker_mark(s);
		break;
	case SOMEBODY_COMES:
		if (!nobody)
			return false;
		s->facts.nobody = false;
		speaker_mark(s);
		break;
	case THE_CONFIGURATION_IS_READ:
		if (s->facts.loaded)
			return false;
		s->facts.loaded = true;
		break;
	case ZEBRA_GOES:
		if (!s->facts.conn)
			return false;
		s->facts.conn = 0;
		s->sending = 0;
		s->heard = s->was_told = false;
		s->leaf_from = 0;
		break;
	case ZEBRA_COMES:
		if (s->facts.conn)
			return false;
		s->facts.conn = ++s->connections;
		if (s->leaf != LEAF_IS_NOT_THERE)
			s->leaf = LEAF_IS_ASKED_FOR;
		/* it is told all of it again */
		speaker_queues(s, OWN);
		speaker_mark(s);
		break;
	case THE_CLOCK:
		if (!s->due)
			return false;
		s->now = s->due;
		speaker_look(s);
		break;
	case ALL_WORD_EVENTS:
		return false;
	}

	if (s->facts.nobody && s->facts.loaded) {
		if (!nobody || event == THE_CONFIGURATION_IS_READ)
			s->nobody_from = s->now;
	}
	if (!speaker_in(s))
		s->leaf_from = 0;
	else if (s->facts.conn && !s->was_told && !s->leaf_from && leaf_open(s))
		s->leaf_from = s->now;
	if (speaker_may(s) && !s->was_in)
		s->in_at = s->routes;
	/* a new zebra has none of them */
	if (event == ZEBRA_COMES)
		s->in_at = s->routes;
	s->was_in = speaker_may(s);
	/* behind the event, never in it */
	if (s->marked)
		speaker_look(s);
	speaker_check_in(s);
	for (unsigned int i = 0; i < INSTANCES; i++)
		if (s->waits[i] && !s->queued[i])
			bad("the word waits for a selection that is not due");
	return true;
}

/* From here nothing changes but what runs by itself: zebra knows how it is. */
static void speaker_ends(const struct speaker *from)
{
	struct speaker s = *from;
	enum zapi_evpn_first_routes is = ZAPI_EVPN_FIRST_ROUTES_AWAITED;
	const uint64_t begin = s.now;

	if (!s.facts.conn)
		return;
	if (!s.facts.loaded)
		(void)speaker_event(&s, THE_CONFIGURATION_IS_READ);
	(void)speaker_event(&s, THE_TABLE_IS_THERE);
	/* routes keep coming, and each instance runs empty now and then */
	for (unsigned int i = 0; i < 6 && !found; i++) {
		(void)speaker_event(&s, OWN_SELECTS);
		(void)speaker_event(&s, A_ROUTE_COMES);
		(void)speaker_event(&s, OTHER_SELECTS);
		(void)speaker_event(&s, ALL_IS_SENT);
		(void)speaker_event(&s, THE_CLOCK);
	}
	if (s.facts.nobody)
		is = ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR;
	else if (speaker_in(&s))
		is = ZAPI_EVPN_FIRST_ROUTES_IN;
	if (!s.heard || s.hears != is)
		bad("zebra never hears how it is");
	else if (is == ZAPI_EVPN_FIRST_ROUTES_IN && s.told_at > begin + SOON_MS &&
		 (!leaf_open(&s) || s.told_at > s.leaf_from + LEAF_MS + SOON_MS))
		bad("zebra hears late that they are in");
}

static void word_walk(const struct speaker *from, unsigned int events)
{
	struct speaker s;

	speaker_ends(from);
	for (unsigned int event = 0; events && event < ALL_WORD_EVENTS && !found; event++) {
		s = *from;
		if (speaker_event(&s, event))
			word_walk(&s, events - 1);
	}
}

/* bgpd runs, the leaf serves, and zebra knows it. */
static struct speaker speaker_runs(void)
{
	static const enum word_event begin[] = {
		SOMEBODY_COMES, THE_HOP_IS_BACK,      ROUTES_ARE_IN, ZEBRA_COMES,   THE_LEAF_COMES,
		OWN_SELECTS,	THE_LEAF_HAS_A_ROUTE, OWN_SELECTS,   OTHER_SELECTS, ALL_IS_SENT,
		THE_CLOCK,
	};
	struct speaker s = {
		.now = 500000,
		.facts = { .nobody = true, .loaded = true },
		.nobody_from = 500000,
	};

	for (unsigned int i = 0; i < array_size(begin); i++)
		(void)speaker_event(&s, begin[i]);
	return s;
}

static bool words(void)
{
	struct speaker s;

	found = NULL;
	word_looks = 0;
	/* with a neighbor and without, bgpd that starts, one that runs, and one that restarts */
	for (unsigned int i = 0; i < 8 && !found; i++) {
		s = (struct speaker){
			.now = 500000,
			.facts = { .nobody = i & 1, .loaded = i & 2, .table_waits = i & 4 },
			.nobody_from = 500000,
		};
		word_walk(&s, WORD_EVENTS);
	}
	s = speaker_runs();
	if (!found && !s.was_told)
		bad("zebra does not hear that they are in");
	word_walk(&s, WORD_EVENTS);
	return !found;
}

int main(int argc, char **argv)
{
	char line[128];
	bool all_ok, words_ok;

	walk_all();
	if (found)
		printf("%s\n", found);
	printf("%lu looks\n", looks);
	all_ok = !found && looks > 100000;
	printf("every sequence of events, at each limit and beside it: %s\n",
	       all_ok ? "OK" : "failed");

	words_ok = words();
	if (found)
		printf("%s\n", found);
	printf("%lu looks at the word\n", word_looks);
	words_ok &= word_looks > 100000;
	printf("the word for zebra behind every sequence of events: %s\n",
	       words_ok ? "OK" : "failed");
	all_ok &= words_ok;

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		found = NULL;
		walk_all();
		printf("seen as: %s\n", found ? found : "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", fault_text[fault]);
		printf("%s: %s\n", line, found ? "OK" : "failed");
		all_ok &= !!found;
	}
	for (word_fault = NO_WORD_FAULT + 1; word_fault < WORD_FAULTS; word_fault++) {
		(void)words();
		printf("seen as: %s\n", found ? found : "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", word_fault_text[word_fault]);
		printf("%s: %s\n", line, found ? "OK" : "failed");
		all_ok &= !!found;
	}
	return all_ok ? 0 : 1;
}
