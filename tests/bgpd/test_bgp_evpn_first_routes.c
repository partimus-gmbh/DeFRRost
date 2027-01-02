// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When the first routes of the EVPN neighbors are in (bgp_evpn_first_routes_look()),
 * for up to three neighbors with graceful restart and without: every sequence of
 * EVENTS events, each a session that comes up or goes down, an End-of-RIB, a neighbor
 * that is configured or removed, or time: a second, up to one step before the next
 * limit, and up to it. Behind each the promises of the header are checked by the
 * history that the program keeps itself.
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
};

static enum fault fault;
static const char *found;
static unsigned long looks;

struct neighbor {
	bool there, graceful, up, end_of_rib;
	uint64_t since;
	/* it gave its first routes in this session, or had the time to */
	bool gave;
	/* it was there when all was in, and one that gave its own was up all the time since */
	bool heard;
	uint64_t configured;
};

struct world {
	struct neighbor neighbors[NEIGHBORS];
	uint64_t now;
	struct bgp_evpn_first_routes answer;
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

static struct bgp_evpn_first_routes ask(const struct world *w, uint64_t now)
{
	struct bgp_evpn_session sessions[NEIGHBORS];
	struct bgp_evpn_first_routes answer;
	uint64_t heard = w->answer.heard;
	unsigned int count = 0;

	looks++;
	for (const struct neighbor *n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
		if (!n->there || (fault == DOWN_NOT_ASKED && !n->up))
			continue;
		sessions[count++] = (struct bgp_evpn_session){
			.up = n->up,
			.end_of_rib = n->end_of_rib,
			.graceful = n->graceful && fault != OWED_LIKE_PLAIN,
			.since = n->since,
			.counted = n->configured,
		};
	}
	if (fault == STARTS_OVER || (fault == ALL_BEGIN_AGAIN && !in(&w->answer)))
		heard = 0;
	if (fault == NEW_IS_KNOWN && in(&w->answer))
		heard = now + 1;
	answer = bgp_evpn_first_routes_look(sessions, count, heard, now);
	if (fault == STAYS_IN && in(&w->answer))
		answer.state = EVPN_FIRST_ROUTES_IN;
	return answer;
}

/* What the last look said is still right at now, or it is late. */
static void check_kept(const struct world *w, uint64_t now, const char *what)
{
	if (ask(w, now).state != w->answer.state)
		bad(what);
}

/* Behind an event: the daemon looks, and the history says what may be answered. */
static void look(struct world *w)
{
	unsigned int up = 0, gave = 0, open = 0, late = 0;
	bool has_time;
	uint64_t first = UINT64_MAX;
	struct neighbor *n;

	for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
		if (!n->there || !n->up)
			continue;
		n->gave |= n->end_of_rib || w->now >= n->since + own_limit(n);
		up++;
		gave += n->gave;
		first = MIN(first, n->since);
	}
	for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++) {
		n->heard &= gave && n->there;
		has_time = n->there &&
			   (n->up ? !n->gave : up && w->now < MAX(first, n->configured) + 10000);
		late += has_time;
		open += has_time && !n->heard;
	}

	w->answer = ask(w, w->now);
	w->due = w->answer.rest ? w->now + w->answer.rest : 0;
	if (in(&w->answer) && !gave)
		bad("in, and no session is up that gave its first routes");
	if (in(&w->answer) && open)
		bad("in, and a neighbor still has time");
	if ((w->answer.state == EVPN_FIRST_ROUTES_NONE) != !w->answer.heard)
		bad("the state is another one than the time says");
	if (gave && !open && !in(&w->answer))
		bad("nobody is waited for, and it is not in");
	if (up && !w->answer.awaited != !w->answer.rest)
		bad("one is waited for without an end");
	if (up && w->answer.awaited != late)
		bad("another number of neighbors is waited for");
	for (n = w->neighbors; n < w->neighbors + NEIGHBORS; n++)
		n->heard |= n->there && gave && !open;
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
};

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

/* From here nothing more happens: it is in after two minutes, or nobody is up. */
static void check_end(const struct world *from)
{
	struct world w = *from;
	bool up = false;

	for (const struct neighbor *n = w.neighbors; n < w.neighbors + NEIGHBORS; n++)
		up |= n->up;
	time_goes(&w, w.now + 120000);
	if (in(&w.answer) != up)
		bad(up ? "it is never in" : "in without a neighbor");
}

static void walk(const struct world *from, unsigned int events)
{
	struct world w;

	check_end(from);
	if (!events)
		return;
	for (unsigned int event = 0; event < ALL && !found; event++) {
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
		w = (struct world){ .now = 500000 };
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
	}
}

int main(int argc, char **argv)
{
	char line[128];
	bool all_ok;

	walk_all();
	if (found)
		printf("%s\n", found);
	printf("%lu looks\n", looks);
	all_ok = !found && looks > 100000;
	printf("every sequence of events, at each limit and beside it: %s\n",
	       all_ok ? "OK" : "failed");

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		found = NULL;
		walk_all();
		printf("seen as: %s\n", found ? found : "nothing");
		snprintfrr(line, sizeof(line), "planted: %s", fault_text[fault]);
		printf("%s: %s\n", line, found ? "OK" : "failed");
		all_ok &= !!found;
	}
	return all_ok ? 0 : 1;
}
