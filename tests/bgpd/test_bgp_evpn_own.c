// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This node's own path of a host beside a peer's (bgpd/bgp_evpn_own.h).
 *
 * First every state of the path is asked what becomes of its route. Then a
 * destination with an own path and a peer's one runs through every sequence of
 * up to STEPS events from every state it can be in at rest: zebra says the
 * host, says it as a static one, takes it back; the peer's route comes, wins or
 * loses, is static, goes; the selection starts to wait and ends that; the
 * global table loses the bridge domain's routes, as with a change of its RD.
 * The selection is a model of the one of bgp_best_selection() for the two, the
 * rest is what bgp_evpn_own_settle() and its callers do.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_own.h"

#define STEPS 5

enum own { OWN_NONE, OWN_HOST, OWN_STATIC, OWN_COUNT };
/* a peer's path as it stands to a host of this node that is not static */
enum peer { PEER_NONE, PEER_LOSES, PEER_WINS, PEER_STATIC, PEER_COUNT };
enum best { BEST_NONE, BEST_OWN, BEST_PEER, BEST_COUNT };

enum event_kind {
	E_SAID,
	E_SAID_STATIC,
	E_TAKEN_BACK,
	/* in zebra, and its word of that is on its way: nothing overtakes it */
	E_ROUTE_TAKES,
	E_WORD_COMES,
	E_PEER_GOES,
	E_PEER_LOSES,
	E_PEER_WINS,
	E_PEER_STATIC,
	E_WAIT,
	E_WAIT_ENDS,
	E_GLOBAL_LOST,
	E_COUNT
};

static const char *const event_names[E_COUNT] = {
	[E_SAID] = "zebra says the host",
	[E_SAID_STATIC] = "zebra says a static host",
	[E_TAKEN_BACK] = "zebra takes it back",
	[E_ROUTE_TAKES] = "the peer's route takes it in zebra",
	[E_WORD_COMES] = "zebra's word of that comes",
	[E_PEER_GOES] = "the peer's route goes",
	[E_PEER_LOSES] = "a peer's route that loses",
	[E_PEER_WINS] = "a peer's route that wins",
	[E_PEER_STATIC] = "a peer's static route",
	[E_WAIT] = "the selection waits",
	[E_WAIT_ENDS] = "the wait ends",
	[E_GLOBAL_LOST] = "the global table loses the routes",
};

struct state {
	enum own own;
	enum peer peer;
	enum best best;
	bool waits;
	/* what the selection said last of the own path */
	bool beaten;
	bool announced;
	/* zebra has heard of the best path since it last had the host, or lost it */
	bool heard;
	/* a peer's route has the host in zebra, and bgpd does not know it yet */
	bool taken;
};

enum rule { R_WINNER, R_BEATEN, R_GONE, R_WAIT, R_AGAIN, R_HEARD, R_ONCE, R_COUNT };

static const char *const rule_names[R_COUNT] = {
	[R_WINNER] = "a host that wins is announced",
	[R_BEATEN] = "a beaten host is not announced, unless both are static",
	[R_GONE] = "a host that zebra took back is not announced",
	[R_WAIT] = "a wait changes nothing, a host that zebra says is announced",
	[R_AGAIN] = "the same question again changes nothing",
	[R_HEARD] = "zebra hears of the peer's path that is best",
	[R_ONCE] = "zebra does not hear again of a path that took the host",
};

static struct state now;
/* the last event had zebra told of the best path once more */
static bool told_again;
static unsigned long runs;
static struct {
	unsigned long bad;
	char first[400];
} broken[R_COUNT];

static bool own_wins(void)
{
	switch (now.peer) {
	case PEER_NONE:
	case PEER_LOSES:
		return true;
	case PEER_WINS:
		return now.own == OWN_STATIC;
	case PEER_STATIC:
	case PEER_COUNT:
		break;
	}
	/* two static ones: the lower address, here the peer's */
	return false;
}

static struct bgp_evpn_own view(void)
{
	return (struct bgp_evpn_own){
		.live = now.own != OWN_NONE,
		.other_best = now.best == BEST_PEER && now.peer != PEER_NONE,
		.both_static = now.own == OWN_STATIC && now.peer == PEER_STATIC,
		.waits = now.waits,
		.was_beaten = now.beaten,
		.announced = now.announced,
	};
}

static void settle(void)
{
	struct bgp_evpn_own own = view();

	now.beaten = now.own != OWN_NONE && bgp_evpn_own_beaten(&own);
	switch (bgp_evpn_own_step(&own)) {
	case BGP_EVPN_OWN_LEAVE:
		break;
	case BGP_EVPN_OWN_ANNOUNCE:
		now.announced = true;
		break;
	case BGP_EVPN_OWN_WITHDRAW:
		now.announced = false;
		break;
	}
}

/* The selection, and what it tells zebra: a peer's path that is best and was not, or changed. */
static void selection(bool peer_changed)
{
	enum best old = now.best;

	if (now.waits)
		return;
	if (now.own != OWN_NONE && own_wins())
		now.best = BEST_OWN;
	else
		now.best = now.peer != PEER_NONE ? BEST_PEER : BEST_NONE;
	if (now.best != BEST_PEER)
		now.heard = false;
	else if (old != BEST_PEER || peer_changed)
		now.heard = true;
}

static void tell(enum bgp_evpn_own_word word)
{
	struct bgp_evpn_own own = view();

	told_again = bgp_evpn_own_tells_winner(&own, word);
	now.heard |= told_again;
}

static bool possible(enum event_kind event)
{
	switch (event) {
	case E_TAKEN_BACK:
		return now.own != OWN_NONE && !now.taken;
	case E_ROUTE_TAKES:
		return now.own != OWN_NONE && !now.taken && now.best == BEST_PEER && now.heard &&
		       !(now.own == OWN_STATIC && now.peer == PEER_STATIC);
	case E_WORD_COMES:
		return now.taken;
	case E_PEER_GOES:
		return now.peer != PEER_NONE;
	case E_WAIT:
		return !now.waits;
	case E_WAIT_ENDS:
		return now.waits;
	case E_SAID:
	case E_SAID_STATIC:
		return !now.taken;
	case E_PEER_LOSES:
	case E_PEER_WINS:
	case E_PEER_STATIC:
	case E_GLOBAL_LOST:
	case E_COUNT:
		break;
	}
	return true;
}

static void step(enum event_kind event)
{
	told_again = false;
	switch (event) {
	case E_SAID:
	case E_SAID_STATIC:
		now.own = event == E_SAID ? OWN_HOST : OWN_STATIC;
		now.beaten = false;
		/* what zebra heard before is not in force there */
		now.heard = false;
		selection(false);
		settle();
		tell(BGP_EVPN_OWN_SAID);
		break;
	case E_TAKEN_BACK:
		now.heard = false;
		now.own = OWN_NONE;
		if (now.best == BEST_OWN)
			now.best = BEST_NONE;
		settle();
		selection(false);
		tell(BGP_EVPN_OWN_GONE);
		break;
	case E_ROUTE_TAKES:
		now.taken = true;
		break;
	case E_WORD_COMES:
		now.taken = false;
		now.own = OWN_NONE;
		if (now.best == BEST_OWN)
			now.best = BEST_NONE;
		settle();
		selection(false);
		tell(BGP_EVPN_OWN_TAKEN);
		break;
	case E_PEER_GOES:
	case E_PEER_LOSES:
	case E_PEER_WINS:
	case E_PEER_STATIC:
		now.peer = event == E_PEER_GOES	   ? PEER_NONE
			   : event == E_PEER_LOSES ? PEER_LOSES
			   : event == E_PEER_WINS  ? PEER_WINS
						   : PEER_STATIC;
		selection(true);
		settle();
		break;
	case E_WAIT:
		now.waits = true;
		settle();
		break;
	case E_WAIT_ENDS:
		now.waits = false;
		selection(true);
		settle();
		tell(BGP_EVPN_OWN_SAID);
		break;
	case E_GLOBAL_LOST:
		now.announced = false;
		settle();
		break;
	case E_COUNT:
		break;
	}
}

static bool rule_holds(enum rule rule, const struct state *before, enum event_kind event)
{
	struct state was = now;
	bool same;

	switch (rule) {
	case R_WINNER:
		return now.own == OWN_NONE || now.best != BEST_OWN || now.announced;
	case R_BEATEN:
		if (now.waits || now.best != BEST_PEER)
			return true;
		return now.announced == (now.own == OWN_STATIC && now.peer == PEER_STATIC);
	case R_GONE:
		return now.own != OWN_NONE || !now.announced;
	case R_WAIT:
		if (!now.waits || now.own == OWN_NONE)
			return true;
		return now.announced ==
		       (event == E_SAID || event == E_SAID_STATIC || before->announced);
	case R_AGAIN:
		settle();
		same = now.announced == was.announced;
		now = was;
		return same;
	case R_HEARD:
		/* beside a static host of this node the peer's static path is not in force in zebra */
		if (now.waits || now.best != BEST_PEER ||
		    (now.own == OWN_STATIC && now.peer == PEER_STATIC))
			return true;
		return now.heard;
	case R_ONCE:
		return event != E_WORD_COMES || !told_again;
	case R_COUNT:
		break;
	}
	return false;
}

static void rule_broken(enum rule rule, const struct state *start, const enum event_kind *events,
			int n)
{
	char *text = broken[rule].first;
	size_t size = sizeof(broken[rule].first);

	if (broken[rule].bad++)
		return;
	snprintfrr(text, size, "own %d peer %d best %d%s%s:", start->own, start->peer, start->best,
		   start->waits ? " waits" : "", start->announced ? " announced" : "");
	for (int i = 0; i < n; i++) {
		strlcat(text, i ? ", " : " ", size);
		strlcat(text, event_names[events[i]], size);
	}
}

static void run(const struct state *start, enum event_kind *events, int n)
{
	const struct state before = now;

	if (n == STEPS)
		return;
	for (events[n] = 0; events[n] < E_COUNT; events[n]++) {
		bool wrong = false;

		now = before;
		if (!possible(events[n]))
			continue;
		step(events[n]);
		runs++;
		for (enum rule rule = 0; rule < R_COUNT; rule++)
			if (!rule_holds(rule, &before, events[n])) {
				rule_broken(rule, start, events, n + 1);
				wrong = true;
			}
		if (!wrong)
			run(start, events, n + 1);
	}
	now = before;
}

/* Every state at rest: the selection has run, or waits and left what an earlier one took. */
static bool state_at_rest(const struct state *state)
{
	bool plain_best;

	if ((state->best == BEST_OWN && state->own == OWN_NONE) ||
	    (state->best == BEST_PEER && state->peer == PEER_NONE) ||
	    (state->own == OWN_NONE && (state->announced || state->beaten)) ||
	    (state->own != OWN_NONE && state->announced == state->beaten))
		return false;
	now = *state;
	if (state->waits)
		return !state->beaten || state->best == BEST_PEER;
	selection(false);
	plain_best = now.best == state->best;
	settle();
	return plain_best && now.announced == state->announced;
}

static void every_sequence(void)
{
	enum event_kind events[STEPS];
	unsigned int starts = 0;
	struct state state;

	for (unsigned int i = 0; i < OWN_COUNT * PEER_COUNT * BEST_COUNT * 8; i++) {
		state = (struct state){
			.own = i % OWN_COUNT,
			.peer = i / OWN_COUNT % PEER_COUNT,
			.best = i / (OWN_COUNT * PEER_COUNT) % BEST_COUNT,
			.waits = i / (OWN_COUNT * PEER_COUNT * BEST_COUNT) & 1,
			.announced = i / (OWN_COUNT * PEER_COUNT * BEST_COUNT) & 2,
			.beaten = i / (OWN_COUNT * PEER_COUNT * BEST_COUNT) & 4,
			.heard = true,
		};
		if (!state_at_rest(&state))
			continue;
		starts++;
		now = state;
		run(&state, events, 0);
	}
	printf("%u states at rest, %lu events\n", starts, runs);
}

/* Every state against what the header says, in one table. */
static bool step_table(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 64; bits++) {
		struct bgp_evpn_own own = {
			.live = bits & 1,
			.other_best = bits & 2,
			.both_static = bits & 4,
			.waits = bits & 8,
			.announced = bits & 16,
			.was_beaten = bits & 32,
		};
		bool beaten = own.waits ? own.was_beaten : own.other_best && !own.both_static;
		enum bgp_evpn_own_step want = BGP_EVPN_OWN_WITHDRAW;

		ok &= bgp_evpn_own_beaten(&own) == beaten;
		if (own.live && !beaten)
			want = BGP_EVPN_OWN_ANNOUNCE;
		else if (!own.announced)
			want = BGP_EVPN_OWN_LEAVE;
		ok &= bgp_evpn_own_step(&own) == want;
		ok &= bgp_evpn_own_tells_winner(&own, BGP_EVPN_OWN_SAID) ==
		      (own.live && !own.waits && beaten);
		ok &= bgp_evpn_own_tells_winner(&own, BGP_EVPN_OWN_GONE) == own.other_best;
		ok &= !bgp_evpn_own_tells_winner(&own, BGP_EVPN_OWN_TAKEN);
	}
	return ok;
}

int main(int argc, char **argv)
{
	bool ok = step_table();

	printf("evpn own path, every state: %s\n", ok ? "OK" : "failed");
	every_sequence();
	for (enum rule rule = 0; rule < R_COUNT; rule++) {
		printf("evpn own path, every sequence, %s: %s\n", rule_names[rule],
		       broken[rule].bad ? "failed" : "OK");
		if (!broken[rule].bad)
			continue;
		printf("  %lu times, the first: %s\n", broken[rule].bad, broken[rule].first);
		ok = false;
	}
	return ok ? 0 : 1;
}
