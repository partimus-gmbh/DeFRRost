// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When a selection waits (bgp_select_waits()): the calls that a queue makes one by
 * one, and every state that calls lead to, with zebra and the neighbors unread or not
 * and the clock standing, in the time or beyond it. Each call is held against what
 * the wait promises, by the calls so far and not by the state it keeps.
 */

#include <zebra.h>

#include "bgpd/bgp_select_wait.h"

#define MS (1000 * 1000ULL)

static int failed;

static void says(const char *name, bool good)
{
	printf("select wait, %s: %s\n", name, good ? "OK" : "failed");
	failed = failed || !good;
}

static bool asked(struct bgp_select_wait *wait, uint64_t ms, bool peers, bool zebra)
{
	const struct bgp_select_facts facts = {
		.now = 5 * MS + ms * MS,
		.peers_unread = peers,
		.zebra_unread = zebra,
	};

	return bgp_select_waits(wait, &facts);
}

static void rows(void)
{
	struct bgp_select_wait wait = {}, other = {};
	unsigned int refused = 0;
	bool good;

	says("nothing unread: it begins at once", !asked(&wait, 0, false, false));

	wait = (struct bgp_select_wait){};
	says("a message of zebra's unread: it waits", asked(&wait, 0, false, true));
	says("the last one is read: it begins", !asked(&wait, 1, false, false));
	says("it has begun and new ones come: it goes on",
	     !asked(&wait, 2, false, true) && !asked(&wait, 900, false, true));

	wait = (struct bgp_select_wait){};
	good = asked(&wait, 0, false, true) && asked(&wait, 199, false, true);
	says("zebra never stops: it begins with the end of the time",
	     good && !asked(&wait, 200, false, true) && !asked(&wait, 201, false, true));

	wait = (struct bgp_select_wait){};
	while (asked(&wait, 0, true, false) && refused < 100)
		refused++;
	says("packets of many neighbors: every tenth call goes on", refused == 9);
	refused = 0;
	while (asked(&wait, 0, true, false) && refused < 100)
		refused++;
	says("and again while it runs", refused == 9);

	wait = (struct bgp_select_wait){};
	for (refused = 0; refused < 100 && asked(&wait, refused, true, true);)
		refused++;
	says("both unread, many calls: the time of zebra ends it", refused == 100);
	while (refused < 300 && asked(&wait, refused, true, true))
		refused++;
	says("both unread, many calls: and nothing else after it", refused == 200);

	wait = (struct bgp_select_wait){};
	for (refused = 0; refused < 100 && asked(&wait, 50 * refused, true, true);)
		refused++;
	says("both unread, few calls: the count of the neighbors ends it", refused == 9);

	wait = (struct bgp_select_wait){};
	good = asked(&wait, 0, false, true) && asked(&other, 150, false, true);
	says("two queues: each has a time of its own",
	     good && !asked(&wait, 200, false, true) && asked(&other, 200, false, true) &&
		     asked(&other, 349, false, true) && !asked(&other, 350, false, true));
}

static const uint64_t steps[] = { 0, 60, 199, 200 };

enum promise {
	PROMISE_NOTHING,
	PROMISE_ORDER,
	PROMISE_ENDS,
	PROMISE_GOES_ON,
	PROMISE_NEIGHBORS,
	PROMISES
};

static const char *const promises[] = {
	[PROMISE_NOTHING] = "every state: no wait with nothing unread",
	[PROMISE_ORDER] = "every state: a wait for zebra before it begins, in the time",
	[PROMISE_ENDS] = "every state: no wait beyond the longer of both limits",
	[PROMISE_GOES_ON] = "every state: no wait for zebra once it has begun",
	[PROMISE_NEIGHBORS] = "every state: a wait for the neighbors, nine times in a row",
};

static unsigned long broken[PROMISES], calls;

/* The calls so far: has one gone on, and since then how many waited, the first of them when */
struct so_far {
	bool begun;
	unsigned int waited;
	uint64_t first;
};

/* A state, and the calls that led to it, with the clock at 0 */
struct reached {
	struct bgp_select_wait wait;
	struct so_far so_far;
};

static struct reached states[4096];
static unsigned int reached;

/* The state behind a call at the time at, if it is a new one. Far beyond both limits all are alike. */
static void reach(struct bgp_select_wait wait, struct so_far so_far, uint64_t at)
{
	struct reached is = { .wait = wait, .so_far = so_far };

	if (wait.refused > 12 || so_far.waited > 12)
		return;
	/* the clock is moved, not the time that has passed */
	is.wait.since = wait.refused ? wait.since + (1000 - at) * MS : 0;
	is.so_far.first = so_far.waited ? so_far.first + 1000 - at : 0;
	if (so_far.waited && at - so_far.first > 400)
		return;
	for (unsigned int i = 0; i < reached; i++)
		if (states[i].wait.runs == is.wait.runs &&
		    states[i].wait.refused == is.wait.refused &&
		    states[i].wait.since == is.wait.since &&
		    states[i].so_far.begun == is.so_far.begun &&
		    states[i].so_far.waited == is.so_far.waited &&
		    states[i].so_far.first == is.so_far.first)
			return;
	if (reached == array_size(states))
		says("room for every state", false);
	else
		states[reached++] = is;
}

static void walk(void)
{
	reach((struct bgp_select_wait){}, (struct so_far){}, 1000);
	for (unsigned int i = 0; i < reached; i++) {
		const struct so_far so_far = states[i].so_far;

		for (unsigned int call = 0; call < 4 * array_size(steps); call++) {
			const bool peers = call & 1, zebra = call & 2;
			const uint64_t at = 1000 + steps[call / 4];
			struct bgp_select_wait next = states[i].wait;
			const bool waits = asked(&next, at, peers, zebra);
			const bool in_time = !so_far.waited || at - so_far.first < 200;
			struct so_far then = so_far;

			calls++;
			broken[PROMISE_NOTHING] += waits && !peers && !zebra;
			broken[PROMISE_ORDER] += !waits && zebra && !so_far.begun && in_time;
			broken[PROMISE_ENDS] += waits && !in_time && so_far.waited >= 9;
			broken[PROMISE_GOES_ON] += waits && so_far.begun && !peers;
			broken[PROMISE_NEIGHBORS] += peers && waits != (so_far.waited < 9) &&
						     !(zebra && !so_far.begun && in_time);
			if (!waits)
				then = (struct so_far){ .begun = true };
			else if (!then.waited++)
				then.first = at;
			reach(next, then, at);
		}
	}
}

int main(void)
{
	rows();
	walk();
	printf("  %u states, %lu calls\n", reached, calls);
	for (unsigned int promise = 0; promise < PROMISES; promise++) {
		if (broken[promise])
			printf("  %lu calls\n", broken[promise]);
		says(promises[promise], calls && !broken[promise]);
	}
	return failed;
}
