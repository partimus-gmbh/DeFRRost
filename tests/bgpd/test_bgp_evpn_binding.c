// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Immutable bindings of an address (bgpd/bgp_evpn_binding.h).
 *
 * Every set of up to three paths over three MACs is judged, and the answer
 * compared with the rule worked out path by path. Then a set of three paths
 * runs through every sequence of two events from every state, and the operator
 * hears of the conflict by turns: it begins, it is over.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_binding.h"

#define PATHS 3
/* mac 0 to 2, usable, immutable, own */
#define KINDS (3 * 8)

enum rule {
	RULE_BOUND,
	RULE_BINDS,
	RULE_IGNORE,
	RULE_CONFLICT,
	RULE_ORDER,
	RULE_TURNS,
	RULE_LINES,
	RULE_COUNT,
};

static const char *const rules[] = {
	[RULE_BOUND] = "a path is bound when its MAC is",
	[RULE_BINDS] = "one path binds each MAC that is bound",
	[RULE_IGNORE] = "ignore binds nothing",
	[RULE_CONFLICT] = "two received MACs are a conflict, the own gateway is none",
	[RULE_ORDER] = "the order of the paths changes nothing",
	[RULE_TURNS] = "a conflict begins and is over by turns",
	[RULE_LINES] = "ten lines a minute, the next one counts the rest",
};

static bool broken[RULE_COUNT];
static unsigned long cases;

static void hold(enum rule rule, bool holds, const char *what)
{
	if (holds)
		return;
	if (!broken[rule])
		printf("%s: %s\n", rules[rule], what);
	broken[rule] = true;
}

static struct bgp_evpn_binding_path path_of(unsigned int kind)
{
	return (struct bgp_evpn_binding_path){
		.mac = { .octet = { 2, 0, 0, 0, 0, kind / 8 } },
		.usable = kind & 1,
		.immutable = kind & 2,
		.own = kind & 4,
		/* what an earlier look left */
		.bound = true,
		.binds = true,
	};
}

/* The rule for one MAC, from the paths alone. */
static bool received_binds(const unsigned int *kinds, size_t n, unsigned int mac)
{
	for (size_t i = 0; i < n; i++)
		if (kinds[i] / 8 == mac && (kinds[i] & 7) == 3)
			return true;
	return false;
}

static unsigned int macs_bound(const unsigned int *kinds, size_t n)
{
	return received_binds(kinds, n, 0) + received_binds(kinds, n, 1) +
	       received_binds(kinds, n, 2);
}

static bool mac_bound(const unsigned int *kinds, size_t n, unsigned int mac)
{
	if (received_binds(kinds, n, mac))
		return true;
	if (!macs_bound(kinds, n))
		return false;
	for (size_t i = 0; i < n; i++)
		if (kinds[i] / 8 == mac && (kinds[i] & 5) == 5)
			return true;
	return false;
}

/* One path of each MAC that is bound binds it: a received one with I, else the own gateway's. */
static bool one_binds(const struct bgp_evpn_binding_path *paths, const unsigned int *kinds,
		      size_t n)
{
	unsigned int binds[3] = {};

	for (size_t i = 0; i < n; i++) {
		if (!paths[i].binds)
			continue;
		if ((kinds[i] & 7) != 3 &&
		    ((kinds[i] & 5) != 5 || received_binds(kinds, n, kinds[i] / 8)))
			return false;
		binds[kinds[i] / 8]++;
	}
	for (unsigned int mac = 0; mac < array_size(binds); mac++)
		if (binds[mac] != mac_bound(kinds, n, mac))
			return false;
	return true;
}

static void judge_set(const unsigned int *kinds, size_t n)
{
	struct bgp_evpn_binding_path paths[PATHS], turned[PATHS];
	char what[64];
	bool conflict;

	snprintfrr(what, sizeof(what), "%zu paths, %u %u %u", n, kinds[0], kinds[1], kinds[2]);
	for (size_t i = 0; i < n; i++)
		paths[i] = path_of(kinds[i]);
	conflict = bgp_evpn_binding_judge(paths, n, true);
	hold(RULE_CONFLICT, conflict == (macs_bound(kinds, n) > 1), what);
	for (size_t i = 0; i < n; i++)
		hold(RULE_BOUND, paths[i].bound == mac_bound(kinds, n, kinds[i] / 8), what);

	hold(RULE_BINDS, one_binds(paths, kinds, n), what);

	for (size_t by = 1; by < n; by++) {
		for (size_t i = 0; i < n; i++)
			turned[i] = path_of(kinds[(i + by) % n]);
		hold(RULE_ORDER, bgp_evpn_binding_judge(turned, n, true) == conflict, what);
		for (size_t i = 0; i < n; i++)
			hold(RULE_ORDER, turned[i].bound == paths[(i + by) % n].bound, what);
	}

	conflict = bgp_evpn_binding_judge(paths, n, false);
	hold(RULE_IGNORE, !conflict, what);
	for (size_t i = 0; i < n; i++)
		hold(RULE_IGNORE, !paths[i].bound && !paths[i].binds, what);
	cases++;
}

/*
 * One event on a set: a path becomes any other one (it comes, goes, gets or
 * loses I, its MAC or its use), or the setting changes.
 */
#define EVENTS (PATHS * KINDS + 1)

struct state {
	unsigned int kinds[PATHS];
	bool honor;
	bool told;
};

static void take(struct state *s, unsigned int event)
{
	if (event == EVENTS - 1)
		s->honor = !s->honor;
	else
		s->kinds[event / KINDS] = event % KINDS;
}

static enum bgp_evpn_binding_event look(struct state *s)
{
	struct bgp_evpn_binding_path paths[PATHS];
	enum bgp_evpn_binding_event event;
	bool is;

	for (size_t i = 0; i < PATHS; i++)
		paths[i] = path_of(s->kinds[i]);
	is = bgp_evpn_binding_judge(paths, PATHS, s->honor);
	event = bgp_evpn_binding_event(s->told, is);
	hold(RULE_TURNS, (event == BGP_EVPN_BINDING_SAME) == (s->told == is), "said twice");
	hold(RULE_TURNS, event != BGP_EVPN_BINDING_CONFLICT_BEGINS || (is && !s->told), "begins");
	hold(RULE_TURNS, event != BGP_EVPN_BINDING_CONFLICT_OVER || (!is && s->told), "over");
	s->told = is;
	return event;
}

static void sequences(const unsigned int *kinds)
{
	for (unsigned int first = 0; first < EVENTS; first++) {
		struct state s = { .honor = true };
		struct state once;

		memcpy(s.kinds, kinds, sizeof(s.kinds));
		look(&s);
		take(&s, first);
		once = s;
		look(&once);
		for (unsigned int second = 0; second < EVENTS; second++) {
			/* the second one behind the look at the first, and in front of it */
			struct state seen = once, late = s;

			take(&seen, second);
			take(&late, second);
			look(&seen);
			look(&late);
			hold(RULE_TURNS, seen.told == late.told, "another answer without a look");
			cases++;
		}
	}
}

static void lines(void)
{
	struct bgp_evpn_binding_log log = {};
	uint32_t left = 99;

	for (int i = 0; i < 10; i++) {
		hold(RULE_LINES, bgp_evpn_binding_may_log(&log, 5 + i, &left), "one of ten");
		hold(RULE_LINES, left == 0, "none was left out");
	}
	for (int i = 0; i < 3; i++)
		hold(RULE_LINES, !bgp_evpn_binding_may_log(&log, 64, &left), "the eleventh");
	hold(RULE_LINES, bgp_evpn_binding_may_log(&log, 65, &left) && left == 3,
	     "the first behind the minute");
	for (int i = 0; i < 9; i++)
		hold(RULE_LINES, bgp_evpn_binding_may_log(&log, 66, &left) && left == 0,
		     "one of the next ten");
	hold(RULE_LINES, !bgp_evpn_binding_may_log(&log, 124, &left), "the next eleventh");
	hold(RULE_LINES, bgp_evpn_binding_may_log(&log, 5000, &left) && left == 1,
	     "one much later");
}

int main(int argc, char **argv)
{
	unsigned int kinds[PATHS] = {};
	bool failed = false;

	judge_set(kinds, 0);
	for (kinds[0] = 0; kinds[0] < KINDS; kinds[0]++) {
		judge_set(kinds, 1);
		for (kinds[1] = 0; kinds[1] < KINDS; kinds[1]++) {
			judge_set(kinds, 2);
			for (kinds[2] = 0; kinds[2] < KINDS; kinds[2]++) {
				judge_set(kinds, 3);
				/* a set in any order is one set */
				if (kinds[0] <= kinds[1] && kinds[1] <= kinds[2])
					sequences(kinds);
			}
			kinds[2] = 0;
		}
		kinds[1] = 0;
	}
	lines();

	for (int i = 0; i < RULE_COUNT; i++) {
		printf("evpn binding, %s: %s\n", rules[i], broken[i] ? "failed" : "OK");
		failed |= broken[i];
	}
	printf("evpn binding, %lu cases\n", cases);
	return failed;
}
