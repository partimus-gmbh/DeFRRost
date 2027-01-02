// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a neighbor is told about its next hop (bgp_peer_nht_step()) and what
 * a connection does with it (bgp_nht_reaction()), without a bgpd around
 * them. Every input of both is checked against the tables below. Then every
 * sequence of up to four events runs through a small world: the neighbor's
 * entry, which is answered, left for another one and loses its VRF, its rule,
 * which changes and is asked by later, and an attempt, which begins and
 * fails. After each event the rules are checked, each by name.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nht.h"

/* required symbols of libbgp */
struct zebra_privs_t bgpd_privs = {};

static bool bad;

static bool end(const char *name)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	return bad;
}

static void check(const char *rule, bool holds, const char *where)
{
	if (holds)
		return;
	if (!bad)
		printf("  broken: %s, at %s\n", rule, where);
	bad = true;
}

/* ------------------------------------------------------------------ */
/* the tables                                                         */
/* ------------------------------------------------------------------ */

#define NONE BGP_NHT_UNKNOWN
#define UP   BGP_NHT_UP
#define DOWN BGP_NHT_DOWN
#define ANY  BGP_NHT_KNOWN_MAX
#define KEPT BGP_NHT_KNOWN_MAX

enum who { NOBODY, OWN, INCOMING, BOTH };

/*
 * The first row that fits counts. Added in the check: a START that goes on
 * without zebra, a CHANGED that a queued request passes over.
 */
static const struct {
	enum bgp_peer_nht_event ev;
	enum bgp_nht_known known;
	enum bgp_nht_known told;
	/* what is due */
	enum bgp_nht_known after;
	enum who tell;
	bool go;
} rows[] = {
	{ BGP_PEER_NHT_START, UP, ANY, UP, NOBODY, true },
	{ BGP_PEER_NHT_START, DOWN, DOWN, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_START, DOWN, ANY, DOWN, INCOMING, false },
	{ BGP_PEER_NHT_START, NONE, ANY, NONE, NOBODY, false },
	{ BGP_PEER_NHT_ATTACHED, UP, ANY, UP, NOBODY, false },
	{ BGP_PEER_NHT_ATTACHED, DOWN, DOWN, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_ATTACHED, DOWN, ANY, DOWN, INCOMING, false },
	{ BGP_PEER_NHT_ATTACHED, NONE, ANY, NONE, NOBODY, false },
	{ BGP_PEER_NHT_CHANGED, NONE, ANY, KEPT, NOBODY, false },
	{ BGP_PEER_NHT_CHANGED, UP, UP, UP, NOBODY, false },
	{ BGP_PEER_NHT_CHANGED, UP, ANY, UP, OWN, false },
	{ BGP_PEER_NHT_CHANGED, DOWN, DOWN, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_CHANGED, DOWN, ANY, DOWN, BOTH, false },
	{ BGP_PEER_NHT_SETTLED, NONE, ANY, KEPT, NOBODY, false },
	{ BGP_PEER_NHT_SETTLED, UP, UP, UP, NOBODY, false },
	{ BGP_PEER_NHT_SETTLED, UP, ANY, UP, OWN, false },
	{ BGP_PEER_NHT_SETTLED, DOWN, DOWN, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_SETTLED, DOWN, ANY, DOWN, BOTH, false },
	{ BGP_PEER_NHT_TAKEOVER, NONE, ANY, KEPT, NOBODY, false },
	{ BGP_PEER_NHT_TAKEOVER, UP, UP, UP, NOBODY, false },
	{ BGP_PEER_NHT_TAKEOVER, UP, ANY, UP, OWN, false },
	{ BGP_PEER_NHT_TAKEOVER, DOWN, DOWN, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_TAKEOVER, DOWN, ANY, DOWN, OWN, false },
	{ BGP_PEER_NHT_TAKEOVER_ATTACHED, UP, ANY, UP, NOBODY, false },
	{ BGP_PEER_NHT_TAKEOVER_ATTACHED, DOWN, ANY, DOWN, NOBODY, false },
	{ BGP_PEER_NHT_TAKEOVER_ATTACHED, NONE, ANY, NONE, NOBODY, false },
	{ BGP_PEER_NHT_FAILED, ANY, ANY, KEPT, NOBODY, false },
	{ BGP_PEER_NHT_LOST, ANY, ANY, NONE, NOBODY, false },
};

static void step_check(enum bgp_peer_nht_event ev, const struct bgp_peer_nht_facts *facts)
{
	struct bgp_peer_nht_step step = bgp_peer_nht_step(facts, ev);
	bool attempt_ends = ev == BGP_PEER_NHT_FAILED;
	bool passed_over = ev == BGP_PEER_NHT_CHANGED && facts->request_queued;
	enum who tell;
	unsigned int row;
	char where[96];
	bool ask;

	for (row = 0; row < array_size(rows); row++)
		if (rows[row].ev == ev &&
		    (rows[row].known == ANY || rows[row].known == facts->known) &&
		    (rows[row].told == ANY || rows[row].told == facts->told))
			break;
	assert(row < array_size(rows));
	snprintfrr(where, sizeof(where),
		   "event %d, known %d, told %d, seen %d, ask %d, request %d, was up %d", ev,
		   facts->known, facts->told, facts->zebra_seen, facts->ask_again,
		   facts->request_queued, facts->was_up);
	tell = passed_over ? NOBODY : rows[row].tell;

	check("what the neighbor was told",
	      step.told == (passed_over || rows[row].after == KEPT ? facts->told : rows[row].after),
	      where);
	check("its connection is told", step.tell == (tell == OWN || tell == BOTH), where);
	check("its incoming one is told", step.tell_incoming == (tell == INCOMING || tell == BOTH),
	      where);
	check("the start goes on",
	      step.go == (rows[row].go || (ev == BGP_PEER_NHT_START && !facts->zebra_seen)), where);
	check("the retry", step.retry == (attempt_ends && facts->ask_again && facts->known == UP),
	      where);
	ask = ev == BGP_PEER_NHT_START ? facts->known != UP : facts->ask_again && !attempt_ends;
	check("the attempt may ask again", step.ask_again == ask, where);
	check("whether it was up",
	      step.was_up == (step.told == NONE ? facts->was_up : step.told == UP), where);
}

static bool every_step(void)
{
	struct bgp_peer_nht_facts facts = {};

	bad = false;
	for (int ev = 0; ev < BGP_PEER_NHT_EVENT_MAX; ev++)
		for (int i = 0; i < BGP_NHT_KNOWN_MAX * BGP_NHT_KNOWN_MAX * 16; i++) {
			facts.zebra_seen = i & 1;
			facts.ask_again = i & 2;
			facts.request_queued = i & 4;
			facts.was_up = i & 8;
			facts.known = i / 16 % BGP_NHT_KNOWN_MAX;
			facts.told = i / 16 / BGP_NHT_KNOWN_MAX;
			step_check(ev, &facts);
		}
	return end("every event in every state of the neighbor");
}

static enum bgp_nht_reaction reaction_due(const struct bgp_nht_listener *l, bool up)
{
	static const enum bgp_nht_reaction loss[BGP_STATUS_MAX] = {
		[Connect] = BGP_NHT_REACT_END,
		[OpenSent] = BGP_NHT_REACT_END,
		[OpenConfirm] = BGP_NHT_REACT_END,
		[Established] = BGP_NHT_REACT_END,
	};

	if (!up)
		return l->status == Connect || l->ends_at_loss ? loss[l->status]
							       : BGP_NHT_REACT_NOTHING;
	if (l->status == Idle && l->may_start && !l->was_up)
		return l->early ? BGP_NHT_REACT_LATER : BGP_NHT_REACT_START;
	if (l->status == Active && !(l->has_socket || l->retry_queued || l->passive || l->bfd_held))
		return l->early ? BGP_NHT_REACT_LATER : BGP_NHT_REACT_RETRY;
	return BGP_NHT_REACT_NOTHING;
}

static bool every_reaction(void)
{
	char where[80];

	bad = false;
	for (int status = Idle; status < BGP_STATUS_MAX; status++)
		for (unsigned int bits = 0; bits < 1 << 9; bits++) {
			struct bgp_nht_listener listener = {
				.status = status,
				.has_socket = bits & 1,
				.retry_queued = bits & 2,
				.passive = bits & 4,
				.bfd_held = bits & 8,
				.may_start = bits & 16,
				.ends_at_loss = bits & 32,
				.was_up = bits & 64,
				.early = bits & 256,
			};
			bool up = bits & 128;

			snprintfrr(where, sizeof(where), "status %d, inputs 0x%x", status, bits);
			check("the reaction",
			      bgp_nht_reaction(&listener, up) == reaction_due(&listener, up),
			      where);
		}
	return end("every word to a connection in every state");
}

/* ------------------------------------------------------------------ */
/* sequences                                                          */
/* ------------------------------------------------------------------ */

enum act {
	ANSWER_UP,
	ANSWER_DOWN,
	START,
	TAKEOVER,
	FAILS,
	VRF_GOES,
	RULE_CHANGES,
	SETTLES,
	/* it moves to an entry of which this is known, and why: three of each */
	START_MOVED,
	ATTACH_MOVED = START_MOVED + 3,
	TAKEOVER_MOVED = ATTACH_MOVED + 3,
	SETTLE_MOVED = TAKEOVER_MOVED + 3,
	ACTS = SETTLE_MOVED + 3,
};

struct world {
	struct bgp_peer_nht_facts facts;
	/* since the entry or its question is the one it is: what the neighbor heard or read */
	enum bgp_nht_known heard;
	/* the last word it heard or read was UP, whatever came to an end since */
	bool was_up;
	/* an attempt runs that began without a good next hop, or whose entry changed */
	bool attempt;
	bool owed;
};

static void stepped(struct world *w, enum bgp_peer_nht_event ev, const char *where)
{
	enum bgp_nht_known known = w->facts.known;
	bool is_new = known != BGP_NHT_UNKNOWN && known != w->heard;
	struct bgp_peer_nht_step step = bgp_peer_nht_step(&w->facts, ev);
	bool changes = ev == BGP_PEER_NHT_CHANGED || ev == BGP_PEER_NHT_SETTLED;
	bool told_now = changes || ev == BGP_PEER_NHT_TAKEOVER;
	bool reads = ev == BGP_PEER_NHT_START || ev == BGP_PEER_NHT_ATTACHED;

	if (ev == BGP_PEER_NHT_CHANGED && w->facts.request_queued) {
		check("an answer to the question of before is told to nobody",
		      !step.tell && !step.tell_incoming && step.told == w->facts.told, where);
		return;
	}
	w->facts.told = step.told;
	w->facts.ask_again = step.ask_again;
	w->facts.was_up = step.was_up;
	if (ev == BGP_PEER_NHT_LOST) {
		w->heard = BGP_NHT_UNKNOWN;
		check("a lost next hop tells nobody", !step.tell && !step.tell_incoming, where);
		check("that it was up outlasts the answer", step.was_up == w->was_up, where);
		return;
	}
	check("what is not known is told to nobody",
	      known != BGP_NHT_UNKNOWN || (!step.tell && !step.tell_incoming), where);
	check("a change is told once, and only a change", step.tell == (told_now && is_new), where);
	check("a loss reaches the incoming connection once",
	      step.tell_incoming == (is_new && known == BGP_NHT_DOWN && (changes || reads)), where);
	check("what was told is what is known",
	      known == BGP_NHT_UNKNOWN || step.told == known || w->facts.request_queued, where);
	/* the end of an attempt tells nothing */
	if (known != BGP_NHT_UNKNOWN && ev != BGP_PEER_NHT_FAILED) {
		w->heard = known;
		w->was_up = known == BGP_NHT_UP;
	}
	check("it was up after that word, and only after it", step.was_up == w->was_up, where);
	if (ev == BGP_PEER_NHT_START) {
		check("a start goes on by a good next hop only",
		      step.go == (known == BGP_NHT_UP || !w->facts.zebra_seen), where);
		w->attempt = true;
		w->owed = known != BGP_NHT_UP;
	} else if (ev == BGP_PEER_NHT_FAILED) {
		check("a failed attempt asks once", step.retry == (w->owed && known == BGP_NHT_UP),
		      where);
		w->attempt = false;
		w->owed = false;
	}
}

static void moved(struct world *w, enum bgp_nht_known known, enum bgp_peer_nht_event ev,
		  const char *where)
{
	w->facts.known = known;
	stepped(w, BGP_PEER_NHT_LOST, where);
	/* as the attach does: that was about the other entry */
	w->facts.was_up = false;
	w->was_up = false;
	/* as the attach does for a connection in Connect */
	if (w->attempt) {
		w->facts.ask_again = true;
		w->owed = true;
	}
	stepped(w, ev, where);
}

static void act(struct world *w, int a, const char *where)
{
	bool queued = w->facts.request_queued;

	/* a neighbor that asks for any reason has done what was requested */
	if (a == START || a == TAKEOVER || a == SETTLES || a >= START_MOVED)
		w->facts.request_queued = false;
	switch (a) {
	case ANSWER_UP:
	case ANSWER_DOWN:
		w->facts.known = a == ANSWER_UP ? BGP_NHT_UP : BGP_NHT_DOWN;
		stepped(w, BGP_PEER_NHT_CHANGED, where);
		return;
	case START:
		stepped(w, BGP_PEER_NHT_START, where);
		return;
	case TAKEOVER:
		stepped(w, BGP_PEER_NHT_TAKEOVER, where);
		return;
	case FAILS:
		if (w->attempt)
			stepped(w, BGP_PEER_NHT_FAILED, where);
		return;
	case VRF_GOES:
		w->facts.known = BGP_NHT_UNKNOWN;
		stepped(w, BGP_PEER_NHT_LOST, where);
		return;
	case RULE_CHANGES:
		w->facts.request_queued = true;
		return;
	case SETTLES:
		if (queued)
			stepped(w, BGP_PEER_NHT_SETTLED, where);
		return;
	}
	if (a >= SETTLE_MOVED) {
		if (queued)
			moved(w, a - SETTLE_MOVED, BGP_PEER_NHT_SETTLED, where);
	} else if (a >= TAKEOVER_MOVED)
		moved(w, a - TAKEOVER_MOVED, BGP_PEER_NHT_TAKEOVER, where);
	else if (a >= ATTACH_MOVED)
		moved(w, a - ATTACH_MOVED, BGP_PEER_NHT_ATTACHED, where);
	else
		moved(w, a - START_MOVED, BGP_PEER_NHT_START, where);
}

static unsigned int follow(const struct world *from, unsigned int depth, const char *path)
{
	unsigned int n = 0;
	char where[80];

	if (!depth)
		return 1;
	for (int a = 0; a < ACTS; a++) {
		struct world w = *from;

		snprintfrr(where, sizeof(where), "%s %d", path, a);
		act(&w, a, where);
		n += follow(&w, depth - 1, where);
	}
	return n;
}

static bool every_sequence(void)
{
	struct world w = {};
	unsigned int n;

	bad = false;
	n = follow(&w, 4, "before zebra:");
	w.facts.zebra_seen = true;
	n += follow(&w, 4, "acts:");
	printf("  sequences of four events: %u\n", n);
	return end("every sequence of four events");
}

int main(void)
{
	bool failed = false;

	failed |= every_step();
	failed |= every_reaction();
	failed |= every_sequence();
	return failed;
}
