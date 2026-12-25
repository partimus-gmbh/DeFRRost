// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The numbers of all RDs from one pass (bgp_rd_index.h: bgp_rd_want_of(),
 * bgp_rd_assign(), bgp_rd_step(), bgp_rd_frag_entitled()).
 *
 * Every state: numbers 1 to 4, up to two automatic and two configured RDs
 * and three fragments, each number, each start, each number a fragment had
 * (no two the same), a router ID known or, with two fragments, not. The
 * function reads nothing but its input, so this is every history before a
 * pass.
 *
 * Every arrival: numbers 1 to 5, every set of them the configuration has,
 * four fragments with every start, told in every order, with a pass or none
 * between any two.
 *
 * The world: numbers 1 to 3, one automatic and one configured RD, two
 * fragments, two instances, the router ID A, B or unknown, and what is
 * announced under which RD. Every state is reached breadth first from the
 * empty one, every commit and every event in every state, with the pass
 * that is due run or not, so every sequence is covered.
 *
 * Then the same with one fault at a time, in the assignment or around it:
 * each has to break the rule named beside it.
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"

/* the program links bgpd's library, which names them */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

enum rule {
	AS_WRITTEN_OUT = 0,
	ONE_HOLDER,
	CONFIGURATION_ALONE,
	ORDER_OF_THE_ARRAY,
	SECOND_PASS,
	NEEDLESS_MOVE,
	OWN_START,
	NO_ROUTER_ID,
	NONE_FREE,
	ANY_ARRIVAL,
	ONE_MOVE,
	ENTITLED,
	TABLE_LIVES,
	ANNOUNCED,
	RULES,
};

static const char *const rule_names[RULES] = {
	[AS_WRITTEN_OUT] = "the function answers as its rule written out",
	[ONE_HOLDER] = "no number is given twice",
	[CONFIGURATION_ALONE] = "fragments change no answer of the configuration",
	[ORDER_OF_THE_ARRAY] = "the order of the array changes no answer of the configuration",
	[SECOND_PASS] = "a second pass changes nothing",
	[NEEDLESS_MOVE] = "a fragment moves only for the configuration or the owner of the number",
	[OWN_START] = "a fragment that needs a number gets its start if nobody else owns it",
	[NO_ROUTER_ID] = "no router ID: only configured RDs are held",
	[NONE_FREE] = "a fragment has no number only when all are taken",
	[ANY_ARRIVAL] = "the order of arrival changes neither the numbers nor who has its start",
	[ONE_MOVE] = "one arrival moves one other fragment at most",
	[ENTITLED] = "a segment outside of the instance with EVPN has no RD",
	[TABLE_LIVES] = "a segment's table is in the instance zebra named, and that one lives",
	[ANNOUNCED] = "what is announced is what is held, under its RD now",
};

enum fault {
	FAULT_NONE = 0,
	FRAGMENTS_BEFORE_CONFIGURED,
	FRAGMENTS_REFUSE,
	ARRAY_DECIDES,
	DISPLACED_FIRST,
	START_BEFORE_HELD,
	LOWEST_FREE,
	NO_WAY_ROUND,
	ADDRESS_ZERO,
	/* in the states and the arrivals */
	HELD_STAYS,
	STARTS_IN_ONE_PASS,
	/* in the arrivals */
	AGAIN_FROM_ONE,
	/* in the world */
	ACTIVE_IS_ENTITLED,
	TABLE_STAYS,
	ROLE_CLEARS_ALONE,
	NUMBERS_COMPARED,
	WALK_LEAVES_HELD,
	NUMBER_ORIGINATES,
	FAULTS,
};

enum part { STATES = 1, ARRIVALS = 2, WORLD = 4 };

static const struct {
	const char *name;
	enum rule breaks;
	unsigned int parts;
} faults[FAULTS] = {
	[FAULT_NONE] = { "none", RULES, 0 },
	[FRAGMENTS_BEFORE_CONFIGURED] = { "fragments keep a number before the configured RDs",
					  ONE_HOLDER, STATES },
	[FRAGMENTS_REFUSE] = { "a fragment's number is refused to an automatic RD",
			       CONFIGURATION_ALONE, STATES },
	[ARRAY_DECIDES] = { "the array decides between automatic and configured",
			    ORDER_OF_THE_ARRAY, STATES },
	[DISPLACED_FIRST] = { "of one start the displaced fragment is asked first", SECOND_PASS,
			      STATES },
	[START_BEFORE_HELD] = { "the start is asked before the number held", NEEDLESS_MOVE,
				STATES },
	[LOWEST_FREE] = { "a new fragment gets the lowest free number", OWN_START, STATES },
	[NO_WAY_ROUND] = { "the search ends at the highest number", NONE_FREE, STATES },
	[ADDRESS_ZERO] = { "address 0 is a router ID", NO_ROUTER_ID, STATES },
	[HELD_STAYS] = { "every number held stays, then each searches", OWN_START,
			 STATES | ARRIVALS },
	[STARTS_IN_ONE_PASS] = { "starts go before searches, behind every number held", OWN_START,
				 STATES | ARRIVALS },
	[AGAIN_FROM_ONE] = { "a fragment that gives way searches from 1", ANY_ARRIVAL, ARRIVALS },
	[ACTIVE_IS_ENTITLED] = { "an active segment is entitled", ENTITLED, WORLD },
	[TABLE_STAYS] = { "a segment told for another instance stays in its table", TABLE_LIVES,
			  WORLD },
	[ROLE_CLEARS_ALONE] = { "only the end of the instance with EVPN ends its segments",
				TABLE_LIVES, WORLD },
	[NUMBERS_COMPARED] = { "only the numbers are compared", ANNOUNCED, WORLD },
	[WALK_LEAVES_HELD] = { "the walk that withdraws leaves a fragment held", ANNOUNCED, WORLD },
	[NUMBER_ORIGINATES] = { "a fragment with a number originates, held or not", ANNOUNCED,
				WORLD },
};

static enum fault fault;
static bool broken[RULES];
static int failed;

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r] = true;
}

static void result(const char *what, const char *name, bool ok)
{
	printf("rd assign, %s%s: %s\n", what, name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		failed = 1;
}

/* a run with a fault ends with the first state that shows it */
static bool enough(void)
{
	return fault != FAULT_NONE && broken[faults[fault].breaks];
}

/* ---- the rule written out, and its faults ---- */

#define WANTS_MAX 9

struct pass {
	struct bgp_rd_want wants[WANTS_MAX];
	struct bgp_rd_answer answers[WANTS_MAX];
	unsigned int count;
	bool known;
	uint16_t max;
};

static int who_has(const struct pass *p, uint16_t number)
{
	unsigned int i;

	for (i = 0; i < p->count; i++)
		if (p->answers[i].status == BGP_RD_GIVEN && p->answers[i].number == number)
			return i;
	return -1;
}

static bool give(struct pass *p, unsigned int i, uint16_t number)
{
	if (who_has(p, number) >= 0)
		return false;
	p->answers[i].status = BGP_RD_GIVEN;
	p->answers[i].number = number;
	return true;
}

static bool open_fragment(const struct pass *p, unsigned int i)
{
	return p->wants[i].kind == BGP_RD_WANT_FRAGMENT && p->answers[i].status != BGP_RD_GIVEN;
}

enum whom { ALL, WITH_ITS_START, WITHOUT_NUMBER, WHO_LOST, WHO_HAS_ANOTHER };

static bool is_one(const struct pass *p, unsigned int i, enum whom whom)
{
	uint16_t had = p->wants[i].number, start = p->wants[i].start;

	switch (whom) {
	case ALL:
		return true;
	case WITH_ITS_START:
		return had == start;
	case WITHOUT_NUMBER:
		return !had;
	case WHO_LOST:
		return !had || who_has(p, had) >= 0;
	case WHO_HAS_ANOTHER:
		return had && had != start;
	}
	return false;
}

static bool give_starts(struct pass *p, enum whom whom)
{
	bool given = false;
	unsigned int i;

	for (i = 0; i < p->count; i++)
		if (open_fragment(p, i) && is_one(p, i, whom))
			given |= give(p, i, p->wants[i].start);
	return given;
}

static void keep_numbers(struct pass *p)
{
	unsigned int i;

	for (i = 0; i < p->count; i++)
		if (open_fragment(p, i) && p->wants[i].number)
			give(p, i, p->wants[i].number);
}

static void search(struct pass *p)
{
	unsigned int i, step;
	uint16_t from, number;

	for (i = 0; i < p->count; i++) {
		if (!open_fragment(p, i))
			continue;
		from = p->wants[i].start;
		if (fault == LOWEST_FREE || (fault == AGAIN_FROM_ONE && p->wants[i].number))
			from = 1;
		for (step = 0; step < p->max; step++) {
			number = (from - 1 + step) % p->max + 1;
			if (fault == NO_WAY_ROUND && number < from)
				break;
			if (give(p, i, number))
				break;
		}
	}
}

static void configuration(struct pass *p, enum bgp_rd_want_kind kind)
{
	bool known = p->known || fault == ADDRESS_ZERO;
	unsigned int i;
	int holder;

	for (i = 0; i < p->count; i++) {
		struct bgp_rd_answer *answer = &p->answers[i];
		bool automatic = p->wants[i].kind == BGP_RD_WANT_AUTOMATIC;

		if (p->wants[i].kind != kind &&
		    (fault != ARRAY_DECIDES || p->wants[i].kind == BGP_RD_WANT_FRAGMENT))
			continue;
		if (answer->status != BGP_RD_NONE_FREE)
			continue;
		if (automatic && !known) {
			answer->status = BGP_RD_NO_ROUTER_ID;
			continue;
		}
		if (!known || !p->wants[i].number) {
			answer->status = automatic ? BGP_RD_NO_NUMBER : BGP_RD_NOT_NEEDED;
			continue;
		}
		if (give(p, i, p->wants[i].number))
			continue;
		holder = who_has(p, p->wants[i].number);
		if (fault == FRAGMENTS_BEFORE_CONFIGURED &&
		    p->wants[holder].kind == BGP_RD_WANT_FRAGMENT) {
			answer->status = BGP_RD_GIVEN;
			answer->number = p->wants[i].number;
			continue;
		}
		answer->status = BGP_RD_TAKEN;
		answer->holder = holder;
	}
}

static void written_out(struct pass *p)
{
	unsigned int i;

	memset(p->answers, 0, sizeof(p->answers));
	if (fault == FRAGMENTS_REFUSE && p->known)
		keep_numbers(p);
	configuration(p, BGP_RD_WANT_AUTOMATIC);
	if (fault == FRAGMENTS_BEFORE_CONFIGURED && p->known)
		keep_numbers(p);
	configuration(p, BGP_RD_WANT_CONFIGURED);

	if (!p->known && fault != ADDRESS_ZERO) {
		for (i = 0; i < p->count; i++)
			if (p->wants[i].kind == BGP_RD_WANT_FRAGMENT)
				p->answers[i].status = BGP_RD_NO_ROUTER_ID;
		return;
	}

	if (fault == DISPLACED_FIRST)
		give_starts(p, WHO_HAS_ANOTHER);
	if (fault == HELD_STAYS || fault == STARTS_IN_ONE_PASS)
		keep_numbers(p);
	if (fault == STARTS_IN_ONE_PASS)
		give_starts(p, ALL);
	if (fault != HELD_STAYS && fault != STARTS_IN_ONE_PASS) {
		give_starts(p, WITH_ITS_START);
		if (fault == START_BEFORE_HELD)
			give_starts(p, ALL);
		while (fault != LOWEST_FREE && give_starts(p, WHO_LOST))
			;
		keep_numbers(p);
	}
	search(p);
}

static void run_pass(struct pass *p)
{
	if (fault == FAULT_NONE || fault >= ACTIVE_IS_ENTITLED)
		bgp_rd_assign(p->wants, p->answers, p->count, p->known, p->max);
	else
		written_out(p);
}

static bool same_answer(const struct bgp_rd_answer *a, const struct bgp_rd_answer *b)
{
	return a->status == b->status && a->number == b->number && a->holder == b->holder;
}

static void want_add(struct pass *p, enum bgp_rd_want_kind kind, uint16_t number, uint16_t start)
{
	struct bgp_rd_want *want = &p->wants[p->count++];

	want->kind = kind;
	want->number = number;
	want->start = start;
}

/* ---- every state ---- */

#define STATES_MAX_NUMBER  4
#define CONFIGURED_CHOICES (STATES_MAX_NUMBER + 2)
/* 0: not there, else start and the number it had */
#define FRAGMENT_CHOICES (1 + STATES_MAX_NUMBER * (STATES_MAX_NUMBER + 1))
#define CONFIGURATIONS                                                                            \
	(CONFIGURED_CHOICES * CONFIGURED_CHOICES * CONFIGURED_CHOICES * CONFIGURED_CHOICES)

static unsigned long states_seen;

static bool has_owner(const struct pass *p, unsigned int me, uint16_t number)
{
	int holder = who_has(p, number);

	return holder >= 0 && (unsigned int)holder != me &&
	       (p->wants[holder].kind != BGP_RD_WANT_FRAGMENT || p->wants[holder].start == number);
}

static void fragment_rules(const struct pass *p, unsigned int i)
{
	const struct bgp_rd_want *want = &p->wants[i];
	const struct bgp_rd_answer *answer = &p->answers[i];
	bool lost;

	if (!p->known) {
		rule(NO_ROUTER_ID, answer->status == BGP_RD_NO_ROUTER_ID);
		return;
	}
	rule(NO_ROUTER_ID, answer->status == BGP_RD_GIVEN || answer->status == BGP_RD_NONE_FREE);
	lost = !want->number || has_owner(p, i, want->number);
	if (!lost)
		rule(NEEDLESS_MOVE, answer->number == want->number);
	else if (!has_owner(p, i, want->start))
		rule(OWN_START, answer->number == want->start);
}

static void pass_rules(const struct pass *p)
{
	unsigned int i, given = 0, numbers = 0, none_free = 0;

	for (i = 0; i < p->count; i++) {
		if (p->answers[i].status == BGP_RD_GIVEN) {
			rule(ONE_HOLDER, !(numbers & (1U << p->answers[i].number)));
			numbers |= 1U << p->answers[i].number;
			given++;
		}
		if (p->answers[i].status == BGP_RD_NONE_FREE)
			none_free++;
		if (p->wants[i].kind == BGP_RD_WANT_FRAGMENT)
			fragment_rules(p, i);
		else if (!p->known)
			rule(NO_ROUTER_ID,
			     p->answers[i].status == (p->wants[i].kind == BGP_RD_WANT_AUTOMATIC
							      ? BGP_RD_NO_ROUTER_ID
							      : BGP_RD_NOT_NEEDED));
	}
	rule(NONE_FREE, !none_free || given == p->max);
}

/* p has run once: the same objects, each with what it was given */
static void second_pass_rule(const struct pass *p)
{
	struct pass again = *p;
	unsigned int i;

	for (i = 0; i < p->count; i++)
		if (p->wants[i].kind == BGP_RD_WANT_FRAGMENT)
			again.wants[i].number = p->answers[i].number;
	run_pass(&again);
	for (i = 0; i < p->count; i++)
		rule(SECOND_PASS, same_answer(&again.answers[i], &p->answers[i]));
}

static void one_state(const struct pass *alone, const unsigned int fragments[3])
{
	struct pass p = *alone, out;
	unsigned int i, had, seen = 0;

	for (i = 0; i < 3; i++) {
		if (!fragments[i])
			continue;
		had = (fragments[i] - 1) % (STATES_MAX_NUMBER + 1);
		if (had && (seen & (1U << had)))
			return;
		seen |= 1U << had;
		want_add(&p, BGP_RD_WANT_FRAGMENT, had,
			 (fragments[i] - 1) / (STATES_MAX_NUMBER + 1) + 1);
	}
	run_pass(&p);
	states_seen++;
	pass_rules(&p);
	for (i = 0; i < alone->count; i++)
		rule(CONFIGURATION_ALONE, same_answer(&p.answers[i], &alone->answers[i]));
	second_pass_rule(&p);
	if (fault == FAULT_NONE) {
		out = p;
		written_out(&out);
		for (i = 0; i < p.count; i++)
			rule(AS_WRITTEN_OUT, same_answer(&out.answers[i], &p.answers[i]));
	}
}

/* The same configuration in the reverse order, as far as a commit accepts it. */
static void reverse_rule(const struct pass *p)
{
	struct pass reverse = { .known = p->known, .max = p->max };
	const struct bgp_rd_want *a, *b;
	unsigned int i, k;

	for (i = 0; i < p->count; i++) {
		for (k = i + 1; k < p->count; k++) {
			a = &p->wants[i];
			b = &p->wants[k];
			if (a->kind == b->kind && a->number && a->number == b->number)
				return;
		}
	}
	for (i = p->count; i > 0; i--)
		reverse.wants[reverse.count++] = p->wants[i - 1];
	run_pass(&reverse);
	for (i = 0; i < p->count; i++) {
		a = &p->wants[i];
		k = p->count - 1 - i;
		rule(ORDER_OF_THE_ARRAY, p->answers[i].status == reverse.answers[k].status &&
						 p->answers[i].number == reverse.answers[k].number);
	}
}

/* choice: 0 not there, 1 without a number, else the number + 1 */
static void configuration_add(struct pass *p, enum bgp_rd_want_kind kind, unsigned int choice)
{
	if (choice)
		want_add(p, kind, choice - 1, 0);
}

static void every_fragment(const struct pass *alone)
{
	/* without a router ID no fragment has a number, two of them show it */
	unsigned int third = alone->known ? FRAGMENT_CHOICES : 1, f[3];

	for (f[0] = 0; f[0] < FRAGMENT_CHOICES; f[0]++)
		for (f[1] = 0; f[1] < FRAGMENT_CHOICES; f[1]++)
			for (f[2] = 0; f[2] < third; f[2]++)
				one_state(alone, f);
}

/* Two of one kind in one order: reverse_rule() has the other, no fragment sees it. */
static void every_state(void)
{
	unsigned int code, choice[4], i, rest, known;

	for (code = 0; code < CONFIGURATIONS; code++) {
		for (i = 0, rest = code; i < 4; i++, rest /= CONFIGURED_CHOICES)
			choice[i] = rest % CONFIGURED_CHOICES;
		if (choice[0] > choice[1] || choice[2] > choice[3])
			continue;
		for (known = 0; known < 2; known++) {
			struct pass alone = { .known = known, .max = STATES_MAX_NUMBER };

			for (i = 0; i < 4; i++)
				configuration_add(&alone,
						  i < 2 ? BGP_RD_WANT_AUTOMATIC
							: BGP_RD_WANT_CONFIGURED,
						  choice[i]);
			run_pass(&alone);
			reverse_rule(&alone);
			every_fragment(&alone);
			if (enough())
				return;
		}
	}
}

/* ---- every arrival ---- */

#define ARRIVALS_MAX_NUMBER 5
#define ARRIVING	    4
#define ORDERS		    24

static unsigned long arrivals_seen;

struct arrival {
	/* the configuration's numbers, a bit each */
	unsigned int taken;
	uint16_t start[ARRIVING];
	uint16_t number[ARRIVING];
};

static void arrival_pass(struct arrival *a, unsigned int there)
{
	struct pass p = { .known = true, .max = ARRIVALS_MAX_NUMBER };
	unsigned int i, at;

	for (i = 1; i <= ARRIVALS_MAX_NUMBER; i++)
		if (a->taken & (1U << i))
			want_add(&p, BGP_RD_WANT_AUTOMATIC, i, 0);
	at = p.count;
	for (i = 0; i < ARRIVING; i++)
		if (there & (1U << i))
			want_add(&p, BGP_RD_WANT_FRAGMENT, a->number[i], a->start[i]);
	run_pass(&p);
	for (i = 0; i < ARRIVING; i++)
		if (there & (1U << i))
			a->number[i] = p.answers[at++].number;
}

/* Every way to arrive ends in one set of numbers, and each start with its one owner. */
static void arrivals_of(unsigned int taken, const uint16_t start[ARRIVING],
			const uint8_t orders[ORDERS][ARRIVING])
{
	unsigned int order, passes, i, k, there, numbers, first = 0, moved;
	bool own[ARRIVING];

	for (i = 0; i < ARRIVING; i++) {
		own[i] = !(taken & (1U << start[i]));
		for (k = 0; k < ARRIVING; k++)
			own[i] = own[i] && (k == i || start[k] != start[i]);
	}
	for (order = 0; order < ORDERS; order++) {
		for (passes = 0; passes < 1U << (ARRIVING - 1); passes++) {
			struct arrival a = { .taken = taken }, before;
			bool alone = true;

			memcpy(a.start, start, sizeof(a.start));
			there = 0;
			for (k = 0; k < ARRIVING; k++) {
				there |= 1U << orders[order][k];
				if (k < ARRIVING - 1 && !(passes & (1U << k))) {
					alone = false;
					continue;
				}
				before = a;
				arrival_pass(&a, there);
				for (i = 0, moved = 0; i < ARRIVING; i++)
					moved += before.number[i] &&
						 before.number[i] != a.number[i];
				if (alone)
					rule(ONE_MOVE, moved <= 1);
				alone = true;
			}
			arrivals_seen++;
			for (i = 0, numbers = 0; i < ARRIVING; i++) {
				numbers |= 1U << a.number[i];
				if (own[i])
					rule(OWN_START, a.number[i] == start[i]);
			}
			if (!order && !passes)
				first = numbers;
			rule(ANY_ARRIVAL, numbers == first);
		}
	}
}

static void every_arrival(void)
{
	static uint8_t orders[ORDERS][ARRIVING];
	unsigned int code, order = 0, taken, i, rest, seen;
	uint16_t start[ARRIVING];

	for (code = 0; code < 256; code++) {
		for (i = 0, seen = 0; i < ARRIVING; i++)
			seen |= 1U << ((code >> (2 * i)) & 3);
		if (seen != 15)
			continue;
		for (i = 0; i < ARRIVING; i++)
			orders[order][i] = (code >> (2 * i)) & 3;
		order++;
	}
	assert(order == ORDERS);

	for (taken = 0; taken < 1U << (ARRIVALS_MAX_NUMBER + 1); taken += 2) {
		for (code = 0; code < 625; code++) {
			for (i = 0, rest = code; i < ARRIVING; i++, rest /= ARRIVALS_MAX_NUMBER)
				start[i] = rest % ARRIVALS_MAX_NUMBER + 1;
			arrivals_of(taken, start, orders);
			if (enough())
				return;
		}
	}
}

/* ---- the world ---- */

#define WORLD_MAX_NUMBER 3

enum { UNKNOWN = 0, ID_A, ID_B, IDS };
/* the instance with EVPN: none (EVPN is off), one of two */
enum { NOWHERE = 0, INSTANCES = 2 };

/* An RD is its address (0: A, 1: B) and its number, announced has a bit for each RD. */
struct holder {
	uint8_t held;
	uint8_t address;
	uint8_t number;
	/* under which RDs the object has routes */
	uint8_t announced;
};

struct segment {
	uint8_t there;
	/* the instance of its table, and the one zebra named last */
	uint8_t table;
	uint8_t told;
	struct holder rd;
};

/* What bgpd keeps between two events. */
struct world {
	/* the tree: a number or 0. The configured RD is A:number */
	uint8_t automatic;
	uint8_t configured;
	uint8_t router_id;
	uint8_t evpn;
	/* a bit for each instance, 1 and 2 */
	uint8_t instances;
	/* a pass was asked for and has not run */
	uint8_t due;
	struct holder a;
	struct holder c;
	struct segment segments[2];
};

/* the start of each segment's fragment: it never changes, so it is no part of the state */
static uint16_t world_start[2];

#define WORLD_SLOTS (1U << 17)
static uint64_t world_seen[WORLD_SLOTS];
static uint64_t world_queue[WORLD_SLOTS];
static unsigned int world_count;
static unsigned long worlds_seen, steps_seen;

static void bits_add(uint64_t *key, uint8_t value, unsigned int bits)
{
	assert(value < 1U << bits);
	*key = *key << bits | value;
}

static uint8_t bits_take(uint64_t *key, unsigned int bits)
{
	uint8_t value = *key & ((1U << bits) - 1);

	*key >>= bits;
	return value;
}

static void holder_add(uint64_t *key, const struct holder *h)
{
	bits_add(key, h->held, 1);
	bits_add(key, h->address, 1);
	bits_add(key, h->number, 2);
	bits_add(key, h->announced, 6);
}

static void holder_take(uint64_t *key, struct holder *h)
{
	h->announced = bits_take(key, 6);
	h->number = bits_take(key, 2);
	h->address = bits_take(key, 1);
	h->held = bits_take(key, 1);
}

static uint64_t world_key(const struct world *w)
{
	/* never 0, which is a free slot */
	uint64_t key = 1;
	unsigned int i;

	for (i = 0; i < 2; i++) {
		bits_add(&key, w->segments[i].there, 1);
		bits_add(&key, w->segments[i].table, 2);
		bits_add(&key, w->segments[i].told, 2);
		holder_add(&key, &w->segments[i].rd);
	}
	holder_add(&key, &w->a);
	holder_add(&key, &w->c);
	bits_add(&key, w->automatic, 2);
	bits_add(&key, w->configured, 2);
	bits_add(&key, w->router_id, 2);
	bits_add(&key, w->evpn, 2);
	bits_add(&key, w->instances, 2);
	bits_add(&key, w->due, 1);
	return key;
}

static struct world world_of(uint64_t key)
{
	struct world w = {};
	unsigned int i;

	w.due = bits_take(&key, 1);
	w.instances = bits_take(&key, 2);
	w.evpn = bits_take(&key, 2);
	w.router_id = bits_take(&key, 2);
	w.configured = bits_take(&key, 2);
	w.automatic = bits_take(&key, 2);
	holder_take(&key, &w.c);
	holder_take(&key, &w.a);
	for (i = 2; i-- > 0;) {
		holder_take(&key, &w.segments[i].rd);
		w.segments[i].told = bits_take(&key, 2);
		w.segments[i].table = bits_take(&key, 2);
		w.segments[i].there = bits_take(&key, 1);
	}
	return w;
}

static void world_reach(const struct world *w)
{
	uint64_t key = world_key(w);
	unsigned int slot = (key * 0x9e3779b97f4a7c15ULL) >> 47;

	while (world_seen[slot]) {
		if (world_seen[slot] == key)
			return;
		slot = (slot + 1) % WORLD_SLOTS;
	}
	assert(world_count < WORLD_SLOTS - 1);
	world_seen[slot] = key;
	world_queue[world_count++] = key;
}

static bool lives(const struct world *w, uint8_t instance)
{
	return instance != NOWHERE && (w->instances & (1U << (instance - 1)));
}

static uint8_t rd_bit(const struct holder *h)
{
	return h->number ? 1U << (h->address * WORLD_MAX_NUMBER + h->number - 1) : 0;
}

static struct in_addr address_of(uint8_t address)
{
	return (struct in_addr){ .s_addr = htonl(0x0a000001 + address) };
}

static struct prefix_rd rd_of(const struct holder *h)
{
	struct in_addr address = address_of(h->address);
	struct prefix_rd rd = { .family = AF_UNSPEC, .prefixlen = 64 };

	rd.val[1] = RD_TYPE_IP;
	memcpy(rd.val + 2, &address, sizeof(address));
	rd.val[7] = h->number;
	return rd;
}

static const struct bgp *instance_of(uint8_t instance)
{
	static const uint8_t instances[INSTANCES + 1];

	return instance == NOWHERE ? NULL : (const struct bgp *)&instances[instance];
}

static bool entitled(const struct world *w, const struct segment *s)
{
	if (fault == ACTIVE_IS_ENTITLED)
		return s->there;
	return bgp_rd_frag_entitled(s->there, w->evpn != NOWHERE, instance_of(s->table),
				    instance_of(w->evpn));
}

static enum bgp_rd_act act_of(const struct holder *before, const struct holder *now)
{
	struct prefix_rd rd_before = rd_of(before), rd_now = rd_of(now);

	if (fault == NUMBERS_COMPARED && before->number == now->number)
		rd_before = rd_now;
	return bgp_rd_step(before->held, &rd_before, now->held, &rd_now);
}

/* The pass: the wants of the world as it is, then each object follows its answer. */
static void world_pass(struct world *w)
{
	struct holder *objects[4] = { &w->a, &w->c, &w->segments[0].rd, &w->segments[1].rd };
	struct holder now[4] = {}, configured = { .number = w->configured };
	struct prefix_rd rd = rd_of(&configured);
	struct in_addr router_id = {};
	struct pass p = { .known = w->router_id != UNKNOWN, .max = WORLD_MAX_NUMBER };
	unsigned int who[4], i;
	enum bgp_rd_act act[4];

	if (p.known)
		router_id = address_of(w->router_id - ID_A);
	if (w->automatic) {
		who[p.count] = 0;
		p.wants[p.count++] = bgp_rd_want_of(true, w->automatic, NULL, router_id);
	}
	if (w->configured) {
		who[p.count] = 1;
		p.wants[p.count++] = bgp_rd_want_of(false, 0, &rd, router_id);
	}
	for (i = 0; i < 2; i++) {
		if (!entitled(w, &w->segments[i]))
			continue;
		who[p.count] = 2 + i;
		want_add(&p, BGP_RD_WANT_FRAGMENT, w->segments[i].rd.number, world_start[i]);
	}
	run_pass(&p);

	for (i = 0; i < p.count; i++) {
		if (p.answers[i].status == BGP_RD_NOT_NEEDED) {
			now[who[i]] = configured;
			now[who[i]].held = true;
		} else if (p.answers[i].status == BGP_RD_GIVEN) {
			now[who[i]].held = true;
			now[who[i]].address = w->router_id - ID_A;
			now[who[i]].number = p.answers[i].number;
		}
	}
	for (i = 0; i < 4; i++) {
		act[i] = act_of(objects[i], &now[i]);
		now[i].announced = objects[i]->announced;
		if (act[i] == BGP_RD_ACT_LEAVE || act[i] == BGP_RD_ACT_MOVE)
			now[i].announced &= ~rd_bit(objects[i]);
		*objects[i] = now[i];
	}
	for (i = 0; i < 4; i++)
		if (act[i] == BGP_RD_ACT_ENTER || act[i] == BGP_RD_ACT_MOVE)
			objects[i]->announced |= rd_bit(objects[i]);
	w->due = false;
}

/* Before another router ID: the routes of every fragment go, its number stays. */
static void withdraw_walk(struct world *w)
{
	unsigned int i;

	for (i = 0; i < 2; i++) {
		struct holder *h = &w->segments[i].rd;

		if (h->held)
			h->announced &= ~rd_bit(h);
		if (fault != WALK_LEAVES_HELD)
			h->held = false;
	}
}

/* Another EVI limit, before the pass of its commit: the routes of each fragment again. */
static void originate_again(struct world *w)
{
	unsigned int i;

	for (i = 0; i < 2; i++) {
		struct holder *h = &w->segments[i].rd;

		if (h->held || fault == NUMBER_ORIGINATES)
			h->announced |= rd_bit(h);
	}
}

static void segment_end(struct world *w, struct segment *s)
{
	if (s->rd.held)
		s->rd.announced &= ~rd_bit(&s->rd);
	rule(ANNOUNCED, !s->rd.announced);
	memset(s, 0, sizeof(*s));
	w->due = true;
}

static void segment_add(struct world *w, struct segment *s, uint8_t instance)
{
	if (s->there && s->table != instance) {
		if (fault == TABLE_STAYS) {
			s->told = instance;
			return;
		}
		segment_end(w, s);
	}
	if (s->there)
		return;
	s->there = true;
	s->table = instance;
	s->told = instance;
	w->due = true;
}

struct commit {
	uint8_t automatic;
	uint8_t configured;
	uint8_t router_id;
	/* the walk runs, also where the router ID is the same in the end */
	bool walk;
	bool limit;
	uint8_t evpn;
	uint8_t instances;
	/* the instances that end and are made again */
	uint8_t again;
};

static void commit_run(struct world *w, const struct commit *new)
{
	uint8_t ends = w->instances & (~new->instances | new->again);
	uint8_t was = w->evpn;
	unsigned int i, k;

	/* the release: EVPN leaves an instance that stays */
	if (was != NOWHERE && was != new->evpn && !(ends & (1U << (was - 1)))) {
		w->evpn = NOWHERE;
		world_pass(w);
	}
	for (i = 1; i <= INSTANCES; i++) {
		if (!(ends & (1U << (i - 1))))
			continue;
		if (fault == ROLE_CLEARS_ALONE && i != was)
			continue;
		for (k = 0; k < 2; k++)
			if (w->segments[k].there && w->segments[k].table == i)
				segment_end(w, &w->segments[k]);
	}
	w->instances = new->instances;
	w->evpn = new->evpn;
	if (new->walk)
		withdraw_walk(w);
	w->router_id = new->router_id;
	w->automatic = new->automatic;
	w->configured = new->configured;
	if (new->limit)
		originate_again(w);
	world_pass(w);
}

static void world_rules(const struct world *w)
{
	const struct holder *objects[4] = { &w->a, &w->c, &w->segments[0].rd, &w->segments[1].rd };
	bool known = w->router_id != UNKNOWN;
	unsigned int i;
	uint8_t under = 0, bit;

	rule(CONFIGURATION_ALONE, w->a.held == (known && w->automatic));
	rule(CONFIGURATION_ALONE, w->c.held == (w->configured && (w->router_id != ID_A ||
								  w->automatic != w->configured)));
	for (i = 0; i < 4; i++) {
		bit = objects[i]->held ? rd_bit(objects[i]) : 0;
		rule(ANNOUNCED, objects[i]->announced == bit);
		rule(ANNOUNCED, !objects[i]->held || objects[i]->number);
		rule(ONE_HOLDER, !(under & bit));
		under |= bit;
		if (i != 1 && objects[i]->held)
			rule(ANNOUNCED, known && objects[i]->address == w->router_id - ID_A);
	}
	for (i = 0; i < 2; i++) {
		const struct segment *s = &w->segments[i];

		if (!s->there)
			continue;
		rule(TABLE_LIVES, s->table == s->told && lives(w, s->table));
		if (!w->due && (w->evpn == NOWHERE || s->told != w->evpn))
			rule(ENTITLED, !s->rd.held && !s->rd.number);
	}
}

static void world_step(struct world w)
{
	world_rules(&w);
	world_reach(&w);
	steps_seen++;
}

static void commit_step(struct world w, const struct commit *new)
{
	commit_run(&w, new);
	world_step(w);
}

static void every_commit(const struct world *w)
{
	const struct commit same = {
		.automatic = w->automatic,
		.configured = w->configured,
		.router_id = w->router_id,
		.evpn = w->evpn,
		.instances = w->instances,
	};
	struct commit new = same;

	for (new.automatic = 0; new.automatic <= WORLD_MAX_NUMBER; new.automatic++)
		for (new.configured = 0; new.configured <= WORLD_MAX_NUMBER; new.configured++)
			commit_step(*w, &new);

	/* the router ID, also through another one, with the EVI limit and a number */
	new = same;
	new.walk = true;
	for (new.router_id = 0; new.router_id < IDS; new.router_id++) {
		for (new.automatic = 0; new.automatic <= WORLD_MAX_NUMBER; new.automatic++) {
			new.limit = false;
			commit_step(*w, &new);
			new.limit = true;
			commit_step(*w, &new);
		}
	}

	/* the instances and the one with EVPN, which has a router ID of its own */
	new = same;
	for (new.instances = 0; new.instances < 1U << INSTANCES; new.instances++) {
		for (new.again = 0; new.again < 1U << INSTANCES; new.again++) {
			if (new.again & ~(w->instances & new.instances))
				continue;
			for (new.evpn = NOWHERE; new.evpn <= INSTANCES; new.evpn++) {
				if (new.evpn != NOWHERE &&
				    !(new.instances & (1U << (new.evpn - 1))))
					continue;
				for (new.router_id = 0; new.router_id < IDS; new.router_id++) {
					new.walk = new.router_id != w->router_id;
					commit_step(*w, &new);
				}
			}
		}
	}
}

static void every_event(const struct world *w)
{
	unsigned int i, instance;
	struct world next;

	for (i = 0; i < 2; i++) {
		for (instance = 1; instance <= INSTANCES; instance++) {
			/* bgpd drops a message for an instance it does not have */
			if (!lives(w, instance))
				continue;
			next = *w;
			segment_add(&next, &next.segments[i], instance);
			world_step(next);
		}
		if (w->segments[i].there) {
			next = *w;
			segment_end(&next, &next.segments[i]);
			world_step(next);
		}
	}
	if (w->due) {
		next = *w;
		world_pass(&next);
		world_step(next);
	}
}

static void every_world(void)
{
	const struct world empty = {};
	unsigned int starts, at;
	struct world w;

	for (starts = 0; starts < WORLD_MAX_NUMBER * WORLD_MAX_NUMBER; starts++) {
		world_start[0] = starts / WORLD_MAX_NUMBER + 1;
		world_start[1] = starts % WORLD_MAX_NUMBER + 1;
		memset(world_seen, 0, sizeof(world_seen));
		world_count = 0;
		world_reach(&empty);
		for (at = 0; at < world_count; at++) {
			w = world_of(world_queue[at]);
			every_commit(&w);
			every_event(&w);
			if (enough())
				return;
		}
		worlds_seen += world_count;
	}
}

/* ---- the wants ---- */

static bool want_is(struct bgp_rd_want want, enum bgp_rd_want_kind kind, uint16_t number)
{
	return want.kind == kind && want.number == number;
}

static void wants(void)
{
	struct in_addr id = address_of(0), other = address_of(1), unknown = {};
	struct holder h = { .number = 7 };
	struct prefix_rd rd = rd_of(&h), wide = rd, as = rd, as4 = rd, none = rd;
	struct bgp_rd_answer answers[4];
	const struct bgp_rd_want twice[4] = {
		{ .kind = BGP_RD_WANT_CONFIGURED, .number = 7 },
		{ .kind = BGP_RD_WANT_AUTOMATIC, .number = 9 },
		{ .kind = BGP_RD_WANT_CONFIGURED, .number = 9 },
		{ .kind = BGP_RD_WANT_CONFIGURED, .number = 7 },
	};

	wide.val[6] = 0xff;
	wide.val[7] = 0xff;
	as.val[1] = RD_TYPE_AS;
	as4.val[1] = RD_TYPE_AS4;
	none.val[7] = 0;
	result("", "an automatic RD wants its number up to 65535",
	       want_is(bgp_rd_want_of(true, 7, NULL, id), BGP_RD_WANT_AUTOMATIC, 7) &&
		       want_is(bgp_rd_want_of(true, 65535, NULL, id), BGP_RD_WANT_AUTOMATIC,
			       65535) &&
		       want_is(bgp_rd_want_of(true, 65536, NULL, id), BGP_RD_WANT_AUTOMATIC, 0) &&
		       want_is(bgp_rd_want_of(true, 65543, NULL, id), BGP_RD_WANT_AUTOMATIC, 0));
	result("", "a configured RD wants a number under the router ID alone",
	       want_is(bgp_rd_want_of(false, 0, &rd, id), BGP_RD_WANT_CONFIGURED, 7) &&
		       want_is(bgp_rd_want_of(false, 0, &wide, id), BGP_RD_WANT_CONFIGURED, 65535) &&
		       want_is(bgp_rd_want_of(false, 0, &rd, other), BGP_RD_WANT_CONFIGURED, 0) &&
		       want_is(bgp_rd_want_of(false, 0, &rd, unknown), BGP_RD_WANT_CONFIGURED, 0) &&
		       want_is(bgp_rd_want_of(false, 0, &as, id), BGP_RD_WANT_CONFIGURED, 0) &&
		       want_is(bgp_rd_want_of(false, 0, &as4, id), BGP_RD_WANT_CONFIGURED, 0) &&
		       want_is(bgp_rd_want_of(false, 0, &none, id), BGP_RD_WANT_CONFIGURED, 0));

	bgp_rd_assign(twice, answers, 4, true, BGP_RD_INDEX_MAX);
	result("", "of two that want one number the first has it and is named",
	       answers[0].status == BGP_RD_GIVEN && answers[1].status == BGP_RD_GIVEN &&
		       answers[2].status == BGP_RD_TAKEN && answers[2].holder == 1 &&
		       answers[3].status == BGP_RD_TAKEN && answers[3].holder == 0);
}

/* The search at the end of the whole range, and the numbers of a pass before. */
static void whole_range(void)
{
	const struct bgp_rd_want all[3] = {
		{ .kind = BGP_RD_WANT_AUTOMATIC, .number = BGP_RD_INDEX_MAX },
		{ .kind = BGP_RD_WANT_FRAGMENT, .start = BGP_RD_INDEX_MAX },
		{ .kind = BGP_RD_WANT_FRAGMENT, .start = 1 },
	};
	struct bgp_rd_answer answers[3], alone;

	bgp_rd_assign(all, answers, 3, true, BGP_RD_INDEX_MAX);
	bgp_rd_assign(&all[1], &alone, 1, true, BGP_RD_INDEX_MAX);
	result("", "behind 65535 the search goes on at 1",
	       answers[1].number == 2 && answers[2].number == 1);
	result("", "nothing is left of the pass before",
	       alone.status == BGP_RD_GIVEN && alone.number == BGP_RD_INDEX_MAX);
}

static void run_parts(unsigned int parts)
{
	memset(broken, 0, sizeof(broken));
	if (parts & STATES)
		every_state();
	if (parts & ARRIVALS)
		every_arrival();
	if (parts & WORLD)
		every_world();
}

int main(void)
{
	unsigned int part;
	enum rule r;

	wants();
	whole_range();

	run_parts(STATES | ARRIVALS | WORLD);
	printf("%lu states, %lu arrivals, %lu worlds with %lu steps\n", states_seen, arrivals_seen,
	       worlds_seen, steps_seen);
	for (r = 0; r < RULES; r++)
		result("", rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		bool found = true;

		for (part = STATES; part <= WORLD; part <<= 1) {
			if (!(faults[fault].parts & part))
				continue;
			run_parts(part);
			found = found && broken[faults[fault].breaks];
		}
		result("fault found: ", faults[fault].name, found);
	}
	return failed;
}
