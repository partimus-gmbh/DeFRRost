// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The steps from one order of a list to another (lib/northbound_order.c),
 * for every old list of up to five entries and every new order of any of
 * them with up to three new entries between them.
 *
 * Each list of steps is done one by one on the old order. It must give the
 * new one, every step must name entries that are there when its turn comes,
 * no entry may have two steps, and the entries that stay must be the ones
 * the definition names: a longest subset whose order did not change, and of
 * several the one whose last entry was first in the old order, then the one
 * before it, and so on. It is looked for among all subsets.
 *
 * Then every two moves, one behind the other, of every list of up to five
 * entries: of two entries and of the same one twice.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "northbound_order.h"

#define MAX_OLD 5
#define MAX_NEW 3
#define MAX_LEN (MAX_OLD + MAX_NEW)

struct seq {
	uint32_t v[MAX_LEN + 1];
	uint32_t n;
};

static unsigned int cases, failed;

static void print_seq(const char *name, const struct seq *s)
{
	printf(" %s", name);
	for (uint32_t i = 0; i < s->n; i++)
		printf(" %u", s->v[i]);
}

static void fail(const char *what, uint32_t num_old, const struct seq *order)
{
	failed++;
	if (failed > 20)
		return;
	printf("FAILED: %s: %u old entries,", what, num_old);
	print_seq("new order", order);
	printf("\n");
}

static int place_of(const struct seq *s, uint32_t entry)
{
	for (uint32_t i = 0; i < s->n; i++)
		if (s->v[i] == entry)
			return i;
	return -1;
}

static void take_out(struct seq *s, int place)
{
	s->n--;
	for (uint32_t i = place; i < s->n; i++)
		s->v[i] = s->v[i + 1];
}

static void put_in(struct seq *s, uint32_t place, uint32_t entry)
{
	for (uint32_t i = s->n; i > place; i--)
		s->v[i] = s->v[i - 1];
	s->v[place] = entry;
	s->n++;
}

static bool do_step(struct seq *s, const struct nb_order_step *step)
{
	int place = place_of(s, step->entry);
	int after = -1;

	if ((step->op == NB_ORDER_CREATE) != (place < 0))
		return false;
	if (place >= 0)
		take_out(s, place);
	if (step->op == NB_ORDER_DELETE)
		return true;
	if (step->after != NB_ORDER_FIRST) {
		after = place_of(s, step->after);
		if (after < 0)
			return false;
	}
	put_in(s, after + 1, step->entry);
	return true;
}

/* Whether the run a, both of n entries, comes before b: from the last entry down. */
static bool run_before(const uint32_t *a, const uint32_t *b, uint32_t n)
{
	while (n--)
		if (a[n] != b[n])
			return a[n] < b[n];
	return false;
}

/* The old entries that stay by the definition: every subset of the new order is asked. */
static struct seq who_stays(uint32_t num_old, const struct seq *order)
{
	struct seq best = {};

	for (uint32_t set = 0; set < 1U << order->n; set++) {
		struct seq run = {};
		bool rises = true;

		for (uint32_t i = 0; i < order->n && rises; i++) {
			if (!(set & 1U << i))
				continue;
			rises = order->v[i] < num_old && (!run.n || run.v[run.n - 1] < order->v[i]);
			run.v[run.n++] = order->v[i];
		}
		if (rises &&
		    (run.n > best.n || (run.n == best.n && run_before(run.v, best.v, run.n))))
			best = run;
	}
	return best;
}

static bool same(const struct seq *a, const struct seq *b)
{
	return a->n == b->n && !memcmp(a->v, b->v, a->n * sizeof(a->v[0]));
}

static uint32_t count_moves(uint32_t num_old, const struct seq *order)
{
	struct nb_order_step *steps = nb_order_steps(num_old, order->v, order->n), *step;
	uint32_t moves = 0;

	darr_foreach_p (steps, step)
		moves += step->op == NB_ORDER_MOVE;
	darr_free(steps);
	return moves;
}

static void check(uint32_t num_old, const struct seq *order)
{
	struct nb_order_step *steps = nb_order_steps(num_old, order->v, order->n), *step;
	uint32_t moves = 0, deletes = 0, creates = 0, old_left = 0, new_there = 0;
	struct seq now = { .n = num_old }, appended = {}, stay = who_stays(num_old, order);
	bool seen[MAX_LEN] = {}, others = false;

	cases++;
	for (uint32_t i = 0; i < num_old; i++)
		now.v[i] = i;
	darr_foreach_p (steps, step) {
		if (step->entry >= MAX_LEN || seen[step->entry]) {
			fail("an entry has two steps", num_old, order);
			break;
		}
		seen[step->entry] = true;
		if (step->op == NB_ORDER_DELETE) {
			deletes++;
			if (others)
				fail("a delete behind another step", num_old, order);
		} else {
			others = true;
		}
		moves += step->op == NB_ORDER_MOVE;
		creates += step->op == NB_ORDER_CREATE;
		if (step->appended) {
			if (step->op != NB_ORDER_CREATE)
				fail("no created entry is appended", num_old, order);
			appended.v[appended.n++] = step->entry;
		} else if (appended.n) {
			fail("a step behind an appended entry", num_old, order);
		}
		if (!do_step(&now, step)) {
			fail("a step that cannot be done", num_old, order);
			break;
		}
	}
	if (!same(&now, order))
		fail("the steps give another order", num_old, order);
	for (uint32_t i = 0; i < order->n; i++) {
		old_left += order->v[i] < num_old;
		new_there += order->v[i] >= num_old;
	}
	if (deletes != num_old - old_left || creates != new_there)
		fail("the wrong entries are deleted or created", num_old, order);
	if (moves != old_left - stay.n)
		fail("not the fewest moves", num_old, order);
	for (uint32_t i = 0; i < stay.n; i++)
		if (seen[stay.v[i]])
			fail("another entry than the definition's moves", num_old, order);
	/* the appended ones are the whole run of new entries at the end */
	for (uint32_t i = 0; i < appended.n; i++)
		if (appended.v[i] != order->v[order->n - appended.n + i])
			fail("an appended entry is not at the end", num_old, order);
	if (order->n > appended.n && order->v[order->n - appended.n - 1] >= num_old)
		fail("an entry at the end is not appended", num_old, order);
	darr_free(steps);
}

/* Every order of any of the entries below num_old + num_new that has all new ones. */
static void every_order(uint32_t num_old, uint32_t num_new, struct seq *order)
{
	uint32_t have = 0;

	for (uint32_t i = 0; i < order->n; i++)
		have += order->v[i] >= num_old;
	if (have == num_new)
		check(num_old, order);
	for (uint32_t e = 0; e < num_old + num_new; e++) {
		if (place_of(order, e) >= 0)
			continue;
		order->v[order->n++] = e;
		every_order(num_old, num_new, order);
		order->n--;
	}
}

static void move(struct seq *s, uint32_t entry, uint32_t place)
{
	take_out(s, place_of(s, entry));
	put_in(s, place, entry);
}

static void two_moves(uint32_t num_old)
{
	for (uint32_t c = 0; c < num_old * num_old * num_old * num_old; c++) {
		uint32_t a = c % num_old, a_to = c / num_old % num_old;
		uint32_t b = c / num_old / num_old % num_old;
		uint32_t b_to = c / num_old / num_old / num_old;
		struct seq now = { .n = num_old };
		uint32_t moves;

		cases++;
		for (uint32_t i = 0; i < num_old; i++)
			now.v[i] = i;
		move(&now, a, a_to);
		move(&now, b, b_to);
		moves = count_moves(num_old, &now);
		if (a == b && moves != (b_to != b))
			fail("two moves of one entry are not its last one", num_old, &now);
		if (moves > 2)
			fail("two moves give more than two", num_old, &now);
	}
}

/* A swap can be told as a move of either entry: it is the one that is first now. */
static void change_places(const char *old, const char *new)
{
	struct seq order = {};
	struct nb_order_step *steps;

	cases++;
	for (; new[order.n]; order.n++)
		order.v[order.n] = strchr(old, new[order.n]) - old;
	steps = nb_order_steps(strlen(old), order.v, order.n);
	if (darr_len(steps) != 1 || steps[0].op != NB_ORDER_MOVE || steps[0].entry != order.v[0] ||
	    steps[0].after != NB_ORDER_FIRST)
		fail("a swap is not one move of the entry that is first now", strlen(old), &order);
	darr_free(steps);
}

static void verdict(const char *what)
{
	printf("%s: %s\n", what, failed ? "failed" : "OK");
}

int main(int argc, char **argv)
{
	unsigned int all_failed;
	struct seq order = {};

	for (uint32_t num_old = 0; num_old <= MAX_OLD; num_old++)
		for (uint32_t num_new = 0; num_new <= MAX_NEW; num_new++)
			every_order(num_old, num_new, &order);
	printf("%u orders\n", cases);
	verdict("every new order");
	all_failed = failed;

	cases = failed = 0;
	for (uint32_t num_old = 1; num_old <= MAX_OLD; num_old++)
		two_moves(num_old);
	printf("%u pairs of moves\n", cases);
	verdict("two moves behind each other");
	all_failed += failed;

	cases = failed = 0;
	change_places("ABC", "BAC");
	change_places("BAC", "ABC");
	printf("%u swaps\n", cases);
	verdict("a swap and its reverse");
	return all_failed || failed;
}
