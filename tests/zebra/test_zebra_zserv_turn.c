// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra takes from a client in one turn: each single decision, and each
 * turn over every order of messages, with every room, bound and place in line.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zserv_turn.h"

#define MESSAGES_MAX 7
#define COUNT_MAX    8

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* one decision and what it leaves of the counts */
static bool decides(enum zserv_turn_msg next, uint32_t room, uint32_t bound, bool behind,
		    enum zserv_turn_step want)
{
	struct zserv_turn turn = { .room = room, .bound = bound, .behind = behind };
	bool taken = want == ZSERV_TURN_TAKE;
	bool queued = taken && next == ZSERV_TURN_MSG_QUEUES;

	if (zserv_turn_step(&turn, next) == want && turn.bound == bound - taken &&
	    turn.room == room - queued && turn.behind == behind)
		return true;
	printf("message %d, room %u, bound %u, %s: not %d\n", next, room, bound,
	       behind ? "behind another" : "first", want);
	return false;
}

static void single_decisions(void)
{
	bool none = true, direct = true, bounded = true, no_room = true, behind = true,
	     first = true;

	for (uint32_t room = 0; room <= COUNT_MAX; room++) {
		for (uint32_t bound = 0; bound <= COUNT_MAX; bound++) {
			for (int b = 0; b < 2; b++) {
				none &= decides(ZSERV_TURN_MSG_NONE, room, bound, b,
						ZSERV_TURN_DONE);
				if (bound)
					direct &= decides(ZSERV_TURN_MSG_DIRECT, room, bound, b,
							  ZSERV_TURN_TAKE);
				else
					bounded &= decides(ZSERV_TURN_MSG_DIRECT, room, bound, b,
							   ZSERV_TURN_AGAIN) &&
						   decides(ZSERV_TURN_MSG_QUEUES, room, bound, b,
							   ZSERV_TURN_LINE);
			}
			no_room &= decides(ZSERV_TURN_MSG_QUEUES, 0, bound, false, ZSERV_TURN_LINE);
			behind &= decides(ZSERV_TURN_MSG_QUEUES, room, bound, true,
					  ZSERV_TURN_LINE);
			if (room && bound)
				first &= decides(ZSERV_TURN_MSG_QUEUES, room, bound, false,
						 ZSERV_TURN_TAKE);
		}
	}
	check("no message left ends the turn", none);
	check("a message that queues nothing waits for no room and no other client", direct);
	check("the bound ends the turn for either kind", bounded);
	check("a message that queues something waits for room", no_room);
	check("a message that queues something waits for the clients before it", behind);
	check("the first in line goes on while there is room", first);
}

/*
 * One turn over the messages, bit i of kinds says whether message i queues
 * something. Whatever is taken is taken from the head on, so what a turn may
 * take is the longest beginning that keeps to all three limits.
 */
static bool turn_is_right(unsigned int kinds, unsigned int n, uint32_t room, uint32_t bound,
			  bool behind)
{
	struct zserv_turn turn = { .room = room, .bound = bound, .behind = behind };
	unsigned int may = 0, queued = 0, taken = 0;
	enum zserv_turn_step step, want;
	enum zserv_turn_msg next;

	for (; may < n && may < bound; may++) {
		if (!(kinds & (1U << may)))
			continue;
		if (behind || queued == room)
			break;
		queued++;
	}
	if (may == n)
		want = ZSERV_TURN_DONE;
	else if (kinds & (1U << may))
		want = ZSERV_TURN_LINE;
	else
		want = ZSERV_TURN_AGAIN;

	while (true) {
		if (taken == n)
			next = ZSERV_TURN_MSG_NONE;
		else if (kinds & (1U << taken))
			next = ZSERV_TURN_MSG_QUEUES;
		else
			next = ZSERV_TURN_MSG_DIRECT;
		step = zserv_turn_step(&turn, next);
		if (step != ZSERV_TURN_TAKE)
			break;
		if (++taken > n)
			return false;
	}
	if (taken == may && step == want && turn.room == room - queued)
		return true;
	printf("messages %#x of %u, room %u, bound %u, %s: %u taken, step %d, not %u, step %d\n",
	       kinds, n, room, bound, behind ? "behind another" : "first", taken, step, may, want);
	return false;
}

static void every_turn(void)
{
	unsigned long turns = 0;
	bool ok = true;

	for (unsigned int n = 0; n <= MESSAGES_MAX; n++)
		for (unsigned int kinds = 0; kinds < 1U << n; kinds++)
			for (uint32_t room = 0; room <= COUNT_MAX; room++)
				for (uint32_t bound = 0; bound <= COUNT_MAX; bound++)
					for (int behind = 0; behind < 2; behind++, turns++)
						ok &= turn_is_right(kinds, n, room, bound, behind);
	printf("%lu turns\n", turns);
	check("every turn over every order of messages", ok);
}

int main(int argc, char **argv)
{
	single_decisions();
	every_turn();
	printf("end.\n");
	return failed;
}
