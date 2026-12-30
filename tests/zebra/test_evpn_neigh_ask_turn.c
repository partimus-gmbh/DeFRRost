// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way of one question: it is due, has its turn, goes with the operation of the row, and
 * is answered or not, by the rule that zebra calls.
 *
 * One address of one node. The operation looks at the row and then asks, and the row can
 * change between the two. It can fail, and its end can be read behind what came of the
 * question. The kernel asks for traffic of its own, tells of it in order, and each message
 * can wait. The entry can become that of another host, a peer can say that it hears it, the
 * port can go down and the row can be deleted at any time.
 *
 * The kernel can have more to tell than its socket holds. Then what was told is lost, zebra
 * reads the row as it is, and nobody says what came of a question. So one that is out has a
 * limit. It can be over at any time here, as if the kernel were as slow as that.
 *
 * What each message is about is known to the walk and not to the rule: whether the question
 * began behind the end of the hold time, and whether the operation is of this entry. What
 * the kernel told in front of the end of an operation is read in front of it, as zebra's
 * dataplane hands it on. What it told behind that can be read before.
 *
 * The second part is the pace: many addresses, and operations that wait, fail and end
 * together.
 *
 * Not here: what the node says of the host, and the other node (test_evpn_neigh_ask), and
 * more than two messages that wait at once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lib/printfrr.h"

#include "zebra/zebra_evpn_neigh_ask.h"

enum fault {
	FAULT_NONE = 0,
	/* a question whose operation has failed is forgotten */
	FAULT_FAILED_FORGETS,
	/* any missing answer behind the hold time decides */
	FAULT_ANY_DECIDES,
	/* the end of an operation counts for whichever question there is */
	FAULT_NO_NUMBER,
	/* a deleted row leaves the node's own word that is held */
	FAULT_DELETED_KEEPS,
	/* an operation that has not ended has no place in the pace */
	FAULT_FREE_AT_ONCE,
	/* a question that is out has no limit */
	FAULT_NO_LIMIT,
};

static enum fault fault;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the way of one question ---- */

enum row { ROW_NONE = 0, ROW_STALE, ROW_ASKED, ROW_REACHABLE };

enum told {
	TOLD_NOTHING = 0,
	TOLD_AGED,
	TOLD_ASKS,
	TOLD_ANSWER,
	TOLD_NO_ANSWER,
	TOLD_DELETED,
};

enum phase {
	OP_NONE = 0,
	OP_SENT,
	/* the look has shown a stale row */
	OP_LOOKED,
	/* the end of it is on its way */
	OP_SAYS_SENT,
	OP_SAYS_LEFT,
	OP_SAYS_FAILED,
};

struct message {
	enum told told;
	/* the question that it is about began behind the hold time that is over now */
	bool decides;
};

struct state {
	struct zask ask;
	/* what zebra has */
	bool held, active, port_up, peer_active;
	enum row heard;
	/* the kernel's row, and of its question as in a message */
	enum row row;
	bool decides;
	enum phase op;
	uint32_t op_number;
	/* it was sent for this entry and its question */
	bool op_mine;
	/* of the messages that wait those that were told in front of its end */
	uint8_t op_behind;
	struct message pipe[2];
};

enum happening {
	/* what ends by itself, without a failure */
	EV_TURN = 0,
	EV_SEND,
	EV_LOOK,
	EV_ASK,
	EV_OP_READ,
	EV_MESSAGE_READ,
	EV_ANSWERS,
	EV_IS_SILENT,
	EV_AGES,
	EV_LATE,
	BY_ITSELF,
	/* and the rest */
	EV_OP_FAILS = BY_ITSELF,
	EV_TRAFFIC,
	EV_DELETED,
	EV_HOLD_OVER,
	EV_PEER_SAYS,
	EV_PEER_LESS,
	EV_PORT_DOWN,
	EV_PORT_UP,
	EV_ANOTHER_ENTRY,
	EV_OVERRUN,
	EV_MAX,
};

static const char *const names[] = {
	[EV_TURN] = "turn",
	[EV_SEND] = "send",
	[EV_LOOK] = "look",
	[EV_ASK] = "ask",
	[EV_OP_READ] = "operation read",
	[EV_MESSAGE_READ] = "message read",
	[EV_ANSWERS] = "host answers",
	[EV_IS_SILENT] = "no answer",
	[EV_OP_FAILS] = "fails",
	[EV_AGES] = "row grows old",
	[EV_LATE] = "too late",
	[EV_TRAFFIC] = "traffic",
	[EV_DELETED] = "row deleted",
	[EV_HOLD_OVER] = "hold over",
	[EV_PEER_SAYS] = "peer says active",
	[EV_PEER_LESS] = "peer says less",
	[EV_PORT_DOWN] = "port down",
	[EV_PORT_UP] = "port up",
	[EV_ANOTHER_ENTRY] = "another entry",
	[EV_OVERRUN] = "messages lost, row read",
};

/* What the rule did wrong, NULL if nothing */
static const char *wrong;

static struct zask_facts facts_of(const struct state *s)
{
	return (struct zask_facts){
		.shared = true,
		.in_reach = s->port_up,
		.silent = s->heard == ROW_STALE,
		.peer_active = s->peer_active,
		.active = s->active && !s->peer_active && s->port_up,
		.held = s->held,
		.fresh = s->op_number == 1 ? 2 : 1,
	};
}

/* No question from before is one behind the end of a hold time any more */
static void new_time(struct state *s)
{
	s->decides = false;
	s->pipe[0].decides = s->pipe[1].decides = false;
}

static struct zask_do tell(struct state *s, enum zask_event event, uint32_t number)
{
	struct zask_facts facts = facts_of(s);
	const bool over = s->ask.over;
	struct zask_do todo;

	if (event == ZASK_EV_NO_ANSWER && fault == FAULT_ANY_DECIDES && over) {
		s->ask.state = ZASK_OUT;
		s->ask.decides = true;
	}
	if (event == ZASK_EV_ENDED && fault == FAULT_DELETED_KEEPS)
		s->ask.own = false;
	todo = zask_step(&s->ask, &facts, event, number);
	if (event == ZASK_EV_FAILED && fault == FAULT_FAILED_FORGETS && todo.later) {
		s->ask.state = ZASK_NONE;
		s->ask.number = 0;
	}
	if (todo.own_ends)
		s->active = false;
	if (todo.hold)
		s->held = true;
	if (todo.hold_ends)
		s->held = false;
	if (!over || !s->ask.over)
		new_time(s);
	return todo;
}

static void none_is_lost(const struct state *s)
{
	const struct zask_facts facts = facts_of(s);

	if (facts.silent && facts.in_reach && !facts.peer_active &&
	    (s->ask.over || !s->ask.unanswered) && s->ask.state == ZASK_NONE)
		wrong = "a question is lost";
}

/* What zebra does behind each event but the end of an operation, as a look at the address */
static void look(struct state *s)
{
	/* a route of an active peer ends a held word */
	if (s->peer_active)
		s->held = false;
	if (!s->port_up)
		s->active = false;
	tell(s, ZASK_EV_FACTS, 0);
	none_is_lost(s);
}

static void message(struct state *s, enum told told)
{
	struct message *m = &s->pipe[s->pipe[0].told ? 1 : 0];

	*m = (struct message){ .told = told, .decides = s->decides };
}

static void asks(struct state *s)
{
	s->row = ROW_ASKED;
	s->decides = s->ask.over;
}

static void operation_ends(struct state *s, enum phase how)
{
	s->op = how;
	s->op_behind = !!s->pipe[0].told + !!s->pipe[1].told;
}

static void message_read(struct state *s)
{
	const struct message m = s->pipe[0];
	const bool own = s->ask.own;
	struct zask_do todo;

	s->pipe[0] = s->pipe[1];
	s->pipe[1] = (struct message){};
	if (s->op_behind)
		s->op_behind--;
	switch (m.told) {
	case TOLD_NOTHING:
		break;
	case TOLD_AGED:
		s->heard = ROW_STALE;
		break;
	case TOLD_ASKS:
		s->heard = ROW_ASKED;
		break;
	case TOLD_ANSWER:
		s->heard = ROW_REACHABLE;
		s->active = true;
		tell(s, ZASK_EV_ANSWERED, 0);
		break;
	case TOLD_NO_ANSWER:
		s->heard = ROW_STALE;
		todo = tell(s, ZASK_EV_NO_ANSWER, 0);
		if (todo.hold_ends && !todo.own_ends && s->port_up && !m.decides)
			wrong = "an older question decides";
		break;
	case TOLD_DELETED:
		tell(s, ZASK_EV_ENDED, 0);
		if (own && s->held)
			wrong = "the own word is held behind the end of the row";
		/* the row that zebra makes is a stale one */
		s->heard = ROW_STALE;
		break;
	}
	look(s);
}

static void operation_read(struct state *s)
{
	const enum zask_event event = s->op == OP_SAYS_SENT   ? ZASK_EV_SENT
				      : s->op == OP_SAYS_LEFT ? ZASK_EV_LEFT
							      : ZASK_EV_FAILED;
	const enum zask_state before = s->ask.state;
	uint32_t number = s->op_number;

	if (fault == FAULT_NO_NUMBER)
		number = s->ask.number;
	s->op = OP_NONE;
	s->op_number = 0;
	tell(s, event, number);
	if (!s->op_mine && s->ask.state != before)
		wrong = "the end of another question counts";
	s->op_mine = false;
	none_is_lost(s);
}

static bool step(struct state *s, enum happening ev)
{
	const bool room = !s->pipe[1].told;

	switch (ev) {
	case EV_TURN:
		if (s->ask.state != ZASK_DUE)
			return false;
		tell(s, ZASK_EV_TURN, 0);
		break;
	case EV_SEND:
		/* the operations of an address wait for each other */
		if (s->ask.state != ZASK_TURN || s->op)
			return false;
		s->op = OP_SENT;
		s->op_number = s->ask.number;
		s->op_mine = true;
		break;
	case EV_LOOK:
		if (s->op != OP_SENT)
			return false;
		if (s->row == ROW_STALE)
			s->op = OP_LOOKED;
		else
			operation_ends(s, OP_SAYS_LEFT);
		break;
	case EV_ASK:
		if (s->op != OP_LOOKED)
			return false;
		operation_ends(s, OP_SAYS_SENT);
		if (s->row != ROW_ASKED)
			asks(s);
		break;
	case EV_OP_READ:
		if (s->op < OP_SAYS_SENT || s->op_behind)
			return false;
		operation_read(s);
		break;
	case EV_MESSAGE_READ:
		if (!s->pipe[0].told)
			return false;
		message_read(s);
		break;
	case EV_ANSWERS:
	case EV_IS_SILENT:
		if (s->row != ROW_ASKED || !room)
			return false;
		s->row = ev == EV_ANSWERS ? ROW_REACHABLE : ROW_STALE;
		message(s, ev == EV_ANSWERS ? TOLD_ANSWER : TOLD_NO_ANSWER);
		break;
	case EV_LATE:
		if ((s->ask.state != ZASK_OUT && s->ask.state != ZASK_WAITS) ||
		    fault == FAULT_NO_LIMIT)
			return false;
		/* what zebra has read of the row is out of date */
		s->heard = ROW_STALE;
		tell(s, ZASK_EV_LATE, 0);
		if (s->ask.over && s->ask.state != ZASK_DUE)
			wrong = "a question is too late and nobody asks again";
		look(s);
		break;
	case EV_OP_FAILS:
		if (s->op != OP_SENT && s->op != OP_LOOKED)
			return false;
		operation_ends(s, OP_SAYS_FAILED);
		break;
	case EV_AGES:
		if (s->row != ROW_REACHABLE || !room)
			return false;
		s->row = ROW_STALE;
		message(s, TOLD_AGED);
		break;
	case EV_TRAFFIC:
		if (s->row != ROW_STALE || !room)
			return false;
		asks(s);
		message(s, TOLD_ASKS);
		break;
	case EV_DELETED:
		if (!room)
			return false;
		/* zebra or the host makes it again */
		s->row = ROW_STALE;
		message(s, TOLD_DELETED);
		break;
	case EV_HOLD_OVER:
		if (!s->held || s->ask.over)
			return false;
		tell(s, ZASK_EV_HOLD_OVER, 0);
		look(s);
		break;
	case EV_PEER_SAYS:
	case EV_PEER_LESS:
		if (s->peer_active == (ev == EV_PEER_SAYS))
			return false;
		s->peer_active = !s->peer_active;
		if (!s->peer_active) {
			s->held = true;
			s->ask.own = false;
			tell(s, ZASK_EV_PEER_LESS, 0);
			if (s->heard == ROW_STALE && s->port_up && s->ask.state != ZASK_DUE)
				wrong = "a peer says less and nobody asks";
		}
		look(s);
		break;
	case EV_PORT_DOWN:
	case EV_PORT_UP:
		if (s->port_up == (ev == EV_PORT_UP))
			return false;
		s->port_up = !s->port_up;
		look(s);
		break;
	case EV_ANOTHER_ENTRY:
		s->ask = (struct zask){};
		s->held = s->active = false;
		s->op_mine = false;
		new_time(s);
		/* the row of the new one is written, and what was told in front of that is old */
		s->row = s->heard = ROW_STALE;
		s->pipe[0] = s->pipe[1] = (struct message){};
		s->op_behind = 0;
		look(s);
		break;
	case EV_OVERRUN:
		if (!s->pipe[0].told)
			return false;
		s->pipe[0] = s->pipe[1] = (struct message){};
		message(s, s->row == ROW_ASKED	     ? TOLD_ASKS
			   : s->row == ROW_REACHABLE ? TOLD_ANSWER
						     : TOLD_AGED);
		/* the rows are read by a question of their own */
		s->op_behind = 0;
		break;
	case EV_MAX:
		return false;
	}
	return true;
}

static uint64_t pack(const struct state *s)
{
	uint64_t key = 0;

#define PUT(field, bits)                                                                          \
	do {                                                                                      \
		assert((uint32_t)(field) < 1U << (bits));                                         \
		key = key << (bits) | (uint32_t)(field);                                          \
	} while (0)
	PUT(s->ask.state, 3);
	PUT(s->ask.number, 2);
	PUT(s->ask.over, 1);
	PUT(s->ask.decides, 1);
	PUT(s->ask.unanswered, 1);
	PUT(s->ask.overtaken, 1);
	PUT(s->ask.own, 1);
	PUT(s->held, 1);
	PUT(s->active, 1);
	PUT(s->port_up, 1);
	PUT(s->peer_active, 1);
	PUT(s->heard, 2);
	PUT(s->row, 2);
	PUT(s->decides, 1);
	PUT(s->op, 3);
	PUT(s->op_number, 2);
	PUT(s->op_mine, 1);
	PUT(s->op_behind, 2);
	for (int i = 0; i < 2; i++) {
		PUT(s->pipe[i].told, 3);
		PUT(s->pipe[i].decides, 1);
	}
#undef PUT
	return key;
}

#define ROOM	   (1U << 21)
#define SLOT_COUNT (ROOM * 2)

static struct {
	uint32_t slots[SLOT_COUNT];
	struct state states[ROOM];
	uint32_t from[ROOM];
	uint8_t by[ROOM];
	bool mark[ROOM];
	uint32_t count;
} walk;

static uint32_t number_of(const struct state *s)
{
	const uint64_t key = pack(s);
	uint32_t slot = key * UINT64_C(0x9e3779b97f4a7c15) >> 32 & (SLOT_COUNT - 1);

	for (; walk.slots[slot]; slot = (slot + 1) & (SLOT_COUNT - 1))
		if (pack(&walk.states[walk.slots[slot] - 1]) == key)
			return walk.slots[slot] - 1;
	assert(walk.count < ROOM);
	walk.states[walk.count] = *s;
	walk.slots[slot] = ++walk.count;
	return walk.count - 1;
}

static void print_way(uint32_t at)
{
	uint32_t way[128];
	int len = 0;

	for (; at && len < 128; at = walk.from[at])
		way[len++] = at;
	while (len--) {
		const struct state *s = &walk.states[way[len]];

		printf("  %s: question %d%s%s%s%s, operation %d, row %d, heard %d%s%s\n",
		       names[walk.by[way[len]]], s->ask.state, s->ask.over ? " over" : "",
		       s->ask.decides ? " decides" : "", s->ask.unanswered ? " unanswered" : "",
		       s->ask.overtaken ? " overtaken" : "", s->op, s->row, s->heard,
		       s->held ? " held" : "", s->active ? " active" : "");
	}
}

static bool walk_all(bool verbose)
{
	struct state s = { .port_up = true, .heard = ROW_STALE, .row = ROW_STALE };

	memset(walk.slots, 0, sizeof(walk.slots));
	walk.count = 0;
	wrong = NULL;
	look(&s);
	number_of(&s);
	for (uint32_t at = 0; at < walk.count; at++)
		for (int ev = 0; ev < EV_MAX; ev++) {
			const uint32_t before = walk.count;
			uint32_t now;

			s = walk.states[at];
			if (!step(&s, ev))
				continue;
			now = number_of(&s);
			if (now >= before) {
				walk.from[now] = at;
				walk.by[now] = ev;
			}
			if (!wrong)
				continue;
			if (verbose) {
				printf("  %s, behind %s\n", wrong, names[ev]);
				print_way(at);
			}
			return false;
		}
	return true;
}

/* From each state in which the hold time is over there is a way to its answer without luck */
static bool all_are_decided(bool verbose)
{
	bool more = true;

	for (uint32_t at = 0; at < walk.count; at++)
		walk.mark[at] = !walk.states[at].ask.over;
	while (more) {
		more = false;
		for (uint32_t at = walk.count; at--;)
			for (int ev = 0; ev < BY_ITSELF && !walk.mark[at]; ev++) {
				struct state s = walk.states[at];

				if (step(&s, ev) && walk.mark[number_of(&s)])
					walk.mark[at] = more = true;
			}
	}
	for (uint32_t at = 0; at < walk.count; at++)
		if (!walk.mark[at]) {
			if (verbose)
				print_way(at);
			return false;
		}
	return true;
}

/* ---- the pace ---- */

#define TURNS_PER_S (1000 / ZASK_TURN_MSEC)

/*
 * count addresses are due at once. Operations end wait turns later, at a stall all together
 * at its end, and each fails-th one fails (0: none). *most: the questions that the kernel got in
 * the busiest second. The seconds until all were asked
 */
static int pace_of(uint32_t count, int wait, int stall, uint32_t fails, uint32_t *most)
{
	/* first come, first asked: from head to tail they wait */
	uint32_t second[TURNS_PER_S] = {}, asked = 0, head = 0, tail = count, sum, tries = 0;
	const int turns = 4000 * TURNS_PER_S;
	uint32_t *ends = calloc(turns + stall + wait + 1, sizeof(*ends)), out = 0;
	uint32_t *again = calloc(turns + stall + wait + 100, sizeof(*again));
	int turn;

	assert(ends && again);
	*most = 0;
	for (turn = 0; turn < turns && asked < count; turn++) {
		uint32_t room, ended = ends[turn], good = 0;

		out -= ended;
		for (uint32_t i = 0; i < ended; i++) {
			if (fails && ++tries % fails == 0)
				again[turn + ZASK_PAUSE_MSEC / ZASK_TURN_MSEC]++;
			else
				good++;
		}
		asked += good;
		tail += again[turn];
		second[turn % TURNS_PER_S] = good;
		sum = 0;
		for (int i = 0; i < TURNS_PER_S; i++)
			sum += second[i];
		*most = *most > sum ? *most : sum;
		room = zask_room(fault == FAULT_FREE_AT_ONCE ? 0 : out);
		while (room-- && head < tail) {
			head++;
			out++;
			/* the kernel is not asked before the stall is over */
			ends[turn < stall ? stall + wait : turn + wait]++;
		}
	}
	free(ends);
	free(again);
	return asked == count ? turn / TURNS_PER_S : -1;
}

static bool pace_holds(void)
{
	const uint32_t in_a_second = ZASK_AT_ONCE * TURNS_PER_S;
	uint32_t most, all = 0;
	bool ok = true;

	/* the operations of a turn end by the next one */
	ok &= pace_of(10000, 1, 0, 0, &most) <= 21;
	all = most > all ? most : all;
	ok &= pace_of(100000, 1, 0, 0, &most) <= 201;
	all = most > all ? most : all;
	/* one in ten fails */
	ok &= pace_of(10000, 1, 0, 10, &most) <= 26;
	all = most > all ? most : all;
	/* the dataplane stands still for 30 seconds and then gets through all that waits */
	ok &= pace_of(10000, 1, 30 * TURNS_PER_S, 0, &most) <= 51;
	all = most > all ? most : all;
	/* each operation takes a second: slower, and never more */
	ok &= pace_of(1000, TURNS_PER_S, 0, 0, &most) > 0;
	all = most > all ? most : all;
	printf("  at most %u questions in a second\n", all);
	return ok && all <= in_a_second;
}

/* ---- the checks ---- */

static const struct {
	enum fault fault;
	const char *name;
} planted[] = {
	{ FAULT_FAILED_FORGETS, "a failed operation forgets the question" },
	{ FAULT_ANY_DECIDES, "an older question decides" },
	{ FAULT_NO_NUMBER, "a result has no number" },
	{ FAULT_DELETED_KEEPS, "a deleted row leaves the own word" },
};

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check("a question is neither lost nor taken for another one", walk_all(true));
	printf("  %u states\n", walk.count);
	check("behind the hold time a question decides", all_are_decided(true));
	for (size_t i = 0; i < sizeof(planted) / sizeof(planted[0]); i++) {
		char name[96];

		fault = planted[i].fault;
		snprintfrr(name, sizeof(name), "fault is found: %s", planted[i].name);
		check(name, !walk_all(false));
	}
	fault = FAULT_NO_LIMIT;
	check("fault is found: a question that is out has no limit",
	      walk_all(false) && !all_are_decided(false));
	fault = FAULT_NONE;
	check("the kernel gets no more questions than the pace has", pace_holds());
	fault = FAULT_FREE_AT_ONCE;
	check("fault is found: a turn is free at once", !pace_holds());
	return failed;
}
