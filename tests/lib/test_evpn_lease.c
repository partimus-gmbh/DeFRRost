// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long a VLAN of a single-active port may stay open (lib/evpn_lease.h).
 *
 * Every sequence of operations on two connections: a message is written, all
 * or a part of what was written is acknowledged, the socket ends or is a new
 * one, the session begins to count or stops, time passes with a step at its
 * end or without one, EVPN moves, bgpd ends. The hold times are 3 s, 9 s and
 * 180 s, and 0. After each operation the rules of rule_names[] hold.
 *
 * What a neighbor has is worked out a second time from the list of all
 * messages. The functions keep two of them, so they may know less than that
 * while something is still on its way. They never know more, and they know the
 * same as soon as all is acknowledged.
 *
 * The argument is the length of the sequences.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/evpn_lease.h"

#define CONNS  2
#define MSGS   16
#define OCTETS 19

enum op {
	OP_WRITE,
	OP_ACK_ALL,
	/* all but the last octet: the last message is not there as a whole */
	OP_ACK_PART,
	OP_END,
	OP_COUNTS,
	OP_COUNTS_NOT,
	OP_NEW_SOCKET,
	OP_PER_CONN,

	/* time with a step behind it */
	OP_TICK = CONNS * OP_PER_CONN,
	OP_LONG,
	/* time without one: bgpd stands, zebra looks */
	OP_STAND,
	OP_MOVE,
	OP_FINAL,
	OP_MAX,
};

enum rule {
	R_NOT_MORE,
	R_SAME_WHEN_ACKED,
	R_FIRST_COUNTS,
	R_NEWEST_COUNTS,
	R_GONE_IS_BREAK,
	R_HELD_IS_NO_BREAK,
	R_BREAK_ONCE,
	R_FINAL,
	R_SIGN,
	R_HOLDS,
	R_HOLDS_BEHIND_GAP,
	R_BROKEN_ONCE,
	R_WRITER,
	R_MAX,
};

static const char *const rule_names[R_MAX] = {
	[R_NOT_MORE] = "the deadline is never behind the hold time of the last neighbor",
	[R_SAME_WHEN_ACKED] = "it is that hold time when all is acknowledged",
	[R_FIRST_COUNTS] = "the first message on its way counts once it is acknowledged",
	[R_NEWEST_COUNTS] = "what was the newest message at one proof counts at the next",
	[R_GONE_IS_BREAK] = "a moment without a neighbor is a break",
	[R_HELD_IS_NO_BREAK] = "while a neighbor holds this node there is no break",
	[R_BREAK_ONCE] = "no break while nobody is there",
	[R_FINAL] = "nothing undoes the end of bgpd",
	[R_SIGN] = "the sign says the count and the deadline",
	[R_HOLDS] = "a word counts only while a neighbor holds this node",
	[R_HOLDS_BEHIND_GAP] = "a word from before a gap never counts behind it",
	[R_BROKEN_ONCE] = "a break is told once",
	[R_WRITER] = "a dead writer waits, another one is a break",
};

static unsigned long long steps, broken[R_MAX];
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The second reckoning of one connection. */
struct truth {
	uint64_t time[MSGS];
	unsigned int written, acked;
	/* the first message since the session counts */
	unsigned int first;
	/* the first one written while nothing was on its way */
	unsigned int waited;
	/* the newest one when a proof was given last */
	unsigned int newest;
	bool counts, ended;
};

struct state {
	struct evpn_lease lease;
	struct evpn_lease_conn conn[CONNS];
	struct truth truth[CONNS];
	uint64_t now;
	/* before this operation somebody held this node, up to then */
	uint64_t held;
	/* nobody held it at some time since zebra saw the count last */
	bool gap;
	/* the functions knew all there was to know before this operation */
	bool exact;
	bool final;
	uint32_t seen;
};

static int sequence[16], depth;

static void rule(enum rule r, bool ok)
{
	if (ok)
		return;
	if (!broken[r]++) {
		printf("broken: %s, behind", rule_names[r]);
		for (int i = 0; i < depth; i++)
			printf(" %d", sequence[i]);
		printf("\n");
	}
}

/* Up to when a neighbor holds this node, 0: nobody does. */
static uint64_t truth_until(const struct state *s, bool *exact)
{
	uint64_t until = 0, one;

	*exact = true;
	for (int i = 0; i < CONNS; i++) {
		const struct truth *t = &s->truth[i];

		if (!t->counts || t->ended)
			continue;
		if (t->acked != t->written)
			*exact = false;
		if (t->acked <= t->first)
			continue;
		one = s->conn[i].hold ? t->time[t->acked - 1] + s->conn[i].hold
				      : EVPN_LEASE_FOREVER;
		if (one > s->now && one > until)
			until = one;
	}
	return until;
}

static void acknowledge(struct state *s, int i, bool all)
{
	struct evpn_lease_conn *conn = &s->conn[i];
	struct truth *t = &s->truth[i];
	uint64_t had = conn->has;

	if (t->ended || !t->written)
		return;
	evpn_lease_acked(conn, t->written * OCTETS - (all ? 0 : 1));
	t->acked = MAX(t->acked, t->written - (all ? 0 : 1));

	if (t->waited > t->first && t->waited <= t->acked)
		rule(R_FIRST_COUNTS, !t->counts || conn->has >= t->time[t->waited - 1]);
	if (conn->has == had)
		return;
	if (t->newest > t->first && t->newest <= t->acked)
		rule(R_NEWEST_COUNTS, conn->has >= t->time[t->newest - 1]);
	t->newest = t->written;
}

static void conn_op(struct state *s, int i, enum op op)
{
	struct evpn_lease_conn *conn = &s->conn[i];
	struct truth *t = &s->truth[i];
	uint32_t hold = conn->hold;

	switch ((int)op) {
	case OP_WRITE:
		if (t->ended)
			break;
		t->time[t->written++] = s->now;
		if (t->acked == t->written - 1)
			t->waited = t->written;
		evpn_lease_written(conn, s->now, t->written * OCTETS);
		break;
	case OP_ACK_ALL:
		acknowledge(s, i, true);
		break;
	case OP_ACK_PART:
		acknowledge(s, i, false);
		break;
	case OP_END:
		conn->ended = true;
		t->ended = true;
		break;
	case OP_COUNTS:
		evpn_lease_set_counts(conn, true);
		if (!t->counts) {
			t->counts = true;
			t->first = t->written;
			t->newest = 0;
			t->waited = 0;
		}
		break;
	case OP_COUNTS_NOT:
		evpn_lease_set_counts(conn, false);
		t->counts = false;
		break;
	case OP_NEW_SOCKET:
		evpn_lease_conns_del(&s->lease.conns, conn);
		memset(conn, 0, sizeof(*conn));
		conn->hold = hold;
		evpn_lease_conns_add_tail(&s->lease.conns, conn);
		memset(t, 0, sizeof(*t));
		break;
	default:
		break;
	}
}

static void apply(struct state *s, enum op op)
{
	uint32_t breaks = s->lease.breaks;
	uint64_t held = s->held, until, sign;
	enum evpn_lease_answer answer;
	bool exact, itself = false, over;

	steps++;
	switch ((int)op) {
	case OP_TICK:
		s->now += 500;
		break;
	case OP_LONG:
		s->now += 3000;
		break;
	case OP_STAND:
		s->now += 2500;
		answer = evpn_lease_ask(true, true, s->seen, evpn_lease_sign(&s->lease), s->now);
		rule(R_HOLDS, answer != EVPN_LEASE_HOLDS || s->now < held);
		rule(R_HOLDS_BEHIND_GAP, answer != EVPN_LEASE_HOLDS || !s->gap);
		return;
	case OP_MOVE:
		evpn_lease_break(&s->lease, false);
		itself = true;
		for (int i = 0; i < CONNS; i++)
			conn_op(s, i, OP_COUNTS_NOT);
		break;
	case OP_FINAL:
		evpn_lease_break(&s->lease, true);
		itself = true;
		s->final = true;
		break;
	default:
		conn_op(s, op / OP_PER_CONN, op % OP_PER_CONN);
		break;
	}

	evpn_lease_step(&s->lease, s->now);
	until = truth_until(s, &exact);

	/* nobody held it for a moment, up to now or before somebody came */
	over = held && (!until || held <= s->now);
	if (over || (held && itself))
		s->gap = true;

	if (s->final) {
		rule(R_FINAL, !s->lease.until);
	} else {
		rule(R_NOT_MORE, s->lease.until <= until);
		if (exact)
			rule(R_SAME_WHEN_ACKED, s->lease.until == until);
		if (over && s->exact)
			rule(R_GONE_IS_BREAK, s->lease.breaks != breaks);
		if (held && !over && !itself && s->exact && exact)
			rule(R_HELD_IS_NO_BREAK, s->lease.breaks == breaks);
		if (!held && !itself)
			rule(R_BREAK_ONCE, s->lease.breaks == breaks);
	}
	s->held = s->final ? 0 : until;
	s->exact = exact;

	sign = evpn_lease_sign(&s->lease);
	rule(R_SIGN, evpn_lease_sign_breaks(sign) == s->lease.breaks &&
			     evpn_lease_sign_until(sign) == s->lease.until);

	answer = evpn_lease_ask(true, true, s->seen, sign, s->now);
	if (answer == EVPN_LEASE_BROKEN) {
		s->gap = false;
		s->seen = evpn_lease_sign_breaks(sign);
		answer = evpn_lease_ask(true, true, s->seen, sign, s->now);
		rule(R_BROKEN_ONCE, answer != EVPN_LEASE_BROKEN);
	}
	if (answer == EVPN_LEASE_HOLDS) {
		rule(R_HOLDS, !s->final && s->now < until);
		rule(R_HOLDS_BEHIND_GAP, !s->gap);
	}
	rule(R_WRITER,
	     evpn_lease_ask(false, true, s->seen, sign, s->now) == EVPN_LEASE_WAITS &&
		     evpn_lease_ask(true, false, s->seen, sign, s->now) == EVPN_LEASE_BROKEN);
}

/* The list has pointers into the state, so a copy needs one of its own. */
static void copy(struct state *to, const struct state *from)
{
	*to = *from;
	evpn_lease_conns_init(&to->lease.conns);
	for (int i = 0; i < CONNS; i++) {
		memset(&to->conn[i].item, 0, sizeof(to->conn[i].item));
		evpn_lease_conns_add_tail(&to->lease.conns, &to->conn[i]);
	}
}

static void walk(const struct state *from, int left)
{
	struct state s;

	for (int op = 0; left && op < OP_MAX; op++) {
		copy(&s, from);
		sequence[depth++] = op;
		apply(&s, op);
		walk(&s, left - 1);
		depth--;
	}
}

enum start { START_NOTHING, START_COUNTS, START_PROVEN, START_MAX };

static void sequences(int length)
{
	static const uint32_t holds[][CONNS] = {
		{ 3000, 3000 },
		{ 9000, 180000 },
		{ 0, 9000 },
		{ 0, 0 },
	};

	for (unsigned int h = 0; h < array_size(holds); h++) {
		for (int start = 0; start < START_MAX; start++) {
			struct state s = { .now = 1000000, .exact = true }, first;

			/* the count goes over its end in all but one */
			s.lease.breaks = start == START_NOTHING ? 5 : EVPN_LEASE_BREAKS;
			s.seen = s.lease.breaks;
			for (int i = 0; i < CONNS; i++)
				s.conn[i].hold = holds[h][i];
			copy(&first, &s);
			for (int i = 0; start != START_NOTHING && i < CONNS; i++) {
				conn_op(&first, i, OP_COUNTS);
				if (start != START_PROVEN)
					continue;
				apply(&first, i * OP_PER_CONN + OP_WRITE);
				apply(&first, i * OP_PER_CONN + OP_ACK_ALL);
			}
			walk(&first, length);
		}
	}
	for (int r = 0; r < R_MAX; r++)
		check(rule_names[r], !broken[r]);
}

/* Every answer about a session is given for every set of facts. */
static void sessions(void)
{
	bool counts = true, hears = true;

	for (unsigned int set = 0; set < 64; set++) {
		struct evpn_lease_session session = {
			.established = set & 1,
			.evpn = set & 2,
			.evpn_instance = set & 4,
			.routes_out = set & 8,
			.address_down = set & 16,
			.deaf = set & 32,
		};

		counts &= evpn_lease_counts(&session) == ((set & 31) == 15);
		hears &= evpn_lease_hears(&session) == ((set & 39) == 7);
	}
	check("a session counts when the neighbor has our routes and can be reached", counts);
	check("a session is heard when its routes are taken", hears);

	check("open: a neighbor holds this node, and it hears one or is open already",
	      evpn_lease_may_open(true, true, true) && evpn_lease_may_open(true, true, false) &&
		      evpn_lease_may_open(true, false, true) &&
		      !evpn_lease_may_open(true, false, false) &&
		      !evpn_lease_may_open(false, true, true) &&
		      !evpn_lease_may_open(false, true, false) &&
		      !evpn_lease_may_open(false, false, true) &&
		      !evpn_lease_may_open(false, false, false));
}

int main(int argc, char **argv)
{
	int length = argc > 1 ? atoi(argv[1]) : 5;

	sequences(length);
	sessions();
	fprintf(stderr, "%llu operations\n", steps);
	return failed;
}
