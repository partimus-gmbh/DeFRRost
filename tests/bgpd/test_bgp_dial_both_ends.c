// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Two routers that dial each other, both by bgp_accept_decide() and
 * bgp_dial_waits(): every order of their timers, accepts and messages, with a
 * restart of each end and an error of each at any point. Whatever happened, the
 * two still come to a session, and they never wait for each other.
 *
 * What is modelled around the two functions is bgpd's state machine as far as
 * it opens, accepts and ends connections. End 1 has the higher BGP identifier.
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"

#include "bgpd/bgp_accept_decide.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

enum said { NOTHING, OPEN, KEEPALIVE, END };

/* one end of a connection */
enum side {
	NONE,
	/* in the kernel, not accepted yet */
	WAITS,
	HERE,
	OVER,
	/* over without a word: this end lost its power */
	VANISHED,
};

#define CONNS	  4 /* two of each end: conn / 2 is the end that dialled */
#define QUEUED	  3
#define NO_CONN	  CONNS
#define STATE_MAX (1U << 22)

struct conn {
	uint8_t side[2];
	/* what is on its way to each end */
	uint8_t queue[2][QUEUED];
};

struct end {
	uint8_t own, own_conn;
	uint8_t accepted, accepted_conn;
	/* the flag dial_waits, and the event of bgp_dial_accepted_ended() */
	uint8_t waits, released;
	/* how often it can still restart, and end a connection for an error */
	uint8_t restarts, errors;
};

struct state {
	struct end end[2];
	struct conn conn[CONNS];
};

struct model {
	const char *name;
	/* how often each end ends a connection that comes up, for an error */
	uint8_t errors;
	/* an end may lose its power, the other hears nothing */
	bool silent;
	/* the time of a waiting dial runs out */
	bool time_over;

	struct state *states;
	uint32_t *table;
	uint32_t count;
	uint32_t (*edges)[2];
	uint32_t edge_count, edge_size;
	uint32_t from;

	uint32_t both_wait;
	bool forgotten, locked;
};

static unsigned int failed;

static void result(const char *model, const char *name, bool ok)
{
	printf("%s: %s: %s\n", model, name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

static uint32_t state_index(struct model *m, const struct state *s)
{
	uint32_t slot = jhash(s, sizeof(*s), 0);

	for (;; slot++) {
		slot &= 2 * STATE_MAX - 1;
		if (!m->table[slot])
			break;
		if (!memcmp(&m->states[m->table[slot] - 1], s, sizeof(*s)))
			return m->table[slot] - 1;
	}
	assert(m->count < STATE_MAX);
	m->states[m->count] = *s;
	m->table[slot] = ++m->count;
	return m->count - 1;
}

static void reached(struct model *m, const struct state *s)
{
	uint32_t to = state_index(m, s);

	if (m->edge_count == m->edge_size) {
		m->edge_size = MAX(1U << 16, m->edge_size * 2);
		m->edges = realloc(m->edges, m->edge_size * sizeof(*m->edges));
		assert(m->edges);
	}
	m->edges[m->edge_count][0] = m->from;
	m->edges[m->edge_count++][1] = to;
}

static void conn_forget(struct conn *c)
{
	if (c->side[0] != HERE && c->side[0] != WAITS && c->side[1] != HERE && c->side[1] != WAITS)
		memset(c, 0, sizeof(*c));
}

static void say(struct state *s, int e, int conn, enum said what)
{
	struct conn *c = &s->conn[conn];
	int to = c->side[!e] == VANISHED ? e : !e;

	/* nobody is there: a reset comes back */
	if (to == e)
		what = END;
	else if (c->side[to] == OVER)
		return;
	for (int i = 0; i < QUEUED; i++)
		if (c->queue[to][i] == NOTHING) {
			c->queue[to][i] = what;
			return;
		}
	/* a reset is there already */
	assert(to == e);
}

static bool ends(const struct conn *c, int e)
{
	for (int i = 0; i < QUEUED; i++)
		if (c->queue[e][i] == END)
			return true;
	return false;
}

/* end e closes conn */
static void hang_up(struct state *s, int e, int conn)
{
	struct conn *c = &s->conn[conn];

	c->side[e] = OVER;
	memset(c->queue[e], 0, sizeof(c->queue[e]));
	if (c->side[!e] == HERE || c->side[!e] == WAITS)
		say(s, e, conn, END);
	conn_forget(c);
}

/* the own connection is over, bgp_stop() */
static void own_ends(struct state *s, int e)
{
	struct end *end = &s->end[e];

	if (end->own_conn != NO_CONN)
		hang_up(s, e, end->own_conn);
	end->own = end->own == Established ? Clearing : Idle;
	end->own_conn = NO_CONN;
	end->waits = 0;
}

/* the accepted connection is over, peer_delete() */
static void accepted_ends(struct state *s, int e)
{
	struct end *end = &s->end[e];

	hang_up(s, e, end->accepted_conn);
	end->accepted = Idle;
	end->accepted_conn = NO_CONN;
	if (end->waits)
		end->released = 1;
}

/* bgp_start(). False when no connection of the model is free */
static bool start(struct state *s, int e)
{
	struct end *end = &s->end[e];
	int conn = 2 * e;

	if (bgp_dial_waits(end->accepted, end->waits)) {
		end->own = Active;
		end->waits = 1;
		return true;
	}
	if (s->conn[conn].side[e] != NONE)
		conn++;
	if (s->conn[conn].side[e] != NONE)
		return false;
	end->waits = 0;
	end->own = OpenSent;
	end->own_conn = conn;
	s->conn[conn].side[e] = HERE;
	s->conn[conn].side[!e] = WAITS;
	say(s, e, conn, OPEN);
	return true;
}

static void accept_conn(struct state *s, int e, int conn)
{
	struct end *end = &s->end[e];
	const struct bgp_accept_facts facts = {
		.own = end->own,
		.accepted = end->accepted,
		.graceful = true,
		.closed = ends(&s->conn[conn], e),
	};
	enum bgp_accept_action action = bgp_accept_decide(&facts);

	if (action == BGP_ACCEPT_DROP) {
		hang_up(s, e, conn);
		return;
	}
	if (end->accepted_conn != NO_CONN)
		accepted_ends(s, e);
	if (action == BGP_ACCEPT_RESTART)
		own_ends(s, e);
	s->conn[conn].side[e] = HERE;
	end->accepted = Active;
	end->accepted_conn = conn;
}

/* one connection stays, the other one ends. bgp_establish() */
static void establish(struct state *s, int e, bool own)
{
	struct end *end = &s->end[e];

	if (own) {
		if (end->accepted_conn != NO_CONN)
			accepted_ends(s, e);
		end->own = Established;
		return;
	}
	if (end->own_conn != NO_CONN)
		hang_up(s, e, end->own_conn);
	end->own = Established;
	end->own_conn = end->accepted_conn;
	end->accepted = Idle;
	end->accepted_conn = NO_CONN;
	end->waits = 0;
	end->released = 0;
}

static void receive(struct state *s, int e, bool own)
{
	struct end *end = &s->end[e];
	int conn = own ? end->own_conn : end->accepted_conn;
	uint8_t *status = own ? &end->own : &end->accepted;
	uint8_t other = own ? end->accepted : end->own;
	uint8_t *queue = s->conn[conn].queue[e];
	enum said what = queue[0];
	/* the connection of the end with the higher identifier is kept */
	bool wins = conn / 2 == 1;
	bool over = what == END;

	memmove(queue, queue + 1, QUEUED - 1);
	queue[QUEUED - 1] = NOTHING;

	if (what == OPEN && *status == OpenSent) {
		/* bgp_collision_detect() */
		if (other == Established || other == Clearing)
			over = true;
		else if (other == OpenSent || other == OpenConfirm) {
			if (!wins)
				over = true;
			else if (own)
				accepted_ends(s, e);
			else
				own_ends(s, e);
		}
		if (!over) {
			*status = OpenConfirm;
			say(s, e, conn, KEEPALIVE);
		}
	} else if (what == KEEPALIVE && *status == OpenConfirm)
		establish(s, e, own);
	else
		over = true;

	if (over && own)
		own_ends(s, e);
	else if (over)
		accepted_ends(s, e);
}

/* bgpd starts anew. silent: its connections are gone without a word */
static void restart(struct state *s, int e, bool silent)
{
	for (int i = 0; i < CONNS; i++) {
		struct conn *c = &s->conn[i];
		bool spoken = c->queue[e][0] != NOTHING;

		if (c->side[e] != HERE && c->side[e] != WAITS)
			continue;
		if (!silent) {
			hang_up(s, e, i);
			continue;
		}
		c->side[e] = VANISHED;
		memset(c->queue[e], 0, sizeof(c->queue[e]));
		/* what was not received is sent again, and answered by a reset */
		if (spoken && c->side[!e] == HERE)
			say(s, !e, i, KEEPALIVE);
		conn_forget(c);
	}
	s->end[e] = (struct end){
		.own = Idle,
		.own_conn = NO_CONN,
		.accepted = Idle,
		.accepted_conn = NO_CONN,
		.restarts = s->end[e].restarts - 1,
		.errors = s->end[e].errors,
	};
}

static bool vanished(const struct state *s, int e, int conn)
{
	return conn != NO_CONN && s->conn[conn].side[!e] == VANISHED;
}

/* every step that end e can take next */
static void steps(struct model *m, const struct state *from, int e)
{
	const struct end *end = &from->end[e];
	struct state s = *from;

	/* the start timer, the connect timer or the time of a dial that waits */
	if (end->own == Idle || (end->own == Active && (!end->waits || m->time_over)))
		if (start(&s, e))
			reached(m, &s);

	/* bgp_dial_released() */
	if (end->released) {
		s = *from;
		s.end[e].released = 0;
		if (end->own != Active || !end->waits || bgp_dial_waits(end->accepted, false) ||
		    start(&s, e))
			reached(m, &s);
	}

	if (end->own == Clearing) {
		s = *from;
		s.end[e].own = Idle;
		reached(m, &s);
	}

	/* the accepted connection sends its OPEN */
	if (end->accepted == Active && !bgp_accept_waits(end->own)) {
		s = *from;
		s.end[e].accepted = OpenSent;
		say(&s, e, end->accepted_conn, OPEN);
		reached(m, &s);
	}

	for (int i = 2 * !e; i < 2 * !e + 2; i++)
		if (from->conn[i].side[e] == WAITS) {
			s = *from;
			accept_conn(&s, e, i);
			reached(m, &s);
		}

	if (end->own_conn != NO_CONN && from->conn[end->own_conn].queue[e][0] != NOTHING) {
		s = *from;
		receive(&s, e, true);
		reached(m, &s);
	}
	if (end->accepted > Active && from->conn[end->accepted_conn].queue[e][0] != NOTHING) {
		s = *from;
		receive(&s, e, false);
		reached(m, &s);
	}

	/* the hold timer, where nobody is at the other end */
	if (vanished(from, e, end->own_conn)) {
		s = *from;
		own_ends(&s, e);
		reached(m, &s);
	}
	if (vanished(from, e, end->accepted_conn)) {
		s = *from;
		accepted_ends(&s, e);
		reached(m, &s);
	}

	/* a NOTIFICATION for the OPEN, or the hold timer */
	if (end->errors && (end->own == OpenSent || end->own == OpenConfirm)) {
		s = *from;
		s.end[e].errors--;
		own_ends(&s, e);
		reached(m, &s);
	}
	if (end->errors && end->accepted > Active) {
		s = *from;
		s.end[e].errors--;
		accepted_ends(&s, e);
		reached(m, &s);
	}

	for (int silent = 0; end->restarts && silent <= m->silent; silent++) {
		s = *from;
		restart(&s, e, silent);
		reached(m, &s);
	}
}

static void check(struct model *m, const struct state *s)
{
	bool waiting[2];

	for (int e = 0; e < 2; e++) {
		const struct end *end = &s->end[e];

		waiting[e] = end->waits && !end->released;
		/* a dial that waits has a connection to wait for */
		if (end->waits && (end->own != Active || end->own_conn != NO_CONN))
			m->forgotten = true;
		if (waiting[e] && end->accepted == Idle)
			m->forgotten = true;
	}
	if (!waiting[0] || !waiting[1])
		return;

	/* both wait: for connections that have ended at the far end, which each hears */
	m->both_wait++;
	for (int e = 0; e < 2; e++) {
		const struct conn *c = &s->conn[s->end[e].accepted_conn];

		if (c->side[!e] == VANISHED ? !m->time_over : !ends(c, e))
			m->locked = true;
	}
}

static bool session(const struct state *s)
{
	return s->end[0].own == Established && s->end[1].own == Established &&
	       s->end[0].own_conn == s->end[1].own_conn;
}

/* From how many states no order of steps leads to a session. */
static uint32_t without_session(const struct model *m)
{
	uint32_t *first = calloc(m->count + 1, sizeof(*first));
	uint32_t *before = calloc(m->edge_count, sizeof(*before));
	uint32_t *todo = calloc(m->count, sizeof(*todo));
	bool *leads = calloc(m->count, sizeof(*leads));
	uint32_t done = 0, found = 0;

	assert(first && before && todo && leads);
	/* the steps, sorted by the state they lead to */
	for (uint32_t i = 0; i < m->edge_count; i++)
		first[m->edges[i][1]]++;
	for (uint32_t i = 1; i <= m->count; i++)
		first[i] += first[i - 1];
	for (uint32_t i = 0; i < m->edge_count; i++)
		before[--first[m->edges[i][1]]] = m->edges[i][0];

	for (uint32_t i = 0; i < m->count; i++)
		if (session(&m->states[i])) {
			leads[i] = true;
			todo[found++] = i;
		}
	while (done < found) {
		uint32_t to = todo[done++];

		for (uint32_t i = first[to]; i < first[to + 1]; i++)
			if (!leads[before[i]]) {
				leads[before[i]] = true;
				todo[found++] = before[i];
			}
	}
	free(first);
	free(before);
	free(todo);
	free(leads);
	return m->count - found;
}

static void explore(struct model *m)
{
	struct state start = {};
	uint32_t without;

	m->states = calloc(STATE_MAX, sizeof(*m->states));
	m->table = calloc(2 * (size_t)STATE_MAX, sizeof(*m->table));
	assert(m->states && m->table);

	for (int e = 0; e < 2; e++)
		start.end[e] = (struct end){
			.own = Idle,
			.own_conn = NO_CONN,
			.accepted = Idle,
			.accepted_conn = NO_CONN,
			.restarts = 1,
			.errors = m->errors,
		};
	state_index(m, &start);

	for (m->from = 0; m->from < m->count; m->from++) {
		struct state now = m->states[m->from];

		check(m, &now);
		steps(m, &now, 0);
		steps(m, &now, 1);
	}
	without = without_session(m);
	printf("%s: %u states, %u steps, both wait in %u, no session after %u\n", m->name,
	       m->count, m->edge_count, m->both_wait, without);
	result(m->name, "a dial that waits has what it waits for", !m->forgotten);
	result(m->name, "no end waits for one that waits", !m->locked);
	result(m->name, "a session comes from every state", !without);

	free(m->states);
	free(m->table);
	free(m->edges);
}

int main(void)
{
	/* no time of a wait is needed as long as an end that goes is heard */
	struct model heard = { .name = "every end is heard", .errors = 1 };
	struct model silent = { .name = "an end is silent", .silent = true, .time_over = true };

	explore(&heard);
	explore(&silent);
	return failed ? 1 : 0;
}
