// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What mgmtd does with a backend's reply to a configuration transaction
 * (mgmtd/mgmt_be_reply.c), walked breadth first through every state that
 * mgmtd, one backend and the connection between them reach from a fresh
 * connection: commits with and without the backend, ended while it
 * validates, applied alone or with another backend whose answer is
 * outstanding, timed out in the apply, the backend validating,
 * refusing or holding a request, the messages in flight both ways, read in
 * every order the connection allows, and the connection lost at any point.
 * mgmtd keeps the list of ended commits the way mgmtd/mgmt_txn_cfg.c does,
 * from the function's answers alone.
 *
 * An oracle apart from the function says which verdict each reply must get:
 * it follows what the backend actually took (each reply carries the
 * TXN_DELETEs the backend had taken when it sent it) and counts what mgmtd
 * has read. At every state with nothing in flight towards mgmtd, replies the
 * backend could not have sent are tried as well: any kind, for every id it
 * was sent and for one it never was. A failure is printed with the shortest
 * sequence of events that reaches it. Then fixed sequences replay named
 * cases, and named cases check the bound on the remembered commits.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mgmtd/mgmt_be_reply.h"

/* transaction ids 1..MAXTXN, NEVER is an id the backend is never sent */
#define MAXTXN 5
#define NEVER  7
/* the walk stays below the bound on remembered commits, named cases test it */
_Static_assert(MAXTXN < MGMT_BE_REPLY_ENDED_MAX, "the walk reaches the bound");
/* a request and its end or apply per commit: the queues never fill */
#define QMAX	(2 * MAXTXN)
#define BIT(id) ((uint8_t)(1u << (id)))

enum mkind {
	TO_CFG_REQ = 1,
	TO_DELETE,
	TO_APPLY,
	FROM_CFG,
	FROM_ERR,
	FROM_APPLY,
};

struct msg {
	uint8_t kind;
	uint8_t id;
	/* from the backend: the TXN_DELETEs it had taken when it sent this */
	uint8_t taken;
};

enum { PH_VALIDATE, PH_APPLY };

/* zeroed whole, compared with memcmp() */
struct state {
	/* mgmtd: the commit that runs (0: none) */
	uint8_t next_id;
	uint8_t live;
	uint8_t with_b;
	uint8_t phase;
	uint8_t wait;
	/* mgmtd: another backend in the commit has not answered the apply */
	uint8_t other;
	/* mgmtd: the ended commits it remembers for the backend, oldest first */
	uint8_t ended[MAXTXN];
	uint8_t n_ended;
	/* the connection, in order: to the backend, from it */
	struct msg in[QMAX];
	struct msg out[QMAX];
	uint8_t n_in;
	uint8_t n_out;
	/* the backend: held request, prepared transaction, DELETEs taken */
	uint8_t held;
	uint8_t cur;
	uint8_t taken;
	/*
	 * The oracle, per connection: commits that ended while mgmtd awaited
	 * the backend's validation, DELETEs mgmtd has seen taken (by a reply
	 * sent after them), ended commits whose late answer mgmtd read.
	 */
	uint8_t ended_waiting;
	uint8_t seen_taken;
	uint8_t answered;
};

enum event {
	EV_START_B,
	EV_START_OTHER,
	EV_END,
	EV_APPLY,
	EV_APPLY_SHARED,
	EV_OTHER_APPLIED,
	EV_APPLY_TIMEOUT,
	EV_READ,
	EV_B_OK,
	EV_B_REFUSE,
	EV_B_HOLD,
	EV_B_RELEASE_OK,
	EV_B_RELEASE_REFUSE,
	EV_DISCONNECT,
	EV_COUNT,
};

static const char *const event_names[EV_COUNT] = {
	[EV_START_B] = "a commit with the backend sends its CFG_REQ",
	[EV_START_OTHER] = "a commit without the backend starts",
	[EV_END] = "the commit ends while it validates (refusal, loss or timeout elsewhere)",
	[EV_APPLY] = "the commit applies",
	[EV_APPLY_SHARED] = "the commit applies with another backend",
	[EV_OTHER_APPLIED] = "the other backend answers the apply",
	[EV_APPLY_TIMEOUT] = "the apply times out, a backend that did not answer is reset",
	[EV_READ] = "mgmtd reads the next reply",
	[EV_B_OK] = "the backend takes its next message (a request validates)",
	[EV_B_REFUSE] = "the backend refuses its next request",
	[EV_B_HOLD] = "the backend holds its next request",
	[EV_B_RELEASE_OK] = "the backend validates the held request",
	[EV_B_RELEASE_REFUSE] = "the backend refuses the held request",
	[EV_DISCONNECT] = "the connection is lost, the backend connects again",
};

enum check {
	C_HONEST,
	C_VERDICT,
	C_INVENTED,
	C_LINGER,
	C_LIST,
	C_ACKED,
	C_SERIAL,
	C_COUNT,
};

static const char *const check_names[C_COUNT] = {
	[C_HONEST] = "a reply sent as the protocol says is taken or dropped, never reset",
	[C_VERDICT] = "each reply read gets the verdict of what mgmtd can know",
	[C_INVENTED] = "a reply the backend could not have sent gets that verdict too",
	[C_LINGER] = "an ended commit whose transaction lingers gets the same verdict",
	[C_LIST] = "mgmtd remembers exactly the ended commits not yet acknowledged",
	[C_ACKED] = "the acknowledged count stays within what is remembered",
	[C_SERIAL] = "the backend never holds two configuration transactions",
};

static const char *verdict_name(enum mgmt_be_reply_verdict v)
{
	switch (v) {
	case MGMT_BE_REPLY_TAKE:
		return "take";
	case MGMT_BE_REPLY_LATE:
		return "late";
	case MGMT_BE_REPLY_RESET:
		return "reset";
	case MGMT_BE_REPLY_STRAY:
		return "stray";
	}
	return "?";
}

static enum mgmt_be_reply_kind reply_kind(uint8_t kind)
{
	if (kind == FROM_CFG)
		return MGMT_BE_REPLY_CFG;
	if (kind == FROM_ERR)
		return MGMT_BE_REPLY_CFG_ERROR;
	return MGMT_BE_REPLY_APPLY;
}

/* the failures of one step, and where they are reported */
struct step_result {
	bool failed[C_COUNT];
	char why[C_COUNT][160];
	/* the function's verdict on a reply read, if one was */
	bool read;
	enum mgmt_be_reply_verdict verdict;
};

static void format(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, size, fmt, ap);
	va_end(ap);
}

static void fail(struct step_result *r, enum check c, const char *fmt, ...)
{
	va_list ap;

	if (r->failed[c])
		return;
	r->failed[c] = true;
	va_start(ap, fmt);
	vsnprintf(r->why[c], sizeof(r->why[c]), fmt, ap);
	va_end(ap);
}

static bool push(struct msg *q, uint8_t *n, uint8_t kind, uint8_t id, uint8_t taken)
{
	if (*n >= QMAX)
		return false;
	q[*n] = (struct msg){ .kind = kind, .id = id, .taken = taken };
	(*n)++;
	return true;
}

static struct msg pop(struct msg *q, uint8_t *n)
{
	struct msg m = q[0];

	memmove(q, q + 1, sizeof(*q) * (QMAX - 1));
	memset(&q[QMAX - 1], 0, sizeof(*q));
	(*n)--;
	return m;
}

/* what mgmtd holds under @id for the backend */
static enum mgmt_be_reply_txn view(const struct state *s, uint8_t id)
{
	if (!s->live || s->live != id)
		return MGMT_BE_REPLY_TXN_NONE;
	if (!s->with_b)
		return MGMT_BE_REPLY_TXN_OTHER;
	if (s->phase == PH_VALIDATE)
		return s->wait ? MGMT_BE_REPLY_TXN_VALIDATE_WAIT : MGMT_BE_REPLY_TXN_VALIDATE_DONE;
	return s->wait ? MGMT_BE_REPLY_TXN_APPLY_WAIT : MGMT_BE_REPLY_TXN_APPLY_DONE;
}

/*
 * The oracle: the verdict a reply of @kind for @id must get now. Taken when
 * it is the answer mgmtd awaits in the commit's phase. Late when the commit
 * ended while mgmtd awaited the backend's validation, mgmtd read no answer
 * for it since and no reply sent after the backend took its TXN_DELETE: no
 * apply was ever asked for it. Otherwise the backend broke the protocol,
 * where an error for an id mgmtd has nothing under is only logged.
 */
static enum mgmt_be_reply_verdict expect(const struct state *s, uint8_t kind, uint8_t id)
{
	uint8_t pending = s->ended_waiting & ~s->seen_taken & ~s->answered;

	if (s->live && s->live == id) {
		if (!s->with_b || !s->wait)
			return MGMT_BE_REPLY_RESET;
		if (s->phase == PH_VALIDATE && kind != FROM_APPLY)
			return MGMT_BE_REPLY_TAKE;
		if (s->phase == PH_APPLY && kind == FROM_APPLY)
			return MGMT_BE_REPLY_TAKE;
		return MGMT_BE_REPLY_RESET;
	}
	if ((pending & BIT(id)) && kind != FROM_APPLY)
		return MGMT_BE_REPLY_LATE;
	return kind == FROM_ERR ? MGMT_BE_REPLY_STRAY : MGMT_BE_REPLY_RESET;
}

static void check_list(const struct state *s, struct step_result *r)
{
	uint8_t pending = s->ended_waiting & ~s->seen_taken & ~s->answered;
	uint8_t want[MAXTXN], n = 0;

	for (uint8_t id = 1; id <= MAXTXN; id++)
		if (pending & BIT(id))
			want[n++] = id;
	if (n != s->n_ended || memcmp(want, s->ended, n))
		fail(r, C_LIST, "mgmtd remembers %u ended commits, %u are not acknowledged",
		     s->n_ended, n);
}

/* The connection is lost: the backend connects again with nothing. */
static void disconnect(struct state *s)
{
	if (s->live && s->with_b) {
		/* a loss while it validated ends the commit, else it goes on without */
		if (s->phase == PH_VALIDATE && s->wait)
			s->live = 0;
		s->with_b = 0;
		s->wait = 0;
		/* a commit in its apply with nobody left to wait for is done */
		if (s->phase == PH_APPLY && !s->other)
			s->live = 0;
	}
	memset(s->ended, 0, sizeof(s->ended));
	s->n_ended = 0;
	memset(s->in, 0, sizeof(s->in));
	memset(s->out, 0, sizeof(s->out));
	s->n_in = s->n_out = 0;
	s->held = s->cur = s->taken = 0;
	s->ended_waiting = s->seen_taken = s->answered = 0;
}

/* mgmtd's decision at the end of the commit, over the list the model keeps */
static enum mgmt_be_reply_end model_end(const struct state *s, enum mgmt_be_reply_txn st)
{
	static struct mgmt_be_reply_ended e;

	e.first = 0;
	for (e.count = 0; e.count < s->n_ended; e.count++)
		e.ids[e.count] = s->ended[e.count];
	return mgmt_be_reply_end(&e, st, s->live);
}

/* The commit ends while it validates: the backend in it is sent the end. */
static bool commit_end(struct state *s)
{
	if (s->with_b) {
		enum mgmt_be_reply_txn st = view(s, s->live);

		if (s->n_in >= QMAX)
			return false;
		switch (model_end(s, st)) {
		case MGMT_BE_REPLY_END_FORGET:
			break;
		case MGMT_BE_REPLY_END_REMEMBER:
			s->ended[s->n_ended++] = s->live;
			break;
		case MGMT_BE_REPLY_END_CLOSE:
			return false;
		}
		if (s->wait)
			s->ended_waiting |= BIT(s->live);
		push(s->in, &s->n_in, TO_DELETE, s->live, 0);
	}
	s->live = 0;
	s->with_b = s->wait = 0;
	return true;
}

/*
 * mgmtd reads the reply @m (@honest: the backend sent it as the protocol
 * says) and acts on the function's verdict as mgmtd/mgmt_txn_cfg.c does.
 */
static void read_reply(struct state *s, struct msg m, bool honest, struct step_result *r)
{
	enum mgmt_be_reply_verdict want = expect(s, m.kind, m.id);
	enum mgmt_be_reply_txn st = view(s, m.id);
	enum mgmt_be_reply_kind kind = reply_kind(m.kind);
	struct mgmt_be_reply_answer a, b;
	uint64_t ended[MAXTXN];

	for (uint8_t i = 0; i < s->n_ended; i++)
		ended[i] = s->ended[i];
	a = mgmt_be_reply_decide(kind, st, m.id, ended, s->n_ended);
	r->read = true;
	r->verdict = a.verdict;

	if (honest && want != MGMT_BE_REPLY_TAKE && want != MGMT_BE_REPLY_LATE)
		fail(r, C_HONEST, "the oracle wants %s for a reply the backend sent",
		     verdict_name(want));
	if (honest && a.verdict != MGMT_BE_REPLY_TAKE && a.verdict != MGMT_BE_REPLY_LATE)
		fail(r, C_HONEST, "%s for txn %u the backend sent is %s",
		     mgmt_be_reply_kind_name(kind), m.id, verdict_name(a.verdict));
	if (a.verdict != want)
		fail(r, honest ? C_VERDICT : C_INVENTED, "%s for txn %u (%s): %s, wanted %s",
		     mgmt_be_reply_kind_name(kind), m.id, mgmt_be_reply_txn_name(st),
		     verdict_name(a.verdict), verdict_name(want));
	if (a.acked > s->n_ended)
		fail(r, C_ACKED, "%zu acknowledged of %u remembered", a.acked, s->n_ended);
	/* the transaction of an ended commit may linger without its request */
	if (st == MGMT_BE_REPLY_TXN_NONE && kind != MGMT_BE_REPLY_CFG_ERROR) {
		b = mgmt_be_reply_decide(kind, MGMT_BE_REPLY_TXN_OTHER, m.id, ended, s->n_ended);
		if (b.verdict != a.verdict || b.acked != a.acked)
			fail(r, C_LINGER, "%s for txn %u: %s without a transaction, %s with one",
			     mgmt_be_reply_kind_name(kind), m.id, verdict_name(a.verdict),
			     verdict_name(b.verdict));
	}
	if (!honest)
		return;

	if (a.acked <= s->n_ended) {
		memmove(s->ended, s->ended + a.acked, s->n_ended - a.acked);
		memset(s->ended + s->n_ended - a.acked, 0, a.acked);
		s->n_ended -= a.acked;
	}
	s->seen_taken |= m.taken;
	if (want == MGMT_BE_REPLY_LATE)
		s->answered |= BIT(m.id);

	switch (a.verdict) {
	case MGMT_BE_REPLY_TAKE:
		if (st == MGMT_BE_REPLY_TXN_VALIDATE_WAIT) {
			s->wait = 0;
			/* a refusal ends the commit after its answer is in */
			if (kind == MGMT_BE_REPLY_CFG_ERROR)
				commit_end(s);
		} else if (st == MGMT_BE_REPLY_TXN_APPLY_WAIT) {
			s->wait = 0;
			/* the commit is done once the other backend answered too */
			if (!s->other)
				s->live = s->with_b = 0;
		}
		break;
	case MGMT_BE_REPLY_LATE:
	case MGMT_BE_REPLY_STRAY:
		break;
	case MGMT_BE_REPLY_RESET:
		disconnect(s);
		break;
	}
}

/* The backend validates or refuses request @id. */
static bool backend_answer(struct state *s, uint8_t id, bool ok, struct step_result *r)
{
	if (s->n_out >= QMAX)
		return false;
	if (ok) {
		if (s->cur)
			fail(r, C_SERIAL, "txn %u arrives while it holds txn %u", id, s->cur);
		s->cur = id;
	}
	push(s->out, &s->n_out, ok ? FROM_CFG : FROM_ERR, id, s->taken);
	return true;
}

/* One event on @s; false when it cannot happen there. */
static bool step(struct state *s, enum event ev, struct step_result *r)
{
	struct msg m;

	switch (ev) {
	case EV_START_B:
	case EV_START_OTHER:
		if (s->live || s->next_id > MAXTXN)
			return false;
		if (ev == EV_START_B && s->n_in >= QMAX)
			return false;
		s->live = s->next_id++;
		s->phase = PH_VALIDATE;
		s->with_b = s->wait = (ev == EV_START_B);
		if (s->with_b)
			push(s->in, &s->n_in, TO_CFG_REQ, s->live, 0);
		return true;
	case EV_END:
		if (!s->live || s->phase != PH_VALIDATE)
			return false;
		return commit_end(s);
	case EV_APPLY:
	case EV_APPLY_SHARED:
		if (!s->live || s->phase != PH_VALIDATE || s->wait)
			return false;
		if (ev == EV_APPLY_SHARED && !s->with_b)
			return false;
		if (!s->with_b) {
			s->live = 0;
			return true;
		}
		if (s->n_in >= QMAX)
			return false;
		s->phase = PH_APPLY;
		s->wait = 1;
		s->other = (ev == EV_APPLY_SHARED);
		push(s->in, &s->n_in, TO_APPLY, s->live, 0);
		return true;
	case EV_OTHER_APPLIED:
		if (!s->live || s->phase != PH_APPLY || !s->other)
			return false;
		s->other = 0;
		if (!s->wait)
			s->live = s->with_b = 0;
		return true;
	case EV_APPLY_TIMEOUT: {
		bool reset_b = s->with_b && s->wait;

		if (!s->live || s->phase != PH_APPLY || !(s->wait || s->other))
			return false;
		/* the cleanup resets the backends that did not answer the apply */
		s->live = s->with_b = s->wait = s->other = 0;
		if (reset_b)
			disconnect(s);
		return true;
	}
	case EV_READ:
		if (!s->n_out)
			return false;
		m = pop(s->out, &s->n_out);
		read_reply(s, m, true, r);
		return true;
	case EV_B_OK:
		if (!s->n_in)
			return false;
		switch (s->in[0].kind) {
		case TO_CFG_REQ:
			if (s->held)
				fail(r, C_SERIAL, "txn %u arrives while it holds txn %u",
				     s->in[0].id, s->held);
			if (!backend_answer(s, s->in[0].id, true, r))
				return false;
			break;
		case TO_DELETE:
			s->taken |= BIT(s->in[0].id);
			if (s->held == s->in[0].id)
				s->held = 0;
			if (s->cur == s->in[0].id)
				s->cur = 0;
			break;
		case TO_APPLY:
			if (s->n_out >= QMAX)
				return false;
			push(s->out, &s->n_out, FROM_APPLY, s->in[0].id, s->taken);
			s->cur = 0;
			break;
		}
		pop(s->in, &s->n_in);
		return true;
	case EV_B_REFUSE:
	case EV_B_HOLD:
		if (!s->n_in || s->in[0].kind != TO_CFG_REQ)
			return false;
		if (s->held || s->cur)
			fail(r, C_SERIAL, "txn %u arrives while it holds another", s->in[0].id);
		if (ev == EV_B_HOLD)
			s->held = s->in[0].id;
		else if (!backend_answer(s, s->in[0].id, false, r))
			return false;
		pop(s->in, &s->n_in);
		return true;
	case EV_B_RELEASE_OK:
	case EV_B_RELEASE_REFUSE:
		if (!s->held)
			return false;
		if (!backend_answer(s, s->held, ev == EV_B_RELEASE_OK, r))
			return false;
		s->held = 0;
		return true;
	case EV_DISCONNECT:
		disconnect(s);
		return true;
	case EV_COUNT:
		break;
	}
	return false;
}

static void state_init(struct state *s)
{
	memset(s, 0, sizeof(*s));
	s->next_id = 1;
}

/* ------------------------------------------------------------------ */
/* the walk                                                           */
/* ------------------------------------------------------------------ */

struct node {
	struct state s;
	uint32_t parent;
	uint8_t ev;
};

static struct node *nodes;
static size_t n_nodes, cap_nodes;
static uint32_t *table;
static size_t table_size;

static uint64_t state_hash(const struct state *s)
{
	const uint8_t *p = (const uint8_t *)s;
	uint64_t h = 1469598103934665603ull;

	for (size_t i = 0; i < sizeof(*s); i++)
		h = (h ^ p[i]) * 1099511628211ull;
	return h;
}

static void table_grow(void);

/* the index of @s, added when new (@added) */
static uint32_t intern(const struct state *s, uint32_t parent, uint8_t ev, bool *added)
{
	size_t i;

	if (n_nodes * 2 >= table_size)
		table_grow();
	i = state_hash(s) & (table_size - 1);
	while (table[i] != UINT32_MAX) {
		if (!memcmp(&nodes[table[i]].s, s, sizeof(*s))) {
			*added = false;
			return table[i];
		}
		i = (i + 1) & (table_size - 1);
	}
	if (n_nodes == cap_nodes) {
		cap_nodes = cap_nodes ? cap_nodes * 2 : 4096;
		nodes = realloc(nodes, cap_nodes * sizeof(*nodes));
		if (!nodes)
			abort();
	}
	nodes[n_nodes] = (struct node){ .s = *s, .parent = parent, .ev = ev };
	table[i] = n_nodes;
	*added = true;
	return n_nodes++;
}

static void table_grow(void)
{
	size_t size = table_size ? table_size * 2 : 8192;

	free(table);
	table = malloc(size * sizeof(*table));
	if (!table)
		abort();
	memset(table, 0xff, size * sizeof(*table));
	table_size = size;
	for (size_t n = 0; n < n_nodes; n++) {
		size_t i = state_hash(&nodes[n].s) & (size - 1);

		while (table[i] != UINT32_MAX)
			i = (i + 1) & (size - 1);
		table[i] = n;
	}
}

struct first {
	bool hit;
	uint32_t node;
	int ev;
	char what[200];
};

static void print_path(uint32_t node)
{
	uint32_t path[256];
	size_t n = 0;

	while (node && n < 256) {
		path[n++] = node;
		node = nodes[node].parent;
	}
	while (n--)
		printf("    %s\n", event_names[nodes[path[n]].ev]);
}

static void note(struct first *f, const struct step_result *r, uint32_t node, int ev,
		 const char *lie)
{
	for (int c = 0; c < C_COUNT; c++) {
		if (!r->failed[c] || f[c].hit)
			continue;
		f[c].hit = true;
		f[c].node = node;
		f[c].ev = ev;
		format(f[c].what, sizeof(f[c].what), "%s%s", lie ? lie : "", r->why[c]);
	}
}

static size_t n_steps, n_reads, n_invented;

/* At @node with nothing in flight towards mgmtd, replies the backend did not send. */
static void invent(uint32_t node, struct first *f)
{
	static const uint8_t kinds[] = { FROM_CFG, FROM_ERR, FROM_APPLY };

	if (nodes[node].s.n_out)
		return;
	for (size_t k = 0; k < sizeof(kinds); k++)
		for (uint8_t id = 1; id <= NEVER; id++) {
			struct state s = nodes[node].s;
			struct step_result r = {};
			char lie[64];

			if (id > MAXTXN && id != NEVER)
				continue;
			read_reply(&s, (struct msg){ .kind = kinds[k], .id = id }, false, &r);
			n_invented++;
			format(lie, sizeof(lie), "invented %s for txn %u: ",
			       mgmt_be_reply_kind_name(reply_kind(kinds[k])), id);
			note(f, &r, node, -1, lie);
		}
}

static bool walk_states(void)
{
	struct first f[C_COUNT] = {};
	struct state s0;
	bool added, bad = false;

	state_init(&s0);
	intern(&s0, 0, 0, &added);
	for (size_t at = 0; at < n_nodes; at++) {
		invent(at, f);
		for (int ev = 0; ev < EV_COUNT; ev++) {
			struct state s = nodes[at].s;
			struct step_result r = {};

			if (!step(&s, ev, &r))
				continue;
			n_steps++;
			n_reads += r.read;
			check_list(&s, &r);
			note(f, &r, at, ev, NULL);
			intern(&s, at, ev, &added);
		}
	}
	printf("walk: %zu states, %zu steps, %zu replies read, %zu invented replies\n", n_nodes,
	       n_steps, n_reads, n_invented);
	for (int c = 0; c < C_COUNT; c++) {
		printf("walk, %s: %s\n", check_names[c], f[c].hit ? "failed" : "OK");
		if (!f[c].hit)
			continue;
		bad = true;
		printf("  %s, after:\n", f[c].what);
		print_path(f[c].node);
		if (f[c].ev >= 0)
			printf("    then: %s\n", event_names[f[c].ev]);
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* named sequences                                                    */
/* ------------------------------------------------------------------ */

struct seq {
	struct state s;
	bool ok;
};

static void seq_steps(struct seq *q, const enum event *evs, size_t n)
{
	for (size_t i = 0; i < n && q->ok; i++) {
		struct step_result r = {};

		if (!step(&q->s, evs[i], &r)) {
			printf("  cannot: %s\n", event_names[evs[i]]);
			q->ok = false;
			return;
		}
		check_list(&q->s, &r);
		for (int c = 0; c < C_COUNT; c++)
			if (r.failed[c]) {
				printf("  %s: %s\n", event_names[evs[i]], r.why[c]);
				q->ok = false;
			}
	}
}

#define STEPS(q, ...)                                                                             \
	do {                                                                                      \
		const enum event evs_[] = { __VA_ARGS__ };                                        \
		seq_steps(q, evs_, sizeof(evs_) / sizeof(evs_[0]));                               \
	} while (0)

/* mgmtd reads the next reply: it must get @want */
static void seq_read(struct seq *q, enum mgmt_be_reply_verdict want)
{
	struct step_result r = {};

	if (!q->ok)
		return;
	if (!step(&q->s, EV_READ, &r)) {
		printf("  nothing to read\n");
		q->ok = false;
		return;
	}
	check_list(&q->s, &r);
	for (int c = 0; c < C_COUNT; c++)
		if (r.failed[c]) {
			printf("  read: %s\n", r.why[c]);
			q->ok = false;
		}
	if (r.verdict != want) {
		printf("  read: %s, wanted %s\n", verdict_name(r.verdict), verdict_name(want));
		q->ok = false;
	}
}

/* a reply the backend did not send: it must get @want */
static void seq_invent(struct seq *q, uint8_t kind, uint8_t id, enum mgmt_be_reply_verdict want)
{
	struct state s = q->s;
	struct step_result r = {};

	if (!q->ok)
		return;
	read_reply(&s, (struct msg){ .kind = kind, .id = id }, false, &r);
	for (int c = 0; c < C_COUNT; c++)
		if (r.failed[c]) {
			printf("  invented: %s\n", r.why[c]);
			q->ok = false;
		}
	if (r.verdict != want) {
		printf("  invented %s for txn %u: %s, wanted %s\n",
		       mgmt_be_reply_kind_name(reply_kind(kind)), id, verdict_name(r.verdict),
		       verdict_name(want));
		q->ok = false;
	}
}

static void seq_remembers(struct seq *q, uint8_t n)
{
	if (q->ok && q->s.n_ended != n) {
		printf("  remembers %u ended commits, wanted %u\n", q->s.n_ended, n);
		q->ok = false;
	}
}

static void seq_state(struct seq *q, enum mgmt_be_reply_txn want)
{
	enum mgmt_be_reply_txn st = view(&q->s, q->s.live);

	if (q->ok && st != want) {
		printf("  mgmtd holds: %s, wanted: %s\n", mgmt_be_reply_txn_name(st),
		       mgmt_be_reply_txn_name(want));
		q->ok = false;
	}
}

/* Another backend's refusal ends the commit while this one's reply is on its way. */
static bool seq_refusal_crosses_reply(struct seq *q)
{
	STEPS(q, EV_START_B, EV_B_OK, EV_END);
	seq_remembers(q, 1);
	seq_read(q, MGMT_BE_REPLY_LATE);
	seq_remembers(q, 0);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	STEPS(q, EV_B_OK, EV_START_B, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	return q->ok;
}

/* The backend answers, then takes the end; mgmtd reads both answers later. */
static bool seq_answer_then_end(struct seq *q)
{
	STEPS(q, EV_START_B, EV_END, EV_B_OK, EV_B_OK);
	seq_remembers(q, 1);
	STEPS(q, EV_START_B, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_LATE);
	seq_remembers(q, 0);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	return q->ok;
}

/* The end drops a held request: the next commit's reply acknowledges it. */
static bool seq_held_request_dropped(struct seq *q)
{
	STEPS(q, EV_START_B, EV_B_HOLD, EV_END, EV_B_OK, EV_START_B, EV_B_OK);
	seq_remembers(q, 1);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_remembers(q, 0);
	seq_invent(q, FROM_ERR, 1, MGMT_BE_REPLY_STRAY);
	return q->ok;
}

/* Two commits end before the backend answers either: both answers are late. */
static bool seq_two_ended(struct seq *q)
{
	STEPS(q, EV_START_B, EV_END, EV_START_B, EV_END);
	seq_remembers(q, 2);
	STEPS(q, EV_B_OK, EV_B_OK, EV_B_REFUSE);
	seq_read(q, MGMT_BE_REPLY_LATE);
	seq_remembers(q, 1);
	seq_read(q, MGMT_BE_REPLY_LATE);
	seq_remembers(q, 0);
	return q->ok;
}

/* The backend's own refusal is its answer: nothing is left to come. */
static bool seq_own_refusal(struct seq *q)
{
	STEPS(q, EV_START_B, EV_B_REFUSE);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_remembers(q, 0);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	seq_invent(q, FROM_ERR, 1, MGMT_BE_REPLY_STRAY);
	return q->ok;
}

/* A new connection starts with nothing remembered. */
static bool seq_reconnect(struct seq *q)
{
	STEPS(q, EV_START_B, EV_END, EV_DISCONNECT);
	seq_remembers(q, 0);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	return q->ok;
}

/* Answers that do not fit the commit's phase. */
static bool seq_wrong_phase(struct seq *q)
{
	STEPS(q, EV_START_B);
	seq_invent(q, FROM_APPLY, 1, MGMT_BE_REPLY_RESET);
	STEPS(q, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	seq_invent(q, FROM_APPLY, 1, MGMT_BE_REPLY_RESET);
	STEPS(q, EV_APPLY);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	seq_invent(q, FROM_ERR, 1, MGMT_BE_REPLY_RESET);
	STEPS(q, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_invent(q, FROM_APPLY, 1, MGMT_BE_REPLY_RESET);
	return q->ok;
}

/* The backend answered the apply, another backend has not: a second answer. */
static bool seq_apply_answered_other_outstanding(struct seq *q)
{
	STEPS(q, EV_START_B, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	STEPS(q, EV_APPLY_SHARED, EV_B_OK);
	seq_read(q, MGMT_BE_REPLY_TAKE);
	seq_state(q, MGMT_BE_REPLY_TXN_APPLY_DONE);
	seq_invent(q, FROM_APPLY, 1, MGMT_BE_REPLY_RESET);
	seq_invent(q, FROM_CFG, 1, MGMT_BE_REPLY_RESET);
	STEPS(q, EV_OTHER_APPLIED);
	seq_invent(q, FROM_APPLY, 1, MGMT_BE_REPLY_RESET);
	return q->ok;
}

static const struct {
	const char *name;
	bool (*run)(struct seq *q);
} seqs[] = {
	{ "another backend's refusal crosses the reply", seq_refusal_crosses_reply },
	{ "the backend answers, then takes the end", seq_answer_then_end },
	{ "the end drops a held request", seq_held_request_dropped },
	{ "two commits end before the backend answers", seq_two_ended },
	{ "the backend's own refusal", seq_own_refusal },
	{ "a new connection after an end", seq_reconnect },
	{ "answers that do not fit the phase", seq_wrong_phase },
	{ "an apply answer while another backend applies", seq_apply_answered_other_outstanding },
};

/* ------------------------------------------------------------------ */
/* the bound on the remembered commits                                */
/* ------------------------------------------------------------------ */

#define BOUND MGMT_BE_REPLY_ENDED_MAX

static struct mgmt_be_reply_ended bound_list;

/* End commits @from..@to while the backend validates: each must get @want. */
static bool bound_end(uint64_t from, uint64_t to, enum mgmt_be_reply_end want)
{
	for (uint64_t id = from; id <= to; id++) {
		enum mgmt_be_reply_end got;

		got = mgmt_be_reply_end(&bound_list, MGMT_BE_REPLY_TXN_VALIDATE_WAIT, id);
		if (got != want) {
			printf("  end of txn %" PRIu64 " with %zu remembered: %d, wanted %d\n", id,
			       bound_list.count, got, want);
			return false;
		}
	}
	return true;
}

/* The list holds exactly the commits @from..@to, oldest first. */
static bool bound_holds(uint64_t from, uint64_t to)
{
	const uint64_t *ids = mgmt_be_reply_ended_ids(&bound_list);
	size_t n = to >= from ? to - from + 1 : 0;

	if (bound_list.count != n) {
		printf("  remembers %zu, wanted %zu\n", bound_list.count, n);
		return false;
	}
	for (size_t i = 0; i < n; i++)
		if (ids[i] != from + i) {
			printf("  remembered #%zu is txn %" PRIu64 ", wanted %" PRIu64 "\n", i,
			       ids[i], from + i);
			return false;
		}
	return true;
}

/* A late reply to @id is dropped and acknowledges every end up to it. */
static bool bound_late(uint64_t id, size_t acked)
{
	struct mgmt_be_reply_answer a;

	a = mgmt_be_reply_decide(MGMT_BE_REPLY_CFG, MGMT_BE_REPLY_TXN_NONE, id,
				 mgmt_be_reply_ended_ids(&bound_list), bound_list.count);
	if (a.verdict != MGMT_BE_REPLY_LATE || a.acked != acked) {
		printf("  reply to txn %" PRIu64 ": %s acking %zu, wanted late acking %zu\n", id,
		       verdict_name(a.verdict), a.acked, acked);
		return false;
	}
	mgmt_be_reply_ended_ack(&bound_list, a.acked);
	return true;
}

static bool bound_below(void)
{
	return bound_end(1, BOUND - 1, MGMT_BE_REPLY_END_REMEMBER) && bound_holds(1, BOUND - 1);
}

static bool bound_at(void)
{
	return bound_end(1, BOUND, MGMT_BE_REPLY_END_REMEMBER) && bound_holds(1, BOUND);
}

static bool bound_one_past(void)
{
	return bound_end(1, BOUND, MGMT_BE_REPLY_END_REMEMBER) &&
	       bound_end(BOUND + 1, BOUND + 1, MGMT_BE_REPLY_END_CLOSE);
}

/* The close empties the list: the next connection starts with nothing. */
static bool bound_empty_after_close(void)
{
	return bound_end(1, BOUND, MGMT_BE_REPLY_END_REMEMBER) && bound_holds(1, BOUND) &&
	       bound_end(BOUND + 1, BOUND + 1, MGMT_BE_REPLY_END_CLOSE) && bound_holds(1, 0) &&
	       bound_end(BOUND + 2, BOUND + 2, MGMT_BE_REPLY_END_REMEMBER) &&
	       bound_holds(BOUND + 2, BOUND + 2);
}

/* An end that needs no answer is not remembered, at the bound neither. */
static bool bound_forget(void)
{
	enum mgmt_be_reply_end got;

	if (!bound_end(1, BOUND, MGMT_BE_REPLY_END_REMEMBER))
		return false;
	got = mgmt_be_reply_end(&bound_list, MGMT_BE_REPLY_TXN_VALIDATE_DONE, BOUND + 1);
	if (got != MGMT_BE_REPLY_END_FORGET) {
		printf("  end after the backend answered: %d, wanted forget\n", got);
		return false;
	}
	return bound_holds(1, BOUND);
}

/* Acknowledged ends make room, the rest keeps its order and is found. */
static bool bound_ack_makes_room(void)
{
	return bound_end(1, BOUND, MGMT_BE_REPLY_END_REMEMBER) && bound_late(3, 3) &&
	       bound_holds(4, BOUND) && bound_late(BOUND / 2, BOUND / 2 - 3) &&
	       bound_holds(BOUND / 2 + 1, BOUND) &&
	       bound_end(BOUND + 1, BOUND + BOUND / 2, MGMT_BE_REPLY_END_REMEMBER) &&
	       bound_holds(BOUND / 2 + 1, BOUND + BOUND / 2) &&
	       bound_end(BOUND + BOUND / 2 + 1, BOUND + BOUND / 2 + 1, MGMT_BE_REPLY_END_CLOSE) &&
	       bound_holds(1, 0);
}

static const struct {
	const char *name;
	bool (*run)(void);
} bounds[] = {
	{ "below it, every end is remembered", bound_below },
	{ "at it, every end is remembered", bound_at },
	{ "one past it, the connection is closed", bound_one_past },
	{ "the list is empty after the close", bound_empty_after_close },
	{ "an end that needs no answer is not remembered", bound_forget },
	{ "acknowledged ends make room in order", bound_ack_makes_room },
};

int main(void)
{
	bool bad;

	setvbuf(stdout, NULL, _IOLBF, 0);
	bad = !walk_states();
	for (size_t i = 0; i < sizeof(seqs) / sizeof(seqs[0]); i++) {
		struct seq q = { .ok = true };

		state_init(&q.s);
		seqs[i].run(&q);
		printf("sequence %s: %s\n", seqs[i].name, q.ok ? "OK" : "failed");
		bad |= !q.ok;
	}
	for (size_t i = 0; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
		bool ok;

		memset(&bound_list, 0, sizeof(bound_list));
		ok = bounds[i].run();
		printf("bound, %s: %s\n", bounds[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	free(nodes);
	free(table);
	return bad ? 1 : 0;
}
