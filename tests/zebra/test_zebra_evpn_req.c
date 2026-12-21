// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registrations of tagged dataplane requests (zebra/zebra_evpn_req.c),
 * checked by two breadth-first walks over every reachable state with
 * every event, on a table of 3 ids per class and 2 classes.
 *
 * The first walk drives one class and keeps a shadow of what is owed:
 * publications are numbered 1 to 6, and per id the number whose one result
 * is still to come. A result arrives only for a published, unanswered
 * number (a published request comes back once), apart from the events
 * that bring a result for an id never handed out. It checks:
 * - Q1 an id taken was FREE before;
 * - Q2 a result reaches the class only from a LIVE id, once per
 *   publication, and the id is FREE before the result function runs;
 * - Q3 a result for a FREE, FORGOTTEN or unknown id is counted, never
 *   delivered;
 * - Q4 and Q7 a refusal before an id is taken leaves the table as it was,
 *   a refusal after one gives the id back and leaves the cursor advanced,
 *   and neither publishes;
 * - Q5 id 0 is never given;
 * - Q6 after terminate nothing is registered, taken or delivered;
 * - Q9 an id comes back only after N - 1 - H other allocations of its
 *   class, H the other ids held when it was handed out.
 * The second walk drives two classes without the shadow, results for
 * every id in every state, and checks Q8: an event on one class leaves the
 * other class's ids, cursor and counters as they were.
 *
 * The expectations are written from the rules, apart from the code.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_req.h"

#define N_IDS	 3
#define N_CLS	 2
#define MAX_TAKE 6

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The store of the walks: one state per class and id */
static uint8_t store_slots[ZEVPN_REQ_CLASS_LIMIT + 1][N_IDS + 2];

static enum zevpn_req_slot store_get(void *arg, uint8_t cls, uint32_t id)
{
	assert(id >= 1 && id <= N_IDS);
	return store_slots[cls][id];
}

static void store_set(void *arg, uint8_t cls, uint32_t id, enum zevpn_req_slot slot)
{
	assert(id >= 1 && id <= N_IDS);
	store_slots[cls][id] = slot;
}

static void store_clear(void *arg)
{
	memset(store_slots, 0, sizeof(store_slots));
}

static const struct zevpn_req_store walk_store = {
	.get = store_get,
	.set = store_set,
	.clear = store_clear,
};

/* A set of 64-bit keys, open addressing */
#define SET_BITS 20
#define SET_SIZE (1u << SET_BITS)

struct keyset {
	uint64_t *keys;
	uint8_t *used;
	uint32_t count;
};

static void keyset_init(struct keyset *set)
{
	set->keys = calloc(SET_SIZE, sizeof(*set->keys));
	set->used = calloc(SET_SIZE, 1);
	set->count = 0;
	assert(set->keys && set->used);
}

static void keyset_fini(struct keyset *set)
{
	free(set->keys);
	free(set->used);
}

/* true when key was not in the set before */
static bool keyset_add(struct keyset *set, uint64_t key)
{
	uint32_t i = (uint32_t)((key * 0x9e3779b97f4a7c15ULL) >> (64 - SET_BITS));

	while (set->used[i]) {
		if (set->keys[i] == key)
			return false;
		i = (i + 1) & (SET_SIZE - 1);
	}
	assert(set->count < SET_SIZE / 2);
	set->used[i] = 1;
	set->keys[i] = key;
	set->count++;
	return true;
}

static uint64_t discarded_total(const struct zevpn_req_table *t)
{
	uint64_t sum = t->discarded;
	int c;

	for (c = 1; c <= ZEVPN_REQ_CLASS_LIMIT; c++)
		sum += t->cls[c].discarded;
	return sum;
}

static struct zevpn_req_answer step(struct zevpn_req_table *t, enum zevpn_req_event_kind kind,
				    uint8_t cls, uint32_t id)
{
	struct zevpn_req_event ev = { .kind = kind, .cls = cls, .id = id };

	return zevpn_req_step(t, &ev);
}

/* ---- the first walk: one class with the shadow ---- */

struct a_state {
	uint8_t closed;
	uint8_t nreg;
	uint8_t cursor;
	uint8_t slot[N_IDS + 1];
	/* the publication whose result is owed, 0 none */
	uint8_t owed[N_IDS + 1];
	/* the requester forgot it */
	uint8_t fgt[N_IDS + 1];
	uint8_t pubs;
	/* ids taken so far, published or refused after */
	uint8_t taken;
	/* the value of taken right after id was last handed out, 0 never */
	uint8_t at[N_IDS + 1];
	/* other ids held when it was handed out */
	uint8_t h[N_IDS + 1];
};

static uint64_t a_key(const struct a_state *s)
{
	uint64_t k = 0;
	int i;

	k = k * 2 + s->closed;
	k = k * 3 + s->nreg;
	k = k * 4 + s->cursor;
	k = k * 8 + s->pubs;
	k = k * 8 + s->taken;
	for (i = 1; i <= N_IDS; i++) {
		k = k * 3 + s->slot[i];
		k = k * 8 + s->owed[i];
		k = k * 2 + s->fgt[i];
		k = k * 8 + s->at[i];
		k = k * 4 + s->h[i];
	}
	return k;
}

static void a_load(struct zevpn_req_table *t, const struct a_state *s)
{
	int i, c;

	zevpn_req_table_init(t, N_CLS, N_IDS, &walk_store);
	store_clear(NULL);
	t->closed = s->closed;
	t->registered = s->nreg;
	for (c = 1; c <= s->nreg && !s->closed; c++)
		t->cls[c].registered = true;
	t->cls[1].cursor = s->cursor;
	for (i = 1; i <= N_IDS; i++) {
		store_slots[1][i] = s->slot[i];
		if (s->slot[i] != ZEVPN_REQ_FREE)
			t->cls[1].held++;
	}
}

static void a_save(const struct zevpn_req_table *t, struct a_state *s)
{
	int i;

	s->closed = t->closed;
	s->nreg = t->registered;
	s->cursor = t->cls[1].cursor;
	for (i = 1; i <= N_IDS; i++)
		s->slot[i] = store_slots[1][i];
}

/* the table's part of a state, for "nothing changed" */
static bool a_same_table(const struct a_state *x, const struct a_state *y)
{
	int i;

	if (x->closed != y->closed || x->nreg != y->nreg || x->cursor != y->cursor)
		return false;
	for (i = 1; i <= N_IDS; i++)
		if (x->slot[i] != y->slot[i])
			return false;
	return true;
}

static int a_held(const struct a_state *s)
{
	int i, n = 0;

	for (i = 1; i <= N_IDS; i++)
		n += s->slot[i] != ZEVPN_REQ_FREE;
	return n;
}

enum a_event {
	A_REGISTER,
	A_PUBLISH,
	A_RESERVE_NONE,
	A_RESERVE_UNREGISTERED,
	A_RESERVE_BEYOND,
	A_REFUSED_AFTER,
	A_RESULT, /* + id - 1 */
	A_RESULT_PUBLISH = A_RESULT + N_IDS,
	A_RESULT_UNOWED = A_RESULT_PUBLISH + N_IDS,
	A_RESULT_NEVER = A_RESULT_UNOWED + N_IDS,
	A_FORGET, /* + id - 1 */
	A_TERMINATE = A_FORGET + N_IDS,
	A_EVENTS,
};

static bool q1 = true, q2 = true, q3 = true, q4 = true, q5 = true, q6 = true, q9 = true;
static bool a_inv = true;
static bool seen_full, seen_forgotten, seen_closed_owed, seen_reuse;

/* A reservation on class 1 that publishes when publish is set. */
static bool a_reserve(struct zevpn_req_table *t, struct a_state *s, bool publish)
{
	struct a_state before = *s;
	struct zevpn_req_answer ans;
	bool can = !s->closed && s->nreg >= 1 && a_held(s) < N_IDS;
	uint32_t id;
	int others;

	ans = step(t, ZEVPN_REQ_RESERVE, 1, 0);
	a_save(t, s);
	if (!can) {
		if (ans.verdict != ZEVPN_REQ_REFUSE || !a_same_table(&before, s))
			q4 = false;
		if (s->closed && ans.verdict != ZEVPN_REQ_REFUSE)
			q6 = false;
		return false;
	}
	if (ans.verdict != ZEVPN_REQ_DONE)
		return q1 = false;
	id = ans.id;
	if (id == 0 || id > N_IDS)
		return q5 = false;
	if (before.slot[id] != ZEVPN_REQ_FREE || s->slot[id] != ZEVPN_REQ_LIVE)
		q1 = false;
	others = a_held(&before);
	if (before.at[id]) {
		seen_reuse = true;
		if (before.taken - before.at[id] < N_IDS - 1 - before.h[id])
			q9 = false;
	}
	s->taken++;
	s->at[id] = s->taken;
	s->h[id] = others;

	if (publish) {
		s->owed[id] = ++s->pubs;
		s->fgt[id] = 0;
		return true;
	}

	/* refused after the id was taken: given back, the cursor stays */
	ans = step(t, ZEVPN_REQ_REFUSED, 1, id);
	a_save(t, s);
	if (ans.verdict != ZEVPN_REQ_DONE || s->slot[id] != ZEVPN_REQ_FREE || s->cursor != id)
		q4 = false;
	for (int i = 1; i <= N_IDS; i++)
		if (s->slot[i] != before.slot[i] || s->owed[i] != before.owed[i])
			q4 = false;
	return false;
}

static void a_result(struct zevpn_req_table *t, struct a_state *s, uint32_t id, bool publish)
{
	struct a_state before = *s;
	uint64_t d = discarded_total(t);
	struct zevpn_req_answer ans;
	bool deliver = !s->closed && s->owed[id] && !s->fgt[id];

	ans = step(t, ZEVPN_REQ_RESULT, 1, id);
	a_save(t, s);
	s->owed[id] = 0;
	s->fgt[id] = 0;
	if (deliver) {
		if (ans.verdict != ZEVPN_REQ_DELIVER || before.slot[id] != ZEVPN_REQ_LIVE ||
		    s->slot[id] != ZEVPN_REQ_FREE || discarded_total(t) != d)
			q2 = false;
		if (publish)
			a_reserve(t, s, true);
		return;
	}
	if (ans.verdict == ZEVPN_REQ_DELIVER) {
		q2 = false;
		if (before.closed)
			q6 = false;
	}
	if (ans.verdict != ZEVPN_REQ_DISCARD || discarded_total(t) != d + 1 ||
	    s->slot[id] != ZEVPN_REQ_FREE)
		q3 = false;
}

static bool a_apply(struct a_state *s, int ev)
{
	struct zevpn_req_table t;
	struct a_state before = *s;
	struct zevpn_req_answer ans;
	uint32_t id;
	uint64_t d;

	if ((ev == A_PUBLISH || ev == A_REFUSED_AFTER) && s->taken >= MAX_TAKE)
		return false;
	if (ev >= A_RESULT && ev < A_RESULT_PUBLISH && !s->owed[ev - A_RESULT + 1])
		return false;
	if (ev >= A_RESULT_PUBLISH && ev < A_RESULT_UNOWED) {
		id = ev - A_RESULT_PUBLISH + 1;
		if (!s->owed[id] || s->taken >= MAX_TAKE)
			return false;
	}
	if (ev >= A_RESULT_UNOWED && ev < A_RESULT_NEVER && s->owed[ev - A_RESULT_UNOWED + 1])
		return false;

	a_load(&t, s);
	d = discarded_total(&t);

	if (ev == A_REGISTER) {
		ans = step(&t, ZEVPN_REQ_REGISTER, 0, 0);
		a_save(&t, s);
		if (before.closed || before.nreg >= N_CLS) {
			if (ans.verdict != ZEVPN_REQ_REFUSE || !a_same_table(&before, s))
				q4 = false;
			if (before.closed && ans.verdict != ZEVPN_REQ_REFUSE)
				q6 = false;
		} else if (ans.verdict != ZEVPN_REQ_DONE || ans.cls != before.nreg + 1) {
			a_inv = false;
		}
	} else if (ev == A_PUBLISH) {
		a_reserve(&t, s, true);
	} else if (ev == A_REFUSED_AFTER) {
		a_reserve(&t, s, false);
	} else if (ev == A_RESERVE_NONE || ev == A_RESERVE_UNREGISTERED || ev == A_RESERVE_BEYOND) {
		uint8_t cls = ev == A_RESERVE_NONE ? 0 : ev == A_RESERVE_BEYOND ? N_CLS + 1 : 2;

		if (cls == 2 && before.nreg >= 2)
			cls = N_CLS + 1;
		ans = step(&t, ZEVPN_REQ_RESERVE, cls, 0);
		a_save(&t, s);
		if (ans.verdict != ZEVPN_REQ_REFUSE || !a_same_table(&before, s))
			q4 = false;
	} else if (ev >= A_RESULT && ev < A_RESULT_PUBLISH) {
		a_result(&t, s, ev - A_RESULT + 1, false);
	} else if (ev >= A_RESULT_PUBLISH && ev < A_RESULT_UNOWED) {
		a_result(&t, s, ev - A_RESULT_PUBLISH + 1, true);
	} else if (ev >= A_RESULT_UNOWED && ev < A_RESULT_NEVER) {
		a_result(&t, s, ev - A_RESULT_UNOWED + 1, false);
	} else if (ev == A_RESULT_NEVER) {
		ans = step(&t, ZEVPN_REQ_RESULT, 1, N_IDS + 1);
		a_save(&t, s);
		if (ans.verdict != ZEVPN_REQ_DISCARD || discarded_total(&t) != d + 1 ||
		    !a_same_table(&before, s))
			q3 = false;
	} else if (ev >= A_FORGET && ev < A_TERMINATE) {
		id = ev - A_FORGET + 1;
		ans = step(&t, ZEVPN_REQ_FORGET, 1, id);
		a_save(&t, s);
		if (!before.closed && before.slot[id] == ZEVPN_REQ_LIVE) {
			if (ans.verdict != ZEVPN_REQ_DONE || s->slot[id] != ZEVPN_REQ_FORGOTTEN)
				a_inv = false;
			s->fgt[id] = 1;
		} else if (ans.verdict != ZEVPN_REQ_REFUSE || !a_same_table(&before, s)) {
			a_inv = false;
		}
	} else if (ev == A_TERMINATE) {
		ans = step(&t, ZEVPN_REQ_TERMINATE, 0, 0);
		a_save(&t, s);
		for (id = 1; id <= N_IDS; id++)
			if (s->slot[id] != ZEVPN_REQ_FREE)
				q6 = false;
		for (int c = 1; c <= N_CLS; c++)
			if (t.cls[c].registered)
				q6 = false;
	}

	/* the shadow and the table agree on what is held */
	for (id = 1; id <= N_IDS; id++) {
		if (s->closed) {
			if (s->slot[id] != ZEVPN_REQ_FREE)
				q6 = false;
			continue;
		}
		if ((s->slot[id] != ZEVPN_REQ_FREE) != (s->owed[id] != 0) ||
		    (s->slot[id] == ZEVPN_REQ_FORGOTTEN) != (s->fgt[id] != 0))
			a_inv = false;
		if (s->slot[id] == ZEVPN_REQ_FORGOTTEN)
			seen_forgotten = true;
	}
	if (!s->closed && a_held(s) == N_IDS)
		seen_full = true;
	if (s->closed && (s->owed[1] || s->owed[2] || s->owed[3]))
		seen_closed_owed = true;
	return true;
}

static void walk_one_class(void)
{
	struct keyset seen;
	struct a_state *queue;
	uint32_t head = 0, tail = 0, cap = SET_SIZE / 2;
	uint64_t transitions = 0;
	struct a_state start = {};

	keyset_init(&seen);
	queue = calloc(cap, sizeof(*queue));
	assert(queue);
	keyset_add(&seen, a_key(&start));
	queue[tail++] = start;
	while (head < tail) {
		struct a_state s = queue[head++];

		for (int ev = 0; ev < A_EVENTS; ev++) {
			struct a_state n = s;

			if (!a_apply(&n, ev))
				continue;
			transitions++;
			if (keyset_add(&seen, a_key(&n))) {
				assert(tail < cap);
				queue[tail++] = n;
			}
		}
	}
	printf("one class: %u states, %" PRIu64 " transitions\n", seen.count, transitions);
	check("one class: an id taken was FREE before (Q1)", q1);
	check("one class: a result reaches its class only from a LIVE id, once per publication, the id FREE before the call (Q2)",
	      q2);
	check("one class: a result for a FREE, FORGOTTEN or unknown id is counted and dropped (Q3)",
	      q3);
	check("one class: a refusal leaves the ids as they were and publishes nothing, after a taken id the cursor stays advanced (Q4, Q7)",
	      q4);
	check("one class: id 0 is never given (Q5)", q5);
	check("one class: after terminate nothing is registered, taken or delivered (Q6)", q6);
	check("one class: an id comes back only after N - 1 - H other allocations of its class (Q9)",
	      q9 && seen_reuse);
	check("one class: the shadow and the table agree, and the walk reaches every id held, a forgotten id and results owed after terminate",
	      a_inv && seen_full && seen_forgotten && seen_closed_owed);
	free(queue);
	keyset_fini(&seen);
}

/* ---- the second walk: two classes, no shadow ---- */

struct b_state {
	uint8_t closed;
	uint8_t nreg;
	uint8_t cursor[N_CLS + 1];
	uint8_t slot[N_CLS + 1][N_IDS + 1];
};

static uint64_t b_key(const struct b_state *s)
{
	uint64_t k = s->closed * 3 + s->nreg;
	int c, i;

	for (c = 1; c <= N_CLS; c++) {
		k = k * 4 + s->cursor[c];
		for (i = 1; i <= N_IDS; i++)
			k = k * 3 + s->slot[c][i];
	}
	return k;
}

static void b_load(struct zevpn_req_table *t, const struct b_state *s)
{
	int c, i;

	zevpn_req_table_init(t, N_CLS, N_IDS, &walk_store);
	store_clear(NULL);
	t->closed = s->closed;
	t->registered = s->nreg;
	for (c = 1; c <= N_CLS; c++) {
		t->cls[c].registered = !s->closed && c <= s->nreg;
		t->cls[c].cursor = s->cursor[c];
		for (i = 1; i <= N_IDS; i++) {
			store_slots[c][i] = s->slot[c][i];
			if (s->slot[c][i] != ZEVPN_REQ_FREE)
				t->cls[c].held++;
		}
	}
}

static void b_save(const struct zevpn_req_table *t, struct b_state *s)
{
	int c, i;

	s->closed = t->closed;
	s->nreg = t->registered;
	for (c = 1; c <= N_CLS; c++) {
		s->cursor[c] = t->cls[c].cursor;
		for (i = 1; i <= N_IDS; i++)
			s->slot[c][i] = store_slots[c][i];
	}
}

enum b_class_event {
	B_PUBLISH,
	B_REFUSED_AFTER,
	B_RESULT, /* + id - 1 */
	B_RESULT_PUBLISH = B_RESULT + N_IDS,
	B_RESULT_NEVER = B_RESULT_PUBLISH + N_IDS,
	B_FORGET, /* + id - 1 */
	B_CLASS_EVENTS = B_FORGET + N_IDS,
};

enum b_event {
	B_REGISTER = N_CLS * B_CLASS_EVENTS,
	B_TERMINATE,
	B_RESERVE_NONE,
	B_RESERVE_BEYOND,
	B_EVENTS,
};

static bool q8 = true, b_rest = true, seen_both_one;

static bool b_same_class(const struct b_state *x, const struct b_state *y, int c)
{
	if (x->cursor[c] != y->cursor[c])
		return false;
	for (int i = 1; i <= N_IDS; i++)
		if (x->slot[c][i] != y->slot[c][i])
			return false;
	return true;
}

static void b_reserve(struct zevpn_req_table *t, struct b_state *s, int c, bool publish)
{
	struct b_state before = *s;
	struct zevpn_req_answer ans = step(t, ZEVPN_REQ_RESERVE, c, 0);
	int held = 0;

	for (int i = 1; i <= N_IDS; i++)
		held += before.slot[c][i] != ZEVPN_REQ_FREE;
	b_save(t, s);
	if (before.closed || c > before.nreg || held == N_IDS) {
		if (ans.verdict != ZEVPN_REQ_REFUSE || memcmp(&before, s, sizeof(*s)))
			b_rest = false;
		return;
	}
	if (ans.verdict != ZEVPN_REQ_DONE || ans.id == 0 || ans.id > N_IDS ||
	    before.slot[c][ans.id] != ZEVPN_REQ_FREE)
		b_rest = false;
	if (publish || ans.verdict != ZEVPN_REQ_DONE)
		return;
	ans = step(t, ZEVPN_REQ_REFUSED, c, ans.id);
	b_save(t, s);
	if (ans.verdict != ZEVPN_REQ_DONE)
		b_rest = false;
	for (int i = 1; i <= N_IDS; i++)
		if (s->slot[c][i] != before.slot[c][i])
			b_rest = false;
}

static void b_apply(struct b_state *s, int ev)
{
	struct zevpn_req_table t;
	struct b_state before = *s;
	struct zevpn_req_answer ans;
	uint64_t other_discarded = 0;
	int c = 0, cev = 0, other = 0;
	uint32_t id;

	b_load(&t, s);
	if (ev < B_REGISTER) {
		c = ev / B_CLASS_EVENTS + 1;
		cev = ev % B_CLASS_EVENTS;
		other = c == 1 ? 2 : 1;
		other_discarded = t.cls[other].discarded;
	}

	if (ev == B_REGISTER) {
		ans = step(&t, ZEVPN_REQ_REGISTER, 0, 0);
		b_save(&t, s);
		if ((before.closed || before.nreg >= N_CLS) && ans.verdict != ZEVPN_REQ_REFUSE)
			b_rest = false;
	} else if (ev == B_TERMINATE) {
		step(&t, ZEVPN_REQ_TERMINATE, 0, 0);
		b_save(&t, s);
	} else if (ev == B_RESERVE_NONE || ev == B_RESERVE_BEYOND) {
		ans = step(&t, ZEVPN_REQ_RESERVE, ev == B_RESERVE_NONE ? 0 : N_CLS + 1, 0);
		b_save(&t, s);
		if (ans.verdict != ZEVPN_REQ_REFUSE || memcmp(&before, s, sizeof(*s)))
			b_rest = false;
	} else if (cev == B_PUBLISH) {
		b_reserve(&t, s, c, true);
	} else if (cev == B_REFUSED_AFTER) {
		b_reserve(&t, s, c, false);
	} else if (cev >= B_RESULT && cev < B_RESULT_NEVER) {
		bool publish = cev >= B_RESULT_PUBLISH;

		id = cev - (publish ? B_RESULT_PUBLISH : B_RESULT) + 1;
		ans = step(&t, ZEVPN_REQ_RESULT, c, id);
		b_save(&t, s);
		if (!before.closed && c <= before.nreg && before.slot[c][id] == ZEVPN_REQ_LIVE) {
			if (ans.verdict != ZEVPN_REQ_DELIVER)
				b_rest = false;
		} else if (ans.verdict != ZEVPN_REQ_DISCARD) {
			b_rest = false;
		}
		if (s->slot[c][id] != ZEVPN_REQ_FREE && !(before.closed || c > before.nreg))
			b_rest = false;
		if (publish && ans.verdict == ZEVPN_REQ_DELIVER)
			b_reserve(&t, s, c, true);
	} else if (cev == B_RESULT_NEVER) {
		ans = step(&t, ZEVPN_REQ_RESULT, c, N_IDS + 1);
		b_save(&t, s);
		if (ans.verdict != ZEVPN_REQ_DISCARD || memcmp(&before, s, sizeof(*s)))
			b_rest = false;
	} else {
		id = cev - B_FORGET + 1;
		ans = step(&t, ZEVPN_REQ_FORGET, c, id);
		b_save(&t, s);
		if (!before.closed && c <= before.nreg && before.slot[c][id] == ZEVPN_REQ_LIVE) {
			if (ans.verdict != ZEVPN_REQ_DONE || s->slot[c][id] != ZEVPN_REQ_FORGOTTEN)
				b_rest = false;
		} else if (ans.verdict != ZEVPN_REQ_REFUSE || memcmp(&before, s, sizeof(*s))) {
			b_rest = false;
		}
	}

	if (other &&
	    (!b_same_class(&before, s, other) || t.cls[other].discarded != other_discarded))
		q8 = false;
	if (s->closed)
		for (int k = 1; k <= N_CLS; k++)
			if (t.cls[k].registered)
				b_rest = false;
	if (!s->closed && s->nreg == N_CLS && s->slot[1][1] == ZEVPN_REQ_LIVE &&
	    s->slot[2][1] == ZEVPN_REQ_LIVE)
		seen_both_one = true;
}

static void walk_two_classes(void)
{
	struct keyset seen;
	struct b_state *queue;
	uint32_t head = 0, tail = 0, cap = SET_SIZE / 2;
	uint64_t transitions = 0;
	struct b_state start = {};

	keyset_init(&seen);
	queue = calloc(cap, sizeof(*queue));
	assert(queue);
	keyset_add(&seen, b_key(&start));
	queue[tail++] = start;
	while (head < tail) {
		struct b_state s = queue[head++];

		for (int ev = 0; ev < B_EVENTS; ev++) {
			struct b_state n = s;

			b_apply(&n, ev);
			transitions++;
			if (keyset_add(&seen, b_key(&n))) {
				assert(tail < cap);
				queue[tail++] = n;
			}
		}
	}
	printf("two classes: %u states, %" PRIu64 " transitions\n", seen.count, transitions);
	check("two classes: an event on one class leaves the other's ids, cursor and counters as they were (Q8)",
	      q8);
	check("two classes: both classes hold id 1 LIVE in a reached state", seen_both_one);
	check("two classes: takings, refusals, results and forgets follow the rules on either class",
	      b_rest);
	free(queue);
	keyset_fini(&seen);
}

/* ---- the production id space ---- */

#define SPARSE_MAX 8

static struct {
	uint8_t cls;
	uint32_t id;
	enum zevpn_req_slot slot;
} sparse[SPARSE_MAX];

static enum zevpn_req_slot sparse_get(void *arg, uint8_t cls, uint32_t id)
{
	for (int i = 0; i < SPARSE_MAX; i++)
		if (sparse[i].slot != ZEVPN_REQ_FREE && sparse[i].cls == cls && sparse[i].id == id)
			return sparse[i].slot;
	return ZEVPN_REQ_FREE;
}

static void sparse_set(void *arg, uint8_t cls, uint32_t id, enum zevpn_req_slot slot)
{
	int free_i = -1;

	for (int i = 0; i < SPARSE_MAX; i++) {
		if (sparse[i].slot != ZEVPN_REQ_FREE && sparse[i].cls == cls && sparse[i].id == id) {
			sparse[i].slot = slot;
			return;
		}
		if (sparse[i].slot == ZEVPN_REQ_FREE && free_i < 0)
			free_i = i;
	}
	if (slot == ZEVPN_REQ_FREE)
		return;
	assert(free_i >= 0);
	sparse[free_i].cls = cls;
	sparse[free_i].id = id;
	sparse[free_i].slot = slot;
}

static void sparse_clear(void *arg)
{
	memset(sparse, 0, sizeof(sparse));
}

static void full_space(void)
{
	static const struct zevpn_req_store store = {
		.get = sparse_get,
		.set = sparse_set,
		.clear = sparse_clear,
	};
	struct zevpn_req_table t;
	struct zevpn_req_answer a, b, c;
	bool ok;

	sparse_clear(NULL);
	zevpn_req_table_init(&t, 4, UINT32_MAX, &store);
	step(&t, ZEVPN_REQ_REGISTER, 0, 0);
	a = step(&t, ZEVPN_REQ_RESERVE, 1, 0);
	b = step(&t, ZEVPN_REQ_RESERVE, 1, 0);
	ok = a.id == 1 && b.id == 2;
	/* near the end of the space: the cursor wraps past 0 and skips 1 */
	t.cls[1].cursor = UINT32_MAX - 1;
	a = step(&t, ZEVPN_REQ_RESERVE, 1, 0);
	b = step(&t, ZEVPN_REQ_RESERVE, 1, 0);
	c = step(&t, ZEVPN_REQ_RESULT, 1, 1);
	ok = ok && a.id == UINT32_MAX && b.id == 3 && c.verdict == ZEVPN_REQ_DELIVER;
	a = step(&t, ZEVPN_REQ_RESULT, 1, 0);
	ok = ok && a.verdict == ZEVPN_REQ_DISCARD;
	check("a 32-bit space: ids start at 1, wrap past 0 and skip the held ones", ok);
}

int main(int argc, char **argv)
{
	walk_one_class();
	walk_two_classes();
	full_space();
	return failed;
}
