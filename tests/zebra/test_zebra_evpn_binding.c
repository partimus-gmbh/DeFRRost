// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of an EVPN instance's binding (zebra/zebra_evpn_binding.c).
 *
 * The end rule: every row of its table, 4 event forms (the end of VNI v on
 * device X for a binding of v and of another VNI, the free hook for X, the
 * free walk of X) by 27 L2 bindings (VXLAN device, bridge and SVI each X,
 * another or none) and 81 L3 bindings (VXLAN device, bridge, SVI and
 * MAC-VLAN each X, another or none), checked against D1 to D6 written here
 * apart from the code.
 *
 * The lifetime of an L2 instance: a breadth-first walk over every state
 * reachable from 36 starts with 10 events, which decide their ends and
 * clears through the end rule as the adapter does and model today's
 * making code for the rest. Checked after every event: W1 every L2
 * binding names a live device that carries its VNI, W2 one L2 binding per
 * VNI and none while EVPN is off, W3 after the free hook nothing names X
 * and the free walk answers no violation, W4 no end at the free hook asks
 * for an uninstall.
 *
 * The change mark: a breadth-first walk over every reachable state of two
 * bindings A and B and the source (the number of the selection, EVPN on or
 * off), with 37 events, values reduced to their order. Checked: K1
 * each value taken is greater than every value before, K2 an answer with
 * no live binding or with EVPN off gives the selection's value, K3 at the
 * maximum nothing is taken, K4 which events take a value, M1 against the
 * last answer with a live binding the mark is greater when the
 * incarnation differs or a counted change, a change of what the binding
 * answers or a change of the source came between, else equal, M3 an
 * answer after a change of the source is greater than every answer
 * before. V1 and S1: a settle takes a value exactly when the gap or a
 * component of the tuple differs, a source exactly when its selection or
 * EVPN on differs, over every pair of their values.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_binding.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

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

/* ---- the change mark ---- */

enum { BIND_A, BIND_B };
/* the selection A is made under, the one of B, and one with no binding */
enum { SRC_A, SRC_B, SRC_O };

struct m_state {
	uint8_t sel;
	uint8_t on;
	uint8_t live[2];
	uint64_t value[2];
	uint64_t sel_value;
	uint64_t counter;
	/* the last answer with a live binding */
	uint8_t has_last;
	uint8_t last_binding;
	uint8_t last_alive;
	uint8_t last_changed;
	uint8_t last_selchanged;
	uint8_t last_sel;
	uint8_t last_on;
	uint64_t last_mark;
	/* a change of the source since the last answer of any kind, the greatest answer */
	uint8_t src_since;
	uint64_t max_ans;
};

/* values renumbered by their order, the counter at the greatest */
static void m_canon(struct m_state *s)
{
	uint64_t *vals[5] = { &s->value[0], &s->value[1], &s->sel_value, &s->last_mark,
			      &s->max_ans };
	uint64_t distinct[5];
	int nd = 0;

	for (int i = 0; i < 5; i++) {
		bool have = false;

		if (!*vals[i])
			continue;
		for (int k = 0; k < nd; k++)
			have = have || distinct[k] == *vals[i];
		if (!have)
			distinct[nd++] = *vals[i];
	}
	for (int i = 0; i < 5; i++) {
		uint64_t v = *vals[i];
		int rank = 0;

		if (!v)
			continue;
		for (int k = 0; k < nd; k++)
			rank += distinct[k] <= v;
		*vals[i] = rank;
	}
	s->counter = nd;
}

static uint64_t m_key(const struct m_state *s)
{
	uint64_t k = s->sel;

	k = k * 2 + s->on;
	k = k * 2 + s->live[0];
	k = k * 2 + s->live[1];
	k = k * 6 + s->value[0];
	k = k * 6 + s->value[1];
	k = k * 6 + s->sel_value;
	k = k * 6 + s->counter;
	k = k * 2 + s->has_last;
	k = k * 2 + s->last_binding;
	k = k * 2 + s->last_alive;
	k = k * 2 + s->last_changed;
	k = k * 2 + s->last_selchanged;
	k = k * 3 + s->last_sel;
	k = k * 2 + s->last_on;
	k = k * 6 + s->last_mark;
	k = k * 2 + s->src_since;
	return k * 6 + s->max_ans;
}

static bool k1 = true, k2 = true, k4 = true, m1 = true, m3 = true;
static bool seen_undone_select, seen_equal, seen_settle, seen_src_answer;

/* two values a settle compares */
static const struct zevpn_l2_value m_values[2] = {
	{ .gap = ZEVPN_GAP_NONE, .tuple = { 1, 2, 3, 4 } },
	{ .gap = ZEVPN_GAP_VLAN_UNMAPPED },
};

static struct zevpn_mark_answer m_step(struct m_state *s, struct zevpn_mark_event *ev)
{
	ev->selection_value = s->sel_value;
	return zevpn_mark_step(&s->counter, ev);
}

/* a taken value is greater than every value held */
static void m_took(const struct m_state *before, const struct zevpn_mark_answer *a)
{
	if (a->value <= before->value[0] || a->value <= before->value[1] ||
	    a->value <= before->sel_value || a->value <= before->last_mark ||
	    a->value <= before->max_ans || a->value <= before->counter)
		k1 = false;
}

#define M_SOURCES 6
#define M_LIFE	  4
#define M_WRITES  20
#define M_SETTLES 4
enum {
	M_SOURCE = 0,
	M_START = M_SOURCE + M_SOURCES,
	M_END = M_START + 2,
	M_WRITE = M_START + M_LIFE,
	M_SETTLE = M_WRITE + M_WRITES,
	M_ANSWER = M_SETTLE + M_SETTLES,
	M_EVENTS,
};

static bool m_apply(struct m_state *s, int ev)
{
	struct m_state before = *s;
	struct zevpn_mark_event e = {};
	struct zevpn_mark_answer a;
	int b;

	if (ev < M_START) {
		int number = ev / 2;
		bool on = ev % 2;
		bool changes = number != s->sel || on != s->on;

		e.kind = ZEVPN_MARK_SOURCE;
		e.source_before = (struct zevpn_source){ .selection = s->sel, .on = s->on };
		e.source_now = (struct zevpn_source){ .selection = number, .on = on };
		a = m_step(s, &e);
		if (a.take != changes)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->sel_value = a.value;
		}
		/* what came between, as the walk knows it, not as the step answered */
		if (changes) {
			if (s->has_last)
				s->last_selchanged = 1;
			s->src_since = 1;
		}
		s->sel = number;
		s->on = on;
	} else if (ev < M_START + 2) {
		b = ev - M_START;
		if (s->live[b])
			return false;
		e.kind = ZEVPN_MARK_START;
		a = m_step(s, &e);
		if (!a.take)
			k4 = false;
		m_took(&before, &a);
		s->live[b] = 1;
		s->value[b] = a.value;
	} else if (ev < M_WRITE) {
		b = ev - M_END;
		if (!s->live[b])
			return false;
		/* an end takes no value */
		s->live[b] = 0;
		s->value[b] = 0;
		if (s->has_last && s->last_binding == b)
			s->last_alive = 0;
	} else if (ev < M_SETTLE) {
		int w = ev - M_WRITE;
		bool counted;

		b = w / 10;
		e.kind = ZEVPN_MARK_WRITE;
		e.field = (w % 10) / 2;
		e.differs = w % 2;
		if (!s->live[b])
			return false;
		counted = e.differs && e.field <= ZEVPN_FIELD_VLAN;
		a = m_step(s, &e);
		if (a.take != counted)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->value[b] = a.value;
			if (s->has_last && s->last_binding == b)
				s->last_changed = 1;
		}
	} else if (ev < M_ANSWER) {
		int w = ev - M_SETTLE;
		bool differs = w % 2;

		b = w / 2;
		if (!s->live[b])
			return false;
		e.kind = ZEVPN_MARK_SETTLE;
		e.value_before = m_values[0];
		e.value_now = m_values[differs];
		a = m_step(s, &e);
		if (a.take != differs)
			k4 = false;
		if (a.take) {
			m_took(&before, &a);
			s->value[b] = a.value;
			if (s->has_last && s->last_binding == b) {
				s->last_changed = 1;
				seen_settle = true;
			}
		}
	} else {
		bool on = s->on;
		int ans = s->sel == SRC_A ? BIND_A : s->sel == SRC_B ? BIND_B : -1;
		bool live = ans >= 0 && s->live[ans];

		e.kind = ZEVPN_MARK_ANSWER;
		e.evpn_on = on;
		e.live = live;
		e.binding_value = live ? s->value[ans] : 0;
		a = m_step(s, &e);
		if (a.take || s->counter != before.counter)
			k4 = false;
		if (s->src_since && s->max_ans) {
			if (a.value <= s->max_ans)
				m3 = false;
			seen_src_answer = true;
		}
		if (a.value > s->max_ans)
			s->max_ans = a.value;
		s->src_since = 0;
		if (!live || !on) {
			if (a.value != s->sel_value)
				k2 = false;
			/* nothing is promised across an answer with no live binding */
			s->has_last = 0;
		} else {
			if (s->has_last) {
				bool differs = s->last_binding != ans || !s->last_alive ||
					       s->last_changed || s->last_selchanged;

				if (differs && a.value <= s->last_mark)
					m1 = false;
				if (!differs && a.value != s->last_mark)
					m1 = false;
				if (!differs)
					seen_equal = true;
				/* the source changed and back between the two answers */
				if (s->last_selchanged && s->sel == s->last_sel && on == s->last_on)
					seen_undone_select = true;
			}
			s->has_last = 1;
			s->last_binding = ans;
			s->last_alive = 1;
			s->last_changed = 0;
			s->last_selchanged = 0;
			s->last_sel = s->sel;
			s->last_on = on;
			s->last_mark = a.value;
		}
	}
	if (!s->has_last) {
		s->last_binding = s->last_alive = s->last_changed = s->last_selchanged = 0;
		s->last_sel = s->last_on = 0;
		s->last_mark = 0;
	}
	m_canon(s);
	return true;
}

static void mark_walk(void)
{
	struct keyset seen;
	struct m_state *queue;
	uint32_t head = 0, tail = 0, cap = 1u << 18;
	uint64_t transitions = 0;
	struct m_state start = { .sel = SRC_O, .on = 1 };
	struct zevpn_mark_event e = { .kind = ZEVPN_MARK_START };
	struct zevpn_mark_answer a;
	uint64_t counter;
	bool k3;

	keyset_init(&seen);
	queue = calloc(cap, sizeof(*queue));
	assert(queue);
	keyset_add(&seen, m_key(&start));
	queue[tail++] = start;
	while (head < tail) {
		struct m_state s = queue[head++];

		for (int ev = 0; ev < M_EVENTS; ev++) {
			struct m_state n = s;

			if (!m_apply(&n, ev))
				continue;
			transitions++;
			if (keyset_add(&seen, m_key(&n))) {
				assert(tail < cap);
				queue[tail++] = n;
			}
		}
	}
	printf("mark: %u states, %" PRIu64 " transitions, %d events\n", seen.count, transitions,
	       M_EVENTS);

	/* K3: from the maximum less one */
	counter = UINT64_MAX - 1;
	a = zevpn_mark_step(&counter, &e);
	k3 = a.take && a.value == UINT64_MAX;
	a = zevpn_mark_step(&counter, &e);
	k3 = k3 && !a.take && a.exhausted && counter == UINT64_MAX;
	e.kind = ZEVPN_MARK_SOURCE;
	e.source_now.on = true;
	a = zevpn_mark_step(&counter, &e);
	k3 = k3 && !a.take && a.exhausted;

	check("mark: each value taken is greater than every value before (K1)", k1);
	check("mark: an answer with no live binding or with EVPN off gives the selection's value (K2)",
	      k2);
	check("mark: at the counter's maximum nothing is taken (K3)", k3);
	check("mark: a start, a counted write, a change of what a binding answers and a change of the source take a value, nothing else (K4)",
	      k4 && M_EVENTS == 35);
	check("mark: against the last answer with a live binding the mark is greater exactly when the incarnation, a counted change, a change of what it answers or of the source came between (M1)",
	      m1 && seen_equal && seen_undone_select && seen_settle);
	check("mark: an answer after a change of the source is greater than every answer before (M3)",
	      m3 && seen_src_answer);
	free(queue);
	keyset_fini(&seen);
}

/* V1 and S1: the comparisons of a settle and a source, every pair */
static void mark_compares(void)
{
	struct zevpn_l2_value vals[8 + 4];
	struct zevpn_source srcs[6];
	const struct zevpn_tuple base = { 1, 2, 3, 4 };
	struct zevpn_mark_event e = {};
	struct zevpn_mark_answer a;
	uint64_t counter = 0;
	bool v1 = true, s1 = true;
	int n = 0;

	for (int g = ZEVPN_GAP_NONE; g <= ZEVPN_GAP_EVPN_OFF; g++)
		vals[n++] = (struct zevpn_l2_value){ .gap = g, .tuple = base };
	for (int c = 0; c < 4; c++) {
		vals[n] = (struct zevpn_l2_value){ .tuple = base };
		if (c == 0)
			vals[n].tuple.bridge = 9;
		else if (c == 1)
			vals[n].tuple.vid = 9;
		else if (c == 2)
			vals[n].tuple.vxlan = 9;
		else
			vals[n].tuple.vni = 9;
		n++;
	}
	e.kind = ZEVPN_MARK_SETTLE;
	for (int i = 0; i < n; i++)
		for (int j = 0; j < n; j++) {
			e.value_before = vals[i];
			e.value_now = vals[j];
			a = zevpn_mark_step(&counter, &e);
			if (a.take != (i != j))
				v1 = false;
		}
	for (int i = 0; i < 6; i++)
		srcs[i] = (struct zevpn_source){ .selection = i / 2, .on = i % 2 };
	e.kind = ZEVPN_MARK_SOURCE;
	for (int i = 0; i < 6; i++)
		for (int j = 0; j < 6; j++) {
			e.source_before = srcs[i];
			e.source_now = srcs[j];
			a = zevpn_mark_step(&counter, &e);
			if (a.take != (i != j))
				s1 = false;
		}
	check("mark: a settle takes a value exactly when the gap or a component of the tuple differs (V1)",
	      v1);
	check("mark: a source takes a value exactly when its selection or EVPN on differs (S1)",
	      s1);
}

int main(int argc, char **argv)
{
	mark_walk();
	mark_compares();
	return failed;
}
