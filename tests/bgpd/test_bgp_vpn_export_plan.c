// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The plan of a source's VPN export copies (bgpd/bgp_vpn_export.c), on
 * every input of a bounded domain and on every sequence of events up to a
 * depth, against a model of what is due that does not use the plan.
 *
 * Inputs: two RDs A and B and three transports make six keys. Per key the
 * source has no copy, one not removed, one removed, two removed, two not
 * removed, or one not removed and one removed. The outcomes: OUT, WAIT for
 * a next hop or a label, EXPORT at A or B of MPLS, SRV6, NULL_LABEL, or
 * MPLS and SRV6, and EXPORT of no transport (a source being removed, kept
 * as history, suppressed by dampening or without a valid next hop, whose
 * label is usable). The ops
 * are applied to a model of the copies and checked: each wanted key ends
 * with exactly one copy not removed, no other key
 * with one, each wanted key chose the best copy its preference allows (so
 * an ADD, a RESTORE or a RETAG only where nothing better was there), the
 * REMOVEs come first, the plan of the result changes no copy, the wait is
 * set exactly for WAIT, the label entry let go exactly for OUT.
 *
 * Sequences: from no copy, every sequence of six events (the RD A or B,
 * one of the four transport shapes, a pass with the verdict EXPORT or
 * WITHDRAW, the source removed or back, its label pending or granted, the
 * reap of the removed copies), each followed by a pass. A removed source
 * waits for a pending label as any source does and else exports no
 * transport. After each pass
 * the copies not removed are those a plan builds from nothing, and an
 * export of one transport that follows an export of one transport at the
 * same RD, MPLS to NULL_LABEL, NULL_LABEL to MPLS or NULL_LABEL to SRV6,
 * with the copy not reaped in between and no copy of the new transport at
 * that RD, keeps the copy.
 */

#include <zebra.h>

#include "bgpd/bgp_vpn_export.h"

#define MPLS	 BGP_VPN_EXPORT_MPLS
#define SRV6	 BGP_VPN_EXPORT_SRV6
#define NULL_LBL BGP_VPN_EXPORT_NULL_LABEL
#define BIT(t)	 BGP_VPN_EXPORT_BIT(t)
#define RDS	 2
#define MAXC	 64
#define WAIT_NH	 1
#define WAIT_LBL 2

static struct prefix_rd rds[RDS];

struct mcopy {
	unsigned int id;
	int rd;
	uint8_t transport;
	bool removed;
};

struct model {
	struct mcopy c[MAXC];
	unsigned int n;
	unsigned int next_id;
	uint8_t wait;
	bool on_label_entry;
};

static unsigned long inputs, sequences;
/* the events of the sequence being run */
static int path[8];
static int path_len;

static void fail(const char *what, const char *where)
{
	printf("vpn export plan: failed: %s (%s)", what, where);
	for (int i = 0; i < path_len; i++)
		printf(" %d", path[i]);
	printf("\n");
	exit(1);
}

/* The take-over, written here apart from the plan. */
static bool may_take(uint8_t k, uint8_t t)
{
	return (k == MPLS && t == NULL_LBL) || (k == SRV6 && t == NULL_LBL) ||
	       (k == NULL_LBL && t == MPLS);
}

static int rd_index(const struct prefix_rd *rd)
{
	for (int i = 0; i < RDS; i++)
		if (rd == &rds[i])
			return i;
	fail("an RD the model does not know", "rd");
	return -1;
}

/* The preference class of copy c for key k: lower is better, 4 not usable. */
static int class_of(const struct mcopy *c, uint8_t k, uint8_t keys, int rd)
{
	if (c->rd != rd)
		return 4;
	if (c->transport == k)
		return c->removed ? 1 : 0;
	if (may_take(k, c->transport) && !(keys & BIT(c->transport)))
		return c->removed ? 3 : 2;
	return 4;
}

/*
 * Plan m against outcome o, check the ops against the model and apply
 * them. Returns the number of ops that changed a copy.
 */
static unsigned int pass(struct model *m, const struct bgp_vpn_export_outcome *o, const char *where)
{
	struct bgp_vpn_export_have have[MAXC];
	struct bgp_vpn_export_op ops[BGP_VPN_EXPORT_OPS_MAX(MAXC)];
	struct mcopy before[MAXC];
	unsigned int nb = m->n, count, changed = 0, waits = 0, label_go = 0, dups;
	unsigned int chosen[BGP_VPN_EXPORT_TRANSPORTS + 1];
	uint8_t keys = o->verdict == BGP_VPN_EXPORT_EXPORT ? o->keys : 0;
	int rd = keys ? rd_index(o->rd) : -1;
	bool past_removes = false;

	memcpy(before, m->c, sizeof(before));
	for (unsigned int i = 0; i < m->n; i++)
		have[i] = (struct bgp_vpn_export_have){
			.rd = &rds[m->c[i].rd],
			.transport = m->c[i].transport,
			.removed = m->c[i].removed,
		};
	count = bgp_vpn_export_plan(o, have, m->n, ops);
	if (count > BGP_VPN_EXPORT_OPS_MAX(nb))
		fail("more ops than the bound", where);

	for (unsigned int t = 0; t <= BGP_VPN_EXPORT_TRANSPORTS; t++)
		chosen[t] = UINT_MAX;
	for (unsigned int j = 0; j < count; j++) {
		struct bgp_vpn_export_op *op = &ops[j];
		struct mcopy *c = op->have < nb ? &m->c[op->have] : NULL;

		if (op->kind != BGP_VPN_EXPORT_OP_REMOVE)
			past_removes = true;
		else if (past_removes)
			fail("a REMOVE after another op", where);
		switch (op->kind) {
		case BGP_VPN_EXPORT_OP_REMOVE:
			if (!c || c->removed)
				fail("REMOVE of a removed copy", where);
			c->removed = true;
			dups = 0;
			for (unsigned int i = 0; i < op->have; i++)
				dups += !before[i].removed && before[i].rd == c->rd &&
					before[i].transport == c->transport;
			if (op->duplicate != (dups > 0))
				fail("a duplicate flagged wrong", where);
			changed++;
			break;
		case BGP_VPN_EXPORT_OP_RETAG:
			if (!c || !(keys & BIT(op->transport)) ||
			    class_of(&before[op->have], op->transport, keys, rd) < 2)
				fail("RETAG of a copy not taken over", where);
			if (j + 1 >= count || ops[j + 1].have != op->have ||
			    ops[j + 1].transport != op->transport ||
			    (ops[j + 1].kind != BGP_VPN_EXPORT_OP_WRITE &&
			     ops[j + 1].kind != BGP_VPN_EXPORT_OP_RESTORE))
				fail("RETAG not followed by its WRITE or RESTORE", where);
			c->transport = op->transport;
			changed++;
			break;
		case BGP_VPN_EXPORT_OP_WRITE:
		case BGP_VPN_EXPORT_OP_RESTORE:
			if (!c || !(keys & BIT(op->transport)) || c->rd != rd ||
			    c->transport != op->transport)
				fail("WRITE or RESTORE of a copy not of its key", where);
			if (c->removed != (op->kind == BGP_VPN_EXPORT_OP_RESTORE))
				fail("WRITE of a removed or RESTORE of a live copy", where);
			if (chosen[op->transport] != UINT_MAX)
				fail("two copies chosen by one key", where);
			chosen[op->transport] = op->have;
			if (c->removed) {
				c->removed = false;
				changed++;
			}
			break;
		case BGP_VPN_EXPORT_OP_ADD:
			if (!(keys & BIT(op->transport)) || chosen[op->transport] != UINT_MAX)
				fail("ADD of a key not wanted or chosen", where);
			if (m->n >= MAXC)
				fail("model full", where);
			chosen[op->transport] = m->n;
			m->c[m->n++] = (struct mcopy){
				.id = ++m->next_id,
				.rd = rd,
				.transport = op->transport,
			};
			changed++;
			break;
		case BGP_VPN_EXPORT_OP_WAIT:
			waits++;
			m->wait = op->wait;
			break;
		case BGP_VPN_EXPORT_OP_LABEL_GO:
			label_go++;
			m->on_label_entry = false;
			break;
		default:
			fail("an op of no kind", where);
		}
	}

	if (waits != 1 || m->wait != (o->verdict == BGP_VPN_EXPORT_WAIT ? o->wait : 0))
		fail("the wait", where);
	if (label_go != (o->verdict == BGP_VPN_EXPORT_OUT))
		fail("the label entry", where);
	if (o->verdict != BGP_VPN_EXPORT_OUT)
		m->on_label_entry = true;

	/* each key chose the best copy that no earlier key chose */
	for (uint8_t t = MPLS; t <= NULL_LBL; t++) {
		int best = 4, got;

		if (!(keys & BIT(t)))
			continue;
		for (unsigned int i = 0; i < nb; i++) {
			bool earlier = false;

			for (uint8_t e = MPLS; e < t; e++)
				earlier |= chosen[e] == i;
			if (!earlier && class_of(&before[i], t, keys, rd) < best)
				best = class_of(&before[i], t, keys, rd);
		}
		got = chosen[t] < nb ? class_of(&before[chosen[t]], t, keys, rd) : 4;
		if (got != best)
			fail("a key did not choose its best copy", where);
	}

	/* one live copy per wanted key, none of another key */
	for (int r = 0; r < RDS; r++)
		for (uint8_t t = MPLS; t <= NULL_LBL; t++) {
			unsigned int live = 0;

			for (unsigned int i = 0; i < m->n; i++)
				live += m->c[i].rd == r && m->c[i].transport == t &&
					!m->c[i].removed;
			if (live != (r == rd && (keys & BIT(t)) ? 1u : 0u))
				fail("not one live copy per wanted key", where);
		}

	return changed;
}

/* The plan of the result changes no copy. */
static void check_stable(struct model *m, const struct bgp_vpn_export_outcome *o, const char *where)
{
	struct model again = *m;

	if (pass(&again, o, where))
		fail("the plan of the result changes a copy", where);
}

/* The live copies are those a plan from nothing makes. */
static void check_rebuild(const struct model *m, const struct bgp_vpn_export_outcome *o,
			  const char *where)
{
	struct model fresh = {};

	pass(&fresh, o, where);
	for (int r = 0; r < RDS; r++)
		for (uint8_t t = MPLS; t <= NULL_LBL; t++) {
			unsigned int a = 0, b = 0;

			for (unsigned int i = 0; i < m->n; i++)
				a += m->c[i].rd == r && m->c[i].transport == t && !m->c[i].removed;
			for (unsigned int i = 0; i < fresh.n; i++)
				b += fresh.c[i].rd == r && fresh.c[i].transport == t;
			if (a != b)
				fail("the live copies are not a rebuild's", where);
		}
}

static const uint8_t shapes[] = { BIT(MPLS), BIT(SRV6), BIT(NULL_LBL), BIT(MPLS) | BIT(SRV6) };
#define SHAPES ((int)array_size(shapes))

/* Per key: copies as (removed?) lists. */
static const int key_sets[][2] = {
	{ -1, -1 }, { 0, -1 }, { 1, -1 }, { 1, 1 }, { 0, 0 }, { 0, 1 },
};
#define KEY_SETS ((int)array_size(key_sets))

static void outcome_of(int i, struct bgp_vpn_export_outcome *o)
{
	*o = (struct bgp_vpn_export_outcome){};
	if (i == 0)
		o->verdict = BGP_VPN_EXPORT_OUT;
	else if (i <= 2) {
		o->verdict = BGP_VPN_EXPORT_WAIT;
		o->wait = i == 1 ? WAIT_NH : WAIT_LBL;
	} else if (i < 3 + RDS * SHAPES) {
		o->verdict = BGP_VPN_EXPORT_EXPORT;
		o->rd = &rds[(i - 3) / SHAPES];
		o->keys = shapes[(i - 3) % SHAPES];
	} else {
		o->verdict = BGP_VPN_EXPORT_EXPORT;
		o->rd = &rds[0];
	}
}
#define OUTCOMES (3 + RDS * SHAPES + 1)

static void all_inputs(void)
{
	unsigned int combos = 1;

	for (int k = 0; k < RDS * BGP_VPN_EXPORT_TRANSPORTS; k++)
		combos *= KEY_SETS;
	for (unsigned int c = 0; c < combos; c++)
		for (int oi = 0; oi < OUTCOMES; oi++) {
			struct model m = {};
			struct bgp_vpn_export_outcome o;
			unsigned int rest = c;

			for (int k = 0; k < RDS * BGP_VPN_EXPORT_TRANSPORTS; k++) {
				const int *set = key_sets[rest % KEY_SETS];

				rest /= KEY_SETS;
				for (int j = 0; j < 2 && set[j] >= 0; j++)
					m.c[m.n++] = (struct mcopy){
						.id = ++m.next_id,
						.rd = k / BGP_VPN_EXPORT_TRANSPORTS,
						.transport = k % BGP_VPN_EXPORT_TRANSPORTS + 1,
						.removed = set[j],
					};
			}
			outcome_of(oi, &o);
			inputs++;
			pass(&m, &o, "input");
			check_stable(&m, &o, "input");
		}
}

/* The source's state of the sequences. */
struct seq {
	struct model m;
	int rd;
	int shape;
	bool removed;
	bool pending;
	/* the last pass exported one transport: its RD, key and copy */
	bool last_one;
	int last_rd;
	uint8_t last_key;
	unsigned int last_id;
};

enum {
	E_RD_A,
	E_RD_B,
	E_SHAPE0,
	E_EXPORT = E_SHAPE0 + SHAPES,
	E_WITHDRAW,
	E_REMOVED,
	E_BACK,
	E_PENDING,
	E_GRANTED,
	E_REAP,
	E_COUNT,
};
#define DEPTH 6

static bool kept_pair(uint8_t from, uint8_t to)
{
	return (from == MPLS && to == NULL_LBL) || (from == NULL_LBL && to == MPLS) ||
	       (from == NULL_LBL && to == SRV6);
}

static uint8_t single_key(uint8_t keys)
{
	for (uint8_t t = MPLS; t <= NULL_LBL; t++)
		if (keys == BIT(t))
			return t;
	return 0;
}

static void step(struct seq *s, int ev)
{
	struct bgp_vpn_export_outcome o = {};
	bool withdraw = ev == E_WITHDRAW;
	unsigned int j = 0, live = 0;
	bool own = false;
	uint8_t key;

	switch (ev) {
	case E_RD_A:
	case E_RD_B:
		s->rd = ev - E_RD_A;
		break;
	case E_REMOVED:
	case E_BACK:
		s->removed = ev == E_REMOVED;
		break;
	case E_PENDING:
	case E_GRANTED:
		s->pending = ev == E_PENDING;
		break;
	case E_REAP:
		for (unsigned int i = 0; i < s->m.n; i++)
			if (!s->m.c[i].removed)
				s->m.c[j++] = s->m.c[i];
		s->m.n = j;
		break;
	default:
		if (ev >= E_SHAPE0 && ev < E_SHAPE0 + SHAPES)
			s->shape = ev - E_SHAPE0;
	}

	if (withdraw)
		o.verdict = BGP_VPN_EXPORT_OUT;
	else if (s->pending) {
		o.verdict = BGP_VPN_EXPORT_WAIT;
		o.wait = WAIT_LBL;
	} else {
		o.verdict = BGP_VPN_EXPORT_EXPORT;
		o.rd = &rds[s->rd];
		o.keys = s->removed ? 0 : shapes[s->shape];
	}
	key = o.verdict == BGP_VPN_EXPORT_EXPORT ? single_key(o.keys) : 0;
	for (unsigned int i = 0; i < s->m.n; i++)
		own |= s->m.c[i].rd == s->rd && s->m.c[i].transport == key;
	pass(&s->m, &o, "sequence");
	check_rebuild(&s->m, &o, "sequence");

	if (o.verdict != BGP_VPN_EXPORT_EXPORT)
		return;
	for (unsigned int i = 0; i < s->m.n; i++)
		if (!s->m.c[i].removed)
			live = s->m.c[i].id;
	if (key && !own && s->last_one && s->last_rd == s->rd && kept_pair(s->last_key, key)) {
		bool still = false;

		for (unsigned int i = 0; i < s->m.n; i++)
			still |= s->m.c[i].id == s->last_id;
		if (still && live != s->last_id)
			fail("a transport change at one RD replaced the copy", "sequence");
	}
	s->last_one = key != 0;
	s->last_rd = s->rd;
	s->last_key = key;
	s->last_id = live;
}

static void walk(const struct seq *s, int depth)
{
	if (depth == DEPTH) {
		sequences++;
		return;
	}
	for (int ev = 0; ev < E_COUNT; ev++) {
		struct seq next = *s;

		path[path_len++] = ev;
		step(&next, ev);
		walk(&next, depth + 1);
		path_len--;
	}
}

int main(void)
{
	struct seq start = {};

	for (int i = 0; i < RDS; i++) {
		rds[i].family = AF_UNSPEC;
		rds[i].prefixlen = 64;
		rds[i].val[1] = 2;
		rds[i].val[7] = i + 1;
	}
	all_inputs();
	printf("vpn export plan: %lu inputs\n", inputs);
	walk(&start, 0);
	printf("vpn export plan: %lu sequences of %d events\n", sequences, DEPTH);
	printf("vpn export plan: all: OK\n");
	return 0;
}
