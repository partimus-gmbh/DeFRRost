// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decision of dense mode for one (S,G), asked in each state.
 *
 * One router: from the empty record every record that can be reached, and for
 * each of them every event with all surroundings, now, a moment later, at the
 * next deadline and long after it.
 *
 * Two routers: the source is at A, B is behind A and has a member. The source
 * and the member come and go, the group is dense or sparse at each router on its
 * own, messages cross and get lost. From each state that can be reached the
 * promises are asked: who wants the flow gets it, who does not is spared, and
 * the end of the source leaves nothing behind.
 *
 * Both are asked again with faults put into the answers. Each has to be seen.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "pimd/pim_dm_flow.h"

/* The time starts at NOW in each step, deadlines are kept relative to it. */
#define NOW   1000
#define N_IFS 2

static pim_addr addr(int number)
{
	pim_addr addr = {};

	addr.s_addr = number;
	return addr;
}

enum fault {
	F_NONE = 0,
	/* the end of a flow without packets tells the neighbor of it */
	F_PRUNE_AT_END,
	/* the end of a neighbor's Prune is not the end of it */
	F_PRUNE_STAYS,
	/* a Graft is sent once */
	F_GRAFT_ONCE,
	/* a flow that turned sparse keeps a timer */
	F_LEFTOVER,
	/* a flow is forgotten while the neighbor has a Prune of it */
	F_FORGETS_PRUNE,
	/* a deadline without a timer */
	F_NO_TIMER,
	/* a flow that turned dense does not ask the neighbor for packets */
	F_NO_GRAFT_AT_TURN,
	/* a State Refresh with the Prune Indicator is not answered */
	F_NO_JOIN,
	/* a member that comes back is no output while a neighbor is pruned */
	F_MEMBER_PRUNED,
	/* the State Refresh of a flow that is not known is dropped */
	F_REFRESH_DROPPED,
	F_MAX,
};

static const char *const fault_names[F_MAX] = {
	[F_PRUNE_AT_END] = "a Prune at the end of a flow",
	[F_PRUNE_STAYS] = "a Prune without an end",
	[F_GRAFT_ONCE] = "a Graft that is sent once",
	[F_LEFTOVER] = "a timer of a sparse flow",
	[F_FORGETS_PRUNE] = "a flow forgotten while it is pruned",
	[F_NO_TIMER] = "a deadline without a timer",
	[F_NO_GRAFT_AT_TURN] = "no Graft of a flow that turns dense",
	[F_NO_JOIN] = "no answer to the Prune Indicator",
	[F_MEMBER_PRUNED] = "a member behind a Prune",
	[F_REFRESH_DROPPED] = "a State Refresh of an unknown flow",
};

static enum fault fault;
static unsigned long n_bad;
static unsigned long n_steps;
static bool quiet;

/* Each place that is wrong is said once. */
#define ASK(cond)                                                                                 \
	do {                                                                                      \
		static bool said;                                                                 \
                                                                                                  \
		if (!(cond)) {                                                                    \
			n_bad++;                                                                  \
			if (!quiet && !said)                                                      \
				printf("line %d: %s\n", __LINE__, #cond);                         \
			said |= !quiet;                                                           \
		}                                                                                 \
	} while (0)

/* A record without its rest of 254 interfaces, deadlines relative to now. */
struct rec {
	int8_t kind, iif, rpf, told;
	int8_t until, again, refresh, n_ifs;
	int8_t pruned[N_IFS], hold[N_IFS], why[N_IFS];
};

static struct pim_dm_flow flow;

static int64_t abs_time(int8_t rel)
{
	return rel ? NOW + rel : 0;
}

static int8_t rel_time(int64_t t)
{
	return t ? t - NOW : 0;
}

static void rec_load(const struct rec *r)
{
	flow.kind = r->kind;
	flow.iif = r->iif;
	flow.rpf = addr(r->rpf);
	flow.told = r->told;
	flow.told_until = abs_time(r->until);
	flow.graft_again = abs_time(r->again);
	flow.refresh_at = abs_time(r->refresh);
	flow.n_ifs = r->n_ifs;
	for (int i = 0; i < N_IFS; i++) {
		flow.ifs[i].pruned_until = abs_time(r->pruned[i]);
		flow.ifs[i].holdtime = r->hold[i];
		flow.ifs[i].why = r->why[i];
	}
}

static void rec_store(struct rec *r)
{
	memset(r, 0, sizeof(*r));
	r->kind = flow.kind;
	r->iif = flow.iif;
	r->rpf = flow.rpf.s_addr;
	r->told = flow.told;
	r->until = rel_time(flow.told_until);
	r->again = rel_time(flow.graft_again);
	r->refresh = rel_time(flow.refresh_at);
	r->n_ifs = flow.n_ifs;
	for (int i = 0; i < N_IFS; i++) {
		r->pruned[i] = rel_time(flow.ifs[i].pruned_until);
		r->hold[i] = flow.ifs[i].holdtime;
		r->why[i] = flow.ifs[i].why;
	}
}

/* Time passes: a deadline that is over stays one that is over. */
static int8_t rel_later(int8_t rel, int by)
{
	if (!rel)
		return 0;
	/* 0 is "none", so what ends right now is one that ended before */
	return rel - by > 0 ? rel - by : -1;
}

static void rec_later(struct rec *r, int by)
{
	r->until = rel_later(r->until, by);
	r->again = rel_later(r->again, by);
	r->refresh = rel_later(r->refresh, by);
	for (int i = 0; i < N_IFS; i++)
		r->pruned[i] = rel_later(r->pruned[i], by);
}

static bool rec_has(const struct rec *r)
{
	for (int i = 0; i < N_IFS; i++)
		if (pim_dm_why_output(r->why[i]))
			return true;
	return false;
}

static void step(struct rec *r, const struct pim_dm_facts *facts, const struct pim_dm_event *ev,
		 struct pim_dm_actions *act)
{
	struct rec before = *r;

	rec_load(r);
	pim_dm_flow_step(&flow, facts, ev, NOW, act);
	rec_store(r);
	n_steps++;

	switch (fault) {
	case F_PRUNE_AT_END:
		if (act->forget && facts->dense && !facts->connected && facts->iif >= 0)
			act->msg = PIM_DM_MSG_PRUNE;
		break;
	case F_PRUNE_STAYS:
		for (int i = 0; i < N_IFS; i++) {
			if (ev->type != PIM_DM_EV_LOOK || !facts->ifs[i].flood)
				continue;
			if (before.pruned[i] < 0 && r->why[i] == PIM_DM_FLOOD) {
				r->pruned[i] = r->hold[i] = before.hold[i];
				r->why[i] = PIM_DM_PRUNED;
				act->next = NOW + 1;
			}
		}
		break;
	case F_GRAFT_ONCE:
		if (before.told == PIM_DM_TOLD_GRAFT && act->msg == PIM_DM_MSG_GRAFT)
			act->msg = PIM_DM_MSG_NONE;
		break;
	case F_LEFTOVER:
		if (!facts->dense)
			r->refresh = before.refresh > 0 ? before.refresh : 0;
		break;
	case F_FORGETS_PRUNE:
		act->forget = facts->dense && !facts->alive;
		break;
	case F_NO_TIMER:
		if (r->told == PIM_DM_TOLD_PRUNE)
			act->next = 0;
		break;
	case F_NO_GRAFT_AT_TURN:
		if (before.kind == PIM_DM_SPARSE && act->msg == PIM_DM_MSG_GRAFT) {
			act->msg = PIM_DM_MSG_NONE;
			r->told = r->until = r->again = 0;
		}
		break;
	case F_NO_JOIN:
		if (act->msg == PIM_DM_MSG_JOIN)
			act->msg = PIM_DM_MSG_NONE;
		break;
	case F_MEMBER_PRUNED:
		for (int i = 0; i < N_IFS; i++)
			if (r->pruned[i] && r->why[i] == PIM_DM_MEMBER)
				r->why[i] = PIM_DM_PRUNED;
		break;
	case F_NONE:
	case F_REFRESH_DROPPED:
	case F_MAX:
		break;
	}
}

/* -------- a set of states, each with a number -------- */

struct set {
	size_t size, n, n_slots;
	uint8_t *items;
	uint32_t *slots;
};

static void set_init(struct set *s, size_t size)
{
	memset(s, 0, sizeof(*s));
	s->size = size;
	s->n_slots = 1 << 22;
	s->slots = calloc(s->n_slots, sizeof(*s->slots));
	s->items = malloc(size * (s->n_slots / 2));
	assert(s->slots && s->items);
}

static void set_free(struct set *s)
{
	free(s->slots);
	free(s->items);
}

static void *set_at(const struct set *s, size_t i)
{
	return s->items + i * s->size;
}

static void set_add(struct set *s, const void *item)
{
	uint32_t slot = jhash(item, s->size, 0x5067) & (s->n_slots - 1);

	while (s->slots[slot]) {
		if (!memcmp(set_at(s, s->slots[slot] - 1), item, s->size))
			return;
		slot = (slot + 1) & (s->n_slots - 1);
	}
	assert(s->n < s->n_slots / 2);
	memcpy(set_at(s, s->n), item, s->size);
	s->slots[slot] = ++s->n;
}

/* -------- one router -------- */

static const struct pim_dm_if_facts if_facts[] = {
	{},
	{ .flood = true },
	{ .member = true },
	{ .flood = true, .member = true },
	{ .join = true },
	{ .flood = true, .lost = true },
	{ .join = true, .lost = true },
	{ .flood = true, .member = true, .lost = true },
};

/* What an interface has to be, said once more in the words of the RFC's olist. */
static bool wants_output(const struct pim_dm_facts *facts, const struct rec *r, int i)
{
	const struct pim_dm_if_facts *f = &facts->ifs[i];

	if (facts->iif == PIM_DM_NO_VIF || facts->iif == i)
		return false;
	return f->member || (!f->lost && (f->join || (f->flood && !r->pruned[i])));
}

static void ask_answer(const struct rec *before, const struct rec *r,
		       const struct pim_dm_facts *facts, const struct pim_dm_event *ev,
		       const struct pim_dm_actions *act)
{
	static const struct rec empty;
	bool from_rpf = ev->vif == facts->iif && ev->from.s_addr == facts->rpf.s_addr;
	bool router = facts->iif != PIM_DM_NO_VIF && !facts->connected;
	bool same = before->kind == PIM_DM_DENSE && before->iif == facts->iif &&
		    before->rpf == (int)facts->rpf.s_addr;
	bool has = rec_has(r);
	int64_t next = 0;

#define DEADLINE(rel)                                                                             \
	do {                                                                                      \
		ASK((rel) >= 0);                                                                  \
		if (rel)                                                                          \
			next = next ? MIN(next, NOW + (rel)) : NOW + (rel);                       \
	} while (0)

	/* one kind at each moment, and nothing is left of the other one */
	ASK((r->kind == PIM_DM_DENSE) == facts->dense);
	if (!facts->dense) {
		ASK(!memcmp(r, &empty, sizeof(empty)));
		ASK(!act->msg && !act->next && !act->refresh && !act->forget);
		ASK(act->changed == (before->kind == PIM_DM_DENSE));
		return;
	}

	/* no timer without its state, no state without its timer */
	DEADLINE(r->until);
	DEADLINE(r->again);
	DEADLINE(r->refresh);
	for (int i = 0; i < N_IFS; i++)
		DEADLINE(r->pruned[i]);
	ASK(act->next == next);
	ASK(!next || next > NOW);
	ASK((r->told != PIM_DM_TOLD_NOTHING) == !!r->until);
	ASK((r->told == PIM_DM_TOLD_GRAFT) == !!r->again);
	ASK(!!r->refresh == (facts->connected && facts->alive && facts->iif >= 0));

	/* the outputs, and that a change of them is said */
	for (int i = 0; i < N_IFS; i++) {
		ASK(pim_dm_why_output(r->why[i]) == wants_output(facts, r, i));
		ASK(!!r->pruned[i] == !!r->hold[i]);
		ASK(!r->pruned[i] || (facts->ifs[i].flood && facts->iif != i));
		if (pim_dm_why_output(r->why[i]) != pim_dm_why_output(before->why[i]))
			ASK(act->changed);
	}

	/* what the neighbor was told fits what is wanted */
	ASK(r->told != PIM_DM_TOLD_PRUNE || !has);
	ASK(r->told != PIM_DM_TOLD_GRAFT || has);
	ASK(router || (!r->told && !act->msg));
	ASK((act->msg == PIM_DM_MSG_NONE) || (act->msg == PIM_DM_MSG_PRUNE) == !has);
	if (act->msg == PIM_DM_MSG_PRUNE)
		ASK(r->told == PIM_DM_TOLD_PRUNE);
	if (act->msg == PIM_DM_MSG_GRAFT)
		ASK(r->told == PIM_DM_TOLD_GRAFT);

	if (router && ev->type == PIM_DM_EV_PACKET && !has) {
		/* it comes for nobody: a Prune is in force or goes out */
		ASK(r->told == PIM_DM_TOLD_PRUNE);
		/* and not one for each packet */
		if (same && before->told == PIM_DM_TOLD_PRUNE && before->until > 0)
			ASK(!act->msg);
	}
	/* packets for nobody are pruned, however the flow became dense */
	if (router && facts->alive && before->kind == PIM_DM_SPARSE && !has)
		ASK(r->told == PIM_DM_TOLD_PRUNE);
	/* the first output takes a Prune back, also one that is not noted */
	if (router && same && !rec_has(before) && has)
		ASK(act->msg == PIM_DM_MSG_GRAFT);
	/* and again until there is an answer or the Prune is over */
	if (router && same && before->told == PIM_DM_TOLD_GRAFT && before->until > 0 &&
	    before->again < 0 && has && ev->type == PIM_DM_EV_LOOK)
		ASK(act->msg == PIM_DM_MSG_GRAFT);
	/* a neighbor that may have a Prune is asked to flood */
	if (router && !same && has &&
	    !(before->kind == PIM_DM_SPARSE && ev->type == PIM_DM_EV_PACKET))
		ASK(act->msg == PIM_DM_MSG_GRAFT);
	/* one that says that it has a Prune is told of the outputs */
	if (router && same && has && ev->type == PIM_DM_EV_REFRESH && from_rpf &&
	    ev->prune_indicator)
		ASK(r->told == PIM_DM_TOLD_GRAFT || act->msg == PIM_DM_MSG_JOIN);
	if (router && !has && ev->type == PIM_DM_EV_REFRESH && from_rpf)
		ASK(r->told == PIM_DM_TOLD_PRUNE);
	/* which holds it in force for as long as a new one */
	if (router && ev->type == PIM_DM_EV_REFRESH && from_rpf && ev->prune_indicator)
		ASK(r->told == PIM_DM_TOLD_NOTHING || r->until == facts->holdtime);

	/* the end of the packets sends no Prune of its own */
	if (!facts->alive && ev->type == PIM_DM_EV_LOOK && same &&
	    before->told != PIM_DM_TOLD_GRAFT)
		ASK(act->msg != PIM_DM_MSG_PRUNE);
	ASK(act->forget ==
	    (!facts->alive && r->told == PIM_DM_TOLD_NOTHING && !r->pruned[0] && !r->pruned[1]));

	/* a State Refresh is that of the source's router, or handed on */
	if (act->refresh) {
		ASK(r->refresh || (ev->type == PIM_DM_EV_REFRESH && from_rpf && ev->goes_on));
		for (int i = 0; i < N_IFS; i++)
			if (r->pruned[i] && !facts->ifs[i].lost)
				ASK(r->pruned[i] >= r->hold[i]);
	}
	if (ev->vif >= 0 && ev->vif < N_IFS &&
	    (ev->type == PIM_DM_EV_GRAFT || ev->type == PIM_DM_EV_JOIN ||
	     ev->type == PIM_DM_EV_NEIGHBOR))
		ASK(!r->pruned[ev->vif]);
	if (router && ev->type == PIM_DM_EV_GRAFT_ACK && !from_rpf && same &&
	    before->told == PIM_DM_TOLD_GRAFT && before->until > 0 && has)
		ASK(r->told == PIM_DM_TOLD_GRAFT);
}

static int all_events(struct pim_dm_event *ev)
{
	int n = 0;

	ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_LOOK, .vif = PIM_DM_NO_VIF };
	ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_PACKET, .vif = PIM_DM_NO_VIF };
	for (int vif = 0; vif < N_IFS; vif++) {
		ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_NEIGHBOR, .vif = vif };
		ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_JOIN, .vif = vif };
		ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_GRAFT, .vif = vif };
		for (int hold = 0; hold < 3; hold++)
			ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_PRUNE,
							 .vif = vif,
							 .holdtime = hold };
		for (int from = 1; from < 3; from++) {
			ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_GRAFT_ACK,
							 .vif = vif,
							 .from = addr(from) };
			for (int p = 0; p < 4; p++)
				ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_REFRESH,
								 .vif = vif,
								 .from = addr(from),
								 .prune_indicator = p & 1,
								 .goes_on = p & 2 };
		}
	}
	return n;
}

/* All that can happen to one record with these surroundings, now and later. */
static void ask_from(struct set *seen, size_t at, const struct pim_dm_facts *facts, bool moves)
{
	static const int waits[] = { 0, 1, 2, 9 };
	struct pim_dm_event ev[40];
	int n_ev = all_events(ev);

	for (int i = 0; i < n_ev * (int)array_size(waits); i++) {
		int wait = waits[i % array_size(waits)];
		const struct pim_dm_event *event = &ev[i / array_size(waits)];
		struct pim_dm_actions act;
		struct rec before, rec;

		if (wait && (!facts->dense || (moves && wait == 9)))
			continue;
		memcpy(&before, set_at(seen, at), sizeof(before));
		rec_later(&before, wait);
		rec = before;
		step(&rec, facts, event, &act);
		ask_answer(&before, &rec, facts, event, &act);
		set_add(seen, &rec);
	}
}

/*
 * With "moves" the way to the source is another one from step to step, and the
 * interfaces have less to say.
 */
static size_t ask_one_router(bool moves)
{
	struct pim_dm_facts facts = {
		.holdtime = moves ? 2 : 4,
		.graft_period = 1,
		.refresh_period = moves ? 1 : 3,
		.n_ifs = N_IFS,
	};
	int n_if_facts = moves ? 3 : (int)array_size(if_facts);
	struct rec rec = {};
	struct set seen;
	size_t n;

	set_init(&seen, sizeof(rec));
	set_add(&seen, &rec);
	for (size_t at = 0; at < seen.n && !(fault && n_bad); at++) {
		/* iif 0 or 1 or none, from 1 or 2, at the source or not */
		for (int way = 0; way < (moves ? 9 : 2); way++)
			for (int around = 0; around < n_if_facts * n_if_facts * 4; around++) {
				int f = around / 4;

				facts.dense = around & 1;
				facts.alive = around & 2;
				if (moves) {
					facts.iif = way == 8 ? PIM_DM_NO_VIF : way & 1;
					facts.rpf = addr(way == 8 ? 0 : way & 2 ? 2 : 1);
					facts.connected = way != 8 && way & 4;
				} else {
					facts.iif = 0;
					facts.rpf = addr(1);
					facts.connected = way;
				}
				facts.ifs[0] = if_facts[f % n_if_facts];
				facts.ifs[1] = if_facts[f / n_if_facts];
				/* the RPF interface has no say when it stays one */
				if (!moves && f % n_if_facts > 1)
					continue;
				ask_from(&seen, at, &facts, moves);
			}
	}
	n = seen.n;
	set_free(&seen);
	return n;
}

/* -------- two routers -------- */

/* The defaults are 210, 210 and 60 seconds. */
#define HOLD	7
#define ALIVE	7
#define REFRESH 2
#define QUEUE	2

enum { AT_A, AT_B, N_AT };

enum wire {
	W_NONE = 0,
	/* A to B */
	W_ACK,
	W_REFRESH,
	W_REFRESH_PRUNED,
	/* B to A */
	W_PRUNE,
	W_GRAFT,
	W_JOIN,
};

struct router_state {
	struct rec rec;
	/* the group is dense at this router */
	int8_t dense;
	/* it has the (S,G), and packets came within that time */
	int8_t exists, alive;
	/* when it looks again */
	int8_t next;
};

struct net {
	struct router_state at[N_AT];
	int8_t source, member;
	/* what is on its way from A, and from B */
	int8_t wire[N_AT][QUEUE];
};

/* A flow that has no packets and sends a Prune then. */
static unsigned long n_prune_at_end;

static void wire_put(struct net *net, int from, enum wire msg)
{
	for (int i = 0; i < QUEUE; i++)
		if (!net->wire[from][i]) {
			net->wire[from][i] = msg;
			return;
		}
	/* no room: lost */
}

static enum wire wire_get(struct net *net, int from)
{
	enum wire msg = net->wire[from][0];

	for (int i = 0; i + 1 < QUEUE; i++)
		net->wire[from][i] = net->wire[from][i + 1];
	net->wire[from][QUEUE - 1] = W_NONE;
	return msg;
}

static void ask_router(struct net *net, int at, const struct pim_dm_event *ev)
{
	struct router_state *rs = &net->at[at];
	struct pim_dm_facts facts = {
		.dense = rs->dense,
		.alive = rs->alive,
		.connected = at == AT_A,
		.iif = 0,
		.rpf = addr(1),
		.holdtime = HOLD,
		.graft_period = 1,
		.refresh_period = REFRESH,
		.n_ifs = N_IFS,
	};
	struct pim_dm_actions act;

	if (!rs->exists)
		return;
	facts.ifs[1].flood = at == AT_A;
	facts.ifs[1].member = at == AT_B && net->member;

	step(&rs->rec, &facts, ev, &act);
	rs->next = act.next ? act.next - NOW : 0;

	if (act.msg == PIM_DM_MSG_PRUNE) {
		wire_put(net, at, W_PRUNE);
		n_prune_at_end += act.forget;
	} else if (act.msg == PIM_DM_MSG_GRAFT) {
		wire_put(net, at, W_GRAFT);
	} else if (act.msg == PIM_DM_MSG_JOIN) {
		wire_put(net, at, W_JOIN);
	}
	if (act.refresh && at == AT_A)
		wire_put(net, at, rs->rec.pruned[1] ? W_REFRESH_PRUNED : W_REFRESH);

	if (act.forget || (!rs->dense && !rs->alive)) {
		rs->exists = 0;
		rs->next = 0;
		memset(&rs->rec, 0, sizeof(rs->rec));
	}
}

static void look(struct net *net, int at)
{
	static const struct pim_dm_event ev = { .type = PIM_DM_EV_LOOK, .vif = PIM_DM_NO_VIF };

	ask_router(net, at, &ev);
}

/* A packet arrives. The router hands it on when that is true. */
static bool packet(struct net *net, int at)
{
	static const struct pim_dm_event ev = { .type = PIM_DM_EV_PACKET, .vif = PIM_DM_NO_VIF };
	struct router_state *rs = &net->at[at];

	if (!rs->exists && !rs->dense)
		return false;
	rs->exists = 1;
	rs->alive = ALIVE;
	ask_router(net, at, &ev);
	return pim_dm_why_output(rs->rec.why[1]);
}

/* The next message from there arrives, or gets lost. */
static void arrive(struct net *net, int from, bool lost)
{
	struct router_state *b = &net->at[AT_B];
	struct pim_dm_event ev = { .vif = from == AT_A ? 0 : 1, .from = addr(1) };
	enum wire msg = wire_get(net, from);

	if (lost)
		return;
	switch (msg) {
	case W_NONE:
		return;
	case W_ACK:
		ev.type = PIM_DM_EV_GRAFT_ACK;
		break;
	case W_REFRESH_PRUNED:
		if (!b->exists && b->dense && fault != F_REFRESH_DROPPED) {
			b->exists = 1;
			b->alive = 0;
		}
		ev.prune_indicator = true;
		ev.type = PIM_DM_EV_REFRESH;
		break;
	case W_REFRESH:
		ev.type = PIM_DM_EV_REFRESH;
		break;
	case W_PRUNE:
		ev.type = PIM_DM_EV_PRUNE;
		ev.holdtime = HOLD;
		break;
	case W_GRAFT:
		ev.type = PIM_DM_EV_GRAFT;
		wire_put(net, AT_A, W_ACK);
		break;
	case W_JOIN:
		ev.type = PIM_DM_EV_JOIN;
		break;
	}
	ask_router(net, from == AT_A ? AT_B : AT_A, &ev);
}

static bool on_wire(const struct net *net)
{
	return net->wire[AT_A][0] || net->wire[AT_B][0];
}

static void all_arrive(struct net *net)
{
	while (on_wire(net)) {
		arrive(net, AT_B, false);
		arrive(net, AT_A, false);
	}
}

struct passed {
	/* A sent the packet on, and it came to the member */
	bool to_b, to_member;
};

static struct passed tick(struct net *net)
{
	struct passed passed = {};

	for (int at = 0; at < N_AT; at++) {
		struct router_state *rs = &net->at[at];
		bool due;

		if (!rs->exists)
			continue;
		rec_later(&rs->rec, 1);
		due = rs->next && !--rs->next;
		due |= rs->alive && !--rs->alive;
		if (due)
			look(net, at);
	}
	if (net->source) {
		passed.to_b = packet(net, AT_A);
		passed.to_member = passed.to_b && packet(net, AT_B) && net->member;
	}
	return passed;
}

/* What can happen. The same number is the same thing in each state. */
enum {
	DO_TICK,
	DO_SOURCE,
	DO_MEMBER,
	DO_ARRIVE_A,
	DO_ARRIVE_B,
	DO_KIND_A,
	DO_KIND_B,
	DO_RESTART_A,
	DO_RESTART_B,
	DO_LOSE_A,
	DO_LOSE_B,
	N_DO
};

enum trouble { T_NONE, T_CHANGES, T_LOSSES };

static bool act_on(struct net *net, int what, enum trouble trouble)
{
	static const struct pim_dm_event new_neighbor = { .type = PIM_DM_EV_NEIGHBOR, .vif = 1 };
	struct router_state *rs;

	if (what >= DO_KIND_A && trouble < T_CHANGES)
		return false;

	switch (what) {
	case DO_TICK:
		/* a message takes less than a tick */
		if (on_wire(net))
			return false;
		tick(net);
		break;
	case DO_SOURCE:
		net->source = !net->source;
		break;
	case DO_MEMBER:
		net->member = !net->member;
		look(net, AT_B);
		break;
	case DO_KIND_A:
	case DO_KIND_B:
		net->at[what - DO_KIND_A].dense = !net->at[what - DO_KIND_A].dense;
		look(net, what - DO_KIND_A);
		break;
	case DO_ARRIVE_A:
	case DO_ARRIVE_B:
		if (!net->wire[what - DO_ARRIVE_A][0])
			return false;
		arrive(net, what - DO_ARRIVE_A, false);
		break;
	case DO_RESTART_A:
	case DO_RESTART_B:
		rs = &net->at[what - DO_RESTART_A];
		if (!rs->exists)
			return false;
		*rs = (struct router_state){ .dense = rs->dense };
		if (what == DO_RESTART_B)
			ask_router(net, AT_A, &new_neighbor);
		break;
	default:
		if (trouble < T_LOSSES || !net->wire[what - DO_LOSE_A][0])
			return false;
		arrive(net, what - DO_LOSE_A, true);
		break;
	}
	if (trouble < T_LOSSES)
		all_arrive(net);
	return true;
}

/* From here on the source and the member are so, the group is dense, nothing is lost. */
static void settle(struct net *net, bool source, bool member)
{
	net->source = source;
	net->member = member;
	for (int at = 0; at < N_AT; at++) {
		net->at[at].dense = 1;
		look(net, at);
	}
	all_arrive(net);
}

static void ask_promises(const struct net *from, int soon)
{
	struct passed passed;
	struct net net;

	/* who wants the flow gets it soon, and then without a gap */
	net = *from;
	settle(&net, true, true);
	for (int t = 0; t < soon + 2 * HOLD; t++) {
		passed = tick(&net);
		all_arrive(&net);
		if (t >= soon)
			ASK(passed.to_member);
	}

	/* who does not is spared, for as long as the source sends */
	net = *from;
	settle(&net, true, false);
	for (int t = 0; t < 4 * HOLD; t++) {
		passed = tick(&net);
		all_arrive(&net);
		if (t > 2 * HOLD)
			ASK(!passed.to_b);
	}

	/* the end of the source leaves nothing behind */
	net = *from;
	settle(&net, false, from->member);
	for (int t = 0; t < ALIVE + HOLD + REFRESH; t++) {
		tick(&net);
		all_arrive(&net);
	}
	for (int at = 0; at < N_AT; at++)
		ASK(!net.at[at].exists && !net.at[at].next && !net.at[at].rec.kind);
}

/*
 * The flow is there with the second packet at the latest when nothing but the
 * source and the member come and go. A router that lost the flow with a change
 * of the group or a restart hears of its Prune with the next State Refresh, and
 * where messages get lost the end of the hold time is the last resort.
 */
static size_t ask_two_routers(enum trouble trouble)
{
	static const int soon[] = {
		[T_NONE] = 1,
		[T_CHANGES] = REFRESH,
		[T_LOSSES] = HOLD,
	};
	struct net net = {};
	struct set seen;
	size_t n;

	n_prune_at_end = 0;
	net.at[AT_A].dense = net.at[AT_B].dense = 1;
	set_init(&seen, sizeof(net));
	set_add(&seen, &net);
	for (size_t at = 0; at < seen.n && !(fault && n_bad); at++) {
		ask_promises(set_at(&seen, at), soon[trouble]);
		for (int what = 0; what < N_DO; what++) {
			memcpy(&net, set_at(&seen, at), sizeof(net));
			if (act_on(&net, what, trouble))
				set_add(&seen, &net);
		}
	}
	ASK(!n_prune_at_end);
	n = seen.n;
	set_free(&seen);
	return n;
}

static void ask_all(void)
{
	static const char *const names[] = {
		[T_NONE] = "two routers",
		[T_CHANGES] = "two routers, changes",
		[T_LOSSES] = "two routers, changes and losses",
	};
	size_t n;

	n = ask_one_router(false);
	if (!quiet)
		printf("one router: %zu records\n", n);
	n = ask_one_router(true);
	if (!quiet)
		printf("one router, other ways to the source: %zu records\n", n);
	for (enum trouble trouble = T_NONE; trouble <= T_LOSSES; trouble++) {
		if (quiet && n_bad)
			return;
		n = ask_two_routers(trouble);
		if (!quiet)
			printf("%s: %zu states\n", names[trouble], n);
	}
}

int main(int argc, char **argv)
{
	bool good;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ask_all();
	good = !n_bad;
	printf("%lu steps, %lu wrong\n", n_steps, n_bad);
	printf("each promise is kept %s\n", good ? "OK" : "failed");

	quiet = true;
	for (fault = F_NONE + 1; fault < F_MAX; fault++) {
		n_bad = 0;
		ask_all();
		good &= !!n_bad;
		printf("%s is seen %s\n", fault_names[fault], n_bad ? "OK" : "failed");
	}
	return good ? 0 : 1;
}
