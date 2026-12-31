// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decision of dense mode for one (S,G), asked in each state.
 *
 * One router: from the empty record every record that can be reached, and for
 * each of them every event with all surroundings, now, a moment later, at the
 * next deadline and long after it.
 *
 * Two routers behind one interface: the Prune of one waits there, and the Join
 * of the other one takes it back.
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
	/* a Prune is in force at once, whoever else is there */
	F_NO_WAIT,
	/* the Prune of another router is not answered */
	F_NO_OVERRIDE,
	/* the end of the wait is not said to the LAN */
	F_NO_ECHO,
	/* the Join of another router does not hold back the own one */
	F_JOIN_ANYWAY,
	/* the wait goes on when nobody is left who could send a Join */
	F_WAITS_FOR_NOBODY,
	/* it ends when one router is left, also when that is not the one that prunes */
	F_WAIT_CUT,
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
	[F_NO_WAIT] = "a Prune that does not wait for a Join",
	[F_NO_OVERRIDE] = "no answer to the Prune of another router",
	[F_NO_ECHO] = "no word of the end of the wait",
	[F_JOIN_ANYWAY] = "a Join behind that of another router",
	[F_WAITS_FOR_NOBODY] = "a wait for a router that left",
	[F_WAIT_CUT] = "a wait that ends before the Join of the last router",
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
	int8_t until, again, join, refresh, n_ifs;
	int8_t pending[N_IFS], from[N_IFS], pruned[N_IFS], hold[N_IFS], why[N_IFS];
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
	flow.join_at = abs_time(r->join);
	flow.refresh_at = abs_time(r->refresh);
	flow.n_ifs = r->n_ifs;
	for (int i = 0; i < N_IFS; i++) {
		flow.ifs[i].pending_until = abs_time(r->pending[i]);
		flow.ifs[i].pending_from = addr(r->from[i]);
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
	r->join = rel_time(flow.join_at);
	r->refresh = rel_time(flow.refresh_at);
	r->n_ifs = flow.n_ifs;
	for (int i = 0; i < N_IFS; i++) {
		r->pending[i] = rel_time(flow.ifs[i].pending_until);
		r->from[i] = flow.ifs[i].pending_from.s_addr;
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
	r->join = rel_later(r->join, by);
	r->refresh = rel_later(r->refresh, by);
	for (int i = 0; i < N_IFS; i++) {
		r->pending[i] = rel_later(r->pending[i], by);
		r->pruned[i] = rel_later(r->pruned[i], by);
	}
}

/* The Prune does not wait for a Join, or no more. */
static bool in_force(const struct rec *r, int i)
{
	return r->pruned[i] && !r->pending[i];
}

static bool rec_has(const struct rec *r)
{
	for (int i = 0; i < N_IFS; i++)
		if (pim_dm_why_output(r->why[i]))
			return true;
	return false;
}

/* A Prune that waits is in force from now on. */
static void end_wait(struct rec *r, int i)
{
	r->pending[i] = r->from[i] = 0;
	if (r->why[i] == PIM_DM_FLOOD)
		r->why[i] = PIM_DM_PRUNED;
}

static void step(struct rec *r, const struct pim_dm_facts *facts, const struct pim_dm_event *ev,
		 struct pim_dm_actions *act)
{
	static const struct pim_dm_event nothing = { .type = PIM_DM_EV_LOOK, .vif = PIM_DM_NO_VIF };
	struct rec before = *r;

	if ((fault == F_NO_OVERRIDE && ev->type == PIM_DM_EV_SEE_PRUNE) ||
	    (fault == F_JOIN_ANYWAY && ev->type == PIM_DM_EV_SEE_JOIN))
		ev = &nothing;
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
	case F_NO_WAIT:
		for (int i = 0; i < N_IFS; i++) {
			if (!r->pending[i])
				continue;
			end_wait(r, i);
		}
		break;
	case F_WAITS_FOR_NOBODY:
		for (int i = 0; i < N_IFS; i++) {
			if (before.pending[i] <= 0 || r->pending[i] || !r->pruned[i])
				continue;
			r->pending[i] = before.pending[i];
			r->from[i] = before.from[i];
			if (r->why[i] == PIM_DM_PRUNED)
				r->why[i] = PIM_DM_FLOOD;
			act->next = act->next ? MIN(act->next, abs_time(r->pending[i]))
					      : abs_time(r->pending[i]);
		}
		break;
	case F_WAIT_CUT:
		for (int i = 0; i < N_IFS; i++)
			if (r->pending[i] && facts->ifs[i].only.s_addr)
				end_wait(r, i);
		break;
	case F_NO_ECHO:
		memset(act->echo, 0, sizeof(act->echo));
		break;
	case F_NONE:
	case F_REFRESH_DROPPED:
	case F_NO_OVERRIDE:
	case F_JOIN_ANYWAY:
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
	{ .flood = true, .only.s_addr = 2 },
	{ .member = true },
	{ .flood = true, .override = 2 },
	{ .flood = true, .member = true, .only.s_addr = 2 },
	{ .join = true },
	{ .flood = true, .lost = true, .only.s_addr = 2 },
	{ .join = true, .lost = true },
	{ .flood = true, .member = true, .lost = true, .only.s_addr = 2 },
	{ .flood = true, .member = true, .override = 2 },
	{ .flood = true, .lost = true, .override = 2 },
	{ .flood = true, .only.s_addr = 3 },
};

/* What an interface has to be, said once more in the words of the RFC's olist. */
static bool wants_output(const struct pim_dm_facts *facts, const struct rec *r, int i)
{
	const struct pim_dm_if_facts *f = &facts->ifs[i];

	if (facts->iif == PIM_DM_NO_VIF || facts->iif == i)
		return false;
	return f->member || (!f->lost && (f->join || (f->flood && !in_force(r, i))));
}

/* A Prune that waits, as RFC 3973 4.4.2 has it. */
static void ask_wait(const struct rec *before, const struct rec *r,
		     const struct pim_dm_facts *facts, const struct pim_dm_event *ev,
		     const struct pim_dm_actions *act, int i)
{
	bool was_there = before->pruned[i] > 0;
	bool waited = before->pending[i] && before->pruned[i] > 0;
	bool prune = ev->type == PIM_DM_EV_PRUNE && ev->vif == i && ev->holdtime;
	/* the only router there is one that prunes: no Join can come any more */
	bool nobody = facts->ifs[i].only.s_addr &&
		      (prune || (int)facts->ifs[i].only.s_addr == before->from[i]);

	/* it ends with its hold time, and a shorter one changes nothing */
	if (ev->type == PIM_DM_EV_PRUNE && ev->vif == i && r->pruned[i])
		ASK(r->pruned[i] == MAX(before->pruned[i], (int8_t)ev->holdtime) || act->refresh);
	/* a State Refresh does not make it longer while it waits */
	else if (r->pending[i])
		ASK(r->pruned[i] == before->pruned[i]);
	/* the first one waits when somebody else is there, and only then */
	if (prune && r->pruned[i] && !was_there) {
		ASK(r->pending[i] == facts->ifs[i].override);
		ASK(r->from[i] == (r->pending[i] ? (int)ev->from.s_addr : 0));
	}
	/* another one does not begin the wait again, and nothing else begins one */
	if (was_there && before->pending[i] >= 0 && r->pruned[i]) {
		ASK(r->pending[i] == (nobody ? 0 : before->pending[i]));
		ASK(r->from[i] == (nobody ? 0 : before->from[i]));
	}
	if (r->pending[i] && !before->pending[i])
		ASK(ev->type == PIM_DM_EV_PRUNE && ev->vif == i);
	/* the end of it is said to the routers of a LAN, once */
	ASK(act->echo[i] == (waited && in_force(r, i) && facts->ifs[i].override));
}

static void ask_answer(const struct rec *before, const struct rec *r,
		       const struct pim_dm_facts *facts, const struct pim_dm_event *ev,
		       const struct pim_dm_actions *act)
{
	static const struct rec empty;
	bool from_rpf = ev->vif == facts->iif && ev->from.s_addr == facts->rpf.s_addr;
	bool to_rpf = ev->vif == facts->iif && ev->to.s_addr == facts->rpf.s_addr;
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
		ASK(!act->echo[0] && !act->echo[1]);
		ASK(act->changed == (before->kind == PIM_DM_DENSE));
		return;
	}

	/* no timer without its state, no state without its timer */
	DEADLINE(r->until);
	DEADLINE(r->again);
	DEADLINE(r->join);
	DEADLINE(r->refresh);
	for (int i = 0; i < N_IFS; i++) {
		DEADLINE(r->pending[i]);
		DEADLINE(r->pruned[i]);
	}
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
		ASK(!r->pending[i] || r->pruned[i]);
		ASK(!r->pending[i] == !r->from[i]);
		ask_wait(before, r, facts, ev, act, i);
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
	/*
	 * One that has a Prune, as a State Refresh or the Prune of another router
	 * says, is told of the outputs after a random time at the latest.
	 */
	if (router && has &&
	    ((ev->type == PIM_DM_EV_SEE_PRUNE && to_rpf) ||
	     (ev->type == PIM_DM_EV_REFRESH && from_rpf && ev->prune_indicator)))
		ASK(act->msg == PIM_DM_MSG_GRAFT || act->msg == PIM_DM_MSG_JOIN ||
		    (r->join > 0 &&
		     r->join == (before->join > 0 && same ? before->join : facts->join_delay)));
	/* one for another router is no news */
	if (ev->type == PIM_DM_EV_SEE_PRUNE && !to_rpf && !before->join)
		ASK(!r->join && act->msg != PIM_DM_MSG_JOIN);
	/* what this router was spared for lasts as long as the last Prune of the LAN */
	if (router && same && !has && ev->type == PIM_DM_EV_SEE_PRUNE &&
	    before->told == PIM_DM_TOLD_PRUNE && before->until > 0)
		ASK(r->until == (to_rpf && !from_rpf ? MAX(before->until, (int8_t)ev->holdtime)
						     : before->until));
	/* and not when another router did so first */
	if (ev->type == PIM_DM_EV_SEE_JOIN && to_rpf)
		ASK(!r->join && act->msg != PIM_DM_MSG_JOIN);
	ASK(!r->join || (router && has));
	if (act->msg == PIM_DM_MSG_JOIN)
		ASK(before->join < 0 || !facts->join_delay);
	/* a Join is for the neighbor that had the Prune, not for the next one */
	if (!same && ev->type == PIM_DM_EV_LOOK)
		ASK(!r->join && act->msg != PIM_DM_MSG_JOIN);
	/* its time comes: it goes out, or a Graft that says the same */
	if (router && same && has && before->join < 0 && ev->type == PIM_DM_EV_LOOK)
		ASK(act->msg == PIM_DM_MSG_GRAFT || act->msg == PIM_DM_MSG_JOIN);
	if (router && !has && ev->type == PIM_DM_EV_REFRESH && from_rpf)
		ASK(r->told == PIM_DM_TOLD_PRUNE);
	/* which holds it in force for as long as a new one */
	if (router && ev->type == PIM_DM_EV_REFRESH && from_rpf && ev->prune_indicator)
		ASK(r->told == PIM_DM_TOLD_NOTHING || r->until == facts->holdtime);

	/* the end of the packets sends no Prune of its own */
	if (!facts->alive && ev->type == PIM_DM_EV_LOOK && same &&
	    before->told != PIM_DM_TOLD_GRAFT)
		ASK(act->msg != PIM_DM_MSG_PRUNE);
	ASK(act->forget == (!facts->alive && r->told == PIM_DM_TOLD_NOTHING && !r->join &&
			    !r->pruned[0] && !r->pruned[1]));

	/* a State Refresh is that of the source's router, or handed on */
	if (act->refresh) {
		ASK(r->refresh || (ev->type == PIM_DM_EV_REFRESH && from_rpf && ev->goes_on));
		for (int i = 0; i < N_IFS; i++)
			if (in_force(r, i) && !facts->ifs[i].lost)
				ASK(r->pruned[i] >= r->hold[i]);
	}
	if (ev->vif >= 0 && ev->vif < N_IFS &&
	    (ev->type == PIM_DM_EV_GRAFT || ev->type == PIM_DM_EV_JOIN ||
	     ev->type == PIM_DM_EV_NEIGHBOR))
		ASK(!r->pruned[ev->vif] && !act->echo[ev->vif]);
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
		for (int from = 2; from < 4; from++)
			for (int hold = 0; hold < 4; hold++)
				ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_PRUNE,
								 .vif = vif,
								 .from = addr(from),
								 .holdtime = hold };
		for (int to = 1; to < 3; to++) {
			/* that of the neighbor itself is an echo, 3 is another router */
			for (int from = 1; from < 4; from += 2)
				ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_SEE_PRUNE,
								 .vif = vif,
								 .from = addr(from),
								 .to = addr(to),
								 .holdtime = 3 };
			ev[n++] = (struct pim_dm_event){ .type = PIM_DM_EV_SEE_JOIN,
							 .vif = vif,
							 .to = addr(to) };
		}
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
	struct pim_dm_event ev[64];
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
	int n_if_facts = moves ? 4 : (int)array_size(if_facts);
	struct rec rec = {};
	struct set seen;
	size_t n;

	set_init(&seen, sizeof(rec));
	set_add(&seen, &rec);
	for (size_t at = 0; at < seen.n && !(fault && n_bad); at++) {
		/* iif 0 or 1 or none, from 1 or 2, at the source or not, a Join waits or not */
		for (int way = 0; way < (moves ? 9 : 4); way++)
			for (int around = 0; around < n_if_facts * n_if_facts * 4; around++) {
				int f = around / 4;

				facts.dense = around & 1;
				facts.alive = around & 2;
				if (moves) {
					facts.iif = way == 8 ? PIM_DM_NO_VIF : way & 1;
					facts.rpf = addr(way == 8 ? 0 : way & 2 ? 2 : 1);
					facts.connected = way != 8 && way & 4;
					facts.join_delay = 1;
				} else {
					facts.iif = 0;
					facts.rpf = addr(1);
					facts.connected = way & 1;
					facts.join_delay = way & 2;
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

/* -------- routers behind one interface -------- */

/*
 * The source is at A, and B is behind it, with C on the same LAN or alone. Each
 * of them can have a member. How long things last, in ticks: the defaults are 210,
 * 210 and 60 seconds, 3 seconds for a Prune and up to 2.5 for a Join.
 */
static struct {
	int behind;
	int hold, alive, refresh, wait;
	/* a router can leave, so it matters who sent a Prune */
	bool leaves;
} world;

#define QUEUE 2

enum { AT_A, AT_B, AT_C, N_AT };

enum wire {
	W_NONE = 0,
	/* of A */
	W_ACK_B,
	W_ACK_C,
	W_REFRESH,
	W_REFRESH_PRUNED,
	/* of each router. That of A is the echo, for itself */
	W_PRUNE,
	W_JOIN,
	/* of B and C, for A alone */
	W_GRAFT,
};

struct router_state {
	struct rec rec;
	/* the group is dense at this router */
	int8_t dense;
	/* it has the (S,G), and packets came within that time */
	int8_t exists, alive;
	/* when it looks again */
	int8_t next;
	/* it has a member, and that one heard the last packet */
	int8_t member, heard;
	/* how long its next Join waits */
	int8_t delay;
	/* it can have missed a Prune that waits: it did not have the flow then */
	int8_t missed;
	/* it left the LAN */
	int8_t gone;
};

struct net {
	struct router_state at[N_AT];
	int8_t source;
	/* what is on its way, by its sender */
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
	/* no room: lost, for the member of each router */
	for (int at = AT_B; at < N_AT; at++)
		net->at[at].heard = 0;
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
		.holdtime = world.hold,
		.graft_period = 1,
		.refresh_period = world.refresh,
		.join_delay = rs->delay,
		.n_ifs = N_IFS,
	};
	struct pim_dm_actions act;
	int neighbors = 0;

	if (!rs->exists)
		return;
	for (int i = AT_B; at == AT_A && i <= world.behind; i++) {
		if (net->at[i].gone)
			continue;
		facts.ifs[1].only = addr(neighbors++ ? 0 : i + 1);
	}
	facts.ifs[1].flood = neighbors;
	facts.ifs[1].override = neighbors > 1 ? world.wait : 0;
	facts.ifs[1].member = rs->member;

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
	if (act.echo[1])
		wire_put(net, at, W_PRUNE);
	if (act.refresh && at == AT_A)
		wire_put(net, at, in_force(&rs->rec, 1) ? W_REFRESH_PRUNED : W_REFRESH);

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

	if (rs->gone || (!rs->exists && !rs->dense))
		return false;
	rs->exists = 1;
	rs->alive = world.alive;
	ask_router(net, at, &ev);
	return pim_dm_why_output(rs->rec.why[1]);
}

/* What the message means to a router. None when that is false. */
static bool message_for(struct net *net, enum wire msg, int from, int at, struct pim_dm_event *ev)
{
	struct router_state *rs = &net->at[at];

	*ev = (struct pim_dm_event){
		.vif = at == AT_A ? 1 : 0,
		.from = addr(from + 1),
		.to = addr(1),
	};
	if (rs->gone)
		return false;
	if (at == AT_A && !world.leaves)
		ev->from = addr(AT_B + 1);
	switch (msg) {
	case W_NONE:
		return false;
	case W_ACK_B:
	case W_ACK_C:
		ev->type = PIM_DM_EV_GRAFT_ACK;
		return at == (msg == W_ACK_B ? AT_B : AT_C);
	case W_REFRESH_PRUNED:
		if (!rs->exists && rs->dense && fault != F_REFRESH_DROPPED) {
			rs->exists = 1;
			rs->alive = 0;
		}
		ev->prune_indicator = true;
		ev->type = PIM_DM_EV_REFRESH;
		return true;
	case W_REFRESH:
		ev->type = PIM_DM_EV_REFRESH;
		return true;
	case W_PRUNE:
		ev->type = at == AT_A ? PIM_DM_EV_PRUNE : PIM_DM_EV_SEE_PRUNE;
		ev->holdtime = world.hold;
		return true;
	case W_JOIN:
		ev->type = at == AT_A ? PIM_DM_EV_JOIN : PIM_DM_EV_SEE_JOIN;
		return true;
	case W_GRAFT:
		ev->type = PIM_DM_EV_GRAFT;
		return at == AT_A;
	}
	return false;
}

/* The next message from there arrives at each of these routers, a bit for each. */
static void arrive(struct net *net, int from, int at_these)
{
	enum wire msg = wire_get(net, from);
	struct pim_dm_event ev;

	for (int at = AT_A; at <= world.behind; at++) {
		if (at == from || !message_for(net, msg, from, at, &ev))
			continue;
		if (!(at_these & (1 << at))) {
			for (int i = AT_B; i < N_AT; i++)
				net->at[i].heard = 0;
			continue;
		}
		if (at != AT_A && msg == W_PRUNE && !net->at[at].exists)
			net->at[at].missed = world.wait;
		if (msg == W_GRAFT)
			wire_put(net, AT_A, from == AT_B ? W_ACK_B : W_ACK_C);
		ask_router(net, at, &ev);
	}
}

#define AT_ALL ((1 << N_AT) - 1)

static bool on_wire(const struct net *net)
{
	return net->wire[AT_A][0] || net->wire[AT_B][0] || net->wire[AT_C][0];
}

static void all_arrive(struct net *net)
{
	while (on_wire(net))
		for (int from = N_AT - 1; from >= AT_A; from--)
			arrive(net, from, AT_ALL);
}

/* One tick, and one packet of the source. True when A sent it on. */
static bool tick(struct net *net)
{
	bool sent;

	for (int at = 0; at < N_AT; at++) {
		struct router_state *rs = &net->at[at];
		bool due;

		rs->missed -= !!rs->missed;
		if (!rs->exists)
			continue;
		rec_later(&rs->rec, 1);
		due = rs->next && !--rs->next;
		due |= rs->alive && !--rs->alive;
		if (due)
			look(net, at);
	}
	sent = net->source && packet(net, AT_A);
	for (int at = AT_B; at <= world.behind; at++)
		net->at[at].heard = sent && packet(net, at) && net->at[at].member &&
				    !net->at[at].missed;
	return sent;
}

/* What can happen. The same number is the same thing in each state. */
enum {
	DO_TICK,
	DO_SOURCE,
	DO_MEMBER_B,
	DO_MEMBER_C,
	DO_DELAY_B,
	DO_DELAY_C,
	DO_ARRIVE_A,
	DO_ARRIVE_B,
	DO_ARRIVE_C,
	DO_KIND_A,
	DO_KIND_B,
	DO_KIND_C,
	DO_RESTART_A,
	DO_RESTART_B,
	DO_RESTART_C,
	DO_LEAVE_B,
	DO_LEAVE_C,
	/* by sender, and who does not hear it: a bit for each of the others */
	DO_LOSE,
	N_DO = DO_LOSE + N_AT * AT_ALL
};

enum trouble { T_NONE, T_LEAVES, T_CHANGES, T_LOSSES };

/* The flow is not there for a reason of its own from now on. */
static void not_heard(struct net *net, int at)
{
	for (int i = AT_B; i < N_AT; i++)
		if (at == AT_A || at == i)
			net->at[i].heard = 0;
}

/* It knows nothing of the flow, and one that is there is a new neighbor of A. */
static void begin_anew(struct net *net, int at, bool gone)
{
	static const struct pim_dm_event new_neighbor = { .type = PIM_DM_EV_NEIGHBOR, .vif = 1 };
	struct router_state *rs = &net->at[at];

	*rs = (struct router_state){ .dense = rs->dense,
				     .member = rs->member,
				     .delay = rs->delay,
				     .missed = world.wait,
				     .gone = gone };
	if (gone)
		look(net, AT_A);
	else if (at != AT_A)
		ask_router(net, AT_A, &new_neighbor);
}

static bool act_on(struct net *net, int what, enum trouble trouble)
{
	int at;

	/*
	 * Two routers behind have many states. B and C are alike, so C alone changes
	 * in itself, and where messages get lost none does and the source goes on.
	 */
	if (world.behind > 1 && (what == DO_KIND_B || what == DO_RESTART_B))
		return false;
	if (world.behind > 1 && trouble == T_LOSSES &&
	    ((what >= DO_KIND_A && what <= DO_RESTART_C) || (what == DO_SOURCE && net->source)))
		return false;

	switch (what) {
	case DO_TICK: {
		struct net before = *net;

		/* a message takes less than a tick */
		if (on_wire(net))
			return false;
		tick(net);
		/* who has the flow misses no packet, whatever another router does */
		for (at = AT_B; at < N_AT; at++)
			ASK(!before.at[at].heard || net->at[at].heard || trouble == T_LOSSES);
		break;
	}
	case DO_SOURCE:
		net->source = !net->source;
		not_heard(net, AT_A);
		break;
	case DO_MEMBER_B:
	case DO_MEMBER_C:
		at = what - DO_MEMBER_B + AT_B;
		if (at > world.behind)
			return false;
		net->at[at].member = !net->at[at].member;
		not_heard(net, at);
		look(net, at);
		break;
	case DO_DELAY_B:
	case DO_DELAY_C:
		/* it matters where another router can prune */
		if (!world.wait || trouble == T_LOSSES)
			return false;
		net->at[what - DO_DELAY_B + AT_B].delay ^= 1;
		break;
	case DO_KIND_A:
	case DO_KIND_B:
	case DO_KIND_C:
		at = what - DO_KIND_A;
		if (trouble < T_CHANGES || at > world.behind)
			return false;
		net->at[at].dense = !net->at[at].dense;
		net->at[at].missed = world.wait;
		not_heard(net, at);
		look(net, at);
		break;
	case DO_ARRIVE_A:
	case DO_ARRIVE_B:
	case DO_ARRIVE_C:
		if (!net->wire[what - DO_ARRIVE_A][0])
			return false;
		arrive(net, what - DO_ARRIVE_A, AT_ALL);
		break;
	case DO_RESTART_A:
	case DO_RESTART_B:
	case DO_RESTART_C:
		at = what - DO_RESTART_A;
		if (trouble < T_CHANGES || !net->at[at].exists)
			return false;
		not_heard(net, at);
		begin_anew(net, at, false);
		break;
	case DO_LEAVE_B:
	case DO_LEAVE_C:
		at = what - DO_LEAVE_B + AT_B;
		if (trouble != T_LEAVES || at > world.behind)
			return false;
		begin_anew(net, at, !net->at[at].gone);
		break;
	default:
		what -= DO_LOSE;
		at = what / AT_ALL;
		if (trouble < T_LOSSES || !net->wire[at][0] ||
		    (what % AT_ALL) & ((1 << at) | ~((2 << world.behind) - 1)))
			return false;
		arrive(net, at, what % AT_ALL);
		break;
	}
	if (trouble < T_LOSSES) {
		all_arrive(net);
	} else {
		/* the flow can be gone with any message */
		for (at = AT_B; at < N_AT; at++)
			net->at[at].heard = net->at[at].missed = 0;
	}
	return true;
}

/*
 * From here on the source and the members are so, the group is dense, each router is
 * there, nothing is lost.
 */
static void settle(struct net *net, bool source, bool at_b, bool at_c)
{
	net->source = source;
	net->at[AT_B].member = at_b;
	net->at[AT_C].member = at_c;
	for (int at = 0; at <= world.behind; at++) {
		net->at[at].dense = 1;
		if (net->at[at].gone)
			begin_anew(net, at, false);
		look(net, at);
	}
	all_arrive(net);
}

/* The Join of B against the Prune of C gets lost: the echo of A brings the next one. */
static void ask_lost_join(const struct net *from)
{
	struct net net = *from;
	bool lost = false;

	settle(&net, true, true, true);
	tick(&net);
	all_arrive(&net);
	net.at[AT_C].member = 0;
	look(&net, AT_C);
	for (int t = 0; t < 2 * world.hold; t++) {
		while (on_wire(&net)) {
			for (int at = N_AT - 1; at >= AT_A; at--) {
				bool lose = !lost && net.wire[at][0] == W_JOIN;

				arrive(&net, at, lose ? 0 : AT_ALL);
				lost |= lose;
			}
		}
		tick(&net);
		if (t > world.wait + 1)
			ASK(net.at[AT_B].heard);
	}
	ASK(lost);
}

static void ask_promises(const struct net *from, int soon)
{
	struct net net;
	bool sent;

	/* who wants the flow gets it soon, and then without a gap, one of them or both */
	for (int members = 1; members < (1 << world.behind); members++) {
		net = *from;
		settle(&net, true, members & 1, members & 2);
		for (int t = 0; t < soon + 2 * world.hold; t++) {
			tick(&net);
			all_arrive(&net);
			if (t < soon)
				continue;
			ASK(net.at[AT_B].heard || net.at[AT_B].missed || !(members & 1));
			ASK(net.at[AT_C].heard || net.at[AT_C].missed || !(members & 2));
		}
	}

	/* who does not is spared, for as long as the source sends */
	net = *from;
	settle(&net, true, false, false);
	for (int t = 0; t < 4 * world.hold; t++) {
		sent = tick(&net);
		all_arrive(&net);
		if (t > 2 * world.hold)
			ASK(!sent);
	}

	/* the end of the source leaves nothing behind */
	net = *from;
	settle(&net, false, from->at[AT_B].member, from->at[AT_C].member);
	for (int t = 0; t < world.alive + world.hold + world.refresh + world.wait; t++) {
		tick(&net);
		all_arrive(&net);
	}
	for (int at = 0; at < N_AT; at++)
		ASK(!net.at[at].exists && !net.at[at].next && !net.at[at].rec.kind);
}

/*
 * The flow is there with the second packet at the latest when nothing but the
 * source and the members come and go. A router that comes to the LAN did not hear a
 * Prune that waits there, and learns of it with the echo. A router that lost the flow with a change
 * of the group or a restart hears of its Prune with the next State Refresh, and
 * where messages get lost the end of the hold time is the last resort.
 */
static size_t ask_network(enum trouble trouble)
{
	const int soon[] = {
		[T_NONE] = 1,
		[T_LEAVES] = world.wait + 1,
		[T_CHANGES] = world.refresh + (world.wait ? 1 : 0),
		[T_LOSSES] = world.hold,
	};
	struct net net = {};
	struct set seen;
	size_t n;

	n_prune_at_end = 0;
	world.leaves = trouble == T_LEAVES;
	for (int at = 0; at <= world.behind; at++)
		net.at[at].dense = 1;
	set_init(&seen, sizeof(net));
	set_add(&seen, &net);
	for (size_t at = 0; at < seen.n && !(fault && n_bad); at++) {
		ask_promises(set_at(&seen, at), soon[trouble]);
		if (world.wait && trouble == T_NONE)
			ask_lost_join(set_at(&seen, at));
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
		[T_NONE] = "",
		[T_LEAVES] = ", routers that leave",
		[T_CHANGES] = ", changes",
		[T_LOSSES] = ", changes and losses",
	};
	size_t n;

	n = ask_one_router(false);
	if (!quiet)
		printf("one router: %zu records\n", n);
	n = ask_one_router(true);
	if (!quiet)
		printf("one router, other ways to the source: %zu records\n", n);
	for (int behind = 1; behind <= 2; behind++) {
		world.behind = behind;
		world.wait = behind > 1 ? 2 : 0;
		world.hold = world.alive = behind > 1 ? 4 : 7;
		world.refresh = 2;
		for (enum trouble trouble = T_NONE; trouble <= T_LOSSES; trouble++) {
			if (quiet && n_bad)
				return;
			n = ask_network(trouble);
			if (!quiet)
				printf("%d behind the router of the source%s: %zu states\n",
				       behind, names[trouble], n);
		}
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
