// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What dense mode decides for one (S,G): see pim_dm_flow.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "pimd/pim_dm_flow.h"

const char *pim_dm_why2str(enum pim_dm_why why)
{
	switch (why) {
	case PIM_DM_NOBODY:
		return "nobody";
	case PIM_DM_RPF:
		return "RPF";
	case PIM_DM_PRUNED:
		return "pruned";
	case PIM_DM_LOST:
		return "assert lost";
	case PIM_DM_FLOOD:
		return "flood";
	case PIM_DM_JOIN:
		return "join";
	case PIM_DM_MEMBER:
		return "member";
	}
	return "?";
}

bool pim_dm_flow_has_output(const struct pim_dm_flow *flow)
{
	for (int i = 0; i < flow->n_ifs; i++)
		if (pim_dm_why_output(flow->ifs[i].why))
			return true;
	return false;
}

static void tell_nothing(struct pim_dm_flow *flow)
{
	flow->told = PIM_DM_TOLD_NOTHING;
	flow->told_until = 0;
	flow->graft_again = 0;
}

/* It has no Prune against this router, or a Graft goes out against it. */
static void no_join(struct pim_dm_flow *flow)
{
	flow->join_at = 0;
}

static void tell_prune(struct pim_dm_flow *flow, const struct pim_dm_facts *facts, int64_t now,
		       struct pim_dm_actions *act)
{
	flow->told = PIM_DM_TOLD_PRUNE;
	flow->told_until = now + facts->holdtime;
	flow->graft_again = 0;
	act->msg = PIM_DM_MSG_PRUNE;
}

/* The end of the Prune that it takes back is with the caller. */
static void tell_graft(struct pim_dm_flow *flow, const struct pim_dm_facts *facts, int64_t now,
		       struct pim_dm_actions *act)
{
	flow->told = PIM_DM_TOLD_GRAFT;
	flow->graft_again = now + facts->graft_period;
	act->msg = PIM_DM_MSG_GRAFT;
}

static void wait_ends(struct pim_dm_if *dif)
{
	dif->pending_until = 0;
	dif->pending_from = PIMADDR_ANY;
}

static void prune_ends(struct pim_dm_if *dif)
{
	wait_ends(dif);
	dif->pruned_until = 0;
	dif->holdtime = 0;
}

/*
 * The router that sent the Prune is the only one left. Another one that is left
 * alone still has the time of the wait for its Join.
 */
static bool nobody_answers(const struct pim_dm_if *dif, const struct pim_dm_if_facts *f)
{
	return dif->pending_until && !pim_addr_cmp(dif->pending_from, f->only);
}

/*
 * What the time ended. A Prune that waited is in force from then on, and ends
 * when its hold time is over since it arrived (4.4.2.2, "PPT Expires"). A Graft
 * without an answer ends too: a Prune that the neighbor still had is over by
 * itself, and it floods again.
 */
static void take_time(struct pim_dm_flow *flow, const struct pim_dm_facts *facts, int64_t now)
{
	if (flow->told != PIM_DM_TOLD_NOTHING && flow->told_until <= now)
		tell_nothing(flow);

	for (int i = 0; i < facts->n_ifs; i++) {
		struct pim_dm_if *dif = &flow->ifs[i];

		if (dif->pending_until <= now || nobody_answers(dif, &facts->ifs[i]))
			wait_ends(dif);
		if (dif->pruned_until && dif->pruned_until <= now)
			prune_ends(dif);
	}
}

static bool from_rpf_neighbor(const struct pim_dm_flow *flow, const struct pim_dm_event *ev)
{
	return ev->vif == flow->iif && !pim_addr_cmp(ev->from, flow->rpf);
}

/* A message of another router of the LAN for the same RPF neighbor. */
static bool to_rpf_neighbor(const struct pim_dm_flow *flow, const struct pim_dm_event *ev)
{
	return ev->vif == flow->iif && !pim_addr_cmp(ev->to, flow->rpf);
}

static void join_later(struct pim_dm_flow *flow, const struct pim_dm_facts *facts, int64_t now)
{
	if (!flow->join_at)
		flow->join_at = now + facts->join_delay;
}

/* What a message changes before the outputs are decided. */
static void take_event(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
		       const struct pim_dm_event *ev, int64_t now)
{
	struct pim_dm_if *dif = NULL;

	if (ev->vif >= 0 && ev->vif < facts->n_ifs)
		dif = &flow->ifs[ev->vif];

	switch (ev->type) {
	case PIM_DM_EV_LOOK:
	case PIM_DM_EV_PACKET:
		break;
	case PIM_DM_EV_PRUNE:
		if (!dif || !ev->holdtime)
			break;
		if (!facts->ifs[ev->vif].override) {
			wait_ends(dif);
		} else if (!dif->pruned_until) {
			dif->pending_until = now + facts->ifs[ev->vif].override;
			dif->pending_from = ev->from;
		}
		if (now + ev->holdtime > dif->pruned_until) {
			dif->pruned_until = now + ev->holdtime;
			dif->holdtime = ev->holdtime;
		}
		break;
	case PIM_DM_EV_NEIGHBOR:
	case PIM_DM_EV_JOIN:
	case PIM_DM_EV_GRAFT:
		if (dif)
			prune_ends(dif);
		break;
	case PIM_DM_EV_GRAFT_ACK:
		if (flow->told == PIM_DM_TOLD_GRAFT && from_rpf_neighbor(flow, ev))
			tell_nothing(flow);
		break;
	case PIM_DM_EV_REFRESH:
		if (!from_rpf_neighbor(flow, ev))
			break;
		if (ev->prune_indicator) {
			join_later(flow, facts, now);
			if (flow->told != PIM_DM_TOLD_NOTHING)
				flow->told_until = now + facts->holdtime;
		} else if (flow->told == PIM_DM_TOLD_GRAFT) {
			tell_nothing(flow);
		}
		break;
	case PIM_DM_EV_SEE_PRUNE:
		if (!to_rpf_neighbor(flow, ev))
			break;
		join_later(flow, facts, now);
		/*
		 * 4.4.1.2: the neighbor keeps the Prune that ends last. Its echo is
		 * none of them, it says how long the neighbor itself would ask for.
		 */
		if (flow->told == PIM_DM_TOLD_PRUNE && pim_addr_cmp(ev->from, flow->rpf))
			flow->told_until = MAX(flow->told_until, now + ev->holdtime);
		break;
	case PIM_DM_EV_SEE_JOIN:
		if (to_rpf_neighbor(flow, ev))
			no_join(flow);
		break;
	}
}

static enum pim_dm_why decide_if(const struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
				 int vif)
{
	const struct pim_dm_if_facts *f = &facts->ifs[vif];

	if (vif == facts->iif)
		return PIM_DM_RPF;
	if (facts->iif == PIM_DM_NO_VIF)
		return PIM_DM_NOBODY;
	if (f->member)
		return PIM_DM_MEMBER;
	if (f->join)
		return f->lost ? PIM_DM_LOST : PIM_DM_JOIN;
	if (f->flood) {
		if (pim_dm_if_pruned(&flow->ifs[vif]))
			return PIM_DM_PRUNED;
		return f->lost ? PIM_DM_LOST : PIM_DM_FLOOD;
	}
	return PIM_DM_NOBODY;
}

static bool decide_outputs(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
			   struct pim_dm_actions *act)
{
	int n = MAX(flow->n_ifs, facts->n_ifs);
	bool has = false;

	for (int i = 0; i < n; i++) {
		struct pim_dm_if *dif = &flow->ifs[i];
		enum pim_dm_why why = PIM_DM_NOBODY;

		/* a Prune is that of a neighbor who gets the flood */
		if (i >= facts->n_ifs || i == facts->iif || !facts->ifs[i].flood)
			prune_ends(dif);
		if (i < facts->n_ifs)
			why = decide_if(flow, facts, i);

		if (pim_dm_why_output(why) != pim_dm_why_output(dif->why))
			act->changed = true;
		dif->why = why;
		has |= pim_dm_why_output(why);
	}
	flow->n_ifs = facts->n_ifs;
	return has;
}

/*
 * The message to the RPF neighbor. The first output brings a Graft also without
 * a Prune that is noted here: the neighbor may have one in force from before the
 * flow was dense, or that a State Refresh kept there. A packet that makes the
 * flow shows that it has none. One that is dense from now on, and whose packets
 * are for nobody, is pruned at once.
 *
 * A Join goes out while there is an output and the neighbor has a Prune, that of
 * another router or one that a State Refresh tells of (4.4.1.1, "See Prune"). It
 * waits a random time, and one that another router sends first is enough.
 */
static void tell_neighbor(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
			  const struct pim_dm_event *ev, int64_t now, bool had, bool has,
			  bool fresh, struct pim_dm_actions *act)
{
	bool refresh = ev->type == PIM_DM_EV_REFRESH && from_rpf_neighbor(flow, ev);
	bool floods = fresh && ev->type == PIM_DM_EV_PACKET;

	if (facts->connected || facts->iif == PIM_DM_NO_VIF) {
		tell_nothing(flow);
		no_join(flow);
		return;
	}

	if (has) {
		if (flow->told == PIM_DM_TOLD_PRUNE) {
			tell_graft(flow, facts, now, act);
		} else if (flow->told == PIM_DM_TOLD_GRAFT) {
			if (flow->graft_again <= now)
				tell_graft(flow, facts, now, act);
		} else if (!had && !floods) {
			flow->told_until = now + facts->holdtime;
			tell_graft(flow, facts, now, act);
		}
		if (act->msg == PIM_DM_MSG_GRAFT) {
			no_join(flow);
		} else if (flow->join_at && flow->join_at <= now) {
			no_join(flow);
			act->msg = PIM_DM_MSG_JOIN;
		}
		return;
	}

	no_join(flow);

	if (flow->told == PIM_DM_TOLD_PRUNE)
		return;
	if (flow->told == PIM_DM_TOLD_GRAFT || ev->type == PIM_DM_EV_PACKET ||
	    ((had || fresh) && facts->alive)) {
		tell_prune(flow, facts, now, act);
	} else if (refresh) {
		tell_prune(flow, facts, now, act);
		/* it has one in force, and said so */
		if (ev->prune_indicator)
			act->msg = PIM_DM_MSG_NONE;
	}
}

/* A State Refresh that goes out holds the Prunes in force that it tells of. */
static void decide_refresh(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
			   const struct pim_dm_event *ev, int64_t now, struct pim_dm_actions *act)
{
	if (facts->connected && facts->alive && facts->iif != PIM_DM_NO_VIF) {
		if (flow->refresh_at <= now) {
			flow->refresh_at = now + facts->refresh_period;
			act->refresh = true;
		}
	} else {
		flow->refresh_at = 0;
		act->refresh = ev->type == PIM_DM_EV_REFRESH && ev->goes_on &&
			       from_rpf_neighbor(flow, ev);
	}

	if (!act->refresh)
		return;
	for (int i = 0; i < facts->n_ifs; i++) {
		struct pim_dm_if *dif = &flow->ifs[i];

		if (pim_dm_if_pruned(dif) && !facts->ifs[i].lost)
			dif->pruned_until = MAX(dif->pruned_until, now + dif->holdtime);
	}
}

static int64_t earlier(int64_t a, int64_t b)
{
	if (!a || !b)
		return a ? a : b;
	return MIN(a, b);
}

static int64_t next_look(const struct pim_dm_flow *flow, const struct pim_dm_facts *facts)
{
	int64_t next = earlier(flow->refresh_at, earlier(flow->told_until, flow->graft_again));

	next = earlier(next, flow->join_at);
	for (int i = 0; i < facts->n_ifs; i++) {
		next = earlier(next, flow->ifs[i].pending_until);
		next = earlier(next, flow->ifs[i].pruned_until);
	}
	return next;
}

void pim_dm_flow_step(struct pim_dm_flow *flow, const struct pim_dm_facts *facts,
		      const struct pim_dm_event *ev, int64_t now, struct pim_dm_actions *act)
{
	bool fresh = false;
	bool moved = false;
	bool had, has;

	memset(act, 0, sizeof(*act));

	if (!facts->dense) {
		act->changed = flow->kind == PIM_DM_DENSE;
		memset(flow, 0, sizeof(*flow));
		return;
	}

	if (flow->kind != PIM_DM_DENSE) {
		memset(flow, 0, sizeof(*flow));
		flow->kind = PIM_DM_DENSE;
		act->changed = true;
		fresh = true;
	} else if (flow->iif != facts->iif || pim_addr_cmp(flow->rpf, facts->rpf)) {
		tell_nothing(flow);
		moved = true;
	}
	flow->iif = facts->iif;
	flow->rpf = facts->rpf;

	/* what went out before is no news for another neighbor */
	had = !moved && pim_dm_flow_has_output(flow);
	for (int i = 0; i < facts->n_ifs; i++)
		act->echo[i] = flow->ifs[i].pending_until;
	take_time(flow, facts, now);
	take_event(flow, facts, ev, now);
	has = decide_outputs(flow, facts, act);
	tell_neighbor(flow, facts, ev, now, had, has, fresh, act);
	decide_refresh(flow, facts, ev, now, act);
	/* 4.4.2.2: a Join that got lost on the LAN is sent once more for it */
	for (int i = 0; i < facts->n_ifs; i++)
		act->echo[i] &= facts->ifs[i].override && pim_dm_if_pruned(&flow->ifs[i]);

	act->next = next_look(flow, facts);
	/*
	 * Without packets only a Prune has a deadline, one of ours or of a neighbor.
	 * To forget that of a neighbor would flood it, and it does not say it twice.
	 */
	act->forget = !facts->alive && !act->next;
}
