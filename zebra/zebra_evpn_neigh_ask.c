// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the host of an address at an Ethernet segment is asked, decided without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "zebra/zebra_evpn_neigh_ask.h"

/* What comes back about the question of now is for nobody any more */
static void give_up(struct zask *ask)
{
	ask->state = ZASK_NONE;
	ask->decides = false;
	ask->overtaken = false;
	ask->number = 0;
}

static void due(struct zask *ask, const struct zask_facts *facts, struct zask_do *todo)
{
	ask->state = ZASK_DUE;
	ask->number = facts->fresh;
	todo->queue = true;
}

/* An answer would tell this node something */
static bool matters(const struct zask_facts *facts)
{
	return facts->shared && facts->in_reach && !facts->peer_active;
}

static bool wanted(const struct zask *ask, const struct zask_facts *facts)
{
	return matters(facts) && facts->silent && (ask->over || !ask->unanswered);
}

/* The question follows from the facts, whatever the event was */
static void settle(struct zask *ask, const struct zask_facts *facts, struct zask_do *todo)
{
	const bool held = todo->hold || (facts->held && !todo->hold_ends);

	/* that nobody was heard by a port that is down says nothing */
	if (!facts->in_reach)
		ask->unanswered = false;
	/* nobody can answer the question that would decide */
	if (ask->over && held && !facts->in_reach)
		todo->hold_ends = true;
	if (!held || todo->hold_ends)
		ask->own = false;
	if (!held || todo->hold_ends || facts->peer_active)
		ask->over = false;

	switch (ask->state) {
	case ZASK_NONE:
		break;
	case ZASK_DUE:
	case ZASK_TURN:
		if (!wanted(ask, facts))
			give_up(ask);
		break;
	case ZASK_OUT:
	case ZASK_WAITS:
		if (!matters(facts))
			give_up(ask);
		break;
	}
	if (ask->state != ZASK_NONE || !wanted(ask, facts))
		return;
	due(ask, facts, todo);
}

static void no_answer(struct zask *ask, const struct zask_facts *facts, struct zask_do *todo)
{
	const bool decides = ask->state == ZASK_OUT && ask->decides;

	ask->unanswered = true;
	if (facts->active) {
		todo->own_ends = true;
		todo->hold = facts->shared && !facts->peer_active;
		ask->own = todo->hold;
		ask->over = false;
	} else if (decides && ask->over) {
		todo->hold_ends = true;
	}
	/* the operation is on its way still, and what comes of it is not known yet */
	if (ask->state == ZASK_TURN)
		ask->overtaken = true;
	else if (ask->state != ZASK_NONE)
		give_up(ask);
}

/* An operation with a question has ended */
static void operation_over(struct zask *ask, const struct zask_facts *facts, enum zask_event event,
			   struct zask_do *todo)
{
	if (event == ZASK_EV_FAILED) {
		give_up(ask);
		due(ask, facts, todo);
		todo->later = true;
	} else if (ask->overtaken) {
		give_up(ask);
	} else {
		ask->state = event == ZASK_EV_SENT ? ZASK_OUT : ZASK_WAITS;
	}
}

struct zask_do zask_step(struct zask *ask, const struct zask_facts *facts, enum zask_event event,
			 uint32_t number)
{
	struct zask_do todo = {};

	switch (event) {
	case ZASK_EV_FACTS:
		/* the kernel has told what it found out */
		if (ask->state == ZASK_WAITS && facts->silent)
			give_up(ask);
		break;
	case ZASK_EV_TURN:
		if (ask->state != ZASK_DUE || !wanted(ask, facts))
			break;
		ask->state = ZASK_TURN;
		ask->decides = ask->over;
		todo.ask = true;
		break;
	case ZASK_EV_SENT:
	case ZASK_EV_LEFT:
	case ZASK_EV_FAILED:
		if (ask->state != ZASK_TURN || ask->number != number)
			return todo;
		operation_over(ask, facts, event, &todo);
		break;
	case ZASK_EV_LATE:
		if (ask->state == ZASK_OUT || ask->state == ZASK_WAITS)
			give_up(ask);
		break;
	case ZASK_EV_ANSWERED:
		give_up(ask);
		ask->over = false;
		ask->unanswered = false;
		break;
	case ZASK_EV_NO_ANSWER:
		no_answer(ask, facts, &todo);
		break;
	case ZASK_EV_ENDED:
		give_up(ask);
		ask->unanswered = false;
		todo.own_ends = facts->active;
		todo.hold_ends = facts->held && ask->own;
		break;
	case ZASK_EV_HOLD_OVER:
		/* the host answers here, or a peer says so: nobody needs the word */
		if (facts->active || !matters(facts))
			todo.hold_ends = facts->held;
		else
			ask->over = facts->held;
		break;
	case ZASK_EV_PEER_LESS:
		ask->unanswered = false;
		break;
	}
	settle(ask, facts, &todo);
	return todo;
}

enum zaddr_host zask_host(enum zaddr_host was, enum zask_event event, bool there,
			  const struct zask_do *todo)
{
	if (!there && (event == ZASK_EV_NO_ANSWER || event == ZASK_EV_ENDED))
		return ZADDR_HOST_NONE;
	/* one that has only claimed the address is a silent host from now on */
	if (todo->own_ends || (event == ZASK_EV_NO_ANSWER && was == ZADDR_HOST_CLAIMED))
		return ZADDR_HOST_OLD;
	return was;
}
