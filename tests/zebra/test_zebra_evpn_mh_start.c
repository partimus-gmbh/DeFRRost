// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of a node that is new or was cut off, without I/O: every state that
 * the events below can lead to, and every event in each of them. zebra, bgpd, the
 * uplinks and the clock come in any order, the kernel refuses to put or to take a
 * mark, a link needs longer to go up, and zebra is killed after any op of a step.
 *
 * What is right is told by a second account of the same events: it knows what
 * happened to the node, and not what the step remembers.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_start.h"

/* one tick of the clock, and the longest hold */
#define TICK  1000
#define LIMIT 3

enum fault {
	FAULT_NONE,
	FAULT_MARK_NOT_ASKED,
	FAULT_ALWAYS_NEW,
	FAULT_WORD_NOT_HEARD,
	FAULT_WORD_BEGINS_A_HOLD,
	FAULT_NO_LIMIT,
	FAULT_LIMIT_FROM_THE_OUTAGE,
	FAULT_LIMIT_BEGINS_ANEW,
	FAULT_NO_HOLD_BEHIND_THE_UPLINKS,
	FAULT_UPLINKS_TAKEN_AWAY_HOLD,
	FAULT_UPLINKS_TAKEN_AWAY_FREE_A_NEW_NODE,
	FAULT_MARK_IN_THE_HOLD,
	FAULT_MARK_WHILE_CUT_OFF,
	FAULT_NOT_READY_IS_JUDGED,
	FAULT_NOT_ASKED_AGAIN,
	FAULT_LINKS_BEFORE_THE_MARK,
	FAULT_MARK_BEFORE_THE_LINKS,
	FAULT_LATE_MARK_NOT_SEEN,
	FAULT_LATE_MARK_ENDS_ANY_HOLD,
	FAULT_LIMIT_NOT_WAITED_FOR,
	FAULT_OLD_NODE_WAITS_FOR_THE_LIMIT,
	FAULT_LINKS_NOT_ASKED,
	FAULT_LINKS_NOT_HEARD,
	FAULT_NO_MARK_IS_TAKEN_FOR_ONE,
	FAULT_STALE_MARK_IS_TAKEN_FOR_NONE,
	FAULT_REFUSED_MARK_KEEPS_THE_PORT,
	FAULT_LATE_MARK_LEFT,
	FAULT_REMOVAL_WAITS,
	FAULT_REFUSED_IS_KNOWN,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_MARK_NOT_ASKED] = "fault: a new node is taken for an old one",
	[FAULT_ALWAYS_NEW] = "fault: a new zebra takes the node for new",
	[FAULT_WORD_NOT_HEARD] = "fault: the word of bgpd ends no hold",
	[FAULT_WORD_BEGINS_A_HOLD] = "fault: a word that is taken back begins a hold",
	[FAULT_NO_LIMIT] = "fault: a hold without a word never ends",
	[FAULT_LIMIT_FROM_THE_OUTAGE] = "fault: the time runs while no uplink is there",
	[FAULT_LIMIT_BEGINS_ANEW] = "fault: each question begins the time anew",
	[FAULT_NO_HOLD_BEHIND_THE_UPLINKS] = "fault: the ports open with the uplinks",
	[FAULT_UPLINKS_TAKEN_AWAY_HOLD] = "fault: an uplink that is none any more begins a hold",
	[FAULT_UPLINKS_TAKEN_AWAY_FREE_A_NEW_NODE] =
		"fault: such an uplink ends the hold of a new node",
	[FAULT_MARK_IN_THE_HOLD] = "fault: the mark comes in the hold",
	[FAULT_MARK_WHILE_CUT_OFF] = "fault: the mark stays while no uplink is there",
	[FAULT_NOT_READY_IS_JUDGED] = "fault: a verdict before all is read",
	[FAULT_NOT_ASKED_AGAIN] = "fault: nobody comes back at the limit",
	[FAULT_LINKS_BEFORE_THE_MARK] = "fault: the ports go down before the mark goes",
	[FAULT_MARK_BEFORE_THE_LINKS] = "fault: the mark comes before the ports are up",
	[FAULT_LATE_MARK_NOT_SEEN] = "fault: only the first segment is asked for a mark",
	[FAULT_LATE_MARK_ENDS_ANY_HOLD] = "fault: an old mark ends a hold for the uplinks",
	[FAULT_LIMIT_NOT_WAITED_FOR] = "fault: a verdict before the delay is read",
	[FAULT_OLD_NODE_WAITS_FOR_THE_LIMIT] = "fault: a node that serves waits for the delay",
	[FAULT_LINKS_NOT_ASKED] = "fault: the mark comes though a link is not up yet",
	[FAULT_LINKS_NOT_HEARD] = "fault: nobody looks when the last link is up",
	[FAULT_NO_MARK_IS_TAKEN_FOR_ONE] = "fault: a mark that was refused counts as put",
	[FAULT_STALE_MARK_IS_TAKEN_FOR_NONE] = "fault: a mark that stayed counts as taken",
	[FAULT_REFUSED_MARK_KEEPS_THE_PORT] = "fault: a mark that stays keeps the port up",
	[FAULT_REFUSED_IS_KNOWN] = "fault: a removal that was refused leaves the mark as known",
	[FAULT_REMOVAL_WAITS] = "fault: a mark that was not put delays the removal of another",
	[FAULT_LATE_MARK_LEFT] = "fault: the mark of a segment that comes later is left",
};

static enum fault fault;

static struct zevpn_start_answer step(struct zevpn_start *start, enum zevpn_start_event event,
				      struct zevpn_start_facts facts, int64_t now)
{
	const struct zevpn_start before = *start;
	struct zevpn_start_answer answer;

	if (fault == FAULT_MARK_NOT_ASKED)
		facts.marked = true;
	if (fault == FAULT_ALWAYS_NEW)
		facts.marked = false;
	if (fault == FAULT_WORD_NOT_HEARD)
		facts.routes_in = false;
	if (fault == FAULT_NO_LIMIT && facts.limit)
		facts.limit = INT32_MAX;
	if (fault == FAULT_NOT_READY_IS_JUDGED)
		facts.ready = true;
	if (fault == FAULT_LIMIT_NOT_WAITED_FOR)
		facts.limit_known = true;
	if (fault == FAULT_OLD_NODE_WAITS_FOR_THE_LIMIT &&
	    before.place == ZEVPN_START_NOT_JUDGED && !facts.limit_known)
		facts.ready = false;
	if (fault == FAULT_WORD_BEGINS_A_HOLD && before.place == ZEVPN_START_SERVES &&
	    !facts.routes_in)
		start->place = ZEVPN_START_HOLDS, start->since = now;
	if (fault == FAULT_LIMIT_BEGINS_ANEW && before.place == ZEVPN_START_HOLDS)
		start->since = now;
	if (before.place == ZEVPN_START_CUT_OFF) {
		if (fault == FAULT_NO_HOLD_BEHIND_THE_UPLINKS &&
		    facts.uplinks == ZEVPN_START_UPLINKS_GOOD)
			start->place = ZEVPN_START_SERVES, start->since = 0;
		if (facts.uplinks == ZEVPN_START_UPLINKS_NONE) {
			if (fault == FAULT_UPLINKS_TAKEN_AWAY_HOLD && !before.since)
				start->since = now;
			if (fault == FAULT_UPLINKS_TAKEN_AWAY_FREE_A_NEW_NODE)
				start->since = 0;
		}
	}
	if (fault == FAULT_LIMIT_FROM_THE_OUTAGE && before.place == ZEVPN_START_CUT_OFF &&
	    before.since && facts.uplinks == ZEVPN_START_UPLINKS_GOOD)
		start->place = ZEVPN_START_HOLDS;

	if (fault == FAULT_LATE_MARK_NOT_SEEN && before.place != ZEVPN_START_NOT_JUDGED)
		facts.marked = false;
	if (fault == FAULT_LATE_MARK_ENDS_ANY_HOLD && before.place == ZEVPN_START_HOLDS)
		start->is_new = true;

	if (fault == FAULT_NO_MARK_IS_TAKEN_FOR_ONE && before.op == ZEVPN_START_MARK_ON)
		event = ZEVPN_START_EV_DONE;
	if (fault == FAULT_STALE_MARK_IS_TAKEN_FOR_NONE && before.op == ZEVPN_START_MARK_OFF)
		event = ZEVPN_START_EV_DONE;
	if (fault == FAULT_LATE_MARK_LEFT && event == ZEVPN_START_EV_SEGMENT)
		event = ZEVPN_START_EV_LOOK;

	if (fault == FAULT_REMOVAL_WAITS && before.mark_at && before.refused == ZEVPN_START_MARK_ON)
		start->refused = ZEVPN_START_MARK_OFF;

	answer = zevpn_start_step(start, event, &facts, now);

	if (fault == FAULT_REMOVAL_WAITS && start->mark_at && event != ZEVPN_START_EV_FAILED)
		start->refused = before.refused;
	if (fault == FAULT_NOT_ASKED_AGAIN)
		answer.look_at = 0;
	return answer;
}

/* ---- the node ---- */

enum links {
	LINKS_UP,
	LINKS_DOWN,
	LINKS_RISE, /* set up is asked for, and not done yet */
};

#define NO_LOOK 7

struct node {
	/* what the kernel has: it outlives zebra */
	bool mark;
	uint8_t links;
	/* a second bond with the mark of an earlier zebra, whose segment comes later */
	bool late;
	/* it has come: whether its bond has the mark */
	bool late_mark;
	/* zebra: it runs, it has read all, what the step remembers */
	bool runs, ready;
	bool lines; /* the operator's text is read */
	uint8_t place;
	bool since_set;
	uint8_t since_ago; /* ticks */
	bool is_new;
	uint8_t ports, marks;
	uint8_t known; /* of the segment itself: what zebra has of its mark */
	uint8_t again; /* a refused mark: after this tick, or 2: now */
	bool refused_on;
	uint8_t look; /* the timer: in so many ticks, or NO_LOOK */
	/* around it */
	uint8_t uplinks;
	bool word;
	bool delay; /* startup-delay is LIMIT ticks, or 0 */

	/*
	 * The second account. The hosts are owed the first routes: the node is new, or
	 * zebra saw it cut off. owed_ago: since when the time runs. The kernel refused
	 * to put or to take a mark, so the next zebra can be wrong about it.
	 */
	bool owed;
	bool for_new; /* and not for the uplinks */
	bool runs_out;
	uint8_t owed_ago;
	bool lacks_mark, stale_mark;
};

enum event {
	EV_READ,
	EV_LINES,
	EV_KILLED,
	EV_STARTS,
	/* the first bond was made anew meanwhile, and the segment of an old one comes later */
	EV_STARTS_LATE,
	EV_LATE,
	EV_BOOT,
	EV_UPLINKS_NONE,
	EV_UPLINKS_GOOD,
	EV_UPLINKS_DOWN,
	EV_WORD_IN,
	EV_WORD_GONE,
	EV_TICK,
	EV_DELAY_SET,
	EV_DELAY_NONE,
	EV_RISEN, /* the links are up at last */
	EV_ASKED, /* for nothing */
	EV_MAX,
};

/* How one event goes: what the kernel refuses, and after how many ops zebra is killed. */
struct way {
	bool no_mark_on, no_mark_off, slow;
	unsigned int dies;
};

/* the mark goes, the ports hear, the links are asked, the mark comes */
#define OPS   4
#define NEVER (OPS + 1)

static bool failed;
static const char *failed_why;

static void check(bool ok, const char *why)
{
	if (ok || failed)
		return;
	failed = true;
	failed_why = why;
}

/* The times in a state are ticks before now: now is always the same. */
static const int64_t now = 100 * TICK;

static bool node_cut(const struct node *n)
{
	return n->uplinks == ZEVPN_START_UPLINKS_DOWN;
}

/* The kernel goes on with what it has. */
static void node_dies(struct node *n)
{
	/* the next zebra can take the node for new, and never for one that serves */
	check(!n->mark || !n->owed || n->stale_mark,
	      "a zebra that died left a mark at a held port");
	check(!n->mark || n->links == LINKS_UP || n->stale_mark,
	      "a zebra that died left a mark, and the port is not up");
	n->lacks_mark = !n->mark && !n->owed;
	n->runs = n->ready = n->lines = n->since_set = n->is_new = n->late = n->late_mark = false;
	n->place = ZEVPN_START_NOT_JUDGED;
	n->ports = ZEVPN_START_PORTS_LEFT;
	n->marks = n->known = ZEVPN_START_MARKS_NOT_KNOWN;
	n->since_ago = n->again = n->refused_on = 0;
	n->look = NO_LOOK;
	if (n->links == LINKS_RISE)
		n->links = LINKS_DOWN;
}

static void links_told(struct node *n, enum zevpn_start_ports ports, bool slow)
{
	/* no segment has its port yet */
	if (!n->ready)
		return;
	switch (ports) {
	case ZEVPN_START_PORTS_LEFT:
		break;
	case ZEVPN_START_PORTS_LEFT_CUT_OFF:
	case ZEVPN_START_PORTS_HELD:
	case ZEVPN_START_PORTS_CUT_OFF:
		n->links = LINKS_DOWN;
		break;
	case ZEVPN_START_PORTS_FREE:
		if (n->links == LINKS_DOWN)
			n->links = slow ? LINKS_RISE : LINKS_UP;
		break;
	}
}

static bool mark_written(struct node *n, bool on, bool refused)
{
	const enum zevpn_start_marks marks = on ? ZEVPN_START_MARKS_ON : ZEVPN_START_MARKS_OFF;

	if (n->known == marks && (on || !n->late_mark))
		return true;
	if (n->mark == on && (on || !n->late_mark)) {
		n->known = marks;
		return true;
	}
	if (refused) {
		n->stale_mark |= n->mark && !on;
		if (fault != FAULT_REFUSED_IS_KNOWN)
			n->known = ZEVPN_START_MARKS_NOT_KNOWN;
		return false;
	}
	n->known = marks;
	n->mark = on;
	n->late_mark &= on;
	n->stale_mark = false;
	return true;
}

/* One op of the step, as the daemon and the kernel do it. */
static bool node_does(struct node *n, enum zevpn_start_op op, const struct zevpn_start *start,
		      const struct way *way)
{
	switch (op) {
	case ZEVPN_START_MARK_OFF:
		if (fault == FAULT_LINKS_BEFORE_THE_MARK) {
			links_told(n, ZEVPN_START_PORTS_HELD, false);
			check(!n->mark || n->stale_mark, "the port goes down with the mark");
		}
		if (fault == FAULT_MARK_WHILE_CUT_OFF && start->place == ZEVPN_START_CUT_OFF)
			return true;
		return mark_written(n, false, way->no_mark_off);
	case ZEVPN_START_TELL_PORTS:
		if (fault == FAULT_MARK_BEFORE_THE_LINKS && start->ports == ZEVPN_START_PORTS_FREE)
			n->mark = true;
		if (fault == FAULT_MARK_IN_THE_HOLD && start->ports == ZEVPN_START_PORTS_HELD)
			n->mark = true;
		check(!n->mark || n->links == LINKS_UP || n->stale_mark ||
			      start->ports != ZEVPN_START_PORTS_FREE,
		      "the mark is there before the port is up");
		links_told(n, start->ports, way->slow);
		return true;
	case ZEVPN_START_ASK_RELEASED:
		return n->known == ZEVPN_START_MARKS_ON || n->links == LINKS_UP ||
		       fault == FAULT_LINKS_NOT_ASKED;
	case ZEVPN_START_MARK_ON:
		return mark_written(n, true, way->no_mark_on);
	case ZEVPN_START_NOTHING:
		break;
	}
	return true;
}

/* What follows from the facts as they are, and whether it is right. */
static void node_acts(struct node *n, enum zevpn_start_event event, const struct way *way,
		      bool late)
{
	struct zevpn_start start = {
		.place = n->place,
		.since = n->since_set ? now - n->since_ago * TICK : 0,
		.is_new = n->is_new,
		.ports = n->ports,
		.marks = n->marks,
		.mark_at = n->again ? now + (2 - n->again) * TICK : 0,
		.refused = n->refused_on ? ZEVPN_START_MARK_ON : ZEVPN_START_MARK_OFF,
	};
	struct zevpn_start_facts facts = {
		.ready = n->ready,
		.limit_known = n->lines,
		.marked = late || (n->place == ZEVPN_START_NOT_JUDGED && n->mark),
		.uplinks = n->uplinks,
		.routes_in = n->word,
		.limit = n->delay ? LIMIT * TICK : 0,
	};
	const bool judged = n->place != ZEVPN_START_NOT_JUDGED;
	/* there is a verdict now: a node that is not new needs no limit for it */
	const bool can = n->ready && (judged || facts.marked || n->lines);
	const bool marked = n->mark;
	struct zevpn_start_answer answer, again;
	unsigned int ops = 0;
	int64_t end;

	if (!n->runs)
		return;

	/* the second account: what a new zebra can know, then what happens to it */
	if (can && !judged) {
		check(n->mark == !n->owed || n->lacks_mark || n->stale_mark,
		      "the mark says something else than what happened");
		check(!n->mark || !n->owed || n->stale_mark, "a new node has a mark");
		n->owed = !facts.marked;
		n->runs_out = n->for_new = n->owed;
		n->owed_ago = 0;
	}
	if (late && n->owed && n->for_new) {
		n->for_new = false;
		n->runs_out = false;
		n->owed = node_cut(n);
	}
	if (can) {
		if (node_cut(n)) {
			/* the time of a hold that is not over goes on if the uplinks do not count */
			if (!n->owed) {
				n->owed = true;
				n->runs_out = false;
			}
		} else if (n->owed &&
			   (n->word || (n->runs_out && n->owed_ago >= LIMIT) || !n->delay)) {
			n->owed = false;
		}
	}

	while (true) {
		answer = step(&start, event, facts, now);
		if (answer.op == ZEVPN_START_NOTHING)
			break;
		check(can || answer.op == ZEVPN_START_TELL_PORTS, "a write before the verdict");
		event = node_does(n, answer.op, &start, way) ? ZEVPN_START_EV_DONE
							     : ZEVPN_START_EV_FAILED;
		check(!n->mark || n->links == LINKS_UP || n->stale_mark || (!can && marked),
		      "a port that is not up has the mark");
		if (++ops > OPS || failed) {
			check(false, "the step comes to no end");
			return;
		}
		if (ops == way->dies) {
			node_dies(n);
			return;
		}
		if (fault == FAULT_REFUSED_MARK_KEEPS_THE_PORT &&
		    answer.op == ZEVPN_START_MARK_OFF && event == ZEVPN_START_EV_FAILED)
			break;
	}

	check(answer.judged == can, "there is a verdict, or none, at the wrong time");
	check(can || !answer.hold, "a hold before the verdict");
	if (can) {
		check(!n->owed || n->links == LINKS_DOWN,
		      "a port is open without the first routes");
		check(n->owed || n->links != LINKS_DOWN, "a port is held for nothing");
		check(start.marks != ZEVPN_START_MARKS_ON || n->links == LINKS_UP,
		      "the mark counts as put, and a link is not up");
		check(answer.hold == (n->owed && !node_cut(n)), "the hold is not what is owed");
		/* the mark is right, or the links are awaited, or it is tried again soon */
		check(n->mark == !n->owed || (!n->owed && n->links == LINKS_RISE) ||
			      (answer.look_at > now && answer.look_at <= now + TICK),
		      "the mark is wrong, and nobody comes back to it");
		check(!n->owed || !n->late_mark ||
			      (start.mark_at && start.refused == ZEVPN_START_MARK_OFF),
		      "the mark of a segment that came later is left in the hold");
		end = answer.hold ? now + (LIMIT - n->owed_ago) * TICK : 0;
		if (start.mark_at)
			end = end ? MIN(end, start.mark_at) : start.mark_at;
		check(answer.look_at == end,
		      "nobody comes back when the time is over, or for nothing");
	}
	/* a mark that was seen is taken off, or is one of zebra's own */
	facts.marked = false;
	{
		struct zevpn_start same = start;

		again = step(&same, ZEVPN_START_EV_LOOK, facts, now);
	}
	check(again.hold == answer.hold && again.look_at == answer.look_at &&
		      (again.op == ZEVPN_START_NOTHING ||
		       (again.op == ZEVPN_START_ASK_RELEASED && n->links == LINKS_RISE)),
	      "the same question has another answer");

	n->place = start.place;
	n->is_new = start.is_new;
	n->since_set = !!start.since;
	n->since_ago = start.since ? MIN((now - start.since) / TICK, LIMIT + 1) : 0;
	n->ports = start.ports;
	n->marks = start.marks;
	n->again = !start.mark_at ? 0 : start.mark_at > now ? 1 : 2;
	n->refused_on = n->again && start.refused == ZEVPN_START_MARK_ON;
	n->look = answer.look_at ? MIN(MAX(answer.look_at - now, 0) / TICK, NO_LOOK - 1) : NO_LOOK;
}

/* The uplinks are back: the time of the hold begins, whatever was before. */
static void node_returns(struct node *n)
{
	n->owed_ago = 0;
	n->runs_out = true;
	n->for_new = false;
}

static bool node_event(struct node *n, enum event ev, const struct way *way)
{
	const bool was_cut = node_cut(n);
	enum zevpn_start_event event = ZEVPN_START_EV_LOOK;
	bool late = false;

	switch (ev) {
	case EV_READ:
		if (!n->runs || n->ready)
			return false;
		n->ready = true;
		event = ZEVPN_START_EV_SEGMENT;
		break;
	case EV_LINES:
		if (!n->runs || n->lines)
			return false;
		n->lines = true;
		break;
	case EV_KILLED:
	case EV_BOOT:
		if (ev == EV_BOOT) {
			*n = (struct node){ .owed = true,
					    .uplinks = n->uplinks,
					    .delay = n->delay,
					    .look = NO_LOOK };
			break;
		}
		if (!n->runs)
			return false;
		node_dies(n);
		break;
	case EV_STARTS:
		if (n->runs)
			return false;
		n->runs = true;
		break;
	case EV_STARTS_LATE:
		if (n->runs || !n->mark || n->stale_mark)
			return false;
		n->runs = n->late = true;
		n->mark = false;
		n->lacks_mark = true;
		break;
	case EV_LATE:
		if (!n->late || !n->ready)
			return false;
		n->late = false;
		late = n->late_mark = true;
		event = ZEVPN_START_EV_SEGMENT;
		break;
	case EV_UPLINKS_NONE:
	case EV_UPLINKS_GOOD:
	case EV_UPLINKS_DOWN:
		n->uplinks = ev == EV_UPLINKS_NONE   ? ZEVPN_START_UPLINKS_NONE
			     : ev == EV_UPLINKS_GOOD ? ZEVPN_START_UPLINKS_GOOD
						     : ZEVPN_START_UPLINKS_DOWN;
		if (n->place != ZEVPN_START_NOT_JUDGED && was_cut && ev == EV_UPLINKS_GOOD)
			node_returns(n);
		/* the outage alone asked for the routes, and it does not count any more */
		if (n->place != ZEVPN_START_NOT_JUDGED && was_cut && ev == EV_UPLINKS_NONE &&
		    !n->runs_out)
			n->owed = false;
		break;
	case EV_WORD_IN:
		n->word = true;
		break;
	case EV_WORD_GONE:
		n->word = false;
		break;
	case EV_TICK:
		if (n->since_set && n->since_ago <= LIMIT)
			n->since_ago++;
		if (n->owed && n->runs_out && n->ready && n->owed_ago <= LIMIT)
			n->owed_ago++;
		if (n->again == 1)
			n->again = 2;
		if (n->look == NO_LOOK)
			return true;
		if (n->look && --n->look)
			return true;
		break;
	case EV_DELAY_SET:
		n->delay = true;
		break;
	case EV_DELAY_NONE:
		n->delay = false;
		break;
	case EV_RISEN:
		if (n->links != LINKS_RISE)
			return false;
		n->links = LINKS_UP;
		if (fault == FAULT_LINKS_NOT_HEARD)
			return true;
		break;
	case EV_ASKED:
	case EV_MAX:
		break;
	}
	node_acts(n, event, way, late);
	if (!n->owed) {
		n->owed_ago = 0;
		n->runs_out = n->for_new = false;
	}
	return true;
}

/* ---- the search ---- */

static uint64_t pack(const struct node *n)
{
	uint64_t key = 1;

#define PUT(value, bits) (key = key << (bits) | (uint64_t)(value))
	PUT(n->mark, 1);
	PUT(n->links, 2);
	PUT(n->runs, 1);
	PUT(n->ready, 1);
	PUT(n->place, 2);
	PUT(n->since_set, 1);
	PUT(n->since_ago, 3);
	PUT(n->ports, 3);
	PUT(n->marks, 2);
	PUT(n->known, 2);
	PUT(n->again, 2);
	PUT(n->refused_on, 1);
	PUT(n->look, 3);
	PUT(n->uplinks, 2);
	PUT(n->word, 1);
	PUT(n->delay, 1);
	PUT(n->owed, 1);
	PUT(n->runs_out, 1);
	PUT(n->owed_ago, 3);
	PUT(n->lacks_mark, 1);
	PUT(n->stale_mark, 1);
	PUT(n->late, 1);
	PUT(n->late_mark, 1);
	PUT(n->lines, 1);
	PUT(n->is_new, 1);
	PUT(n->for_new, 1);
#undef PUT
	return key;
}

/* the states that were seen, by their keys: open addressing, 0 is free */
#define SLOTS  (1u << 20)
#define STATES (SLOTS / 2)
static uint64_t seen[SLOTS];

static bool is_new_state(const struct node *n)
{
	const uint64_t key = pack(n);
	uint32_t slot = (key * 0x9e3779b97f4a7c15ULL) >> 44;

	for (; seen[slot]; slot = (slot + 1) % SLOTS)
		if (seen[slot] == key)
			return false;
	seen[slot] = key;
	return true;
}

/* From node, time alone passes: the hold ends unless the uplinks hold, and the mark comes. */
static void check_ends(struct node n)
{
	const struct way way = { .dies = NEVER };

	if (!n.runs || n.place == ZEVPN_START_NOT_JUDGED)
		return;
	(void)node_event(&n, EV_RISEN, &way);
	for (unsigned int i = 0; i <= LIMIT; i++)
		(void)node_event(&n, EV_TICK, &way);
	if (node_cut(&n)) {
		check(!n.mark, "a mark that was refused stays for good");
		return;
	}
	check(n.links == LINKS_UP, "a port stays down for good");
	check(n.mark, "the mark never comes");
}

static unsigned int states, steps;

/* How a state was reached first, for the message of a failure. */
static struct {
	unsigned int from, way;
} via[STATES];

static void print_way(unsigned int at, unsigned int last)
{
	if (via[at].from != at)
		print_way(via[at].from, via[at].way);
	printf("  event %u, way %u, killed after op %u\n", last / 8 / NEVER, last % 8,
	       last / 8 % NEVER + 1);
}

static bool search(void)
{
	static struct node queue[STATES];
	unsigned int head = 0, tail = 0;

	memset(seen, 0, sizeof(seen));
	failed = false;
	steps = 0;
	/* a node that boots, with each setting */
	for (unsigned int i = 0; i < 6; i++) {
		queue[tail] = (struct node){
			.owed = true, .uplinks = i / 2, .delay = i % 2, .look = NO_LOOK
		};
		(void)is_new_state(&queue[tail]);
		via[tail].from = tail;
		tail++;
	}

	while (head < tail && !failed) {
		const struct node from = queue[head];

		check_ends(from);
		for (unsigned int i = 0; i < EV_MAX * 8 * NEVER && !failed; i++) {
			const struct way way = {
				.no_mark_on = i & 1,
				.no_mark_off = i & 2,
				.slow = i & 4,
				.dies = i / 8 % NEVER + 1,
			};
			struct node to = from;

			if (!node_event(&to, i / 8 / NEVER, &way))
				continue;
			steps++;
			if (failed && !fault)
				print_way(head, i);
			if (!is_new_state(&to))
				continue;
			if (tail == STATES) {
				check(false, "more states than there is room for");
				break;
			}
			via[tail].from = head;
			via[tail].way = i;
			queue[tail++] = to;
		}
		head++;
	}
	states = tail;
	return !failed;
}

/* ---- by hand ---- */

/* What the daemon does with a step when nothing is refused and all links are up at once. */
static struct zevpn_start_answer look(struct zevpn_start *start, struct zevpn_start_facts *facts,
				      int64_t at)
{
	enum zevpn_start_event event = ZEVPN_START_EV_LOOK;
	struct zevpn_start_answer answer;

	do {
		answer = zevpn_start_step(start, event, facts, at);
		event = ZEVPN_START_EV_DONE;
	} while (answer.op != ZEVPN_START_NOTHING);
	return answer;
}

static bool by_hand(void)
{
	struct zevpn_start_facts facts = {
		.uplinks = ZEVPN_START_UPLINKS_GOOD,
		.limit = 180000,
	};
	struct zevpn_start start = {};
	struct zevpn_start_answer answer;

	failed = false;
	answer = look(&start, &facts, 1000);
	check(!answer.hold && !answer.judged && !answer.look_at, "nothing before all is read");
	facts.ready = true;
	answer = look(&start, &facts, 1500);
	check(!answer.hold && !answer.judged, "the delay can still be another one, or 0");
	facts.limit_known = true;
	answer = look(&start, &facts, 2000);
	check(answer.hold && start.marks == ZEVPN_START_MARKS_OFF && answer.look_at == 182000,
	      "a new node holds");
	facts.limit = 60000;
	answer = look(&start, &facts, 5000);
	check(answer.hold && answer.look_at == 62000, "another limit counts from the same time");
	facts.routes_in = true;
	answer = look(&start, &facts, 6000);
	check(!answer.hold && start.marks == ZEVPN_START_MARKS_ON && !answer.look_at,
	      "the first routes end it");
	facts.routes_in = false;
	answer = look(&start, &facts, 7000);
	check(!answer.hold && start.marks == ZEVPN_START_MARKS_ON,
	      "a word that goes begins nothing");
	facts.uplinks = ZEVPN_START_UPLINKS_DOWN;
	answer = zevpn_start_step(&start, ZEVPN_START_EV_LOOK, &facts, 8000);
	check(answer.op == ZEVPN_START_MARK_OFF, "the mark goes first");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_FAILED, &facts, 8000);
	check(answer.op == ZEVPN_START_TELL_PORTS, "a mark that stays does not keep the port up");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_DONE, &facts, 8000);
	check(answer.op == ZEVPN_START_NOTHING && !answer.hold &&
		      answer.look_at == 8000 + ZEVPN_START_MARK_AGAIN,
	      "and is tried again");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_LOOK, &facts, 9000);
	check(answer.op == ZEVPN_START_MARK_OFF, "then");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_DONE, &facts, 9000);
	check(answer.op == ZEVPN_START_NOTHING && !answer.look_at,
	      "the uplinks hold by themselves");
	facts.uplinks = ZEVPN_START_UPLINKS_GOOD;
	answer = look(&start, &facts, 500000);
	check(answer.hold && answer.look_at == 560000, "the time begins with their return");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_LOOK, &facts, 560000);
	check(!answer.hold && answer.op == ZEVPN_START_TELL_PORTS, "it ends without a word");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_DONE, &facts, 560000);
	check(answer.op == ZEVPN_START_ASK_RELEASED, "the links are asked for");
	answer = zevpn_start_step(&start, ZEVPN_START_EV_FAILED, &facts, 560000);
	check(answer.op == ZEVPN_START_NOTHING && !answer.look_at,
	      "who sets the last one up tells");
	answer = look(&start, &facts, 560500);
	check(start.marks == ZEVPN_START_MARKS_ON, "the mark comes behind them");

	start = (struct zevpn_start){};
	facts.marked = true;
	answer = look(&start, &facts, 1000);
	check(!answer.hold && start.marks == ZEVPN_START_MARKS_ON, "zebra alone is new");

	start = (struct zevpn_start){};
	facts.marked = false;
	answer = look(&start, &facts, 1000);
	check(answer.hold, "the first segment has a new bond");
	facts.marked = true;
	answer = look(&start, &facts, 1001);
	check(!answer.hold && start.marks == ZEVPN_START_MARKS_ON,
	      "the second one has an old bond");
	return !failed;
}

static int report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
	int failures = report("by hand", by_hand());

	if (failed)
		printf("  %s\n", failed_why);
	failures += report("every event in every state", search());
	if (failed)
		printf("  %s\n", failed_why);
	printf("  %u states, %u steps\n", states, steps);

	for (fault = FAULT_NONE + 1; fault < FAULT_MAX; fault++) {
		const bool found = !search();

		failures += report(fault_names[fault], found);
		if (found)
			printf("  %s\n", failed_why);
	}
	return failures;
}
