// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra knows of the dataplane's object under a nexthop group's id
 * (zebra/zebra_nhg_fib.c): every event in every state, and every two events
 * one after the other, with each answer to what is asked beside the state. And
 * what is left of a group that is kept for its routes when a member goes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_nhg_fib.h"

static int failed;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const char *const event_names[NHG_FIB_EVENTS] = {
	[NHG_FIB_WANTED] = "wanted",	 [NHG_FIB_OUTDATED] = "outdated",
	[NHG_FIB_LOST] = "lost",	 [NHG_FIB_FORGOTTEN] = "forgotten",
	[NHG_FIB_SENT] = "sent",	 [NHG_FIB_NOT_SENT] = "not sent",
	[NHG_FIB_ACCEPTED] = "accepted", [NHG_FIB_REFUSED] = "refused",
};

/* one event with what is asked beside the state */
struct step {
	enum nhg_fib_event event;
	bool usable, named;
};

#define STEPS  (NHG_FIB_EVENTS * 4)
#define STATES 8

static struct step step_of(unsigned int i)
{
	return (struct step){ .event = i / 4, .usable = i & 1, .named = i & 2 };
}

static struct nhg_fib_state state_of(unsigned int i)
{
	return (struct nhg_fib_state){ .installed = i & 1, .queued = i & 2, .stale = i & 4 };
}

/* stale is said of an object or of a request, a state without either has none */
static bool possible(const struct nhg_fib_state *state)
{
	return !state->stale || state->installed || state->queued;
}

/* a request is sent when none is waiting, an answer may come late or twice */
static bool can_happen(const struct nhg_fib_state *state, enum nhg_fib_event event)
{
	switch (event) {
	case NHG_FIB_SENT:
	case NHG_FIB_NOT_SENT:
		return !state->queued;
	case NHG_FIB_WANTED:
	case NHG_FIB_OUTDATED:
	case NHG_FIB_LOST:
	case NHG_FIB_FORGOTTEN:
	case NHG_FIB_ACCEPTED:
	case NHG_FIB_REFUSED:
		return true;
	}
	return false;
}

/* the dataplane has what the group is, nothing more to do */
static bool current(const struct nhg_fib_state *state)
{
	return state->installed && !state->queued && !state->stale;
}

static bool is(bool ok, const char *rule, const struct nhg_fib_state *before,
	       const struct step *step)
{
	if (!ok)
		fprintf(stderr,
			"  not so: %s (installed %d queued %d stale %d, %s, usable %d named %d)\n",
			rule, before->installed, before->queued, before->stale,
			event_names[step->event], step->usable, step->named);
	return ok;
}

/* what holds of every single event */
static bool holds(const struct nhg_fib_state *before, const struct step *step,
		  const struct nhg_fib_state *after, enum nhg_fib_action action)
{
	bool answer = step->event == NHG_FIB_ACCEPTED || step->event == NHG_FIB_REFUSED;
	bool counts = !before->stale && step->named;
	bool ok = true;

	if (answer && !before->queued)
		return is(action == NHG_FIB_NOTHING && after->installed == before->installed &&
				  !after->queued && after->stale == before->stale,
			  "an answer nobody waits for changes nothing", before, step);

	ok &= is(possible(after), "stale is said of something", before, step);
	ok &= is(action != NHG_FIB_SEND || step->usable, "only a usable group is sent", before,
		 step);
	ok &= is(action != NHG_FIB_SEND || !after->queued, "one request at a time", before, step);
	ok &= is(action == NHG_FIB_NOTHING || answer ||
			 (step->event == NHG_FIB_WANTED && action == NHG_FIB_SEND),
		 "only who wants the group and an answer lead to something", before, step);

	/* what is or may be in the dataplane is known until it is gone */
	if (before->installed && !after->installed)
		ok &= is(step->event == NHG_FIB_LOST || step->event == NHG_FIB_FORGOTTEN,
			 "an object is there until it is lost", before, step);
	if (before->queued && !after->queued)
		ok &= is(answer || step->event == NHG_FIB_FORGOTTEN,
			 "a request is on its way until its answer", before, step);
	if (step->event == NHG_FIB_ACCEPTED)
		ok &= is(after->installed, "what was accepted is there", before, step);

	/* the one way to be current */
	if (current(after) && !current(before))
		ok &= is(step->event == NHG_FIB_ACCEPTED && counts,
			 "current by the answer to what the group is", before, step);
	ok &= is((action == NHG_FIB_TELL_INSTALLED) == (step->event == NHG_FIB_ACCEPTED && counts),
		 "told installed by the answer to what the group is", before, step);
	ok &= is(action != NHG_FIB_TELL_INSTALLED || current(after), "told installed, so current",
		 before, step);

	/* a group that needs a request and can be sent does not wait */
	if (step->event == NHG_FIB_WANTED)
		ok &= is(after->installed == before->installed &&
				 after->queued == before->queued && after->stale == before->stale,
			 "to be wanted by itself changes nothing", before, step);
	if (step->event == NHG_FIB_WANTED)
		ok &= is((action == NHG_FIB_SEND) ==
				 (step->usable && !before->queued && !current(before)),
			 "sent when wanted, unless current or on its way", before, step);
	if (step->event == NHG_FIB_ACCEPTED && !counts)
		ok &= is((action == NHG_FIB_SEND) == step->usable,
			 "sent again when it changed meanwhile", before, step);
	if (step->event == NHG_FIB_REFUSED) {
		ok &= is((action == NHG_FIB_SEND) == (step->usable && !counts),
			 "a refused request is not repeated unchanged", before, step);
		ok &= is(action == NHG_FIB_SEND || action == NHG_FIB_TELL_FAILED,
			 "a refusal is told or mended", before, step);
	}
	return ok;
}

static bool every_event(void)
{
	unsigned int s, i, ran = 0;
	bool ok = true;

	for (s = 0; s < STATES; s++) {
		struct nhg_fib_state before = state_of(s);

		if (!possible(&before))
			continue;
		for (i = 0; i < STEPS; i++) {
			struct step step = step_of(i);
			struct nhg_fib_state after = before;
			enum nhg_fib_action action;

			if (!can_happen(&before, step.event))
				continue;
			action = nhg_fib_step(&after, step.event, step.usable, step.named);
			ok &= holds(&before, &step, &after, action);
			ran++;
		}
	}
	return ok && ran > 100;
}

/* what happens to the request zebra sends after an action */
static void carry_out(struct nhg_fib_state *state, enum nhg_fib_action action, bool handed_over)
{
	if (action == NHG_FIB_SEND)
		nhg_fib_step(state, handed_over ? NHG_FIB_SENT : NHG_FIB_NOT_SENT, true, true);
}

/* somebody wants the group and all goes well from here */
static bool gets_current(struct nhg_fib_state state)
{
	enum nhg_fib_action action;
	unsigned int i;

	for (i = 0; i < 3 && !current(&state); i++) {
		action = nhg_fib_step(&state, NHG_FIB_WANTED, true, true);
		carry_out(&state, action, true);
		if (state.queued) {
			action = nhg_fib_step(&state, NHG_FIB_ACCEPTED, true, true);
			carry_out(&state, action, true);
		}
	}
	return current(&state);
}

static bool every_two_events(void)
{
	unsigned int s, i, j, sent, ran = 0;
	bool ok = true;

	for (s = 0; s < STATES; s++)
		for (i = 0; i < STEPS; i++)
			for (j = 0; j < STEPS; j++)
				for (sent = 0; sent < 4; sent++) {
					struct nhg_fib_state start = state_of(s), one = start, two;
					struct step first = step_of(i), second = step_of(j);
					enum nhg_fib_action action;

					if (!possible(&start) || !can_happen(&start, first.event))
						continue;
					action = nhg_fib_step(&one, first.event, first.usable,
							      first.named);
					carry_out(&one, action, sent & 1);
					if (!can_happen(&one, second.event))
						continue;
					two = one;
					action = nhg_fib_step(&two, second.event, second.usable,
							      second.named);
					ok &= holds(&one, &second, &two, action);

					/* an answer of before the loss or the change counts for nothing */
					if ((first.event == NHG_FIB_LOST ||
					     first.event == NHG_FIB_OUTDATED) &&
					    second.event == NHG_FIB_ACCEPTED)
						ok &= is(action != NHG_FIB_TELL_INSTALLED &&
								 !current(&two),
							 "an answer of before a change is no more than that",
							 &one, &second);
					carry_out(&two, action, sent & 2);
					ok &= is(possible(&two), "stale is said of something",
						 &one, &second);
					ok &= is(gets_current(two),
						 "the group gets there when all goes well", &one,
						 &second);
					ran++;
				}
	return ok && ran > 1000;
}

static bool what_was_named(void)
{
	struct nhg_fib_member sent[] = { { 1, 10, 100 }, { 2, 20, 200 } };
	struct nhg_fib_member now[] = { { 1, 10, 100 }, { 2, 20, 200 } };
	struct nhg_fib fib = { .request = 5, .members = sent, .count = 2 };
	struct nhg_fib single = { .request = 6 }, never = {};
	bool ok = nhg_fib_named(&fib, now, 2) && nhg_fib_named(&single, NULL, 0);

	ok &= !nhg_fib_named(&fib, now, 1) && !nhg_fib_named(&fib, NULL, 0);
	ok &= !nhg_fib_named(&single, now, 1);
	ok &= !nhg_fib_named(&never, NULL, 0) && !nhg_fib_named(&never, now, 2);
	ok &= nhg_fib_names(&fib, 2, 200) && !nhg_fib_names(&fib, 2, 201);
	ok &= !nhg_fib_names(&fib, 3, 200) && !nhg_fib_names(&never, 1, 100);

	now[1].weight = 21;
	ok &= !nhg_fib_named(&fib, now, 2);
	now[1] = sent[1];
	now[1].id = 3;
	ok &= !nhg_fib_named(&fib, now, 2);
	now[1] = sent[1];
	/* the same nexthop, sent again after the kernel dropped it */
	now[1].request = 201;
	ok &= !nhg_fib_named(&fib, now, 2);
	now[1] = sent[1];
	return ok && nhg_fib_named(&fib, now, 2);
}

/* the kernel drops this one by itself */
static bool second_drops(uint32_t id)
{
	return id == 2;
}

static bool what_was_left(void)
{
	struct nhg_fib_member sent[] = { { 1, 10, 100 }, { 2, 20, 200 }, { 3, 30, 300 } };
	struct nhg_fib_member first[] = { { 1, 10, 100 } };
	struct nhg_fib_member others[] = { { 1, 10, 100 }, { 3, 30, 300 } };
	struct nhg_fib_member turned[] = { { 3, 30, 300 }, { 1, 10, 100 } };
	struct nhg_fib_member more[] = { { 1, 10, 100 }, { 3, 30, 300 }, { 4, 40, 400 } };
	struct nhg_fib fib = { .request = 5, .members = sent, .count = 3 };
	struct nhg_fib never = {};
	bool ok = nhg_fib_left(&fib, others, 2, second_drops);

	/* nothing was lost */
	ok &= nhg_fib_left(&fib, sent, 3, second_drops);
	/* the kernel still has the first or the third */
	ok &= !nhg_fib_left(&fib, first, 1, second_drops);
	ok &= !nhg_fib_left(&fib, &others[1], 1, second_drops);
	ok &= !nhg_fib_left(&fib, NULL, 0, second_drops);
	/* it does not have the fourth, nor another order */
	ok &= !nhg_fib_left(&fib, more, 3, second_drops);
	ok &= !nhg_fib_left(&fib, turned, 2, second_drops);
	ok &= !nhg_fib_left(&never, NULL, 0, second_drops);

	/* it dropped the third too, and zebra sent it again */
	others[1].request = 301;
	ok &= !nhg_fib_left(&fib, others, 2, second_drops);
	others[1].request = 300;
	others[1].weight = 31;
	return ok && !nhg_fib_left(&fib, others, 2, second_drops);
}

/*
 * Whether the kernel had a group without a gap: every row of what can happen to
 * three nexthops and to one request for the group at a time. The kernel comes
 * to a request at any time before its answer, so the group is there for sure
 * only when it is whether it came to it already or not.
 */
#define MEMBERS 3

enum holding {
	DROP,			/* the kernel drops a nexthop, one for each */
	AGAIN = DROP + MEMBERS, /* zebra sends one again, one for each */
	SEND = AGAIN + MEMBERS, /* zebra sends the group with those there are */
	TAKEN,			/* the kernel took it */
	REFUSED,		/* the kernel did not */
	HOLDINGS,
};

#define IN_A_ROW 6

struct holder {
	struct nhg_fib fib;
	struct nhg_fib_member sent[MEMBERS];
	uint64_t request[MEMBERS], last; /* 0: zebra has it not */
	bool kernel[MEMBERS];		 /* the group's in the kernel */
	bool asked[MEMBERS];		 /* those of the request that stayed */
	bool queued;
	bool exact; /* nothing but losses since the request that was taken */
};

static uint32_t dropped_one;

static bool one_drops(uint32_t id)
{
	return id == dropped_one;
}

static bool none_drops(uint32_t id)
{
	return false;
}

static uint16_t members_there(const struct holder *h, struct nhg_fib_member *members)
{
	uint16_t count = 0;

	for (uint32_t i = 0; i < MEMBERS; i++)
		if (h->request[i])
			members[count++] = (struct nhg_fib_member){ .id = i + 1,
								    .weight = 1,
								    .request = h->request[i] };
	return count;
}

static bool any_of(const bool *of)
{
	return of[0] || of[1] || of[2];
}

/* false: what is said after it is wrong */
static bool holding_step(struct holder *h, unsigned int what)
{
	struct nhg_fib_member now[MEMBERS];
	uint16_t count = members_there(h, now);
	bool holds, there;
	unsigned int i;

	if (what < AGAIN) {
		h->request[what] = 0;
		h->kernel[what] = h->asked[what] = false;
		dropped_one = what + 1;
		nhg_fib_holds(&h->fib, one_drops);
	} else if (what < SEND) {
		h->request[what - AGAIN] = ++h->last;
		h->exact = false;
	} else if (what == SEND && !h->queued && count) {
		nhg_fib_hold(&h->fib, now, count);
		memcpy(h->sent, now, sizeof(now));
		h->fib.members = h->sent;
		h->fib.count = count;
		h->fib.request = ++h->last;
		h->queued = h->exact = true;
		for (i = 0; i < MEMBERS; i++)
			h->asked[i] = h->request[i];
	} else if (what == TAKEN && h->queued) {
		nhg_fib_taken(&h->fib, now, count);
		memcpy(h->kernel, h->asked, sizeof(h->kernel));
		h->queued = false;
	} else if (what == REFUSED && h->queued) {
		h->queued = h->exact = false;
	}

	holds = nhg_fib_holds(&h->fib, none_drops);
	there = any_of(h->kernel) && (!h->queued || any_of(h->asked));
	/* it may take it for gone when it is not, but not the other way round */
	return h->exact && !h->queued ? holds == there : !holds || there;
}

static bool what_is_held(void)
{
	unsigned int all = 1, n, rest, i;

	for (i = 0; i < IN_A_ROW; i++)
		all *= HOLDINGS;
	for (n = 0; n < all; n++) {
		struct holder h = {};

		/* it begins with three nexthops the kernel took */
		for (i = AGAIN; i < SEND; i++)
			holding_step(&h, i);
		for (i = 0, rest = n; i < IN_A_ROW; i++, rest /= HOLDINGS)
			if (!holding_step(&h, rest % HOLDINGS)) {
				printf("  not so: row %u, step %u\n", n, i);
				return false;
			}
	}
	return true;
}

/* each group of up to four members, each set of held ones, each that can go */
static bool what_is_kept(void)
{
	const uint16_t most = 4;
	bool ok = true;

	for (uint32_t i = 0; i < 4U << most; i++) {
		bool said = i & 1, used = i & 2;
		uint32_t holds = i >> 2;

		for (uint16_t count = 0; count <= most; count++) {
			for (uint16_t gone = 0; gone <= most; gone++) {
				struct nhg_kept_member members[4];
				uint32_t others = holds & ((1U << count) - 1) & ~(1U << gone);
				bool goes = !said && used && gone < count &&
					    !(holds & (1U << gone)) && others;
				uint16_t left, at = 0;

				for (uint16_t m = 0; m < count; m++)
					members[m] = (struct nhg_kept_member){
						.id = 10 + m,
						.held = holds & (1U << m),
					};
				left = nhg_kept_left(said, used, members, count, 10 + gone);
				ok &= left == count - goes;
				for (uint16_t m = 0; m < count; m++) {
					if (goes && m == gone)
						continue;
					ok &= at < left && members[at].id == 10U + m &&
					      members[at].held == !!(holds & (1U << m));
					at++;
				}
			}
		}
	}
	return ok;
}

/*
 * A group of three leaves, and what a daemon says of them: it holds a leaf or
 * lets it go. zebra has these words in a queue. When a hold ends, by a word or
 * by a sweep, "look at this leaf" goes to the queue's end.
 */
#define LEAVES 3
#define WAITS  4

enum hold { NOT_HELD, HELD_BEFORE, HELD_NOW };
enum queued { NOTHING_WAITS, HOLD, LET_GO, LOOK };

struct kept {
	/* the leaves in the group, a bit each */
	uint8_t members;
	bool said, used;
	enum hold holds[LEAVES];
	struct {
		enum queued what;
		uint8_t leaf;
		/* a look: with all that waited in front of it the leaf is held */
		bool held;
	} queue[WAITS];
};

/* the rule that is left out */
static enum kept_fault {
	NO_KEPT_FAULT,
	/* the last member that is held may go */
	ALSO_WITHOUT_ANOTHER,
	/* the members of a group that a session holds go too */
	ALSO_WHEN_SAID,
	/* a look goes to the front of the queue */
	LOOK_FIRST,
	KEPT_FAULTS,
} kept_fault;

static void wait_in_line(struct kept *kept, enum queued what, uint8_t leaf)
{
	bool held = kept->holds[leaf] != NOT_HELD;
	size_t i;

	for (i = 0; i < WAITS && kept->queue[i].what; i++) {
		if (kept->queue[i].leaf == leaf && kept->queue[i].what != LOOK)
			held = kept->queue[i].what == HOLD;
	}
	assert(i < WAITS);
	if (what == LOOK && kept_fault == LOOK_FIRST) {
		memmove(&kept->queue[1], &kept->queue[0], i * sizeof(kept->queue[0]));
		i = 0;
	}
	kept->queue[i].what = what;
	kept->queue[i].leaf = leaf;
	kept->queue[i].held = held;
}

static uint32_t waiting(const struct kept *kept)
{
	uint32_t count = 0;

	while (count < WAITS && kept->queue[count].what)
		count++;
	return count;
}

/* zebra looks at a leaf: false when the group is not what it has to be then */
static bool looks(struct kept *kept, uint8_t leaf, bool held)
{
	struct nhg_kept_member members[LEAVES];
	uint8_t before = kept->members, others = 0;
	uint16_t count = 0, left;

	for (uint8_t i = 0; i < LEAVES; i++) {
		if (!(before & (1U << i)))
			continue;
		members[count++] = (struct nhg_kept_member){
			.id = i,
			.held = kept->holds[i] != NOT_HELD,
		};
		if (i != leaf && kept->holds[i] != NOT_HELD)
			others |= 1U << i;
	}
	left = nhg_kept_left(kept->said && kept_fault != ALSO_WHEN_SAID, kept->used, members,
			     count, leaf);
	if (kept_fault == ALSO_WITHOUT_ANOTHER && !kept->said && kept->used && left == count &&
	    kept->holds[leaf] == NOT_HELD) {
		kept->members &= ~(1U << leaf);
	} else {
		kept->members = 0;
		for (uint16_t i = 0; i < left; i++)
			kept->members |= 1U << members[i].id;
	}

	/* a daemon's group is what it says, one without routes is nobody's concern */
	if (kept->said || !kept->used)
		return kept->members == before;
	/* the others stay, and the leaf that the daemon holds by its last word */
	if ((before & ~kept->members & ~(1U << leaf)) || (held && kept->members != before))
		return false;
	/* a leaf that is let go is not there while there is a better one */
	if (others && kept->holds[leaf] == NOT_HELD)
		return !(kept->members & (1U << leaf));
	return kept->members == before;
}

static bool handles_first(struct kept *kept)
{
	enum queued what = kept->queue[0].what;
	uint8_t leaf = kept->queue[0].leaf;
	bool held = kept->queue[0].held, before = kept->holds[leaf] != NOT_HELD;

	memmove(&kept->queue[0], &kept->queue[1], (WAITS - 1) * sizeof(kept->queue[0]));
	memset(&kept->queue[WAITS - 1], 0, sizeof(kept->queue[0]));
	if (what == LOOK)
		return looks(kept, leaf, held);
	kept->holds[leaf] = what == HOLD ? HELD_NOW : NOT_HELD;
	if (what == LET_GO && before)
		wait_in_line(kept, LOOK, leaf);
	return true;
}

/* one thing more happens: a word of a leaf, or one of these */
enum kept_event {
	FIRST_IS_HANDLED = 2 * LEAVES,
	STALE_HOLDS_ARE_SWEPT,
	SESSION_ENDS,
	GROUP_IS_SAID,
	ROUTE_COMES_OR_GOES,
	KEPT_EVENTS,
};

/* false: it cannot happen now */
static bool kept_step(struct kept *kept, uint32_t event, bool *ok)
{
	uint32_t stale = 0;

	if (event < FIRST_IS_HANDLED) {
		if (waiting(kept) == WAITS)
			return false;
		wait_in_line(kept, event % 2 ? HOLD : LET_GO, event / 2);
		return true;
	}

	switch ((enum kept_event)event) {
	case FIRST_IS_HANDLED:
		if (!waiting(kept))
			return false;
		*ok = handles_first(kept);
		return true;
	case STALE_HOLDS_ARE_SWEPT:
		for (uint8_t i = 0; i < LEAVES; i++)
			stale += kept->holds[i] == HELD_BEFORE;
		if (!stale || waiting(kept) + stale > WAITS)
			return false;
		for (uint8_t i = 0; i < LEAVES; i++) {
			if (kept->holds[i] != HELD_BEFORE)
				continue;
			kept->holds[i] = NOT_HELD;
			wait_in_line(kept, LOOK, i);
		}
		return true;
	case SESSION_ENDS:
		if (!kept->said)
			return false;
		kept->said = false;
		for (uint8_t i = 0; i < LEAVES; i++)
			if (kept->holds[i] == HELD_NOW)
				kept->holds[i] = HELD_BEFORE;
		return true;
	case GROUP_IS_SAID:
		kept->said = true;
		kept->members = (1U << LEAVES) - 1;
		return true;
	case ROUTE_COMES_OR_GOES:
		kept->used = !kept->used;
		return true;
	case KEPT_EVENTS:
		break;
	}
	return false;
}

static unsigned long kept_steps;

/* so many events in a row, in each order */
static bool kept_ways(const struct kept *kept, uint32_t length)
{
	for (uint32_t event = 0; length && event < KEPT_EVENTS; event++) {
		struct kept next = *kept;
		bool ok = true;

		if (!kept_step(&next, event, &ok))
			continue;
		kept_steps++;
		if (!ok || !next.members || !kept_ways(&next, length - 1))
			return false;
	}
	return true;
}

static bool every_order_of_holds(void)
{
	struct kept kept = { .members = (1U << LEAVES) - 1, .used = true };
	bool ok;

	/* the daemon before held them all, the one behind it has said nothing */
	for (uint8_t i = 0; i < LEAVES; i++)
		kept.holds[i] = HELD_BEFORE;
	kept_fault = NO_KEPT_FAULT;
	ok = kept_ways(&kept, 6);
	printf("%lu events in rows of 6\n", kept_steps);
	/* each rule is needed */
	for (kept_fault = NO_KEPT_FAULT + 1; kept_fault < KEPT_FAULTS; kept_fault++)
		if (kept_ways(&kept, 6)) {
			fprintf(stderr, "  rule %d can be left out\n", kept_fault);
			ok = false;
		}
	kept_fault = NO_KEPT_FAULT;
	return ok;
}

int main(int argc, char **argv)
{
	report("every event in every state", every_event());
	report("every two events in every state", every_two_events());
	report("a request names ids, weights and requests", what_was_named());
	report("what is left of a request is known", what_was_left());
	report("a group that went and came again does not count as held", what_is_held());
	report("what is left of a kept group", what_is_kept());
	report("every order of holds on the leaves of a group", every_order_of_holds());
	printf("end.\n");
	return failed;
}
