// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra gives its Ethernet segments up in front of a stop, without I/O: every state that the
 * events below can lead to, and every event in each of them, with a file that cannot be
 * written or removed. A script asks once, twice or never goes on behind it.
 *
 * What is right is told by a second account of the same events, which knows what happened and
 * not what the step remembers.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_leave.h"

#define TICK  1000
#define LIMIT (ZEVPN_LEAVE_LIMIT / TICK)

enum fault {
	FAULT_NONE,
	FAULT_NOT_HEARD,
	FAULT_NO_LIMIT,
	FAULT_LIMIT_FROM_THE_FIRST,
	FAULT_PORTS_NOT_TOLD,
	FAULT_PORTS_NOT_GIVEN_BACK,
	FAULT_FILE_GOES_BEFORE_THE_PORTS,
	FAULT_FILE_GOES_WHILE_OWED,
	FAULT_FILE_STAYS,
	FAULT_FILE_COMES_BACK,
	FAULT_FILE_WITHOUT_ANOTHER_NODE,
	FAULT_FILE_LEFT_AT_THE_END,
	FAULT_REFUSED_COUNTS,
	FAULT_REFUSED_NOT_TRIED,
	FAULT_END_DOES_NOT_TRY,
	FAULT_END_GIVES_BACK,
	FAULT_ASKED_BEHIND_THE_END,
	FAULT_NOBODY_COMES_BACK,
	FAULT_OLD_FILE_LEFT,
	FAULT_LATE_NOT_SAID,
	FAULT_SECOND_TAKES_UP_NOTHING,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_NOT_HEARD] = "fault: the request is not heard",
	[FAULT_NO_LIMIT] = "fault: a request without a stop never ends",
	[FAULT_LIMIT_FROM_THE_FIRST] = "fault: a second request has the time of the first",
	[FAULT_PORTS_NOT_TOLD] = "fault: the ports do not hear of the request",
	[FAULT_PORTS_NOT_GIVEN_BACK] = "fault: the ports do not hear that it is over",
	[FAULT_FILE_GOES_BEFORE_THE_PORTS] = "fault: the file goes before the ports are told",
	[FAULT_FILE_GOES_WHILE_OWED] = "fault: the file goes though a segment is not given up",
	[FAULT_FILE_STAYS] = "fault: the file stays though all is given up",
	[FAULT_FILE_COMES_BACK] = "fault: the file comes back while the segments are given up",
	[FAULT_FILE_WITHOUT_ANOTHER_NODE] = "fault: there is a file, and nobody to take over",
	[FAULT_FILE_LEFT_AT_THE_END] = "fault: zebra ends and leaves the file",
	[FAULT_REFUSED_COUNTS] = "fault: a file that was refused counts as written",
	[FAULT_REFUSED_NOT_TRIED] = "fault: a file that was refused is not tried again",
	[FAULT_END_DOES_NOT_TRY] = "fault: the end leaves a file that was refused just before",
	[FAULT_END_GIVES_BACK] = "fault: the ports are given back at the end",
	[FAULT_ASKED_BEHIND_THE_END] = "fault: a request behind the end is heard",
	[FAULT_NOBODY_COMES_BACK] = "fault: nobody looks when the time is over",
	[FAULT_OLD_FILE_LEFT] = "fault: the file of an earlier zebra is left",
	[FAULT_LATE_NOT_SAID] = "fault: the script goes on, and a segment is still given up",
	[FAULT_SECOND_TAKES_UP_NOTHING] =
		"fault: a second request leaves what came behind the first one",
};

static enum fault fault;

static struct zevpn_leave_answer step(struct zevpn_leave *leave, enum zevpn_leave_event event,
				      struct zevpn_leave_facts facts, int64_t now)
{
	const struct zevpn_leave before = *leave;
	struct zevpn_leave_answer answer;

	if (fault == FAULT_NOT_HEARD && event == ZEVPN_LEAVE_EV_ASKED)
		event = ZEVPN_LEAVE_EV_LOOK;
	if (fault == FAULT_SECOND_TAKES_UP_NOTHING && event == ZEVPN_LEAVE_EV_ASKED &&
	    before.until && !before.ended) {
		leave->until = now + ZEVPN_LEAVE_LIMIT;
		event = ZEVPN_LEAVE_EV_LOOK;
	}
	if (fault == FAULT_NO_LIMIT && before.until)
		leave->until = now + ZEVPN_LEAVE_LIMIT;
	if (fault == FAULT_FILE_GOES_WHILE_OWED)
		facts.owed = false;
	if (fault == FAULT_FILE_STAYS)
		facts.owed = true;
	if (fault == FAULT_FILE_COMES_BACK && facts.owed)
		leave->over = false;
	if (fault == FAULT_FILE_WITHOUT_ANOTHER_NODE)
		facts.wanted = true;
	if (fault == FAULT_REFUSED_COUNTS && event == ZEVPN_LEAVE_EV_FAILED)
		event = ZEVPN_LEAVE_EV_DONE;
	if (fault == FAULT_REFUSED_NOT_TRIED && before.file_at)
		leave->file_at = now + TICK;
	if (fault == FAULT_OLD_FILE_LEFT && before.file == ZEVPN_LEAVE_FILE_NOT_KNOWN &&
	    !before.file_at && event == ZEVPN_LEAVE_EV_LOOK)
		leave->file = ZEVPN_LEAVE_FILE_NONE;
	if (fault == FAULT_ASKED_BEHIND_THE_END && before.ended && event == ZEVPN_LEAVE_EV_ASKED)
		leave->ended = false;
	if (fault == FAULT_END_GIVES_BACK && event == ZEVPN_LEAVE_EV_ENDS)
		leave->until = 0;

	answer = zevpn_leave_step(leave, event, &facts, now);

	if (fault == FAULT_FILE_GOES_BEFORE_THE_PORTS && event == ZEVPN_LEAVE_EV_ASKED &&
	    !before.ended)
		leave->over = !facts.owed;
	if (fault == FAULT_LIMIT_FROM_THE_FIRST && event == ZEVPN_LEAVE_EV_ASKED && before.until &&
	    !before.ended) {
		leave->until = before.until;
		answer.look_at = before.until;
	}
	if (fault == FAULT_END_DOES_NOT_TRY && event == ZEVPN_LEAVE_EV_ENDS && before.file_at)
		answer.op = leave->op = ZEVPN_LEAVE_NOTHING;
	if (fault == FAULT_FILE_LEFT_AT_THE_END && leave->ended)
		answer.op = leave->op = ZEVPN_LEAVE_NOTHING;
	if (fault == FAULT_NOBODY_COMES_BACK)
		answer.look_at = 0;
	if (fault == FAULT_LATE_NOT_SAID)
		answer.late = false;
	return answer;
}

/* ---- zebra and what is around it ---- */

#define NOT_ASKED (LIMIT + 1)

struct node {
	/* what the step remembers. The times are ticks from now on, 0: none */
	uint8_t until, file_at;
	bool told, over, ended;
	uint8_t file;
	/* what is so */
	bool there;    /* the file */
	bool given_up; /* what the ports do */
	bool wanted, owed;
	bool missed; /* a segment came when no script waited: it is not given up */
	/* the second account: ticks since the last request, and whether all was given up since */
	uint8_t asked_ago;
	bool was_done;
	bool refused; /* the last write or removal was, less than a tick ago */
};

enum event {
	EV_LOOK,
	EV_ASKED,
	EV_ENDS,
	EV_TICK,
	EV_WANTED,
	EV_NOT_WANTED,
	EV_OWED,
	EV_NOT_OWED,
	EV_CAME,
	EV_MAX,
};

/* at_once: the ports give all up as soon as they are told, else it takes its time */
struct way {
	bool no_write, no_removal, at_once;
};

/* the ports, the file */
#define OPS 2

static bool failed;
static const char *failed_why;

static void check(bool ok, const char *why)
{
	if (ok || failed)
		return;
	failed = true;
	failed_why = why;
}

/* always the same: the times in a state are from here on */
static const int64_t now = 100 * TICK;

static bool node_leaves(const struct node *n)
{
	return n->asked_ago < LIMIT;
}

static bool node_does(struct node *n, const struct zevpn_leave_answer *answer,
		      const struct way *way)
{
	const bool more = n->missed && !answer->late;

	switch (answer->op) {
	case ZEVPN_LEAVE_TELL_PORTS:
		if (fault == FAULT_PORTS_NOT_TOLD && node_leaves(n))
			return true;
		if (fault == FAULT_PORTS_NOT_GIVEN_BACK && !node_leaves(n))
			return true;
		/* what is given up already stays so with another request */
		if (!n->given_up || !node_leaves(n))
			n->owed = !node_leaves(n) || !way->at_once;
		else if (more)
			n->owed |= !way->at_once;
		n->given_up = node_leaves(n);
		n->missed &= !more;
		return true;
	case ZEVPN_LEAVE_WRITE:
		check(n->wanted || node_leaves(n), "a file, and nobody can take over");
		n->refused = way->no_write;
		n->there |= !way->no_write;
		return !way->no_write;
	case ZEVPN_LEAVE_REMOVE:
		check(!node_leaves(n) || n->ended || (n->given_up && n->was_done),
		      "the script goes on, and a segment is not given up");
		n->refused = way->no_removal && n->there;
		n->there &= way->no_removal;
		return !n->refused;
	case ZEVPN_LEAVE_NOTHING:
		break;
	}
	return true;
}

static void node_acts(struct node *n, enum zevpn_leave_event event, const struct way *way)
{
	struct zevpn_leave leave = {
		.until = n->until ? now + (n->until - 1) * TICK : 0,
		.file_at = n->file_at ? now + (n->file_at - 1) * TICK : 0,
		.told = n->told,
		.over = n->over,
		.ended = n->ended,
		.file = n->file,
	};
	const bool was_ended = n->ended, given_up = n->given_up;
	struct zevpn_leave_facts facts;
	struct zevpn_leave_answer answer, again;
	struct zevpn_leave same;
	unsigned int ops = 0;
	bool want;

	n->ended |= event == ZEVPN_LEAVE_EV_ENDS;
	while (true) {
		facts = (struct zevpn_leave_facts){ .wanted = n->wanted, .owed = n->owed };
		if (!node_leaves(n))
			n->was_done = false;
		else if (n->given_up && !n->owed && !n->missed && !was_ended)
			n->was_done = true;
		answer = step(&leave, event, facts, now);
		if (answer.op == ZEVPN_LEAVE_NOTHING || failed)
			break;
		event = node_does(n, &answer, way) ? ZEVPN_LEAVE_EV_DONE : ZEVPN_LEAVE_EV_FAILED;
		if (++ops > OPS) {
			check(false, "the step comes to no end");
			break;
		}
	}

	if (n->ended) {
		check(n->given_up == given_up || !was_ended, "a port changes behind the end");
		check(answer.leaves == n->given_up, "the end changes what the ports were told");
		check(!n->there || n->refused, "zebra ended, and the file is there");
		check(!answer.look_at, "zebra ended, and somebody comes back");
	} else {
		want = node_leaves(n) ? !n->was_done : n->wanted;
		check(answer.leaves == node_leaves(n),
		      "the segments are given up at the wrong time");
		check(n->given_up == node_leaves(n), "the ports do not know what is asked of them");
		check(n->there == want ||
			      (n->refused && answer.look_at > now && answer.look_at <= now + TICK),
		      "the file is wrong, and nobody comes back to it");
		check(!node_leaves(n) || (answer.look_at > now &&
					  answer.look_at <= now + (LIMIT - n->asked_ago) * TICK),
		      "nobody comes back when the time is over");
		check(answer.look_at || !leave.until, "a time that nobody waits for");
		check(node_leaves(n) || !answer.look_at || n->refused,
		      "somebody comes for nothing");
		check(!n->missed || answer.late, "the script waits, and not for all segments");
	}
	check(answer.late == (n->ended || (node_leaves(n) && n->was_done)),
	      "whether the script waits is said wrong");
	same = leave;
	again = step(&same, ZEVPN_LEAVE_EV_LOOK, facts, now);
	check(again.op == ZEVPN_LEAVE_NOTHING && again.leaves == answer.leaves &&
		      again.late == answer.late && again.look_at == answer.look_at,
	      "the same question has another answer");

	n->until = leave.until ? (leave.until - now) / TICK + 1 : 0;
	n->file_at = leave.file_at ? (leave.file_at - now) / TICK + 1 : 0;
	n->told = leave.told;
	n->over = leave.over;
	n->file = leave.file;
}

static bool node_event(struct node *n, enum event ev, const struct way *way)
{
	enum zevpn_leave_event event = ZEVPN_LEAVE_EV_LOOK;

	switch (ev) {
	case EV_ASKED:
		event = ZEVPN_LEAVE_EV_ASKED;
		if (!n->ended) {
			n->asked_ago = 0;
			n->was_done = false;
		}
		break;
	case EV_ENDS:
		if (n->ended)
			return false;
		event = ZEVPN_LEAVE_EV_ENDS;
		break;
	case EV_TICK:
		if (n->ended)
			return false;
		if (n->asked_ago < NOT_ASKED)
			n->asked_ago++;
		if (n->until > 1)
			n->until--;
		if (n->file_at > 1)
			n->file_at--;
		n->refused = false;
		break;
	case EV_WANTED:
	case EV_NOT_WANTED:
		n->wanted = ev == EV_WANTED;
		break;
	case EV_OWED:
	case EV_NOT_OWED:
		n->owed = ev == EV_OWED;
		break;
	case EV_CAME:
		if (!node_leaves(n) || !n->was_done)
			return false;
		n->missed = true;
		break;
	case EV_LOOK:
	case EV_MAX:
		break;
	}
	node_acts(n, event, way);
	return true;
}

/* ---- the search ---- */

static uint32_t pack(const struct node *n)
{
	uint32_t key = n->until;

	key = key * 4 + n->file_at;
	key = key * 2 + n->told;
	key = key * 2 + n->over;
	key = key * 2 + n->ended;
	key = key * 3 + n->file;
	key = key * 2 + n->there;
	key = key * 2 + n->given_up;
	key = key * 2 + n->wanted;
	key = key * 2 + n->owed;
	key = key * (NOT_ASKED + 1) + n->asked_ago;
	key = key * 2 + n->was_done;
	key = key * 2 + n->missed;
	return key * 2 + n->refused;
}

#define KEYS   ((LIMIT + 2) * 4 * 2 * 2 * 2 * 3 * 2 * 2 * 2 * 2 * (NOT_ASKED + 1) * 2 * 2 * 2)
#define STATES 20000

static bool known[KEYS];
static struct node states[STATES];
static unsigned int count;
static unsigned long steps;

static void found(const struct node *n)
{
	const uint32_t key = pack(n);

	assert(key < KEYS);
	if (known[key])
		return;
	assert(count < STATES);
	known[key] = true;
	states[count++] = *n;
}

/* Every state and every event, behind each of them every way. False: a check failed. */
static bool search(bool tells)
{
	static const char *const names[EV_MAX] = { "look", "asked",    "ends",
						   "tick", "wanted",   "not wanted",
						   "owed", "not owed", "another segment comes" };
	const struct node begins[] = {
		{ .asked_ago = NOT_ASKED, .owed = true },
		/* the file of an earlier zebra */
		{ .asked_ago = NOT_ASKED, .owed = true, .there = true },
	};

	memset(known, 0, sizeof(known));
	count = 0;
	steps = 0;
	failed = false;
	found(&begins[0]);
	found(&begins[1]);
	for (unsigned int i = 0; i < count; i++)
		for (enum event ev = 0; ev < EV_MAX; ev++)
			for (unsigned int w = 0; w < 8; w++) {
				const struct way way = { w & 1, w & 2, w & 4 };
				struct node n = states[i];

				if (!node_event(&n, ev, &way))
					continue;
				steps++;
				if (failed) {
					if (tells)
						printf("  %s, behind '%s' in state %u\n",
						       failed_why, names[ev], i);
					return false;
				}
				found(&n);
			}
	return true;
}

static int report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
	int failures = report("every event in every state", search(true));

	printf("  %u states, %lu steps\n", count, steps);
	for (fault = FAULT_NONE + 1; fault < FAULT_MAX; fault++) {
		const bool found = !search(false);

		failures += report(fault_names[fault], found);
		if (found)
			printf("  %s\n", failed_why);
	}
	return failures;
}
