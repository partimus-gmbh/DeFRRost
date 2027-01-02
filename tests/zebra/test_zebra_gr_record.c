// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The record of a client with graceful restart in a VRF, in every order of
 * the events of its sessions, of its stale time and of zebra's queue. No I/O:
 * the program walks every state that is reachable and does each event in it. One
 * of them is the end of an older session, with each record that can have.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_gr_record.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* what happened, kept without a look at the record */
struct history {
	bool away, timer;
	/* the session that is there asked for the record */
	bool asked;
	/* the end of a stale time waits in the queue, no later one started since */
	bool waits;
	/* the families the session that is there said complete, since it said pending */
	uint8_t said;
	/* the families, and the whole, with something stale that no sweep was asked for */
	uint8_t stale;
};

struct state {
	struct zebra_gr_record record;
	struct history h;
};

#define WHOLE	 (1 << ZEBRA_GR_WHOLE)
#define EVERY	 (((1 << ZEBRA_GR_NFAMILIES) - 1) | WHOLE)
#define NSTATES	 (1 << 18)
#define NCHOICES (ZEBRA_GR_NEVENTS * ZEBRA_GR_NFAMILIES)

static const char *const event_names[] = {
	"pending", "complete", "enabled",   "disabled", "ends",
	"back",	   "given up", "time over", "end due",	"older ends",
};

static unsigned int state_number(const struct state *s)
{
	unsigned int n = s->record.away | s->record.timer << 1 | s->record.over << 2 |
			 s->h.away << 3 | s->h.timer << 4 | s->h.waits << 5 | s->h.said << 6 |
			 s->h.stale << 9;

	for (unsigned int f = 0; f < ZEBRA_GR_NFAMILIES; f++)
		n |= s->record.complete[f] << (13 + f);
	return n | s->record.asked << 16 | s->h.asked << 17;
}

static bool can_happen(const struct history *h, enum zebra_gr_event event)
{
	switch (event) {
	case ZEBRA_GR_PENDING:
	case ZEBRA_GR_COMPLETE:
	case ZEBRA_GR_ENABLED:
	case ZEBRA_GR_DISABLED:
	case ZEBRA_GR_SESSION_ENDS:
		return !h->away;
	case ZEBRA_GR_SESSION_BACK:
	case ZEBRA_GR_SESSION_BACK_WITHOUT:
		return h->away;
	case ZEBRA_GR_TIME_OVER:
		return h->timer;
	case ZEBRA_GR_END_DUE:
		return h->waits;
	case ZEBRA_GR_NEVENTS:
		break;
	}
	return false;
}

static void happens(struct history *h, enum zebra_gr_event event, uint8_t family)
{
	switch (event) {
	case ZEBRA_GR_PENDING:
		h->said &= ~family;
		break;
	case ZEBRA_GR_COMPLETE:
		h->said |= family;
		break;
	case ZEBRA_GR_SESSION_ENDS:
		h->away = true;
		h->asked = false;
		h->said = 0;
		h->stale = EVERY;
		break;
	case ZEBRA_GR_SESSION_BACK:
	case ZEBRA_GR_SESSION_BACK_WITHOUT:
		h->away = false;
		break;
	case ZEBRA_GR_TIME_OVER:
		h->timer = false;
		h->waits = true;
		break;
	case ZEBRA_GR_END_DUE:
		h->waits = false;
		break;
	case ZEBRA_GR_ENABLED:
		h->asked = true;
		break;
	case ZEBRA_GR_DISABLED:
	case ZEBRA_GR_NEVENTS:
		break;
	}
}

/* what stands for the end of an older session, no event of the record */
#define OLDER_ENDS ZEBRA_GR_NEVENTS

/* what is wrong with the answer to the event, NULL: nothing. guarded: the families of the record */
static const char *wrong(const struct zebra_gr_record *record, struct history *h,
			 enum zebra_gr_event event, const struct zebra_gr_todo *todo,
			 uint8_t guarded)
{
	bool every_one_said = !h->away && !(guarded & ~h->said & ~WHOLE);

	if ((todo->timer_starts && h->timer) || (todo->timer_stops && !h->timer))
		return "the timer starts twice, or stops and did not run";
	if (event == OLDER_ENDS && todo->sweep & ~h->said & ~WHOLE)
		return "a family is swept that the session is not complete in";
	if ((event == OLDER_ENDS || event == ZEBRA_GR_COMPLETE) && todo->sweep & WHOLE &&
	    !every_one_said)
		return "the restart is over for one family alone";
	if (event != OLDER_ENDS && todo->timer_taken)
		return "a stale time is taken from nobody";
	h->stale &= ~todo->sweep;
	h->timer = (h->timer || todo->timer_starts || todo->timer_taken) && !todo->timer_stops;
	if (todo->timer_starts || todo->timer_taken)
		h->waits = false;
	if (todo->end_waits != (event == ZEBRA_GR_TIME_OVER))
		return "the end of a stale time";

	if (event == ZEBRA_GR_SESSION_BACK_WITHOUT && !(todo->ends && todo->sweep == EVERY))
		return "the next session gave it up and something is kept";
	if (todo->ends && event != ZEBRA_GR_DISABLED && h->asked)
		return "the record of a session that asked for it ends";
	if (h->timer && todo->ends)
		return "the record ends and its timer runs";
	if (h->stale & guarded && !h->timer)
		return "something is stale and no event ends it";
	if (todo->ends)
		return NULL;
	if (!h->asked && !h->timer && !h->waits)
		return "nobody asks for the record and it stays for good";
	if (todo->timer_stops && !every_one_said)
		return "the timer stops before the client is complete";
	if (h->timer && every_one_said && event != ZEBRA_GR_SESSION_BACK)
		return "the timer runs behind the end of the restart";
	if (record->timer != h->timer || record->away != h->away)
		return "the record says something else than what happened";
	return NULL;
}

/*
 * An older session ends behind the one of s, with the record older or none. What
 * is wrong with the answer, NULL: nothing. The stale time of what it said is the
 * one of the two that is over first, or a new one if none runs, and there is none
 * without anything stale.
 */
static const char *older_ends(struct state *s, const struct zebra_gr_record *older,
			      bool older_first, bool evpn, uint8_t guarded)
{
	const struct zebra_gr_todo nothing = {};
	const struct zebra_gr_record before = s->record;
	bool ran = s->h.timer, away = s->h.away;
	struct zebra_gr_todo todo = zebra_gr_record_older_ends(&s->record, older, older_first,
							       evpn);
	const char *fault;

	if (!older)
		return memcmp(&todo, &nothing, sizeof(todo)) ||
				       memcmp(&before, &s->record, sizeof(before))
			       ? "nothing is kept of the older session and something happens"
			       : NULL;
	/* the later session ended too: what the older one said was stale with that */
	if (!away)
		s->h.stale = EVERY;
	fault = wrong(&s->record, &s->h, OLDER_ENDS, &todo, guarded);
	if (fault)
		return fault;
	if (todo.timer_starts && (ran || older->timer))
		return "a stale time starts anew beside one that runs";
	if (todo.timer_taken && (!older->timer || (ran && !older_first)))
		return "a stale time is taken that does not run or is over later";
	if (s->h.timer && older->timer && !todo.timer_taken && (!ran || older_first))
		return "the stale time that is over first is lost";
	return NULL;
}

struct walk {
	struct state states[NSTATES];
	unsigned int n;
};

/*
 * From the record of a new client on, every event in every state that some
 * order of events leads to. evpn: 0 not the EVPN VRF, 1 the EVPN VRF, 2 it
 * becomes that and stops being it at any time. olders: the walk of an older
 * session alone, which can end at any time, NULL: there is none.
 */
static bool every_order(unsigned int evpn, struct walk *walk, const struct walk *olders)
{
	struct state *states = walk->states;
	static bool known[NSTATES];
	unsigned int done = 0, n = 1;

	memset(known, 0, sizeof(known));
	/* a client asks for its record: with that it begins */
	memset(&states[0], 0, sizeof(states[0]));
	zebra_gr_record_step(&states[0].record, ZEBRA_GR_ENABLED, 0, false);
	states[0].h.asked = true;
	known[0] = true;
	for (; done < n; done++) {
		for (unsigned int choice = 0; choice < NCHOICES * 2; choice++) {
			enum zebra_gr_event event = choice % NCHOICES / ZEBRA_GR_NFAMILIES;
			enum zebra_gr_family family = choice % ZEBRA_GR_NFAMILIES;
			bool is_evpn = choice >= NCHOICES;
			uint8_t guarded = evpn == 1 ? EVERY : EVERY & ~(1 << ZEBRA_GR_EVPN);
			struct state next = states[done];
			struct zebra_gr_todo todo;
			const char *fault;

			if ((evpn < 2 && is_evpn != evpn) || !can_happen(&next.h, event))
				continue;
			happens(&next.h, event, 1 << family);
			todo = zebra_gr_record_step(&next.record, event, family, is_evpn);
			fault = wrong(&next.record, &next.h, event, &todo, guarded);
			/* the EVPN VRF changed: the time can go on for the EVPN state */
			if (fault && !(evpn == 2 && strstr(fault, "behind the end"))) {
				printf("  %s: %s, %s, EVPN VRF %d\n", fault, event_names[event],
				       states[done].h.away ? "away" : "there", is_evpn);
				return false;
			}
			if (todo.ends || known[state_number(&next)])
				continue;
			known[state_number(&next)] = true;
			states[n++] = next;
		}
		/* choice 0 and 1: without a record */
		for (unsigned int choice = 0; olders && choice < 2 + olders->n * 4; choice++) {
			const struct state *older = choice < 2 ? NULL
							       : &olders->states[(choice - 2) / 4];
			bool is_evpn = choice % 2;
			uint8_t guarded = evpn == 1 ? EVERY : EVERY & ~(1 << ZEBRA_GR_EVPN);
			struct state next = states[done];
			const char *fault;

			/* it is there until it ends */
			if ((evpn < 2 && is_evpn != evpn) || (older && older->h.away))
				continue;
			fault = older_ends(&next, older ? &older->record : NULL,
					   choice >= 2 && (choice - 2) % 4 / 2, is_evpn, guarded);
			if (fault && !(evpn == 2 && strstr(fault, "behind the end"))) {
				printf("  %s: %s, %s, EVPN VRF %d\n", fault,
				       event_names[OLDER_ENDS],
				       states[done].h.away ? "away" : "there", is_evpn);
				return false;
			}
			if (known[state_number(&next)])
				continue;
			known[state_number(&next)] = true;
			states[n++] = next;
		}
	}
	walk->n = n;
	return true;
}

/* a timer that a session took over goes on: the client has the stale time once */
static void one_stale_time(void)
{
	struct zebra_gr_record r = {};
	struct zebra_gr_todo first, second;

	first = zebra_gr_record_step(&r, ZEBRA_GR_SESSION_ENDS, 0, false);
	zebra_gr_record_step(&r, ZEBRA_GR_SESSION_BACK, 0, false);
	second = zebra_gr_record_step(&r, ZEBRA_GR_SESSION_ENDS, 0, false);
	check("a second end in the stale time does not start it anew",
	      first.timer_starts && !second.timer_starts && r.timer);
}

/* what the last restart completed says nothing of the next one */
static void nothing_complete_in_a_new_restart(void)
{
	struct zebra_gr_record r = {};
	struct zebra_gr_todo todo;

	zebra_gr_record_step(&r, ZEBRA_GR_COMPLETE, ZEBRA_GR_IPV4, false);
	zebra_gr_record_step(&r, ZEBRA_GR_COMPLETE, ZEBRA_GR_IPV6, false);
	zebra_gr_record_step(&r, ZEBRA_GR_SESSION_ENDS, 0, false);
	zebra_gr_record_step(&r, ZEBRA_GR_SESSION_BACK, 0, false);
	todo = zebra_gr_record_step(&r, ZEBRA_GR_COMPLETE, ZEBRA_GR_IPV4, false);
	check("a family of the last restart is not complete in the next one",
	      todo.sweep == 1 << ZEBRA_GR_IPV4 && !todo.timer_stops && r.timer);
}

/* the sessions of two lives of a daemon, of each: the main one, the synchronous one, another one */
#define NSIDES	  3
#define NSESSIONS (2 * NSIDES)

/* place n of the order that number choice stands for, of the size places */
static void nth_order(unsigned int choice, unsigned int *order, unsigned int size)
{
	unsigned int left[NSESSIONS], n = size;

	for (unsigned int i = 0; i < size; i++)
		left[i] = i;
	for (unsigned int i = 0; i < size; i++, n--) {
		unsigned int at = choice % n;

		choice /= n;
		order[i] = left[at];
		memmove(&left[at], &left[at + 1], (n - at - 1) * sizeof(left[0]));
	}
}

/*
 * The sessions end in that order. Session s is side s % NSIDES of life s / NSIDES,
 * and said one thing. A record keeps what the main sessions said. NULL: all is right.
 */
static const char *wrong_ends(const uint32_t *number, const unsigned int *ends, bool record)
{
	bool there[NSESSIONS], open[NSESSIONS];

	for (unsigned int s = 0; s < NSESSIONS; s++)
		there[s] = open[s] = true;
	for (unsigned int i = 0; i < NSESSIONS; i++) {
		unsigned int s = ends[i], side = s % NSIDES;
		struct zebra_gr_sessions said = zebra_gr_session_ends(side == 1, side, number[s]);

		open[s] = false;
		for (unsigned int u = 0; u < NSESSIONS; u++) {
			if (!there[u] || number[u] < said.first || number[u] > said.last ||
			    (record && side == 0))
				continue;
			there[u] = false;
			if (open[u] && u / NSIDES > s / NSIDES)
				return "an open session of the later life loses what it said";
			if (record && u % NSIDES == 0)
				return "what the main session said is not kept";
		}
		if (there[s] && !(record && side == 0))
			return "what the session said is left behind its end";
	}
	return NULL;
}

/* each order of the connections within a life, and each order of the six ends */
static void every_end_of_a_session(void)
{
	unsigned int first[NSIDES], second[NSIDES], ends[NSESSIONS], done = 0;
	const char *fault = NULL;

	for (unsigned int c = 0; !fault && c < 2 * 6 * 6 * 720; c++, done++) {
		uint32_t number[NSESSIONS];

		nth_order(c / 2 % 6, first, NSIDES);
		nth_order(c / 12 % 6, second, NSIDES);
		nth_order(c / 72, ends, NSESSIONS);
		for (unsigned int i = 0; i < NSIDES; i++) {
			number[first[i]] = 1 + i;
			number[NSIDES + second[i]] = 1 + NSIDES + i;
		}
		fault = wrong_ends(number, ends, c % 2);
		if (fault)
			printf("  %s: order %u\n", fault, c);
	}
	printf("  %u orders of ends\n", done);
	check("each session ends what it said, in every order of two lives", !fault);
}

int main(int argc, char **argv)
{
	static const char *const names[] = {
		"every order of events, a VRF without EVPN state",
		"every order of events, the EVPN VRF",
		"every order of events, the EVPN VRF changes",
	};
	static const char *const two_names[] = {
		"every order of two sessions, a VRF without EVPN state",
		"every order of two sessions, the EVPN VRF",
		"every order of two sessions, the EVPN VRF changes",
	};
	static struct walk one, two;
	bool enough = true;

	for (unsigned int evpn = 0; evpn < 3; evpn++) {
		check(names[evpn], every_order(evpn, &one, NULL));
		check(two_names[evpn], every_order(evpn, &two, &one));
		printf("  %u and %u states\n", one.n, two.n);
		enough = enough && one.n > 20 && two.n >= one.n;
	}
	check("the walks reached more than a few states", enough);
	one_stale_time();
	nothing_complete_in_a_new_restart();
	every_end_of_a_session();

	printf("end.\n");
	return failed;
}
