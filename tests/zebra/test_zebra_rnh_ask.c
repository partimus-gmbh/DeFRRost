// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_rnh_ask_step(): what a register or an unregister of a next-hop
 * question makes of a session's registrations of a prefix, and which
 * register evaluates the whole prefix.
 *
 * Three enumerations, each over a step function:
 * - rows: every state (which of the four questions are registered, and
 *   which of them was asked last, or none: 48) with every event (a register
 *   or an unregister of each question: 8);
 * - pairs: every row followed by every event;
 * - the walk: from the state without a registration, beside a reference
 *   that keeps one registration for the prefix with the flags of the last
 *   register and loses it at any unregister. A register is answered
 *   directly exactly when the reference has these flags already. The walk
 *   goes on until no new pair of states appears.
 *
 * The walk's messages have one entry each, as every sender in the tree
 * writes them. With several entries in one message the reference is not
 * defined.
 *
 * The program runs the same enumerations over step functions with one
 * fault each and checks that the invariant named for the fault breaks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "lib/privs.h"

#include "zebra/rib.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_rnh.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

typedef struct zebra_rnh_ask_step (*step_fn)(struct zebra_rnh_asked asked,
					     enum zebra_rnh_ask_event ev, uint8_t question);

/* The invariants, a bit each */
enum {
	/* the event's question is registered or gone, every other one stays */
	INV_REGISTERED = 1 << 0,
	/* the question asked last is that of a register, none after an unregister */
	INV_LAST = 1 << 1,
	/* a register has an answer, an unregister none */
	INV_ANSWERED = 1 << 2,
	/* direct: exactly for the registered question that was asked last */
	INV_DIRECT = 1 << 3,
	/* the walk: a register is answered directly exactly when the reference does it */
	INV_REFERENCE = 1 << 4,
};

#define MASKS	  (1 << ZEBRA_RNH_QUESTIONS)
#define ALL_BITS  (MASKS - 1)
#define EVENTS	  (ZEBRA_RNH_ASK_EVENT_MAX * ZEBRA_RNH_QUESTIONS)
#define REFERENCE (ZEBRA_RNH_QUESTIONS + 1)

static enum zebra_rnh_ask_event event_of(unsigned int e)
{
	return e / ZEBRA_RNH_QUESTIONS;
}

static uint8_t question_of(unsigned int e)
{
	return 1 << (e % ZEBRA_RNH_QUESTIONS);
}

/* a state: the question asked last is one question, registered, or none */
static bool state_valid(struct zebra_rnh_asked s)
{
	return s.registered <= ALL_BITS && !(s.last & ~s.registered) && !(s.last & (s.last - 1));
}

static unsigned int check_row(struct zebra_rnh_asked s, enum zebra_rnh_ask_event ev, uint8_t q,
			      struct zebra_rnh_ask_step step)
{
	bool reg = ev == ZEBRA_RNH_ASK_REGISTER;
	bool repeated = (s.registered & q) && s.last == q;
	unsigned int broken = 0;

	if (!!(step.next.registered & q) != reg ||
	    (step.next.registered & ~q) != (s.registered & ~q))
		broken |= INV_REGISTERED;
	if (step.next.last != (reg ? q : 0) || !state_valid(step.next))
		broken |= INV_LAST;
	if (reg != (step.answer != ZEBRA_RNH_ANSWER_NONE))
		broken |= INV_ANSWERED;
	if ((step.answer == ZEBRA_RNH_ANSWER_DIRECT) != (reg && repeated))
		broken |= INV_DIRECT;
	return broken;
}

struct counts {
	unsigned int states, rows, pairs, walked, compared;
};

/* the rows, and each followed by every event from the state it reached */
static unsigned int run_rows(step_fn fn, struct counts *c)
{
	unsigned int broken = 0, m, l, e, e2;
	struct zebra_rnh_ask_step step, second;
	struct zebra_rnh_asked s;

	for (m = 0; m < MASKS; m++) {
		for (l = 0; l < MASKS; l++) {
			s = (struct zebra_rnh_asked){ .registered = m, .last = l };
			if (!state_valid(s))
				continue;
			c->states++;
			for (e = 0; e < EVENTS; e++) {
				step = fn(s, event_of(e), question_of(e));
				broken |= check_row(s, event_of(e), question_of(e), step);
				c->rows++;
				for (e2 = 0; e2 < EVENTS; e2++) {
					second = fn(step.next, event_of(e2), question_of(e2));
					broken |= check_row(step.next, event_of(e2),
							    question_of(e2), second);
					c->pairs++;
				}
			}
		}
	}
	return broken;
}

/*
 * The walk. The reference is a number: 0 without a registration, else one
 * more than the index of the question whose flags it has.
 */
static unsigned int run_walk(step_fn fn, struct counts *c)
{
	static bool seen[MASKS][MASKS][REFERENCE];
	static struct {
		struct zebra_rnh_asked s;
		unsigned int ref;
	} queue[MASKS * MASKS * REFERENCE];
	unsigned int head = 0, tail = 0, broken = 0, e, ref, next_ref;
	struct zebra_rnh_ask_step step;
	struct zebra_rnh_asked s;

	memset(seen, 0, sizeof(seen));
	memset(queue, 0, sizeof(queue[0]));
	seen[0][0][0] = true;
	tail++;

	while (head < tail) {
		s = queue[head].s;
		ref = queue[head].ref;
		head++;
		for (e = 0; e < EVENTS; e++) {
			step = fn(s, event_of(e), question_of(e));
			next_ref = 0;
			if (event_of(e) == ZEBRA_RNH_ASK_REGISTER) {
				next_ref = e % ZEBRA_RNH_QUESTIONS + 1;
				if ((step.answer == ZEBRA_RNH_ANSWER_DIRECT) != (ref == next_ref))
					broken |= INV_REFERENCE;
				c->compared++;
			}
			/* a faulty step can leave the bits of the questions */
			step.next.registered &= ALL_BITS;
			step.next.last &= ALL_BITS;
			if (seen[step.next.registered][step.next.last][next_ref])
				continue;
			seen[step.next.registered][step.next.last][next_ref] = true;
			queue[tail].s = step.next;
			queue[tail].ref = next_ref;
			tail++;
		}
	}
	c->walked = tail;
	return broken;
}

/*
 * The faults. Each takes the right step and changes one thing of it.
 */

/* the end of one question ends the session's other questions too */
static struct zebra_rnh_ask_step fault_unregister_ends_all(struct zebra_rnh_asked asked,
							   enum zebra_rnh_ask_event ev,
							   uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_UNREGISTER)
		step.next.registered = 0;
	return step;
}

/* a register takes the place of the session's other question */
static struct zebra_rnh_ask_step fault_register_replaces(struct zebra_rnh_asked asked,
							 enum zebra_rnh_ask_event ev,
							 uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_REGISTER)
		step.next.registered = question;
	return step;
}

/* an unregister of another question leaves the mark */
static struct zebra_rnh_ask_step fault_mark_survives_unregister(struct zebra_rnh_asked asked,
								enum zebra_rnh_ask_event ev,
								uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_UNREGISTER)
		step.next.last = asked.last & ~question;
	return step;
}

/* a register of a known question leaves the mark where it was */
static struct zebra_rnh_ask_step fault_mark_stays_at_known(struct zebra_rnh_asked asked,
							   enum zebra_rnh_ask_event ev,
							   uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_REGISTER && (asked.registered & question))
		step.next.last = asked.last;
	return step;
}

/* a register gets no answer when its question is known */
static struct zebra_rnh_ask_step
fault_known_unanswered(struct zebra_rnh_asked asked, enum zebra_rnh_ask_event ev, uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_REGISTER && (asked.registered & question))
		step.answer = ZEBRA_RNH_ANSWER_NONE;
	return step;
}

/* every known question is answered directly */
static struct zebra_rnh_ask_step
fault_known_is_direct(struct zebra_rnh_asked asked, enum zebra_rnh_ask_event ev, uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_REGISTER && (asked.registered & question))
		step.answer = ZEBRA_RNH_ANSWER_DIRECT;
	return step;
}

/* every register evaluates the whole prefix */
static struct zebra_rnh_ask_step fault_always_whole(struct zebra_rnh_asked asked,
						    enum zebra_rnh_ask_event ev, uint8_t question)
{
	struct zebra_rnh_ask_step step = zebra_rnh_ask_step(asked, ev, question);

	if (ev == ZEBRA_RNH_ASK_REGISTER)
		step.answer = ZEBRA_RNH_ANSWER_WHOLE;
	return step;
}

static const struct {
	const char *name;
	step_fn fn;
	unsigned int rows; /* what the rows and pairs must show */
	bool walk;	   /* whether the walk alone must show it too */
} faults[] = {
	{ "an unregister that ends every question", fault_unregister_ends_all, INV_REGISTERED,
	  false },
	{ "a register that replaces the other question", fault_register_replaces, INV_REGISTERED,
	  false },
	{ "a mark that survives an unregister", fault_mark_survives_unregister, INV_LAST, true },
	{ "a mark that stays at a known question", fault_mark_stays_at_known, INV_LAST, true },
	{ "a register without an answer", fault_known_unanswered, INV_ANSWERED, true },
	{ "a direct answer to every known question", fault_known_is_direct, INV_DIRECT, true },
	{ "a whole evaluation at every register", fault_always_whole, INV_DIRECT, true },
};

int main(int argc, char **argv)
{
	struct counts c = {}, unused = {};
	unsigned int broken, questions = 0;
	char name[128];
	size_t i;

	questions = zebra_rnh_question(false, false) | zebra_rnh_question(true, false) |
		    zebra_rnh_question(false, true) | zebra_rnh_question(true, true);
	check("the two flags give four questions", questions == ALL_BITS);

	broken = run_rows(zebra_rnh_ask_step, &c);
	check("48 states, 384 rows, 3072 pairs of events",
	      c.states == 48 && c.rows == 384 && c.pairs == 3072);
	check("a register adds its question and an unregister ends its own only",
	      !(broken & INV_REGISTERED));
	check("the mark is on the question of a register and gone after an unregister",
	      !(broken & INV_LAST));
	check("a register is answered and an unregister is not", !(broken & INV_ANSWERED));
	check("a direct answer is given to a repeated register only", !(broken & INV_DIRECT));

	broken = run_walk(zebra_rnh_ask_step, &c);
	check("the whole prefix is evaluated where one registration per prefix does it", !broken);
	/* four questions registered and none asked last cannot be reached */
	check("the walk closes with 47 pairs of states", c.walked == 47);
	printf("rows %u, pairs %u, walked %u, registers compared %u\n", c.rows, c.pairs, c.walked,
	       c.compared);

	for (i = 0; i < array_size(faults); i++) {
		snprintfrr(name, sizeof(name), "fault seen: %s", faults[i].name);
		check(name, (run_rows(faults[i].fn, &unused) & faults[i].rows) &&
				    (!faults[i].walk || run_walk(faults[i].fn, &unused)));
	}

	printf("end.\n");
	return failed;
}
