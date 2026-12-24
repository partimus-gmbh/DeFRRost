// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a gateway set asks of the bridge's row of its MAC, without I/O.
 *
 * A set wants the bridge's own entry of its MAC while its node serves, and
 * none while it stands by. In between it waits: an earlier step has no
 * answer yet. The record keeps the last word and what is known of the own
 * entry. Its steps are the table rules[] below, the only statement of them.
 * step() is where the program takes a step.
 *
 * The table is walked against a kernel that somebody else can write to, with
 * one operation at a time, whose answer comes behind the kernel's messages:
 * every order of every event, until no state is new.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

/* ---- the record ---- */

enum word { NO_WORD, ON, OFF, WORD_MAX };
enum known { UNKNOWN, IN, OUT, KNOWN_MAX };

struct record {
	bool there;
	/* the last word but "wait", and whether "wait" was said behind it */
	enum word word;
	bool wait;
	enum known known;
	/* the last put was refused */
	bool refused;
	/* the last pass ended and no set had asked */
	bool unasked;
};

struct facts {
	/* the MAC is the bridge's own address: without a set the entry is the kernel's */
	bool own_address;
	/* the key has no VLAN and the bridge filters by VLAN: no frame finds its row */
	bool asleep;
};

enum event {
	/* the words of a pass */
	ASK_ON,
	ASK_OFF,
	ASK_WAIT,
	/* a pass ended and no set asked */
	NOBODY,
	/* an operation goes out with what is asked now */
	SENT,
	/* its answer: the own entry stands, it does not, nor is it taken, nothing clear */
	SAYS_IN,
	SAYS_OUT,
	SAYS_REFUSED,
	SAYS_NOTHING,
	/* the kernel's messages about the own entry */
	MSG_THERE,
	MSG_GONE,
	SLEEPS,
	WAKES,
	BRIDGE_ENDS,
	EVENT_MAX,
};

static const char *const event_names[] = {
	"on",	   "off",	"wait",	 "nobody asks", "sent",	  "in",	   "out",
	"refused", "no answer", "there", "gone",	"sleeps", "wakes", "the bridge ends",
};

/* What becomes of the key */
enum then {
	NOTHING,
	/* to be sent if the own entry is not known to be as the word wants */
	SEND_IF_NOT_SO,
	/* to be sent */
	SEND,
	/* to be sent again once the pause of a failed one is over */
	PAUSE,
};

enum end {
	STAYS,
	/* the record ends */
	ENDS,
	/* it ends if no set asks and the own entry is known to be as the word wants */
	ENDS_IF_SO,
	/* it ends if no set asks */
	ENDS_IF_UNASKED,
};

/* conditions: a bit for each value */
#define ANY  0xff
#define NO   (1 << 0)
#define YES  (1 << 1)
#define W(w) (1 << (w))
#define K(k) (1 << (k))
/* effects: the value stays */
#define SAME -1

struct rule {
	enum event event;
	uint8_t words, waits, knowns, own, asleep;

	int word, wait, known, refused, unasked;
	enum then then;
	enum end end;
};

/* The first one that fits counts */
static const struct rule rules[] = {
	/* event, last word, waits, known, own address, asleep -> word, wait, known, refused, unasked */
	{ ASK_ON, ANY, ANY, ANY, ANY, YES, ON, 0, OUT, 0, 0, NOTHING, STAYS },
	{ ASK_ON, W(ON), NO, ANY, ANY, NO, SAME, SAME, SAME, SAME, 0, NOTHING, STAYS },
	{ ASK_ON, ANY, ANY, ANY, ANY, NO, ON, 0, SAME, 0, 0, SEND_IF_NOT_SO, STAYS },

	{ ASK_OFF, ANY, ANY, ANY, ANY, YES, OFF, 0, OUT, 0, 0, NOTHING, STAYS },
	{ ASK_OFF, W(OFF), NO, ANY, ANY, NO, SAME, SAME, SAME, SAME, 0, NOTHING, STAYS },
	{ ASK_OFF, ANY, ANY, ANY, ANY, NO, OFF, 0, SAME, 0, 0, SEND_IF_NOT_SO, STAYS },

	{ ASK_WAIT, ANY, ANY, ANY, ANY, YES, SAME, 1, OUT, SAME, 0, NOTHING, STAYS },
	{ ASK_WAIT, ANY, ANY, ANY, ANY, NO, SAME, 1, SAME, SAME, 0, NOTHING, STAYS },

	{ NOBODY, ANY, ANY, ANY, ANY, YES, OFF, 0, OUT, 0, 1, NOTHING, ENDS },
	{ NOBODY, W(ON), NO, ANY, YES, NO, SAME, SAME, SAME, SAME, 1, NOTHING, ENDS_IF_SO },
	{ NOBODY, ANY, ANY, ANY, YES, NO, ON, 0, SAME, 0, 1, SEND_IF_NOT_SO, ENDS_IF_SO },
	{ NOBODY, W(OFF), NO, ANY, NO, NO, SAME, SAME, SAME, SAME, 1, NOTHING, ENDS_IF_SO },
	{ NOBODY, ANY, ANY, ANY, NO, NO, OFF, 0, SAME, 0, 1, SEND_IF_NOT_SO, ENDS_IF_SO },

	/* an operation that cannot change the entry leaves what is known */
	{ SENT, ANY, YES, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, W(ON), NO, K(IN), ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, W(OFF), NO, K(OUT), ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, ANY, ANY, ANY, ANY, ANY, SAME, SAME, UNKNOWN, SAME, SAME, NOTHING, STAYS },

	/* an operation from before the key slept says nothing of a row no frame finds */
	{ SAYS_IN, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_IN, ANY, YES, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, NOTHING, STAYS },
	{ SAYS_IN, ANY, NO, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, SEND_IF_NOT_SO, ENDS_IF_SO },

	{ SAYS_OUT, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_OUT, ANY, YES, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, NOTHING, STAYS },
	{ SAYS_OUT, ANY, NO, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, SEND_IF_NOT_SO, ENDS_IF_SO },

	{ SAYS_REFUSED, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_REFUSED, ANY, YES, ANY, ANY, NO, SAME, SAME, OUT, 1, SAME, NOTHING, STAYS },
	{ SAYS_REFUSED, W(ON), NO, ANY, ANY, NO, SAME, SAME, OUT, 1, SAME, PAUSE, ENDS_IF_UNASKED },
	{ SAYS_REFUSED, ANY, NO, ANY, ANY, NO, SAME, SAME, OUT, 1, SAME, NOTHING, ENDS_IF_SO },

	{ SAYS_NOTHING, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_NOTHING, ANY, ANY, ANY, ANY, NO, SAME, SAME, SAME, SAME, SAME, PAUSE, STAYS },

	/*
	 * Somebody else wrote. While an operation that changes the entry is out nothing is
	 * known, so what zebra writes itself makes nothing due
	 */
	{ MSG_THERE, ANY, ANY, K(OUT), ANY, NO, SAME, SAME, SAME, SAME, SAME, SEND, STAYS },
	{ MSG_THERE, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ MSG_GONE, ANY, ANY, K(IN), ANY, NO, SAME, SAME, SAME, SAME, SAME, SEND, STAYS },
	{ MSG_GONE, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },

	{ SLEEPS, ANY, ANY, ANY, ANY, ANY, SAME, SAME, OUT, 0, SAME, NOTHING, ENDS_IF_UNASKED },
	{ WAKES, ANY, ANY, ANY, ANY, ANY, SAME, SAME, UNKNOWN, SAME, SAME, SEND, STAYS },
	{ BRIDGE_ENDS, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, ENDS },
};

static unsigned long rule_used[array_size(rules)];

/* Whether the own entry is known to be as the last word wants it */
static bool is_so(const struct record *r)
{
	return (r->word == ON && r->known == IN) || (r->word == OFF && r->known == OUT);
}

/* What the set that asked may build on: its step is done */
static bool confirmed(const struct record *r)
{
	return r->there && !r->wait && is_so(r);
}

static const struct rule *rule_find(const struct record *r, const struct facts *f, enum event ev)
{
	for (unsigned int i = 0; i < array_size(rules); i++) {
		const struct rule *u = &rules[i];

		if (u->event == ev && (u->words & W(r->word)) && (u->waits & (1 << r->wait)) &&
		    (u->knowns & K(r->known)) && (u->own & (1 << f->own_address)) &&
		    (u->asleep & (1 << f->asleep))) {
			rule_used[i]++;
			return u;
		}
	}
	return NULL;
}

static bool set(int *value, int to)
{
	if (to == SAME || *value == to)
		return false;
	*value = to;
	return true;
}

static enum then rule_apply(const struct rule *u, struct record *r)
{
	int word = r->word, known = r->known, wait = r->wait, refused = r->refused;
	int unasked = r->unasked;
	enum then then = u->then;

	set(&word, u->word);
	set(&wait, u->wait);
	set(&known, u->known);
	set(&refused, u->refused);
	set(&unasked, u->unasked);
	*r = (struct record){ .there = true,
			      .word = word,
			      .wait = wait,
			      .known = known,
			      .refused = refused,
			      .unasked = unasked };
	if (then == SEND_IF_NOT_SO)
		then = is_so(r) ? NOTHING : SEND;
	if (u->end == ENDS || (u->end == ENDS_IF_UNASKED && r->unasked) ||
	    (u->end == ENDS_IF_SO && r->unasked && is_so(r))) {
		memset(r, 0, sizeof(*r));
		then = NOTHING;
	}
	return then;
}

/* ---- the step, and what it must not be ---- */

enum fault {
	NO_FAULT,
	/* known stays when an operation that changes the entry goes out */
	OUT_STAYS_WHEN_ON_IS_SENT,
	IN_STAYS_WHEN_OFF_IS_SENT,
	/* a peer's route that changes takes the node's own routes back */
	IN_GOES_WHEN_ON_IS_SENT,
	GONE_SETS_OUT,
	ENDS_WHEN_OFF_IS_SENT,
	/* the bridge's own address is left without its entry */
	OWN_ADDRESS_AS_ANY,
	OWN_ADDRESS_ENDS_WITH_ANY_ANSWER,
	/* a row no frame finds */
	SLEEPER_TAKES_AN_ANSWER,
	SLEEPER_WITH_OWN_ADDRESS_STAYS,
	WAKES_AS_OUT,
	/* an answer to the word before the last is taken for one to the last */
	LATE_ANSWER_ENDS_IT,
	NO_ANSWER_IS_AN_ANSWER,
	SAME_WORD_BEHIND_WAIT_DOES_NOTHING,
	SAME_WORD_IS_SENT_AGAIN,
	WAIT_IS_CONFIRMED,
	GONE_IS_NOT_HEARD,
	MESSAGE_AGAINST_THE_WORD,
	FAULT_MAX,
};

static const char *const fault_names[] = {
	"none",
	"\"out\" stays when \"on\" is sent",
	"\"in\" stays when \"off\" is sent",
	"\"in\" goes when \"on\" is sent again",
	"a message sets \"out\"",
	"the record ends when \"off\" is sent",
	"the bridge's own address is treated as any other",
	"the bridge's own address: any answer ends the record",
	"a key that sleeps takes an answer",
	"a key that sleeps keeps the record of the bridge's own address",
	"a key that wakes is known to be out",
	"an answer to an earlier word settles the last one",
	"no answer counts as one",
	"the same word behind a wait does nothing",
	"the same word is sent again",
	"a step that waits is confirmed",
	"nobody listens when the own entry goes",
	"a message is held against the last word and not against what is known",
};

static enum fault fault;

static bool step_confirmed(const struct record *r)
{
	if (fault == WAIT_IS_CONFIRMED)
		return r->there && is_so(r);
	return confirmed(r);
}

static void fault_apply(const struct record *was, const struct facts *f, enum event ev,
			struct record *r, enum then *then)
{
	bool answer = ev == SAYS_IN || ev == SAYS_OUT || ev == SAYS_REFUSED;

	switch (fault) {
	case NO_FAULT:
	case WAIT_IS_CONFIRMED:
	case FAULT_MAX:
		break;
	case OUT_STAYS_WHEN_ON_IS_SENT:
		if (ev == SENT && was->word == ON && was->known == OUT)
			r->known = OUT;
		break;
	case IN_STAYS_WHEN_OFF_IS_SENT:
		if (ev == SENT && was->word == OFF && was->known == IN)
			r->known = IN;
		break;
	case IN_GOES_WHEN_ON_IS_SENT:
		if (ev == SENT && !was->wait && was->word == ON)
			r->known = UNKNOWN;
		break;
	case GONE_SETS_OUT:
		if (ev == MSG_GONE)
			r->known = OUT;
		break;
	case ENDS_WHEN_OFF_IS_SENT:
		if (ev == SENT && r->unasked && r->word == OFF)
			memset(r, 0, sizeof(*r));
		break;
	case OWN_ADDRESS_AS_ANY:
		if (ev == NOBODY && f->own_address && !f->asleep) {
			struct facts any = {};

			*r = *was;
			*then = rule_apply(rule_find(was, &any, ev), r);
		}
		break;
	case OWN_ADDRESS_ENDS_WITH_ANY_ANSWER:
		if (answer && r->there && r->unasked && r->word == ON) {
			memset(r, 0, sizeof(*r));
			*then = NOTHING;
		}
		break;
	case SLEEPER_TAKES_AN_ANSWER:
		if (answer && f->asleep)
			r->known = ev == SAYS_IN ? IN : OUT;
		break;
	case SLEEPER_WITH_OWN_ADDRESS_STAYS:
		if ((ev == NOBODY || ev == SLEEPS) && f->own_address && f->asleep &&
		    (ev == NOBODY || was->unasked)) {
			*r = *was;
			r->word = ON;
			r->wait = false;
			r->unasked = true;
		}
		break;
	case WAKES_AS_OUT:
		if (ev == WAKES) {
			r->known = OUT;
			*then = r->word == ON ? SEND : NOTHING;
		}
		break;
	case LATE_ANSWER_ENDS_IT:
		if (answer && *then == SEND)
			*then = NOTHING;
		break;
	case NO_ANSWER_IS_AN_ANSWER:
		if (ev == SAYS_NOTHING && !f->asleep && !was->wait) {
			r->known = was->word == ON ? IN : OUT;
			*then = NOTHING;
		}
		break;
	case SAME_WORD_BEHIND_WAIT_DOES_NOTHING:
		if (was->wait &&
		    ((ev == ASK_ON && was->word == ON) || (ev == ASK_OFF && was->word == OFF)))
			*then = NOTHING;
		break;
	case SAME_WORD_IS_SENT_AGAIN:
		if ((ev == ASK_ON || ev == ASK_OFF) && !f->asleep)
			*then = is_so(r) ? NOTHING : SEND;
		break;
	case GONE_IS_NOT_HEARD:
		if (ev == MSG_GONE)
			*then = NOTHING;
		break;
	case MESSAGE_AGAINST_THE_WORD:
		if ((ev == MSG_THERE || ev == MSG_GONE) && !f->asleep)
			*then = was->word == (ev == MSG_THERE ? OFF : ON) ? SEND : NOTHING;
		break;
	}
}

/* One step of the record. An event without a record is nothing, but for a word that makes one */
static enum then step(struct record *r, const struct facts *f, enum event ev)
{
	struct record was = *r;
	enum then then;

	if (!r->there && ev > ASK_WAIT)
		return NOTHING;
	then = rule_apply(rule_find(r, f, ev), r);
	if (fault)
		fault_apply(&was, f, ev, r, &then);
	return then;
}

/* ---- the table alone ---- */

static unsigned long starts;

static bool same(const struct record *a, const struct record *b)
{
	return a->there == b->there && a->word == b->word && a->wait == b->wait &&
	       a->known == b->known && a->refused == b->refused && a->unasked == b->unasked;
}

static const char *start_wrong(const struct record *start, const struct facts *f, enum event ev)
{
	struct record r = *start, again;
	enum then then;

	starts++;
	if (!rule_find(start, f, ev))
		return "no rule fits";
	then = step(&r, f, ev);
	if (f->asleep && then == PAUSE)
		return "a key that sleeps is tried again";
	if (ev == ASK_WAIT && then != NOTHING)
		return "a wait sends something";
	if (r.there && ev == ASK_WAIT && r.word != start->word)
		return "a wait changes the word";
	if (r.there && (ev == MSG_THERE || ev == MSG_GONE) && r.known != start->known)
		return "a message is taken for an answer";
	if (ev > ASK_WAIT)
		return NULL;
	again = r;
	if (step(&again, f, ev) != NOTHING || !same(&again, &r))
		return "a pass that asks the same is not nothing";
	return NULL;
}

static const char *check_starts(bool print)
{
	for (int i = 0; i < WORD_MAX * KNOWN_MAX * 2 * 2 * 2 * 2 * 2; i++) {
		int n = i;
		struct record r = { .there = true };
		struct facts f = {};

		r.word = n % WORD_MAX;
		n /= WORD_MAX;
		r.known = n % KNOWN_MAX;
		n /= KNOWN_MAX;
		r.wait = n & 1;
		r.refused = n & 2;
		r.unasked = n & 4;
		f.own_address = n & 8;
		f.asleep = n & 16;
		for (int ev = 0; ev < EVENT_MAX; ev++) {
			const char *why = start_wrong(&r, &f, ev);

			if (!why)
				continue;
			if (!print)
				return why;
			printf("word %d wait %d known %d refused %d unasked %d own %d asleep %d, %s: ",
			       r.word, r.wait, r.known, r.refused, r.unasked, f.own_address,
			       f.asleep, event_names[ev]);
			return why;
		}
	}
	for (unsigned int i = 0; i < array_size(rules); i++)
		if (!rule_used[i]) {
			printf("rule %u, %s\n", i, event_names[rules[i].event]);
			return "a rule never counts";
		}
	return NULL;
}

/* ---- the record and a kernel ---- */

#define QUEUE_MAX 4

/* what an operation does about the own entry */
enum op { NO_OP, OP_ON, OP_OFF, OP_WAIT };

struct world {
	struct record r;
	struct facts f;

	/* the kernel: the own entry stands, and it takes no put of one */
	bool stands;
	bool refuses;

	/* the operation that is out, and whether the kernel has done it */
	enum op out;
	bool done;
	/* one is to be sent, not before the pause is over if it is as the last */
	bool due;
	bool hold;
	enum op held;

	/* what the kernel said and zebra has not read: messages and answers */
	uint8_t queue[QUEUE_MAX];
	uint8_t n_queue;

	/* somebody else wrote the entry, and zebra has not caught up with it */
	bool other;
	/* nobody asks, and the entry is as somebody else or a refusal left it */
	bool excused;

	/* not of the state: the operations sent */
	unsigned int sends;
	const char *wrong;
};

enum act {
	A_ON,
	A_OFF,
	A_WAIT,
	A_NOBODY,
	/* the kernel does the operation, does it unheard, does not and is not heard */
	A_DO,
	A_DO_LOST,
	A_LOST,
	A_READ,
	A_PAUSE_OVER,
	/* the peer's route changes: an operation, whatever the word */
	A_ROUTE,
	A_OTHER_PUTS,
	A_OTHER_DELETES,
	A_REFUSES,
	A_FILTERING,
	A_BRIDGE_ENDS,
	ACT_MAX,
};

static const char *const act_names[] = {
	"on",
	"off",
	"wait",
	"nobody asks",
	"done",
	"done unheard",
	"lost",
	"read",
	"the pause ends",
	"the route changes",
	"another puts",
	"another deletes",
	"refusing or not",
	"filtering or not",
	"the bridge ends",
};

static enum op op_now(const struct world *w)
{
	if (!w->r.there)
		return NO_OP;
	if (w->r.wait)
		return OP_WAIT;
	return w->r.word == ON ? OP_ON : w->r.word == OFF ? OP_OFF : OP_WAIT;
}

static void wrong(struct world *w, const char *why)
{
	if (!w->wrong)
		w->wrong = why;
}

static void hears(struct world *w, enum event ev)
{
	struct record was = w->r;
	enum then then = step(&w->r, &w->f, ev);

	if (was.there && !w->r.there) {
		/* the row is that of the other owners again */
		w->due = w->hold = false;
		/* what somebody else wrote in that very moment stays, as what a refusal left */
		if (ev == SAYS_REFUSED || ev == BRIDGE_ENDS || w->f.asleep || w->other)
			w->excused = true;
	}
	if (!was.there && w->r.there) {
		w->excused = false;
		w->other = w->other || w->n_queue;
	}
	if (!w->r.there && (ev == MSG_THERE || ev == MSG_GONE))
		w->excused = true;
	if (was.there && w->r.there && !was.wait && was.word == ON && was.known == IN &&
	    w->r.known != IN && ev != SAYS_OUT && ev != SAYS_REFUSED && ev != SLEEPS &&
	    ev != WAKES && ev > NOBODY && !(ev == SENT && op_now(w) != OP_ON))
		wrong(w, "a node that serves withdraws without an answer");
	if (then == SEND || then == PAUSE)
		w->due = true;
	if (then == PAUSE) {
		w->hold = true;
		w->held = op_now(w);
	}
}

static void send_due(struct world *w)
{
	if (!w->due || w->out || w->f.asleep || !w->r.there || (w->hold && w->held == op_now(w)))
		return;
	w->due = w->hold = false;
	w->out = op_now(w);
	w->done = false;
	w->sends++;
	hears(w, SENT);
}

static void tell(struct world *w, enum event ev)
{
	assert(w->n_queue < QUEUE_MAX);
	w->queue[w->n_queue++] = ev;
}

static void entry_set(struct world *w, bool stands)
{
	if (w->stands == stands)
		return;
	w->stands = stands;
	tell(w, stands ? MSG_THERE : MSG_GONE);
}

static void kernel_does(struct world *w, bool heard)
{
	enum event says;

	w->done = true;
	if (w->out == OP_ON && !w->refuses)
		entry_set(w, true);
	if (w->out == OP_OFF)
		entry_set(w, false);
	says = w->stands ? SAYS_IN : w->out == OP_ON ? SAYS_REFUSED : SAYS_OUT;
	tell(w, heard ? says : SAYS_NOTHING);
}

static void read_one(struct world *w)
{
	enum event ev = w->queue[0];

	memmove(w->queue, w->queue + 1, --w->n_queue);
	w->queue[w->n_queue] = 0;
	if (ev >= SAYS_IN && ev <= SAYS_NOTHING) {
		w->out = NO_OP;
		w->done = false;
	}
	hears(w, ev);
}

static bool act(struct world *w, enum act a)
{
	switch (a) {
	case A_ON:
	case A_OFF:
	case A_WAIT:
		hears(w, ASK_ON + (a - A_ON));
		break;
	case A_NOBODY:
		if (!w->r.there)
			return false;
		hears(w, NOBODY);
		break;
	case A_DO:
	case A_DO_LOST:
		if (!w->out || w->done)
			return false;
		kernel_does(w, a == A_DO);
		break;
	case A_LOST:
		if (!w->out || w->done)
			return false;
		w->done = true;
		tell(w, SAYS_NOTHING);
		break;
	case A_READ:
		if (!w->n_queue)
			return false;
		read_one(w);
		break;
	case A_PAUSE_OVER:
		if (!w->hold)
			return false;
		w->hold = false;
		break;
	case A_ROUTE:
		if (!w->r.there || w->due)
			return false;
		w->due = true;
		break;
	case A_OTHER_PUTS:
	case A_OTHER_DELETES:
		if (w->stands == (a == A_OTHER_PUTS) || w->n_queue > 1)
			return false;
		entry_set(w, a == A_OTHER_PUTS);
		w->other = true;
		if (!w->r.there)
			w->excused = true;
		break;
	case A_REFUSES:
		w->refuses = !w->refuses;
		break;
	case A_FILTERING:
		w->f.asleep = !w->f.asleep;
		if (!w->r.there)
			w->excused = true;
		hears(w, w->f.asleep ? SLEEPS : WAKES);
		break;
	case A_BRIDGE_ENDS:
		/* another bridge is another key: this world is over */
		if (!w->r.there)
			return false;
		hears(w, BRIDGE_ENDS);
		if (w->r.there)
			wrong(w, "a record outlives its bridge");
		return false;
	case ACT_MAX:
		return false;
	}
	send_due(w);
	if (!w->n_queue && !w->out && !w->due && !w->hold)
		w->other = false;
	return true;
}

static void world_check(struct world *w)
{
	const struct record *r = &w->r;

	if (step_confirmed(r) && !w->f.asleep && !w->other && w->stands != (r->word == ON))
		wrong(w, "a step is confirmed and the kernel has something else");
	if (step_confirmed(r) && r->wait)
		wrong(w, "a step that waits is confirmed");
	if (w->f.asleep && r->there && r->known != OUT)
		wrong(w, "a key that sleeps is not out");
	if (w->f.asleep && r->there && r->unasked)
		wrong(w, "a key that sleeps keeps a record nobody asks for");
}

/* Nothing new happens, all is done and read: at most three operations, and all is as asked */
static void settle(struct world *w)
{
	const struct record *r = &w->r;

	w->sends = 0;
	for (int i = 0; i < 64 && !w->wrong; i++) {
		if (w->n_queue)
			act(w, A_READ);
		else if (w->out)
			act(w, A_DO);
		else if (w->hold && (r->unasked || !w->refuses || w->held != OP_ON))
			act(w, A_PAUSE_OVER);
		else
			break;
		world_check(w);
	}
	if (w->n_queue || w->out || w->sends > 3)
		wrong(w, "it does not become quiet");
	if (w->f.asleep)
		return;
	if (r->there && r->unasked)
		wrong(w, "a record that nobody asks for stays");
	if (r->there && !r->wait && !(w->refuses && r->word == ON) &&
	    (!step_confirmed(r) || w->stands != (r->word == ON)))
		wrong(w, "the own entry is not as the last word wants it");
	if (!r->there && !w->excused && w->stands != w->f.own_address)
		wrong(w, w->f.own_address ? "the bridge's own address has no entry"
					  : "an own entry is left that nobody asks for");
}

/* ---- every state that can be reached ---- */

#define SEEN_BITS 22

static struct seen {
	uint64_t key;
	uint32_t from;
	uint8_t act;
} *seen;
static uint32_t *todo;
static uint32_t n_seen;
static unsigned int most_sends;

static uint64_t world_key(const struct world *w)
{
	uint64_t k = 1;

#define ADD(value, bits) (k = (k << (bits)) | (uint64_t)(value))
	ADD(w->r.there, 1);
	ADD(w->r.word, 2);
	ADD(w->r.wait, 1);
	ADD(w->r.known, 2);
	ADD(w->r.refused, 1);
	ADD(w->r.unasked, 1);
	ADD(w->f.own_address, 1);
	ADD(w->f.asleep, 1);
	ADD(w->stands, 1);
	ADD(w->refuses, 1);
	ADD(w->out, 2);
	ADD(w->done, 1);
	ADD(w->due, 1);
	ADD(w->hold, 1);
	ADD(w->hold ? w->held : 0, 2);
	ADD(w->other, 1);
	ADD(w->excused, 1);
	ADD(w->n_queue, 3);
	for (int i = 0; i < QUEUE_MAX; i++)
		ADD(w->queue[i], 4);
#undef ADD
	return k;
}

static struct world world_of(uint64_t k)
{
	struct world w = {};

#define TAKE(field, bits) (field = k & ((1 << (bits)) - 1), k >>= (bits))
	for (int i = QUEUE_MAX - 1; i >= 0; i--)
		TAKE(w.queue[i], 4);
	TAKE(w.n_queue, 3);
	TAKE(w.excused, 1);
	TAKE(w.other, 1);
	TAKE(w.held, 2);
	TAKE(w.hold, 1);
	TAKE(w.due, 1);
	TAKE(w.done, 1);
	TAKE(w.out, 2);
	TAKE(w.refuses, 1);
	TAKE(w.stands, 1);
	TAKE(w.f.asleep, 1);
	TAKE(w.f.own_address, 1);
	TAKE(w.r.unasked, 1);
	TAKE(w.r.refused, 1);
	TAKE(w.r.known, 2);
	TAKE(w.r.wait, 1);
	TAKE(w.r.word, 2);
	TAKE(w.r.there, 1);
#undef TAKE
	return w;
}

static void seen_add(const struct world *w, uint32_t from, enum act a)
{
	uint64_t key = world_key(w);
	uint32_t at = (key * 0x9e3779b97f4a7c15ULL) >> (64 - SEEN_BITS);

	while (seen[at].key && seen[at].key != key)
		at = (at + 1) & ((1U << SEEN_BITS) - 1);
	if (seen[at].key)
		return;
	seen[at] = (struct seen){ .key = key, .from = from, .act = a };
	todo[n_seen++] = at;
	assert(n_seen < 1U << (SEEN_BITS - 1));
}

static void path_print(uint32_t at)
{
	if (seen[at].act == ACT_MAX) {
		struct world w = world_of(seen[at].key);

		printf("  own address %d, entry %d:", w.f.own_address, w.stands);
		return;
	}
	path_print(seen[at].from);
	printf(" %s,", act_names[seen[at].act]);
}

/* Every order of every act. Why it is wrong, or NULL. Print the shortest way to it if asked */
static const char *walk(bool print)
{
	const char *why = NULL;

	memset(seen, 0, sizeof(*seen) << SEEN_BITS);
	n_seen = 0;
	most_sends = 0;
	/* an entry that an earlier zebra left, and one the kernel made for the bridge's address */
	for (int i = 0; i < 4; i++) {
		struct world w = { .f.own_address = i & 1, .stands = i & 2, .excused = true };

		seen_add(&w, 0, ACT_MAX);
	}
	for (uint32_t next = 0; next < n_seen && !why; next++) {
		for (int a = 0; a < ACT_MAX && !why; a++) {
			struct world w = world_of(seen[todo[next]].key), quiet;

			if (!act(&w, a) && !w.wrong)
				continue;
			world_check(&w);
			quiet = w;
			settle(&quiet);
			most_sends = MAX(most_sends, quiet.sends);
			why = w.wrong ?: quiet.wrong;
			if (why && print) {
				printf("%s:\n", why);
				path_print(todo[next]);
				printf(" %s\n", act_names[a]);
			}
			if (!why)
				seen_add(&w, todo[next], a);
		}
	}
	return why;
}

static bool check_faults(void)
{
	bool ok = true;

	for (fault = NO_FAULT + 1; fault < FAULT_MAX; fault++)
		if (!check_starts(false) && !walk(false)) {
			printf("not found: %s\n", fault_names[fault]);
			ok = false;
		}
	fault = NO_FAULT;
	return ok;
}

int main(int argc, char **argv)
{
	const char *why;

	seen = malloc(sizeof(*seen) << SEEN_BITS);
	todo = malloc(sizeof(*todo) << SEEN_BITS);
	assert(seen && todo);

	why = check_starts(true);
	if (why)
		printf("%s\n", why);
	check("record: every state and event has a rule, and every rule counts",
	      !why && starts == 4032);
	why = walk(true);
	if (!why)
		printf("%u states, at most %u operations behind one event\n", n_seen, most_sends);
	check("record: every order of words, passes, answers and messages", !why);
	check("faults: each is found", check_faults());
	free(todo);
	free(seen);
	return failures ? 1 : 0;
}
