// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a gateway set asks of the bridge's row of its MAC, without I/O.
 *
 * A set wants the bridge's own entry of its MAC while its node serves, and
 * none while it stands by. In between it waits: an earlier step has no
 * answer yet. The record keeps the last word and what is known of the own
 * entry. Its steps are the table rules[] below, and zfdb_gw_step() has to
 * take each of them so.
 *
 * The table is walked against a kernel that somebody else can write to, with
 * one operation at a time, whose answer comes behind the kernel's messages:
 * every order of every event, until no state is new. What the other owners
 * wish for the row, the one beneath, changes too: also while a refused put of
 * the own entry waits for its next try.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_gw.h"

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
	/* what the last word asks of the kernel was refused */
	bool refused;
	/* the last pass ended and no set had asked */
	bool unasked;
	/* a set has asked in the pass that runs */
	bool asked;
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
	/* a pass takes a filter of an earlier zebra out: the entry of its MAC is looked after */
	FILTER_LEFT,
	/* a pass ends. The rules are those of one in which no set has asked */
	PASS_ENDS,
	/* an operation goes out with what is asked now */
	SENT,
	/* the same while the pause of the last one that failed runs */
	SENT_IN_PAUSE,
	/* its answer: the own entry stands, it does not, nor is it taken, nothing clear */
	SAYS_IN,
	SAYS_OUT,
	SAYS_REFUSED,
	/* it still stands, its delete was refused */
	SAYS_KEPT,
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
	"on",
	"off",
	"wait",
	"a filter is left",
	"the pass ends",
	"sent",
	"sent in the pause",
	"in",
	"out",
	"refused",
	"kept",
	"no answer",
	"there",
	"gone",
	"sleeps",
	"wakes",
	"the bridge ends",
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
	/* waits: also as long as there is no word */
	uint8_t words, waits, knowns, refusals, own, asleep;

	int word, wait, known, refused, unasked;
	enum then then;
	enum end end;
};

/* The first one that fits counts */
static const struct rule rules[] = {
	/* event, last word, waits, known, refused, own address, asleep -> word, wait, known, refused, unasked */
	{ ASK_ON, ANY, ANY, ANY, ANY, ANY, YES, ON, 0, OUT, 0, 0, NOTHING, STAYS },
	{ ASK_ON, W(ON), NO, ANY, ANY, ANY, NO, SAME, SAME, SAME, SAME, 0, NOTHING, STAYS },
	{ ASK_ON, ANY, ANY, ANY, ANY, ANY, NO, ON, 0, SAME, 0, 0, SEND_IF_NOT_SO, STAYS },

	{ ASK_OFF, ANY, ANY, ANY, ANY, ANY, YES, OFF, 0, OUT, 0, 0, NOTHING, STAYS },
	{ ASK_OFF, W(OFF), NO, ANY, ANY, ANY, NO, SAME, SAME, SAME, SAME, 0, NOTHING, STAYS },
	{ ASK_OFF, ANY, ANY, ANY, ANY, ANY, NO, OFF, 0, SAME, 0, 0, SEND_IF_NOT_SO, STAYS },

	{ ASK_WAIT, ANY, ANY, ANY, ANY, ANY, YES, SAME, 1, OUT, SAME, 0, NOTHING, STAYS },
	{ ASK_WAIT, ANY, ANY, ANY, ANY, ANY, NO, SAME, 1, SAME, SAME, 0, NOTHING, STAYS },

	{ FILTER_LEFT, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, OUT, SAME, SAME, NOTHING, STAYS },
	{ FILTER_LEFT, ANY, ANY, ANY, ANY, ANY, NO, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },

	{ PASS_ENDS, ANY, ANY, ANY, ANY, ANY, YES, OFF, 0, OUT, 0, 1, NOTHING, ENDS },
	{ PASS_ENDS, W(ON), NO, ANY, YES, YES, NO, SAME, SAME, SAME, SAME, 1, NOTHING, ENDS },
	{ PASS_ENDS, W(ON), NO, ANY, ANY, YES, NO, SAME, SAME, SAME, SAME, 1, NOTHING, ENDS_IF_SO },
	{ PASS_ENDS, ANY, ANY, ANY, ANY, YES, NO, ON, 0, SAME, 0, 1, SEND_IF_NOT_SO, ENDS_IF_SO },
	{ PASS_ENDS, W(OFF), NO, ANY, ANY, NO, NO, SAME, SAME, SAME, SAME, 1, NOTHING, ENDS_IF_SO },
	{ PASS_ENDS, ANY, ANY, ANY, ANY, NO, NO, OFF, 0, SAME, 0, 1, SEND_IF_NOT_SO, ENDS_IF_SO },

	/*
	 * An operation that cannot change the entry leaves what is known. The put or delete
	 * that was refused is not in one that goes in its pause, which is for the row beneath
	 */
	{ SENT_IN_PAUSE, W(ON) | W(OFF), NO, ANY, YES, ANY, ANY, SAME, SAME, SAME, SAME, SAME,
	  NOTHING, STAYS },
	{ SENT, ANY, YES, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, W(ON), NO, K(IN), ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, W(OFF), NO, K(OUT), ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SENT, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, UNKNOWN, SAME, SAME, NOTHING, STAYS },

	/* an operation from before the key slept says nothing of a row no frame finds */
	{ SAYS_IN, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_IN, ANY, YES, ANY, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, NOTHING, STAYS },
	/* the operation without the refused delete: that one goes on waiting */
	{ SAYS_IN, W(OFF), NO, ANY, YES, ANY, NO, SAME, SAME, IN, SAME, SAME, PAUSE, STAYS },
	{ SAYS_IN, ANY, NO, ANY, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, SEND_IF_NOT_SO,
	  ENDS_IF_SO },

	{ SAYS_OUT, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_OUT, ANY, YES, ANY, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, NOTHING, STAYS },
	/* the operation without the refused put: that one goes on waiting */
	{ SAYS_OUT, W(ON), NO, ANY, YES, ANY, NO, SAME, SAME, OUT, SAME, SAME, PAUSE, STAYS },
	{ SAYS_OUT, ANY, NO, ANY, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, SEND_IF_NOT_SO,
	  ENDS_IF_SO },

	{ SAYS_REFUSED, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING,
	  STAYS },
	{ SAYS_REFUSED, W(OFF), YES, ANY, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, NOTHING, STAYS },
	{ SAYS_REFUSED, ANY, YES, ANY, ANY, ANY, NO, SAME, SAME, OUT, 1, SAME, NOTHING, STAYS },
	{ SAYS_REFUSED, W(ON), NO, ANY, ANY, ANY, NO, SAME, SAME, OUT, 1, SAME, PAUSE,
	  ENDS_IF_UNASKED },
	/* for another word than the last, which has what it wants */
	{ SAYS_REFUSED, ANY, NO, ANY, ANY, ANY, NO, SAME, SAME, OUT, 0, SAME, NOTHING, ENDS_IF_SO },

	{ SAYS_KEPT, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ SAYS_KEPT, W(ON), YES, ANY, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, NOTHING, STAYS },
	{ SAYS_KEPT, ANY, YES, ANY, ANY, ANY, NO, SAME, SAME, IN, 1, SAME, NOTHING, STAYS },
	{ SAYS_KEPT, W(OFF), NO, ANY, ANY, ANY, NO, SAME, SAME, IN, 1, SAME, PAUSE, STAYS },
	{ SAYS_KEPT, ANY, NO, ANY, ANY, ANY, NO, SAME, SAME, IN, 0, SAME, NOTHING, ENDS_IF_SO },

	{ SAYS_NOTHING, ANY, ANY, ANY, ANY, ANY, YES, SAME, SAME, SAME, SAME, SAME, NOTHING,
	  STAYS },
	{ SAYS_NOTHING, ANY, ANY, ANY, ANY, ANY, NO, SAME, SAME, SAME, SAME, SAME, PAUSE, STAYS },

	/*
	 * Somebody else wrote. While an operation that changes the entry is out nothing is
	 * known, so what zebra writes itself makes nothing due
	 */
	{ MSG_THERE, ANY, ANY, K(OUT), ANY, ANY, NO, SAME, SAME, SAME, SAME, SAME, SEND, STAYS },
	{ MSG_THERE, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },
	{ MSG_GONE, ANY, ANY, K(IN), ANY, ANY, NO, SAME, SAME, SAME, SAME, SAME, SEND, STAYS },
	{ MSG_GONE, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, STAYS },

	{ SLEEPS, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, OUT, 0, SAME, NOTHING,
	  ENDS_IF_UNASKED },
	{ WAKES, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, UNKNOWN, SAME, SAME, SEND, STAYS },
	{ BRIDGE_ENDS, ANY, ANY, ANY, ANY, ANY, ANY, SAME, SAME, SAME, SAME, SAME, NOTHING, ENDS },
};

static unsigned long rule_used[array_size(rules)];

/* Whether the own entry is known to be as the last word wants it */
static bool is_so(const struct record *r)
{
	return (r->word == ON && r->known == IN) || (r->word == OFF && r->known == OUT);
}

/* Nothing new is to be done: a set waits, or none has said a word yet */
static bool waits(const struct record *r)
{
	return r->wait || r->word == NO_WORD;
}

static const struct rule *rule_find(const struct record *r, const struct facts *f, enum event ev)
{
	for (unsigned int i = 0; i < array_size(rules); i++) {
		const struct rule *u = &rules[i];

		if (u->event == ev && (u->words & W(r->word)) && (u->waits & (1 << waits(r))) &&
		    (u->knowns & K(r->known)) && (u->refusals & (1 << r->refused)) &&
		    (u->own & (1 << f->own_address)) && (u->asleep & (1 << f->asleep))) {
			rule_used[i]++;
			return u;
		}
	}
	return ev == SENT_IN_PAUSE ? rule_find(r, f, SENT) : NULL;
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
			      .unasked = unasked,
			      .asked = r->asked };
	if (then == SEND_IF_NOT_SO)
		then = is_so(r) ? NOTHING : SEND;
	if (u->end == ENDS || (u->end == ENDS_IF_UNASKED && r->unasked) ||
	    (u->end == ENDS_IF_SO && r->unasked && is_so(r))) {
		memset(r, 0, sizeof(*r));
		then = NOTHING;
	}
	return then;
}

/*
 * One step as the rules have it. An event without a record is nothing, but for one that
 * makes it. The first set to ask in a pass decides
 */
static enum then rules_step(struct record *r, const struct facts *f, enum event ev)
{
	if (!r->there && ev > FILTER_LEFT)
		return NOTHING;
	if (r->asked && ev == PASS_ENDS)
		r->asked = false;
	else if (!r->asked || ev > ASK_WAIT) {
		r->asked = r->asked || ev <= ASK_WAIT;
		return rule_apply(rule_find(r, f, ev), r);
	}
	return NOTHING;
}

/* ---- the step of zebra ---- */

static struct zfdb_gw gw_of(const struct record *r)
{
	static const enum zfdb_gw_word words[] = { ZFDB_GW_NONE, ZFDB_GW_ON, ZFDB_GW_OFF };
	static const enum zfdb_gw_known knowns[] = { ZFDB_GW_UNKNOWN, ZFDB_GW_IN, ZFDB_GW_OUT };

	return (struct zfdb_gw){
		.there = r->there,
		.word = words[r->word],
		.wait = r->wait,
		.known = knowns[r->known],
		.err = r->refused ? EINVAL : 0,
		.unasked = r->unasked,
		.asked = r->asked,
	};
}

static struct record record_of(const struct zfdb_gw *gw)
{
	return (struct record){
		.there = gw->there,
		.word = gw->word == ZFDB_GW_ON	  ? ON
			: gw->word == ZFDB_GW_OFF ? OFF
						  : NO_WORD,
		.wait = gw->wait,
		.known = gw->known == ZFDB_GW_IN    ? IN
			 : gw->known == ZFDB_GW_OUT ? OUT
						    : UNKNOWN,
		.refused = gw->err,
		.unasked = gw->unasked,
		.asked = gw->asked,
	};
}

static enum then gw_step(struct record *r, const struct facts *f, enum event ev)
{
	static const enum zfdb_gw_event_kind kinds[] = {
		[ASK_ON] = ZFDB_GW_EV_ON,
		[ASK_OFF] = ZFDB_GW_EV_OFF,
		[ASK_WAIT] = ZFDB_GW_EV_WAIT,
		[FILTER_LEFT] = ZFDB_GW_EV_FILTER_LEFT,
		[PASS_ENDS] = ZFDB_GW_EV_PASS_ENDS,
		[SENT] = ZFDB_GW_EV_SENT,
		[SENT_IN_PAUSE] = ZFDB_GW_EV_SENT,
		[SAYS_IN] = ZFDB_GW_EV_IN,
		[SAYS_OUT] = ZFDB_GW_EV_OUT,
		[SAYS_REFUSED] = ZFDB_GW_EV_REFUSED,
		[SAYS_KEPT] = ZFDB_GW_EV_KEPT,
		[SAYS_NOTHING] = ZFDB_GW_EV_NOT_KNOWN,
		[MSG_THERE] = ZFDB_GW_EV_SEEN,
		[MSG_GONE] = ZFDB_GW_EV_GONE,
		[SLEEPS] = ZFDB_GW_EV_SLEEPS,
		[WAKES] = ZFDB_GW_EV_WAKES,
		[BRIDGE_ENDS] = ZFDB_GW_EV_BRIDGE_ENDED,
	};
	const struct zfdb_gw_event event = {
		.kind = kinds[ev],
		.own_address = f->own_address,
		.asleep = f->asleep,
		.pause_runs = ev == SENT_IN_PAUSE,
		.err = EINVAL,
	};
	struct zfdb_gw gw = gw_of(r);
	enum zfdb_gw_do todo = zfdb_gw_step(&gw, &event);

	*r = record_of(&gw);
	return todo == ZFDB_GW_DO_SEND ? SEND : todo == ZFDB_GW_DO_TRY_AGAIN ? PAUSE : NOTHING;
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
	/* the row beneath a refused put */
	PAUSE_FORGETS_WHAT_IS_KNOWN,
	ANSWER_ENDS_THE_REFUSAL,
	/* a refused delete is taken for one that went through, or tried at once */
	KEPT_IS_OUT,
	KEPT_IS_SENT_AGAIN,
	PUT_GOES_IN_THE_PAUSE,
	ROW_WAITS_FOR_THE_PAUSE,
	PAUSE_BEGINS_AGAIN,
	/* the first to ask in a pass does not decide */
	LAST_TO_ASK_DECIDES,
	PASS_NEVER_ENDS,
	/* a filter of an earlier zebra goes and nobody looks after the entry */
	FILTER_WITHOUT_RECORD,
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
	"an operation in the pause makes unknown what is known",
	"the answer to an operation in the pause ends the refusal",
	"an entry that the kernel keeps is known to be out",
	"a refused delete is tried again at once",
	"a row beneath that changes tries the refused put at once",
	"a row beneath that changes waits for the pause of the refused put",
	"an operation in the pause begins the pause again",
	"the last set to ask in a pass decides",
	"a set that asked once has asked in every pass",
	"a filter that is left makes no record",
};

static enum fault fault;

/* What the set that asked may build on: its step is done */
static bool step_confirmed(const struct record *r)
{
	const struct zfdb_gw gw = gw_of(r);

	return fault == WAIT_IS_CONFIRMED ? r->there && is_so(r) : zfdb_gw_confirmed(&gw);
}

static void fault_apply(const struct record *was, const struct facts *f, enum event ev,
			struct record *r, enum then *then)
{
	bool answer = ev >= SAYS_IN && ev <= SAYS_KEPT;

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
		if (ev == PASS_ENDS && f->own_address && !f->asleep) {
			struct facts any = {};

			*r = *was;
			*then = rules_step(r, &any, ev);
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
			r->known = ev == SAYS_IN || ev == SAYS_KEPT ? IN : OUT;
		break;
	case SLEEPER_WITH_OWN_ADDRESS_STAYS:
		if ((ev == PASS_ENDS || ev == SLEEPS) && f->own_address && f->asleep &&
		    !was->asked && (ev == PASS_ENDS || was->unasked)) {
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
		if (was->wait && !was->asked &&
		    ((ev == ASK_ON && was->word == ON) || (ev == ASK_OFF && was->word == OFF)))
			*then = NOTHING;
		break;
	case SAME_WORD_IS_SENT_AGAIN:
		if ((ev == ASK_ON || ev == ASK_OFF) && !f->asleep && !was->asked)
			*then = is_so(r) ? NOTHING : SEND;
		break;
	case GONE_IS_NOT_HEARD:
		if (ev == MSG_GONE)
			*then = NOTHING;
		break;
	case PAUSE_FORGETS_WHAT_IS_KNOWN:
		if (ev == SENT_IN_PAUSE)
			r->known = UNKNOWN;
		break;
	case ANSWER_ENDS_THE_REFUSAL:
		if (ev == SAYS_OUT && *then == PAUSE) {
			r->refused = false;
			*then = SEND;
		}
		break;
	case KEPT_IS_OUT:
		if (ev == SAYS_KEPT && *then == PAUSE) {
			r->known = OUT;
			r->refused = false;
			*then = NOTHING;
		}
		break;
	case KEPT_IS_SENT_AGAIN:
		if (ev == SAYS_KEPT && *then == PAUSE) {
			r->refused = false;
			*then = SEND;
		}
		break;
	case LAST_TO_ASK_DECIDES:
		if (was->asked && ev <= ASK_WAIT) {
			r->asked = false;
			*then = rules_step(r, f, ev);
		}
		break;
	case PASS_NEVER_ENDS:
		if (ev == PASS_ENDS && was->asked)
			r->asked = true;
		break;
	case FILTER_WITHOUT_RECORD:
		if (ev == FILTER_LEFT && !was->there)
			memset(r, 0, sizeof(*r));
		break;
	/* what the sender of the operations must not do, see send_due() */
	case PUT_GOES_IN_THE_PAUSE:
	case ROW_WAITS_FOR_THE_PAUSE:
	case PAUSE_BEGINS_AGAIN:
		break;
	case MESSAGE_AGAINST_THE_WORD:
		if ((ev == MSG_THERE || ev == MSG_GONE) && !f->asleep)
			*then = was->word == (ev == MSG_THERE ? OFF : ON) ? SEND : NOTHING;
		break;
	}
}

static enum then step(struct record *r, const struct facts *f, enum event ev)
{
	struct record was = *r;
	enum then then = gw_step(r, f, ev);

	if (fault && (was.there || ev <= FILTER_LEFT))
		fault_apply(&was, f, ev, r, &then);
	return then;
}

/* ---- the table alone ---- */

static unsigned long starts;

static bool same(const struct record *a, const struct record *b)
{
	return a->there == b->there && a->word == b->word && a->wait == b->wait &&
	       a->known == b->known && a->refused == b->refused && a->unasked == b->unasked &&
	       a->asked == b->asked;
}

static const char *start_wrong(const struct record *start, const struct facts *f, enum event ev)
{
	struct record r = *start, ruled = *start, again;
	enum then then;

	starts++;
	if (!rule_find(start, f, ev))
		return "no rule fits";
	then = step(&r, f, ev);
	if (!fault && (rules_step(&ruled, f, ev) != then || !same(&ruled, &r)))
		return "the step is not as the rules have it";
	if (f->asleep && then == PAUSE)
		return "a key that sleeps is tried again";
	if (r.asked && start->asked && ev <= ASK_WAIT && (then != NOTHING || !same(&r, start)))
		return "the second set to ask in a pass changes something";
	if (ev == ASK_WAIT && then != NOTHING)
		return "a wait sends something";
	if (r.there && ev == ASK_WAIT && r.word != start->word)
		return "a wait changes the word";
	if (r.there && (ev == MSG_THERE || ev == MSG_GONE) && r.known != start->known)
		return "a message is taken for an answer";
	if (ev > ASK_WAIT || start->asked)
		return NULL;
	/* the next pass */
	again = r;
	again.asked = false;
	if (step(&again, f, ev) != NOTHING || !same(&again, &r))
		return "a pass that asks the same is not nothing";
	return NULL;
}

static const char *check_starts(bool print)
{
	for (int i = 0; i < WORD_MAX * KNOWN_MAX * 2 * 2 * 2 * 2 * 2 * 2; i++) {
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
		r.asked = n & 8;
		f.own_address = n & 16;
		f.asleep = n & 32;
		for (int ev = 0; ev < EVENT_MAX; ev++) {
			const char *why = start_wrong(&r, &f, ev);

			if (!why)
				continue;
			if (!print)
				return why;
			printf("word %d wait %d known %d refused %d unasked %d asked %d own %d asleep %d, %s: ",
			       r.word, r.wait, r.known, r.refused, r.unasked, r.asked,
			       f.own_address, f.asleep, event_names[ev]);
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

/* When what is asked became so, and the errno of the refusal: the show has both */
static bool check_shown(void)
{
	struct zfdb_gw gw = {};
	struct zfdb_gw_event ev = {};
	static const struct {
		enum zfdb_gw_event_kind kind;
		int err;
		int64_t since;
		int want_err;
	} steps[] = {
		{ ZFDB_GW_EV_ON, 0, 1, 0 },	     { ZFDB_GW_EV_PASS_ENDS, 0, 1, 0 },
		{ ZFDB_GW_EV_SENT, 0, 1, 0 },	     { ZFDB_GW_EV_REFUSED, EINVAL, 1, EINVAL },
		{ ZFDB_GW_EV_ON, 0, 1, EINVAL },     { ZFDB_GW_EV_PASS_ENDS, 0, 1, EINVAL },
		{ ZFDB_GW_EV_REFUSED, 0, 1, EIO },   { ZFDB_GW_EV_WAIT, 0, 8, EIO },
		{ ZFDB_GW_EV_PASS_ENDS, 0, 8, EIO }, { ZFDB_GW_EV_WAIT, 0, 8, EIO },
		{ ZFDB_GW_EV_PASS_ENDS, 0, 8, EIO }, { ZFDB_GW_EV_OFF, 0, 12, 0 },
	};

	for (unsigned int i = 0; i < array_size(steps); i++) {
		ev.kind = steps[i].kind;
		ev.err = steps[i].err;
		ev.now = i + 1;
		(void)zfdb_gw_step(&gw, &ev);
		if (gw.since != steps[i].since || gw.err != steps[i].want_err) {
			printf("step %u: since %lld, errno %d\n", i, (long long)gw.since, gw.err);
			return false;
		}
	}
	return true;
}

/*
 * Since when the kernel has a request for the last word: from the first one on,
 * over each answer that is not clear, up to one that is or to another word. Of
 * no other event, and nothing else goes by it
 */
static bool check_had(void)
{
	static const struct {
		enum zfdb_gw_event_kind kind;
		int64_t sent, want;
	} steps[] = {
		{ ZFDB_GW_EV_ON, 0, 0 },	{ ZFDB_GW_EV_PASS_ENDS, 0, 0 },
		{ ZFDB_GW_EV_SENT, 0, 0 },	{ ZFDB_GW_EV_HAD, 5, 5 },
		{ ZFDB_GW_EV_NOT_KNOWN, 0, 5 }, { ZFDB_GW_EV_SENT, 0, 5 },
		{ ZFDB_GW_EV_ON, 0, 5 },	{ ZFDB_GW_EV_PASS_ENDS, 0, 5 },
		{ ZFDB_GW_EV_SEEN, 0, 5 },	{ ZFDB_GW_EV_HAD, 7, 5 },
		{ ZFDB_GW_EV_NOT_KNOWN, 0, 5 }, { ZFDB_GW_EV_HAD, 8, 5 },
		{ ZFDB_GW_EV_IN, 0, 0 },	{ ZFDB_GW_EV_GONE, 0, 0 },
		{ ZFDB_GW_EV_SENT, 0, 0 },	{ ZFDB_GW_EV_HAD, 9, 9 },
		{ ZFDB_GW_EV_NOT_KNOWN, 0, 9 }, { ZFDB_GW_EV_OFF, 0, 0 },
		{ ZFDB_GW_EV_PASS_ENDS, 0, 0 }, { ZFDB_GW_EV_HAD, 10, 10 },
		{ ZFDB_GW_EV_WAIT, 0, 0 },	{ ZFDB_GW_EV_PASS_ENDS, 0, 0 },
		{ ZFDB_GW_EV_OFF, 0, 0 },	{ ZFDB_GW_EV_PASS_ENDS, 0, 0 },
		{ ZFDB_GW_EV_HAD, 11, 11 },	{ ZFDB_GW_EV_KEPT, 0, 0 },
		{ ZFDB_GW_EV_HAD, 12, 12 },	{ ZFDB_GW_EV_SLEEPS, 0, 0 },
	};
	struct zfdb_gw gw = {}, without = {};

	for (unsigned int i = 0; i < array_size(steps); i++) {
		const struct zfdb_gw_event ev = {
			.kind = steps[i].kind,
			.now = i + 1,
			.sent = steps[i].sent,
		};
		enum zfdb_gw_do todo = zfdb_gw_step(&gw, &ev);
		int64_t had = gw.had;

		if (ev.kind != ZFDB_GW_EV_HAD && todo != zfdb_gw_step(&without, &ev))
			return false;
		gw.had = 0;
		if (had != steps[i].want || memcmp(&gw, &without, sizeof(gw)) ||
		    (ev.kind == ZFDB_GW_EV_HAD && todo != ZFDB_GW_DO_NOTHING)) {
			printf("step %u: had since %lld\n", i, (long long)had);
			return false;
		}
		gw.had = had;
	}
	return true;
}

/* ---- the record and a kernel ---- */

#define QUEUE_MAX 4

/* what an operation does about the own entry */
enum op { NO_OP, OP_ON, OP_OFF, OP_WAIT };

struct world {
	struct record r;
	struct facts f;

	/* the kernel: the own entry stands, and it takes no put and no delete of one */
	bool stands;
	bool refuses;

	/* the row that the other owners wish, 1 or 2, and the one of them that stands, or 0 */
	uint8_t beneath;
	uint8_t row;

	/* the operation that is out, and whether the kernel has done it */
	enum op out;
	bool done;
	/* one is to be sent, not before the pause is over if it is as the last */
	bool due;
	bool hold;
	enum op held;
	/* the row beneath as the last operation had it */
	uint8_t sent;
	/* the last one went in the pause, without the refused put */
	bool in_pause;
	/* what the last word asks was refused, and its pause is over since */
	bool put_refused;
	bool over;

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
	A_FILTER_LEFT,
	A_PASS_ENDS,
	/* the kernel does the operation, does it unheard, does not and is not heard */
	A_DO,
	A_DO_LOST,
	A_LOST,
	A_READ,
	A_PAUSE_OVER,
	/* the peer's route changes, and with it the row beneath or not: an operation */
	A_ROUTE,
	A_BENEATH,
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
	"a filter is left",
	"the pass ends",
	"done",
	"done unheard",
	"lost",
	"read",
	"the pause ends",
	"the route changes",
	"the row beneath changes",
	"another puts",
	"another deletes",
	"refusing or not",
	"filtering or not",
	"the bridge ends",
};

static enum op op_asked(const struct world *w, bool pause_runs)
{
	const struct zfdb_gw gw = gw_of(&w->r);

	switch (zfdb_gw_asks(&gw, pause_runs)) {
	case ZFDB_GW_ASK_NOTHING:
		return NO_OP;
	case ZFDB_GW_ASK_LEAVE:
		return OP_WAIT;
	case ZFDB_GW_ASK_ON:
		return OP_ON;
	case ZFDB_GW_ASK_OFF:
		return OP_OFF;
	}
	return NO_OP;
}

/* What is asked, whatever has failed */
static enum op op_now(const struct world *w)
{
	return op_asked(w, false);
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
		if (ev == SAYS_REFUSED || (ev == PASS_ENDS && was.refused) || ev == BRIDGE_ENDS ||
		    w->f.asleep || w->other)
			w->excused = true;
	}
	if (!was.there && w->r.there) {
		w->excused = false;
		w->other = w->other || w->n_queue;
		/* the change is as new to it as the record */
		w->due = w->due || w->sent != w->beneath;
	}
	if (!w->r.there && (ev == MSG_THERE || ev == MSG_GONE))
		w->excused = true;
	if (was.there && w->r.there && !was.wait && was.word == ON && was.known == IN &&
	    w->r.known != IN && ev != SAYS_OUT && ev != SAYS_REFUSED && ev != SLEEPS &&
	    ev != WAKES && ev > PASS_ENDS && !(ev == SENT && op_now(w) != OP_ON))
		wrong(w, "a node that serves withdraws without an answer");
	if (then == SEND || then == PAUSE)
		w->due = true;
	/* one that went in the pause of another leaves that pause as it is */
	if (then == PAUSE && (!w->in_pause || fault == PAUSE_BEGINS_AGAIN)) {
		if (w->over)
			wrong(w, "a pause that is over begins again without a try");
		w->hold = true;
		w->held = op_now(w);
	}
	/* one that did not fail ends it */
	if (ev >= SAYS_IN && ev <= SAYS_NOTHING && then != PAUSE)
		w->hold = false;
	if ((ev == SAYS_REFUSED || ev == SAYS_KEPT) && then == PAUSE)
		w->put_refused = true;
	if (is_so(&w->r) || ev == SLEEPS || waits(&w->r) || was.word != w->r.word)
		w->put_refused = w->over = false;
}

static void send_due(struct world *w)
{
	enum op op = op_now(w);
	enum known known;

	if (!w->due || w->out || w->f.asleep || !w->r.there)
		return;
	/* a pause belongs to what has failed */
	if (w->hold && w->held == op &&
	    (w->sent == w->beneath || (op == OP_ON && fault == ROW_WAITS_FOR_THE_PAUSE)))
		return;
	w->in_pause = op_asked(w, w->hold) != op && fault != PUT_GOES_IN_THE_PAUSE;
	if (w->put_refused && !w->over && !w->in_pause)
		wrong(w, "what was refused is tried in its pause");
	if (!w->in_pause)
		w->hold = w->over = w->put_refused = false;
	w->due = false;
	w->out = w->in_pause ? OP_WAIT : op;
	w->sent = w->beneath;
	w->done = false;
	w->sends++;
	known = w->r.known;
	hears(w, w->in_pause ? SENT_IN_PAUSE : SENT);
	if (w->out == OP_WAIT && w->r.known != known)
		wrong(w, "what is known goes with an operation that leaves the entry");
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
	if (w->out == OP_OFF && !w->refuses)
		entry_set(w, false);
	/* the row beneath has the place that the own entry leaves */
	w->row = w->stands ? 0 : w->sent;
	says = w->stands	 ? (w->out == OP_OFF ? SAYS_KEPT : SAYS_IN)
	       : w->out == OP_ON ? SAYS_REFUSED
				 : SAYS_OUT;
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
	case A_FILTER_LEFT:
		if (w->r.there)
			return false;
		w->excused = false;
		hears(w, FILTER_LEFT);
		break;
	case A_PASS_ENDS:
		if (!w->r.there)
			return false;
		hears(w, PASS_ENDS);
		if (w->r.asked)
			wrong(w, "a pass that has ended goes on");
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
		w->over = w->put_refused;
		break;
	case A_ROUTE:
		if (!w->r.there || w->due)
			return false;
		w->due = true;
		break;
	case A_BENEATH:
		if (!w->r.there)
			return false;
		w->beneath = 3 - w->beneath;
		w->due = true;
		break;
	case A_OTHER_PUTS:
	case A_OTHER_DELETES:
		if (w->stands == (a == A_OTHER_PUTS) || w->n_queue > 1)
			return false;
		entry_set(w, a == A_OTHER_PUTS);
		w->row = 0;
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
	if (!w->r.there && !w->out) {
		/* the row is no matter of the record: it is as the other owners wish */
		w->row = w->stands ? 0 : w->beneath;
		w->sent = w->beneath;
		w->in_pause = false;
	}
	if (!w->n_queue && !w->out && !w->due && !w->hold)
		w->other = false;
	return true;
}

/* The row beneath stands as the other owners wish it, or the own entry has its place */
static bool row_is_so(const struct world *w)
{
	return w->row == (w->stands ? 0 : w->beneath);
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
	if (w->hold && w->put_refused && !w->out && !w->f.asleep && w->sent != w->beneath)
		wrong(w, "a row beneath waits for the pause of a refused put");
}

/* Nothing new happens, all is done and read: at most three operations, and all is as asked */
static void settle(struct world *w)
{
	const struct record *r = &w->r;

	/* the pass that runs */
	if (r->there && (r->asked || (r->word == NO_WORD && !r->wait)))
		act(w, A_PASS_ENDS);
	w->sends = 0;
	for (int i = 0; i < 64 && !w->wrong; i++) {
		if (w->n_queue)
			act(w, A_READ);
		else if (w->out)
			act(w, A_DO);
		else if (w->hold && (!w->refuses || !w->put_refused || !row_is_so(w)))
			act(w, A_PAUSE_OVER);
		else
			break;
		world_check(w);
	}
	if (w->n_queue || w->out || w->sends > 3)
		wrong(w, "it does not become quiet");
	if (w->f.asleep)
		return;
	if (r->there && r->unasked && !(w->refuses && r->word == OFF))
		wrong(w, "a record that nobody asks for stays");
	if (r->there && !r->wait && !w->refuses &&
	    (!step_confirmed(r) || w->stands != (r->word == ON)))
		wrong(w, "the own entry is not as the last word wants it");
	if (r->there && !waits(r) && !row_is_so(w))
		wrong(w, "the row beneath is not as the other owners wish it");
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
	ADD(w->r.asked, 1);
	ADD(w->f.own_address, 1);
	ADD(w->f.asleep, 1);
	ADD(w->stands, 1);
	ADD(w->refuses, 1);
	ADD(w->beneath, 2);
	ADD(w->row, 2);
	ADD(w->sent, 2);
	ADD(w->in_pause, 1);
	ADD(w->put_refused, 1);
	ADD(w->over, 1);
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
	TAKE(w.over, 1);
	TAKE(w.put_refused, 1);
	TAKE(w.in_pause, 1);
	TAKE(w.sent, 2);
	TAKE(w.row, 2);
	TAKE(w.beneath, 2);
	TAKE(w.refuses, 1);
	TAKE(w.stands, 1);
	TAKE(w.f.asleep, 1);
	TAKE(w.f.own_address, 1);
	TAKE(w.r.asked, 1);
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
		struct world w = {
			.f.own_address = i & 1,
			.stands = i & 2,
			.beneath = 1,
			.row = i & 2 ? 0 : 1,
			.sent = 1,
			.excused = true,
		};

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
	      !why && starts == 9792);
	check("record: since when a word is asked, and the errno of a refusal", check_shown());
	check("record: since when the kernel has a request for it", check_had());
	why = walk(true);
	if (!why)
		printf("%u states, at most %u operations behind one event\n", n_seen, most_sends);
	check("record: every order of words, passes, answers and messages", !why);
	check("faults: each is found", check_faults());
	free(todo);
	free(seen);
	return failures ? 1 : 0;
}