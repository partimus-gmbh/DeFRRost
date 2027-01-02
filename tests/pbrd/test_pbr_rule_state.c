// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * pbr_rule_wanted(), pbr_rule_next() and their state against a model of zebra
 * that takes the messages in order, does or fails each, and answers each: from
 * the start, every order of the changes of the facts, of zebra's work and of
 * its answers, with up to QUEUED messages on their way. The connection to zebra
 * goes at any point, with all that is on its way and all rules, and comes back.
 */

#include <zebra.h>

#include "pbrd/pbr_rule_state.h"

#define QUEUED	  5
#define STATE_MAX (1U << 16)

/* a message on its way to zebra, or the answer on its way back */
enum { NOTHING, ADD, DELETE, ANSWER };

struct state {
	uint8_t interface, sequence;
	uint8_t asked, installed, unanswered;
	/* there is no connection to zebra */
	uint8_t alone;
	/* in the kernel */
	uint8_t there;
	/* a message has failed */
	uint8_t failed;
	/* the oldest first: ADD, DELETE, or ANSWER + the note */
	uint8_t queue[QUEUED];
};

static struct state states[STATE_MAX];
static uint32_t count;
static unsigned int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

static void reached(const struct state *s)
{
	for (uint32_t i = 0; i < count; i++)
		if (!memcmp(&states[i], s, sizeof(*s)))
			return;
	/* more than were ever sent: no need to go on from there */
	if (s->unanswered > QUEUED + 1)
		return;
	assert(count < STATE_MAX);
	states[count++] = *s;
}

static struct pbr_rule_state rule_of(const struct state *s)
{
	return (struct pbr_rule_state){
		.asked = s->asked,
		.installed = s->installed,
		.unanswered = s->unanswered,
	};
}

static void rule_set(struct state *s, const struct pbr_rule_state *rule)
{
	s->asked = rule->asked;
	s->installed = rule->installed;
	s->unanswered = rule->unanswered;
}

static bool wanted(const struct state *s)
{
	const struct pbr_rule_facts facts = {
		.interface = s->interface,
		.sequence = s->sequence,
	};

	return pbr_rule_wanted(&facts);
}

/* a fact is new: what pbrd sends for it. Nothing fits any more: not reached */
static void told(struct state s, bool changed)
{
	struct pbr_rule_state rule = rule_of(&s);
	enum pbr_rule_message message = pbr_rule_next(&rule, wanted(&s), changed);

	if (!s.alone)
		pbr_rule_sent(&rule, message);
	rule_set(&s, &rule);
	if (message != PBR_RULE_SEND_NOTHING && !s.alone) {
		int i = 0;

		while (i < QUEUED && s.queue[i] != NOTHING)
			i++;
		if (i == QUEUED)
			return;
		s.queue[i] = message == PBR_RULE_SEND_ADD ? ADD : DELETE;
	}
	reached(&s);
}

/* zebra takes the oldest message that it has not taken */
static void worked(struct state s, bool fails)
{
	for (int i = 0; i < QUEUED; i++) {
		if (s.queue[i] != ADD && s.queue[i] != DELETE)
			continue;
		if (s.queue[i] == ADD) {
			s.there = !fails;
			s.queue[i] = ANSWER +
				     (fails ? ZAPI_RULE_FAIL_INSTALL : ZAPI_RULE_INSTALLED);
		} else {
			if (!fails)
				s.there = false;
			s.queue[i] = ANSWER + (fails ? ZAPI_RULE_FAIL_REMOVE : ZAPI_RULE_REMOVED);
		}
		s.failed |= fails;
		reached(&s);
		return;
	}
}

static void answered(struct state s)
{
	struct pbr_rule_state rule = rule_of(&s);

	if (s.queue[0] < ANSWER)
		return;
	pbr_rule_answered(&rule, s.queue[0] - ANSWER);
	rule_set(&s, &rule);
	memmove(s.queue, s.queue + 1, QUEUED - 1);
	s.queue[QUEUED - 1] = NOTHING;
	reached(&s);
}

/* zebra removes the rules of a client that goes. Its messages and answers are lost */
static void connection_goes(struct state s)
{
	s.alone = 1;
	s.there = 0;
	memset(s.queue, 0, sizeof(s.queue));
	reached(&s);
}

static void connection_comes(struct state s)
{
	struct pbr_rule_state rule;

	pbr_rule_session_begins(&rule);
	rule_set(&s, &rule);
	s.alone = 0;
	told(s, false);
}

int main(void)
{
	bool as_wanted = true, as_there = true, gone = true, asks_again = true, quiet = true;
	const struct state start = {};

	reached(&start);
	for (uint32_t i = 0; i < count; i++) {
		struct state s = states[i];
		struct pbr_rule_state rule = rule_of(&s);

		if (s.queue[0] == NOTHING && !s.alone) {
			/* whatever came first, the rule is there when it is wanted */
			if (!s.failed && s.there != wanted(&s))
				as_wanted = false;
			if (s.installed != s.there || s.unanswered)
				as_there = false;
			/* after a failure the next look asks again */
			if (s.there != wanted(&s) &&
			    pbr_rule_next(&rule, wanted(&s), false) == PBR_RULE_SEND_NOTHING)
				asks_again = false;
		}
		if (pbr_rule_gone(&rule) && (s.there || s.queue[0] != NOTHING))
			gone = false;
		if (!s.alone && !s.failed && s.queue[0] == NOTHING && !wanted(&s) &&
		    !pbr_rule_gone(&rule))
			gone = false;
		/* no message without a reason */
		if (!s.alone && !s.failed &&
		    pbr_rule_next(&rule, wanted(&s), false) != PBR_RULE_SEND_NOTHING)
			quiet = false;

		s.interface = !s.interface;
		told(s, false);
		s = states[i];
		s.sequence = !s.sequence;
		told(s, false);
		told(states[i], false);
		told(states[i], true);
		worked(states[i], false);
		worked(states[i], true);
		answered(states[i]);
		if (states[i].alone)
			connection_comes(states[i]);
		else
			connection_goes(states[i]);
	}
	printf("%u states\n", count);

	result("the rule is there when it is wanted, in every order", as_wanted);
	result("the state is what zebra has done", as_there);
	result("a rule is gone when zebra has none and will have none", gone);
	result("a failed message is sent again at the next look", asks_again);
	result("a look at the same facts sends nothing", quiet);
	return failed ? 1 : 0;
}
