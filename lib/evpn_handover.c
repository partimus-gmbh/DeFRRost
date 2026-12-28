// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* See evpn_handover.h. */

#include <zebra.h>

#include "lib/evpn_handover.h"

#define EXT_COMMUNITY_OCTETS 8
/* its type EVPN and the sub-type Layer 2 Attributes (RFC 8214 section 3.1) */
#define TYPE_EVPN	0x06
#define SUBTYPE_L2_ATTR 0x04

struct evpn_ho_said evpn_ho_said_decode(const uint8_t *values, size_t octets)
{
	struct evpn_ho_said said = {};
	const uint8_t *found = NULL;
	uint16_t flags;

	for (; octets >= EXT_COMMUNITY_OCTETS;
	     values += EXT_COMMUNITY_OCTETS, octets -= EXT_COMMUNITY_OCTETS) {
		if (values[0] != TYPE_EVPN || values[1] != SUBTYPE_L2_ATTR)
			continue;
		if (found && memcmp(found, values, EXT_COMMUNITY_OCTETS)) {
			said.l2 = EVPN_HO_L2_SEVERAL;
			return said;
		}
		found = values;
	}
	if (!found)
		return said;

	flags = found[2] << 8 | found[3];
	said.l2 = EVPN_HO_L2_ONE;
	said.p = CHECK_FLAG(flags, EVPN_L2_ATTR_FLAG_PRIMARY);
	said.b = CHECK_FLAG(flags, EVPN_L2_ATTR_FLAG_BACKUP);
	return said;
}

static uint64_t number_get(const uint8_t *community)
{
	uint64_t number = 0;

	for (unsigned int i = 2; i < EXT_COMMUNITY_OCTETS; i++)
		number = number << 8 | community[i];
	return number;
}

static uint8_t *number_put(uint8_t *community, uint8_t sub_type, uint64_t number)
{
	community[0] = EVPN_HO_COMMUNITY_TYPE;
	community[1] = sub_type;
	for (unsigned int i = EXT_COMMUNITY_OCTETS - 1; i >= 2; i--, number >>= 8)
		community[i] = number;
	return community + EXT_COMMUNITY_OCTETS;
}

struct evpn_ho_wire evpn_ho_wire_decode(const uint8_t *values, size_t octets, bool *ignored)
{
	struct evpn_ho_wire wire = { .said = evpn_ho_said_decode(values, octets) };
	const uint8_t *question = NULL, *answer = NULL;
	unsigned int questions = 0, answers = 0, goodbyes = 0;
	bool zeros = true;

	for (; octets >= EXT_COMMUNITY_OCTETS;
	     values += EXT_COMMUNITY_OCTETS, octets -= EXT_COMMUNITY_OCTETS) {
		if (values[0] != EVPN_HO_COMMUNITY_TYPE)
			continue;
		if (values[1] == EVPN_HO_COMMUNITY_QUESTION) {
			question = values;
			questions++;
		} else if (values[1] == EVPN_HO_COMMUNITY_ANSWER) {
			answer = values;
			answers++;
		} else if (values[1] == EVPN_HO_COMMUNITY_GOODBYE) {
			goodbyes++;
			zeros &= !number_get(values);
		}
	}

	wire.mark = wire.said.l2 == EVPN_HO_L2_ONE && questions == 1;
	if (wire.mark)
		wire.question = number_get(question);
	/* only a closed node answers */
	if (wire.mark && !wire.said.p && answers == 1 && evpn_ho_asks(number_get(answer)))
		wire.answer = number_get(answer);
	/* and only a closed one gives the EVI up */
	wire.bye = wire.mark && !wire.said.p && goodbyes == 1 && zeros;
	*ignored = (questions && !wire.mark) || (answers && !wire.answer) ||
		   (goodbyes && !wire.bye);
	return wire;
}

size_t evpn_ho_wire_encode(const struct evpn_ho_wire *wire, uint8_t out[EVPN_HO_WIRE_OCTETS])
{
	uint8_t *end = out;

	memset(end, 0, EXT_COMMUNITY_OCTETS);
	end[0] = TYPE_EVPN;
	end[1] = SUBTYPE_L2_ATTR;
	end[3] = (wire->said.p ? EVPN_L2_ATTR_FLAG_PRIMARY : 0) |
		 (wire->said.b ? EVPN_L2_ATTR_FLAG_BACKUP : 0);
	end += EXT_COMMUNITY_OCTETS;
	end = number_put(end, EVPN_HO_COMMUNITY_QUESTION, wire->question);
	if (!wire->said.p && evpn_ho_asks(wire->answer))
		end = number_put(end, EVPN_HO_COMMUNITY_ANSWER, wire->answer);
	if (!wire->said.p && wire->bye)
		end = number_put(end, EVPN_HO_COMMUNITY_GOODBYE, 0);
	return end - out;
}

/* The upper half of the count goes up by one, the lower one is random. */
uint64_t evpn_ho_next(uint64_t last, uint32_t random)
{
	const uint32_t half = EVPN_HO_COUNT_BITS / 2, low = (1U << half) - 1;
	const uint32_t up = ((last & EVPN_HO_COUNT_MASK) >> half) + 1;
	const uint64_t next = evpn_ho_number(evpn_ho_names(last), up << half | (random & low));

	return evpn_ho_asks(next) ? next : next + 1;
}

/* The half of the circle that lies ahead of a count is later (as RFC 1982 has it). */
bool evpn_ho_later(uint64_t a, uint64_t b)
{
	const uint32_t ahead = (a - b) & EVPN_HO_COUNT_MASK;

	return ahead && ahead < 1U << (EVPN_HO_COUNT_BITS - 1);
}

bool evpn_ho_wanted(const struct evpn_ho_path *path, uint32_t v, bool other_here)
{
	return !path->mark || evpn_ho_names(path->question) == v || !other_here;
}

/*
 * Whether one of paths has the answer to ours, and it was given behind what path says: a
 * node that answers is closed, so its question with that last number is over. One that
 * answers for this EVI speaks for another one by a path that names another.
 */
static bool evpn_ho_is_over(const struct evpn_ho_path *path, const struct evpn_ho_path *paths,
			    unsigned int count, uint32_t v, uint64_t ours)
{
	for (unsigned int i = 0; path->mark && evpn_ho_asks(ours) && i < count; i++) {
		if (!paths[i].mark || evpn_ho_names(paths[i].question) != v ||
		    paths[i].answer != ours)
			continue;
		if (evpn_ho_names(path->question) != v ||
		    (evpn_ho_asks(path->question) && path->question == paths[i].question))
			return true;
	}
	return false;
}

static bool evpn_ho_is_named(const struct evpn_ho_path *path, uint32_t v)
{
	return path->mark && evpn_ho_names(path->question) == v;
}

/* It says that it is open, or asks. */
static bool evpn_ho_holds_back(const struct evpn_ho_path *path)
{
	return path->p || (path->mark && !path->bye && evpn_ho_asks(path->question) &&
			   !evpn_ho_asks(path->answer));
}

void evpn_ho_leaves_behind(struct evpn_ho_left *left, const struct evpn_ho_path *paths,
			   unsigned int count, unsigned int i, const struct evpn_ho_path *now,
			   uint32_t v)
{
	const struct evpn_ho_path *path = &paths[i];
	uint64_t question;

	if (now) {
		/* it is back, or this path has come so far that what follows on it is younger */
		left->bye &= now->bye;
		if (evpn_ho_is_named(now, v) && evpn_ho_asks(left->question) &&
		    now->question == left->question)
			left->open = false;
		return;
	}
	if (evpn_ho_is_named(path, v) && path->bye) {
		if (!left->bye || evpn_ho_later(path->question, left->last))
			left->last = path->question;
		left->bye = true;
		return;
	}
	if (!evpn_ho_holds_back(path))
		return;
	question = evpn_ho_is_named(path, v) && evpn_ho_asks(path->question) ? path->question : 0;
	for (unsigned int j = 0; question && j < count; j++)
		if (j != i && evpn_ho_is_named(&paths[j], v) && paths[j].question == question)
			return;
	left->question = left->open && left->question != question ? 0 : question;
	left->open = true;
}

/* Whether a goodbye names question. */
static bool evpn_ho_is_ended(uint64_t question, const struct evpn_ho_path *paths,
			     unsigned int count, const struct evpn_ho_left *left, uint32_t v)
{
	if (!evpn_ho_asks(question))
		return false;
	for (unsigned int i = 0; i < count; i++)
		if (evpn_ho_is_named(&paths[i], v) && paths[i].bye && paths[i].question == question)
			return true;
	return left->bye && left->last == question;
}

static bool evpn_ho_has_left(const struct evpn_ho_path *paths, unsigned int count,
			     const struct evpn_ho_left *left, uint32_t v)
{
	bool bye = left->bye;

	if (left->open && !evpn_ho_is_ended(left->question, paths, count, left, v))
		return false;
	for (unsigned int i = 0; i < count; i++) {
		bye |= evpn_ho_is_named(&paths[i], v) && paths[i].bye;
		if (!paths[i].mark)
			return false;
		if (evpn_ho_holds_back(&paths[i]) &&
		    (!evpn_ho_is_named(&paths[i], v) ||
		     !evpn_ho_is_ended(paths[i].question, paths, count, left, v)))
			return false;
	}
	return bye;
}

void evpn_ho_hear(struct evpn_ho_member *member, const struct evpn_ho_path *paths,
		  unsigned int count, const struct evpn_ho_left *left, uint32_t v, uint64_t ours)
{
	bool answered = false;

	member->here = count;
	member->heard |= member->here;
	member->mark = member->differs = member->p = false;
	member->question = member->answer = 0;
	member->other = 0;
	member->bye = evpn_ho_has_left(paths, count, left, v);

	for (unsigned int i = 0; i < count; i++) {
		const struct evpn_ho_path *path = &paths[i];

		member->mark |= evpn_ho_is_named(path, v);
		if (path->mark && !path->bye && evpn_ho_names(path->question) != v) {
			member->differs = true;
			member->other = evpn_ho_names(path->question);
		}
		answered |= evpn_ho_is_named(path, v) && evpn_ho_asks(ours) && path->answer == ours;
		if (member->bye || !evpn_ho_holds_back(path) ||
		    evpn_ho_is_over(path, paths, count, v, ours))
			continue;
		member->p |= path->p;
		if (evpn_ho_is_named(path, v) && evpn_ho_asks(path->question) &&
		    (!member->question || evpn_ho_later(path->question, member->question)))
			member->question = path->question;
	}
	member->differs &= !member->mark;
	if (answered && !member->p && !member->question)
		member->answer = ours;
}

enum evpn_ho_clear evpn_ho_clear(const struct evpn_ho_state *state,
				 const struct evpn_ho_facts *facts, unsigned int i, int64_t *due)
{
	const struct evpn_ho_member *member = &facts->members[i];
	enum evpn_ho_clear by_time;
	int64_t ends;

	*due = 0;
	if (!member->heard)
		return EVPN_HO_UNHEARD;
	if (member->bye)
		return EVPN_HO_LEFT;
	if (!member->here) {
		by_time = EVPN_HO_GONE;
		ends = member->changed_at + EVPN_HO_WAIT_MS;
	} else if (evpn_ho_asks(member->answer) && member->answer == state->question) {
		return EVPN_HO_ANSWERED;
	} else if (member->p || member->question) {
		return EVPN_HO_WAITS;
	} else if (member->mark) {
		by_time = EVPN_HO_SILENT;
		ends = MAX(state->asked_at, member->changed_at) + EVPN_HO_SILENT_MS;
	} else {
		by_time = EVPN_HO_NO_MARK;
		ends = MAX(state->won_at, member->changed_at) + EVPN_HO_WAIT_MS;
	}
	if (facts->now >= ends)
		return by_time;
	*due = ends;
	return EVPN_HO_WAITS;
}

void evpn_ho_start(struct evpn_ho_state *state, int64_t now)
{
	*state = (struct evpn_ho_state){
		.where = EVPN_HO_CLOSING,
		.due = true,
		.word = 1,
		.said_at = now,
	};
}

static void evpn_ho_say(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			struct evpn_ho_out *out, enum evpn_ho_word word)
{
	out->word = word;
	state->word++;
	state->said_at = facts->now;
	state->due = word == EVPN_HO_SAY_NOT;
}

/* Its question stays in the route until it is seen closed, as the P beside it does. */
static void evpn_ho_close(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			  struct evpn_ho_out *out)
{
	state->where = EVPN_HO_CLOSING;
	evpn_ho_say(state, facts, out, EVPN_HO_SAY_NOT);
}

static void evpn_ho_stop_asking(struct evpn_ho_state *state)
{
	state->where = state->unseen ? EVPN_HO_CLOSING : EVPN_HO_CLOSED;
	state->unseen = false;
	state->question = 0;
}

/*
 * A member with a lower address, other than except, is open in its own right: it asked
 * before, and one that only closes for another keeps no question for long.
 */
static bool evpn_ho_gives_way(const struct evpn_ho_facts *facts, int except)
{
	for (unsigned int i = 0; i < facts->count; i++) {
		const struct evpn_ho_member *member = &facts->members[i];

		if ((int)i != except && member->lower && member->p && member->question)
			return true;
	}
	return false;
}

/* The question that a closed node answers: the winner's, else that of any other one. */
static uint64_t evpn_ho_asked(const struct evpn_ho_facts *facts)
{
	if (facts->winner >= 0 && facts->members[facts->winner].question)
		return facts->members[facts->winner].question;
	for (unsigned int i = 0; i < facts->count; i++)
		if (facts->members[i].question && !facts->members[i].p)
			return facts->members[i].question;
	return 0;
}

static void evpn_ho_reported(struct evpn_ho_state *state)
{
	state->due = false;
	if (state->where == EVPN_HO_CLOSING) {
		state->where = EVPN_HO_CLOSED;
		state->question = 0;
	}
	state->unseen = false;
}

static void evpn_ho_loses(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			  struct evpn_ho_out *out)
{
	const struct evpn_ho_member *winner = &facts->members[facts->winner];

	if (state->where == EVPN_HO_ASKING)
		evpn_ho_stop_asking(state);
	if (state->where != EVPN_HO_OPEN)
		return;
	/* one that will ask is waited for, so that nobody is in the dark meanwhile */
	out->gives_way = winner->mark && !winner->question && !winner->p &&
			 evpn_ho_gives_way(facts, facts->winner);
	if (!winner->mark || winner->question || winner->p || out->gives_way)
		evpn_ho_close(state, facts, out);
}

/* When every member is clear, else the earliest end of a wait goes to out. */
static bool evpn_ho_all_clear(const struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			      struct evpn_ho_out *out)
{
	bool clear = true;

	for (unsigned int i = 0; i < facts->count; i++) {
		int64_t due;

		if (evpn_ho_clear(state, facts, i, &due) != EVPN_HO_WAITS)
			continue;
		clear = false;
		out->waits_for = i;
		if (due && (!out->wake || due < out->wake))
			out->wake = due;
	}
	return clear;
}

static void evpn_ho_wins(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
			 struct evpn_ho_out *out)
{
	/* where the filters cannot be read no report comes: it asks, and says that it may be open */
	const int64_t unseen_at = state->said_at + EVPN_HO_WAIT_MS;
	int64_t from = facts->own_since + EVPN_HO_WAIT_MS;

	if (state->where == EVPN_HO_OPEN && evpn_ho_gives_way(facts, EVPN_HO_NOBODY)) {
		out->gives_way = true;
		evpn_ho_close(state, facts, out);
	}
	if (state->where == EVPN_HO_CLOSING)
		from = MAX(from, unseen_at);
	if (state->where != EVPN_HO_OPEN && facts->now < from) {
		out->wake = from;
		return;
	}
	if (state->where == EVPN_HO_CLOSING || state->where == EVPN_HO_CLOSED) {
		state->unseen = state->where == EVPN_HO_CLOSING;
		state->where = EVPN_HO_ASKING;
		state->question = state->last = facts->fresh;
		state->asked_at = facts->now;
	}
	if (state->where == EVPN_HO_ASKING && evpn_ho_all_clear(state, facts, out)) {
		state->where = EVPN_HO_OPEN;
		state->unseen = false;
		evpn_ho_say(state, facts, out, EVPN_HO_SAY_OPEN);
	}
}

/* From the top to the bottom, each one sees the state the one before left. */
void evpn_ho_step(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
		  struct evpn_ho_out *out)
{
	bool may = facts->may;
	uint64_t asked;

	*out = (struct evpn_ho_out){ .waits_for = EVPN_HO_NOBODY, .differs = EVPN_HO_NOBODY };
	for (unsigned int i = 0; facts->by_number && i < facts->count; i++) {
		if (!facts->members[i].differs)
			continue;
		out->differs = i;
		may = false;
		break;
	}

	if (facts->forgot && state->where == EVPN_HO_OPEN)
		evpn_ho_close(state, facts, out);
	else if (facts->forgot)
		evpn_ho_say(state, facts, out, EVPN_HO_SAY_NOT);
	if (facts->reported && facts->report == state->word && state->where != EVPN_HO_OPEN)
		evpn_ho_reported(state);

	if (facts->winner != EVPN_HO_SELF)
		state->won_at = 0;
	else if (!state->won_at)
		state->won_at = facts->now;

	if (!may || facts->winner == EVPN_HO_NOBODY) {
		if (state->where == EVPN_HO_ASKING)
			evpn_ho_stop_asking(state);
		else if (state->where == EVPN_HO_OPEN)
			evpn_ho_close(state, facts, out);
	} else if (facts->winner == EVPN_HO_SELF) {
		evpn_ho_wins(state, facts, out);
	} else {
		evpn_ho_loses(state, facts, out);
	}

	if (state->where == EVPN_HO_CLOSED) {
		/* not taken back when nobody asks any more: nobody uses that number again */
		asked = evpn_ho_asked(facts);
		if (asked)
			state->answer = asked;
		out->answer = state->answer;
	}
	out->p = state->where == EVPN_HO_CLOSING || state->where == EVPN_HO_OPEN || state->unseen;
	/* beside an answer it is the last one, and asks nothing */
	out->question = evpn_ho_asks(out->answer) ? state->last : state->question;
}

void evpn_ho_renumber(struct evpn_ho_state *state, uint32_t v)
{
	if (state->where == EVPN_HO_ASKING)
		evpn_ho_stop_asking(state);
	if (state->question)
		state->question = evpn_ho_number(v, state->question);
	if (state->last)
		state->last = evpn_ho_number(v, state->last);
	state->answer = 0;
}

void evpn_ho_es_step(struct evpn_ho_es *es, const struct evpn_ho_es_facts *facts,
		     struct evpn_ho_es_out *out)
{
	const bool down = facts->port == EVPN_HO_PORT_DOWN, leaves = evpn_ho_es_leaves(facts);

	*out = (struct evpn_ho_es_out){};
	if (!down)
		es->down_since = 0;
	else if (!es->down_since)
		es->down_since = facts->now;

	/* nobody knows what is open at the port: others are told nothing */
	if (facts->port == EVPN_HO_PORT_UNKNOWN)
		return;

	if (!es->out) {
		if (leaves)
			return;
		out->does = EVPN_HO_ES_ANNOUNCES;
	} else if (leaves) {
		/* a port that is down lets nothing out, whatever stands in its filters */
		if (facts->closed || (down && facts->now >= es->down_since + EVPN_HO_WAIT_MS)) {
			es->out = false;
			out->does = EVPN_HO_ES_WITHDRAWS;
			return;
		}
		out->waits = true;
		out->wake = down ? es->down_since + EVPN_HO_WAIT_MS : 0;
		return;
	} else if (es->single_active != facts->single_active) {
		if (!facts->closed) {
			out->waits = true;
			return;
		}
		out->does = EVPN_HO_ES_ANNOUNCES;
	} else if (facts->changed) {
		out->waits = facts->held;
		out->does = facts->held ? EVPN_HO_ES_KEEPS : EVPN_HO_ES_CHANGES;
	}
	if (out->does == EVPN_HO_ES_ANNOUNCES) {
		es->out = true;
		es->single_active = facts->single_active;
	}
	out->may = true;
}

/* A reason to publish that ends again leaves the goodbye and its time as they are. */
enum evpn_ho_farewell_does evpn_ho_farewell_step(struct evpn_ho_farewell *farewell,
						 const struct evpn_ho_farewell_facts *facts,
						 int64_t *wake)
{
	const int64_t ends = farewell->since + EVPN_HO_FAREWELL_MS;
	/* unknown is no reason for either: what was said runs out */
	const bool kept = facts->use == EVPN_HO_USE_KEPT;

	*wake = 0;
	if (!farewell->since) {
		if (facts->use != EVPN_HO_USE_GIVEN_UP || !facts->out || !facts->closed)
			return EVPN_HO_FAREWELL_KEEPS;
		farewell->since = facts->now;
		*wake = facts->now + EVPN_HO_FAREWELL_MS;
		return EVPN_HO_FAREWELL_SAYS;
	}
	if (kept ? !facts->ready : facts->now < ends) {
		*wake = kept ? 0 : ends;
		return EVPN_HO_FAREWELL_KEEPS;
	}
	farewell->since = 0;
	return kept ? EVPN_HO_FAREWELL_ENDS : EVPN_HO_FAREWELL_WITHDRAWS;
}
