// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * label_hold_step() is asked for every state, every event, with and without a
 * session, and the whole answer is compared with a table written by hand.
 *
 * Then a hold is walked through every state that it, a model of zebra's label
 * manager and somebody else who takes and returns labels can reach together. In
 * each of them everything happens that can: the daemon wants other ranges or none,
 * the session ends, the daemon hears of the end, a new one is there, the other one
 * takes or returns a label. And each of it once more with the session ending in the
 * first, the second, ... call to zebra that it makes. The model judges every call,
 * and behind each step what must hold is checked.
 */

#include <zebra.h>

#include "lib/label_hold.h"
#include "lib/memory.h"
#include "lib/printfrr.h"

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
}

/* ---- the table ---- */

#define ANY 2 /* with and without a session */

struct row {
	enum label_hold_state state;
	enum label_hold_event event;
	int ready;
	struct label_hold_result result;
};

/* What is not in the table changes nothing. */
/* clang-format off */
static const struct row table[] = {
#define ROW(st, ev, rd, to, us, gb, as)                                                            \
	{ LABEL_HOLD_##st, LABEL_HOLD_EV_##ev, rd,                                                 \
	  { LABEL_HOLD_##to, LABEL_USE_##us, LABEL_GIVE_BACK_##gb, as } }
	ROW(OFF,         WANT,      1,   ASKS,        NONE,  NONE,  true),
	ROW(OFF,         WANT,      0,   WAITS,       NONE,  NONE,  false),
	ROW(OFF,         OTHER,     1,   ASKS,        NONE,  NONE,  true),
	ROW(OFF,         OTHER,     0,   WAITS,       NONE,  NONE,  false),
	ROW(WAITS,       WANT,      1,   ASKS,        NONE,  NONE,  true),
	ROW(WAITS,       OTHER,     1,   ASKS,        NONE,  NONE,  true),
	ROW(WAITS,       CONNECTED, 1,   ASKS,        NONE,  NONE,  true),
	ROW(WAITS,       UNWANT,    ANY, OFF,         NONE,  NONE,  false),
	ROW(REFUSED,     WANT,      1,   ASKS,        NONE,  NONE,  true),
	ROW(REFUSED,     WANT,      0,   WAITS,       NONE,  NONE,  false),
	ROW(REFUSED,     OTHER,     1,   ASKS,        NONE,  NONE,  true),
	ROW(REFUSED,     OTHER,     0,   WAITS,       NONE,  NONE,  false),
	ROW(REFUSED,     CONNECTED, 1,   ASKS,        NONE,  NONE,  true),
	ROW(REFUSED,     CONNECTED, 0,   WAITS,       NONE,  NONE,  false),
	ROW(REFUSED,     UNWANT,    ANY, OFF,         NONE,  NONE,  false),
	ROW(REFUSED,     LOST,      ANY, WAITS,       NONE,  NONE,  false),
	ROW(HELD,        OTHER,     ANY, ASKS_OTHER,  NONE,  OTHER, true),
	ROW(HELD,        UNWANT,    ANY, OFF,         STOP,  ALL,   false),
	ROW(HELD,        LOST,      ANY, KEPT,        NONE,  NONE,  false),
	ROW(KEPT,        OTHER,     1,   ASKS,        STOP,  NONE,  true),
	ROW(KEPT,        OTHER,     0,   WAITS,       STOP,  NONE,  false),
	ROW(KEPT,        UNWANT,    ANY, OFF,         STOP,  NONE,  false),
	ROW(KEPT,        CONNECTED, 1,   ASKS_AGAIN,  NONE,  NONE,  true),
	ROW(ASKS,        GIVEN,     ANY, HELD,        START, NONE,  false),
	ROW(ASKS,        REFUSED,   ANY, REFUSED,     NONE,  ALL,   false),
	ROW(ASKS,        LOST,      ANY, WAITS,       NONE,  NONE,  false),
	ROW(ASKS_AGAIN,  GIVEN,     ANY, HELD,        AGAIN, NONE,  false),
	ROW(ASKS_AGAIN,  REFUSED,   ANY, REFUSED,     STOP,  ALL,   false),
	ROW(ASKS_AGAIN,  LOST,      ANY, KEPT,        NONE,  NONE,  false),
	ROW(ASKS_OTHER,  GIVEN,     ANY, HELD,        OTHER, NONE,  false),
	ROW(ASKS_OTHER,  REFUSED,   ANY, REFUSED,     STOP,  ALL,   false),
	ROW(ASKS_OTHER,  LOST,      ANY, WAITS,       STOP,  NONE,  false),
#undef ROW
};
/* clang-format on */

static bool check_table(void)
{
	unsigned int seen = 0;
	bool ok = true;

	for (int state = 0; state < LABEL_HOLD_STATES; state++) {
		for (int event = 0; event < LABEL_HOLD_EVENTS; event++) {
			for (int ready = 0; ready < 2; ready++) {
				struct label_hold_result want = { .state = state }, got;

				for (size_t i = 0; i < array_size(table); i++) {
					if ((int)table[i].state != state ||
					    (int)table[i].event != event ||
					    (table[i].ready != ANY && table[i].ready != ready))
						continue;
					want = table[i].result;
					seen++;
				}
				got = label_hold_step(state, event, ready);
				if (got.state == want.state && got.use == want.use &&
				    got.give_back == want.give_back && got.ask == want.ask)
					continue;
				printf("  state %d event %d ready %d: state %d use %d give back %d ask %d, not %d %d %d %d\n",
				       state, event, ready, got.state, got.use, got.give_back,
				       got.ask, want.state, want.use, want.give_back, want.ask);
				ok = false;
			}
		}
	}
	for (size_t i = 0; i < array_size(table); i++)
		seen -= table[i].ready == ANY ? 2 : 1;
	return ok && seen == 0;
}

/* ---- the model ---- */

#define N_SETS 3

/* What the daemon can want: others for the first range, others for the second. */
static const struct label_range sets_of_two[N_SETS][LABEL_HOLD_RANGES] = {
	{ { 100, 199 }, { 300, 399 } },
	{ { 150, 249 }, { 300, 399 } },
	{ { 100, 199 }, { 400, 499 } },
};
/* One range: two that overlap, and one apart. */
static const struct label_range sets_of_one[N_SETS][LABEL_HOLD_RANGES] = {
	{ { 100, 199 } },
	{ { 150, 249 } },
	{ { 400, 499 } },
};
static const struct label_range (*sets)[LABEL_HOLD_RANGES];

/* The labels that somebody else takes and returns. */
static const uint32_t labels[] = { 120, 170, 330, 450 };

/* All of it is the key of a state: no padding, no pointer. */
struct world {
	/* the hold */
	uint32_t state;
	struct label_hold_range ranges[LABEL_HOLD_RANGES];
	uint32_t num;

	/* the session is up, the daemon has heard of its beginning or its end */
	uint32_t up, heard;
	/* zebra: what it gave to the daemon, and the bits of labels[] to the other one */
	struct label_range zebra[LABEL_HOLD_RANGES];
	/* what it still has in the name of a session that ended unnoticed by it */
	struct label_range old[LABEL_HOLD_RANGES];
	uint32_t other;
	/* the daemon: wanted and used are numbers of sets[] + 1, 0 is none */
	uint32_t wanted, used;
	/* this zebra was given the labels of the set in use */
	uint32_t installed;
	/* this session refused what is wanted */
	uint32_t refused;
};

struct node {
	struct world world;
	uint32_t from;
	char step[64];
};

static struct world now;
static size_t n_ranges;
/* the session ends in this call to zebra, counted from 0, -1 for none of them */
static int ends_in, calls;
static const char *wrong;
/* whether zebra's label manager does what its connect is for */
static bool zebra_takes_back = true;

static void fail(const char *what)
{
	if (!wrong)
		wrong = what;
}

/* zebra notices the end of a session later, if it does before the next one is there */
static void session_ends(void)
{
	memcpy(now.old, now.zebra, sizeof(now.old));
	now.up = 0;
	now.heard = 0;
	now.installed = 0;
	now.refused = 0;
	memset(now.zebra, 0, sizeof(now.zebra));
}

static bool call_ends_session(void)
{
	if (calls++ != ends_in)
		return false;
	session_ends();
	return true;
}

static bool overlap(const struct label_range *a, const struct label_range *b)
{
	return b->end && a->start <= b->end && b->start <= a->end;
}

static bool other_has(const struct label_range *range)
{
	for (size_t i = 0; i < array_size(labels); i++)
		if ((now.other & (1U << i)) && labels[i] >= range->start && labels[i] <= range->end)
			return true;
	return false;
}

static void model_want(struct zclient *sync)
{
}

static bool model_ready(struct zclient *sync)
{
	return now.up;
}

static enum label_answer model_ask(struct zclient *sync, const struct label_range *range)
{
	if (!now.up) {
		fail("a question without a session");
		return LABEL_ANSWER_LOST;
	}
	if (call_ends_session())
		return LABEL_ANSWER_LOST;
	for (size_t i = 0; i < LABEL_HOLD_RANGES; i++)
		if (overlap(range, &now.zebra[i]))
			fail("a question for what the daemon holds itself");
	for (size_t i = 0; i < LABEL_HOLD_RANGES; i++)
		if (overlap(range, &now.old[i])) {
			fail("a refusal because of the daemon's own earlier session");
			return LABEL_ANSWER_REFUSED;
		}
	if (other_has(range)) {
		now.refused = 1;
		return LABEL_ANSWER_REFUSED;
	}
	for (size_t i = 0; i < LABEL_HOLD_RANGES; i++) {
		if (now.zebra[i].end)
			continue;
		now.zebra[i] = *range;
		return LABEL_ANSWER_GIVEN;
	}
	fail("more ranges than a hold has");
	return LABEL_ANSWER_REFUSED;
}

static void model_give_back(struct zclient *sync, const struct label_range *range)
{
	if (!now.up) {
		fail("a range given back without a session");
		return;
	}
	if (now.used)
		fail("a range given back while its labels are in use");
	if (call_ends_session())
		return;
	for (size_t i = 0; i < LABEL_HOLD_RANGES; i++) {
		if (now.zebra[i].start != range->start || now.zebra[i].end != range->end)
			continue;
		memset(&now.zebra[i], 0, sizeof(now.zebra[i]));
		return;
	}
	fail("a range given back that the daemon does not hold");
}

static const struct label_manager_calls model = {
	.want = model_want,
	.ready = model_ready,
	.ask = model_ask,
	.give_back = model_give_back,
};

/* Whether zebra's ranges are those of a set, and no other ones. */
static bool zebra_has(uint32_t set)
{
	size_t found = 0, given = 0;

	for (size_t i = 0; i < LABEL_HOLD_RANGES; i++) {
		given += now.zebra[i].end != 0;
		for (size_t j = 0; j < n_ranges; j++)
			found += now.zebra[i].start == sets[set - 1][j].start &&
				 now.zebra[i].end == sets[set - 1][j].end;
	}
	return found == n_ranges && given == n_ranges;
}

static void model_use(void *arg, enum label_use use)
{
	switch (use) {
	case LABEL_USE_NONE:
		fail("a call for nothing");
		break;
	case LABEL_USE_START:
		if (now.used)
			fail("a start of what is in use");
		break;
	case LABEL_USE_AGAIN:
		if (!now.used || now.used != now.wanted || now.installed)
			fail("labels installed again that are not in use, or are installed");
		break;
	case LABEL_USE_OTHER:
		if (!now.used || now.used == now.wanted || !now.installed)
			fail("other numbers in place of none, of the same, or behind another session");
		break;
	case LABEL_USE_STOP:
		if (!now.used)
			fail("a stop of what is not in use");
		/* never because of an end, a silence or a late answer alone */
		if (now.wanted == now.used && !now.refused)
			fail("a stop of what is wanted, and nobody else holds a part of it");
		now.used = 0;
		now.installed = 0;
		return;
	}
	if (!now.up || !now.wanted || !zebra_has(now.wanted))
		fail("labels used that zebra has not given");
	now.used = now.wanted;
	now.installed = 1;
}

/* What holds behind every step. */
static void check(const struct label_hold *hold)
{
	bool given = now.zebra[0].end || now.zebra[1].end;

	if (hold->busy)
		fail("the hold is busy behind its event");
	if (label_hold_in_use(hold) != !!now.used)
		fail("the hold and the daemon differ on whether the labels are in use");
	if (hold->state >= LABEL_HOLD_ASKS)
		fail("a question is left without its answer");
	if (now.used && now.used != now.wanted)
		fail("the numbers in use are not those wanted");
	if (!now.wanted && (given || hold->state != LABEL_HOLD_OFF))
		fail("something is left of what is not wanted");
	if (now.up && now.heard) {
		if (now.used && (!now.installed || !zebra_has(now.used)))
			fail("labels in use that this zebra has not given or was not sent");
		if (!now.used && given)
			fail("ranges held that are not in use");
		if (now.wanted && !now.used && !now.refused)
			fail("wanted, not in use, and nobody refused it");
	}
	if (!now.up && now.heard && now.wanted && !now.used && hold->state != LABEL_HOLD_WAITS)
		fail("wanted without a session, and the hold does not wait for one");
}

enum step {
	STEP_WANT, /* one for each set */
	STEP_UNWANT = STEP_WANT + N_SETS,
	STEP_CUT,
	STEP_HEARD,
	STEP_CONNECT,
	STEP_OLD_ENDS,
	STEP_OTHER, /* one for each label */
	STEPS = STEP_OTHER + array_size(labels),
};

/* The step done to now. False: it can not happen here. */
static bool do_step(struct label_hold *hold, unsigned int step, bool own_question)
{
	if (step < STEP_UNWANT) {
		const struct label_range *ranges = sets[step - STEP_WANT];

		if (own_question && now.up) {
			/* as a commit does it: no such commit where the label is not to be had */
			if (now.wanted == step - STEP_WANT + 1 || other_has(&ranges[0]) ||
			    (now.zebra[0].end && overlap(&ranges[0], &now.zebra[0])))
				return false;
			now.zebra[now.zebra[0].end ? 1 : 0] = ranges[0];
			now.wanted = step - STEP_WANT + 1;
			label_hold_want_given(hold, &ranges[0]);
			return true;
		}
		now.wanted = step - STEP_WANT + 1;
		now.refused = 0;
		label_hold_want(hold, ranges, n_ranges);
		return true;
	}
	if (step >= STEP_OTHER) {
		uint32_t label = labels[step - STEP_OTHER];

		for (size_t i = 0; i < LABEL_HOLD_RANGES; i++)
			if ((now.zebra[i].end && label >= now.zebra[i].start &&
			     label <= now.zebra[i].end) ||
			    (now.old[i].end && label >= now.old[i].start &&
			     label <= now.old[i].end))
				return false;
		now.other ^= 1U << (step - STEP_OTHER);
		return true;
	}
	switch (step) {
	case STEP_UNWANT:
		now.wanted = 0;
		label_hold_unwant(hold);
		return true;
	case STEP_CUT:
		if (!now.up)
			return false;
		session_ends();
		return true;
	case STEP_HEARD:
		if (now.up || now.heard)
			return false;
		now.heard = 1;
		label_holds_lost();
		return true;
	case STEP_CONNECT:
		if (now.up)
			return false;
		now.up = 1;
		now.heard = 1;
		/*
		 * zclient_sync_start(): the session connects to the label manager
		 * first, and zebra answers that when it has taken back what an earlier
		 * session of the same daemon has (label_manager_connect()).
		 */
		if (zebra_takes_back)
			memset(now.old, 0, sizeof(now.old));
		label_holds_connected();
		return true;
	case STEP_OLD_ENDS:
		if (!now.old[0].end && !now.old[1].end)
			return false;
		memset(now.old, 0, sizeof(now.old));
		return true;
	}
	return false;
}

/* The program's own end of a hold, in whatever state it is. */
static void label_hold_fini_any(struct label_hold *hold)
{
	enum label_hold_state state = hold->state;

	hold->state = LABEL_HOLD_OFF;
	label_hold_fini(hold);
	hold->state = state;
}

static struct node *nodes;
static uint32_t num_nodes, max_nodes;

static void add_node(uint32_t from, const char *step)
{
	for (uint32_t i = 0; i < num_nodes; i++)
		if (!memcmp(&nodes[i].world, &now, sizeof(now)))
			return;
	if (num_nodes == max_nodes) {
		max_nodes = max_nodes ? 2 * max_nodes : 1024;
		nodes = realloc(nodes, max_nodes * sizeof(*nodes));
		assert(nodes);
	}
	nodes[num_nodes].world = now;
	nodes[num_nodes].from = from;
	strlcpy(nodes[num_nodes].step, step, sizeof(nodes[num_nodes].step));
	num_nodes++;
}

static void print_way(uint32_t node)
{
	if (nodes[node].from != node)
		print_way(nodes[node].from);
	printf("    %s\n", nodes[node].step);
}

static bool walk(size_t num, bool own_question, uint32_t *states)
{
	struct label_hold hold;
	char name[64];
	bool ok = true;

	n_ranges = num;
	sets = num == 1 ? sets_of_one : sets_of_two;
	num_nodes = 0;
	*states = 0;
	memset(&now, 0, sizeof(now));
	now.heard = 1;
	add_node(0, "start");

	for (uint32_t at = 0; at < num_nodes && ok; at++) {
		for (unsigned int step = 0; step < STEPS && ok; step++) {
			for (ends_in = -1; ends_in < 8 && ok; ends_in++) {
				now = nodes[at].world;
				label_hold_init(&hold, "test", NULL, model_use, NULL);
				hold.calls = &model;
				hold.state = now.state;
				hold.num = now.num;
				memcpy(hold.ranges, now.ranges, sizeof(hold.ranges));
				calls = 0;
				wrong = NULL;

				if (!do_step(&hold, step, own_question)) {
					label_hold_fini_any(&hold);
					break;
				}
				check(&hold);
				snprintfrr(name, sizeof(name), "step %u, session ends in call %d",
					   step, ends_in);
				if (wrong && !zebra_takes_back) {
					ok = false;
				} else if (wrong) {
					printf("  %s:\n", wrong);
					print_way(at);
					printf("    %s\n", name);
					ok = false;
				}
				label_hold_fini_any(&hold);
				now.state = hold.state;
				now.num = hold.num;
				memcpy(now.ranges, hold.ranges, sizeof(now.ranges));
				*states |= 1U << hold.state;
				add_node(at, name);
				/* no call was left for the session to end in */
				if (ends_in >= calls)
					break;
			}
		}
	}
	return ok;
}

/* ---- two holds that want the same range ---- */

static uint32_t given_to, asked;
static bool two_up;

static bool two_ready(struct zclient *sync)
{
	return two_up;
}

static enum label_answer two_ask(struct zclient *sync, const struct label_range *range)
{
	asked++;
	if (given_to)
		return LABEL_ANSWER_REFUSED;
	given_to = 1;
	return LABEL_ANSWER_GIVEN;
}

static void two_give_back(struct zclient *sync, const struct label_range *range)
{
	given_to = 0;
}

static const struct label_manager_calls two_calls = {
	.want = model_want,
	.ready = two_ready,
	.ask = two_ask,
	.give_back = two_give_back,
};

static void two_use(void *arg, enum label_use use)
{
	*(enum label_use *)arg = use;
}

/* The later one is in use. Behind a new session it is so again, and asked first. */
static bool check_two(void)
{
	static const struct label_range range = { 100, 199 };
	enum label_use used[2] = {};
	struct label_hold holds[2];
	bool ok;

	two_up = true;
	for (size_t i = 0; i < 2; i++) {
		label_hold_init(&holds[i], "test", NULL, two_use, &used[i]);
		holds[i].calls = &two_calls;
	}
	label_hold_want(&holds[1], &range, 1);
	label_hold_want(&holds[0], &range, 1);
	ok = label_hold_in_use(&holds[1]) && !label_hold_in_use(&holds[0]) &&
	     used[1] == LABEL_USE_START && used[0] == LABEL_USE_NONE;

	given_to = 0;
	asked = 0;
	label_holds_connected();
	ok = ok && label_hold_in_use(&holds[1]) && !label_hold_in_use(&holds[0]) &&
	     used[1] == LABEL_USE_AGAIN && used[0] == LABEL_USE_NONE && asked == 2;

	for (size_t i = 0; i < 2; i++) {
		label_hold_unwant(&holds[i]);
		label_hold_fini(&holds[i]);
	}
	return ok && used[1] == LABEL_USE_STOP && !given_to;
}

int main(int argc, char **argv)
{
	const uint32_t all = 1U << LABEL_HOLD_OFF | 1U << LABEL_HOLD_WAITS |
			     1U << LABEL_HOLD_REFUSED | 1U << LABEL_HOLD_HELD |
			     1U << LABEL_HOLD_KEPT;
	uint32_t states;
	bool ok;

	result("every state, event and session", check_table());

	ok = walk(2, false, &states);
	printf("  %u states\n", num_nodes);
	result("every way of a hold of two ranges", ok && states == all);

	ok = walk(1, true, &states);
	printf("  %u states\n", num_nodes);
	result("every way of a hold of one range that the daemon asks for itself",
	       ok && states == all);

	/* the walk sees it when zebra does not, so the hold can rely on it */
	zebra_takes_back = false;
	ok = walk(2, false, &states);
	zebra_takes_back = true;
	result("a zebra that kept the ranges of an earlier session is noticed", !ok);

	result("two holds that want the same range", check_two());

	free(nodes);
	return all_ok ? 0 : 1;
}
