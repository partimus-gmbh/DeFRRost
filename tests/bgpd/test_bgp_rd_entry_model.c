// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every state a small instance can reach through bgp_rd_entry_step(): one
 * owner with two roots (a RIB and its static networks), two RDs in each, at
 * most two entries at a time, up to two route nodes and two holds of a
 * holder, one item of queued work and the hold of a maker per entry, the
 * release event with a budget of one. From the empty instance every event
 * the world allows is tried in every state, breadth first, each state once.
 * The rules below are checked after every event, each by name, and from
 * every state the end of the owner must recover everything, also when the
 * release event never ran.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_rd_entry.h"

#define ROOTS	    2
#define RDS	    2
#define SLOTS	    2
#define BUDGET	    1
#define MAX_NODES   2
#define MAX_HOLDERS 2

struct entry {
	bool used;
	uint8_t root, rd;
	/* holds by kind, their sum is state.holds */
	uint8_t holders, work, maker;
	struct bgp_rd_entry_state state;
};

struct world {
	enum bgp_rd_owner_phase owner;
	bool pending;
	/* the owner's list, slots in order, SLOTS for none */
	uint8_t list[SLOTS];
	uint8_t listed;
	struct entry e[SLOTS];
};

static const char *const rules[] = {
#define NO_FREE_WHILE_HELD 0
	"no entry goes while a hold can still use it",
#define LISTED_ONLY_ATTACHED 1
	"a listed entry is in its root and its owner is live",
#define ONE_PER_RD 2
	"one entry in a root per RD",
#define ROOTS_APART 3
	"an event of an entry leaves the entries of the other root alone",
#define LISTED_ONCE 4
	"an entry is on the list once",
#define NO_LOST_RELEASE 5
	"an entry that may go is listed and the event is scheduled",
#define NO_SELF_REQUEUE 6
	"the release event lists nothing it popped",
#define WORK_BALANCED 7
	"queued work gives back what it took by the end of the owner",
#define NO_REFILLED_FREED 8
	"the release event frees no entry with a node or a hold",
#define BUDGET_BY_POPS 9
	"the release event pops at most its budget and goes on later",
#define END_RECOVERS 10
	"the end of the owner recovers every entry, also without the release event",
#define INVALID_REFUSED 11
	"impossible events are refused and change nothing",
#define DETACHED_UNREACHABLE 12
	"an entry out of its root is listed, held anew or linked never again",
#define LEGAL_ACCEPTED 13
	"every event the instance can make is accepted",
#define HOLDS_COUNTED 14
	"the count of an entry is its holds, the list's membership is none",
#define QUEUE_LAST 15
	"queued work that outlives the end of the owner and its named holders ends the entry",
};

#define RULES array_size(rules)

static unsigned long broken[RULES];
static char first_broken[RULES][256];

static void rule(unsigned int r, bool holds, const char *what)
{
	if (holds)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}

/* The entry's own step, with the rules that concern one entry. */
static unsigned int step(struct world *w, unsigned int s, enum bgp_rd_entry_event ev,
			 const char *what)
{
	struct entry *e = &w->e[s];
	struct bgp_rd_entry_state before = e->state;
	unsigned int act = bgp_rd_entry_step(&e->state, w->owner, ev);

	rule(LEGAL_ACCEPTED, !(act & BGP_RD_ENTRY_INVALID), what);
	if (act & BGP_RD_ENTRY_INVALID) {
		e->state = before;
		return act;
	}
	if (act & BGP_RD_ENTRY_LIST) {
		rule(LISTED_ONCE, !before.listed, what);
		rule(DETACHED_UNREACHABLE, e->state.phase == BGP_RD_ENTRY_ATTACHED, what);
		if (w->listed < SLOTS)
			w->list[w->listed++] = s;
		w->pending = true;
	}
	if (act & BGP_RD_ENTRY_UNLIST) {
		unsigned int i, j;

		for (i = 0, j = 0; i < w->listed; i++)
			if (w->list[i] != s)
				w->list[j++] = w->list[i];
		w->listed = j;
	}
	if (act & BGP_RD_ENTRY_DESTROY) {
		rule(NO_FREE_WHILE_HELD, !e->holders && !e->work && !e->maker && !e->state.holds,
		     what);
		e->used = false;
	}
	return act;
}

static bool same_entries_of_root(const struct world *a, const struct world *b, unsigned int root)
{
	unsigned int s;

	for (s = 0; s < SLOTS; s++) {
		if (a->e[s].used != b->e[s].used)
			if ((a->e[s].used && a->e[s].root == root) ||
			    (b->e[s].used && b->e[s].root == root))
				return false;
		if (a->e[s].used && b->e[s].used && a->e[s].root == root &&
		    memcmp(&a->e[s], &b->e[s], sizeof(a->e[s])))
			return false;
	}
	return true;
}

static int find_attached(const struct world *w, unsigned int root, unsigned int rd)
{
	unsigned int s;

	for (s = 0; s < SLOTS; s++)
		if (w->e[s].used && w->e[s].root == root && w->e[s].rd == rd &&
		    w->e[s].state.phase == BGP_RD_ENTRY_ATTACHED)
			return s;
	return -1;
}

/* The release event, popping in list order. */
static void run_event(struct world *w)
{
	unsigned int popped = 0, s;
	unsigned int act;

	w->pending = false;
	while (w->listed && bgp_rd_entry_release_may_pop(popped, BUDGET)) {
		s = w->list[0];
		memmove(&w->list[0], &w->list[1], --w->listed);
		popped++;
		act = step(w, s, BGP_RD_ENTRY_EV_POP, "release event");
		rule(NO_SELF_REQUEUE, !(act & BGP_RD_ENTRY_LIST), "release event");
		if (act & BGP_RD_ENTRY_DETACH)
			rule(NO_REFILLED_FREED,
			     !w->e[s].state.nodes && !w->e[s].holders && !w->e[s].work &&
				     !w->e[s].maker,
			     "release event");
	}
	rule(BUDGET_BY_POPS, popped <= BUDGET, "release event");
	if (w->listed)
		w->pending = true;
}

/* The end of the owner: stop, drain the queue, take every entry out. */
static void owner_end(struct world *w)
{
	unsigned int s;

	w->owner = BGP_RD_OWNER_ENDING;
	w->pending = false;
	while (w->listed)
		step(w, w->list[0], BGP_RD_ENTRY_EV_UNLIST, "end: list emptied");
	for (s = 0; s < SLOTS; s++)
		while (w->e[s].used && w->e[s].work) {
			w->e[s].work--;
			step(w, s, BGP_RD_ENTRY_EV_RELEASE, "end: queued work cancelled");
		}
	/* the walk over all entries, empty ones too */
	for (s = 0; s < SLOTS; s++)
		if (w->e[s].used && w->e[s].state.phase == BGP_RD_ENTRY_ATTACHED)
			step(w, s, BGP_RD_ENTRY_EV_TEARDOWN, "end: teardown");
}

static void owner_finish(struct world *w)
{
	unsigned int s;

	for (s = 0; s < SLOTS; s++)
		if (w->e[s].used && w->e[s].state.phase == BGP_RD_ENTRY_ATTACHED)
			step(w, s, BGP_RD_ENTRY_EV_TEARDOWN, "finish: teardown");
	w->owner = BGP_RD_OWNER_ENDED;
}

static bool any_maker(const struct world *w)
{
	unsigned int s;

	for (s = 0; s < SLOTS; s++)
		if (w->e[s].used && w->e[s].maker)
			return true;
	return false;
}

/* The rules on a whole state. */
static void check_world(const struct world *w, const char *what)
{
	unsigned int s, i, j, root, rd, n;

	for (s = 0; s < SLOTS; s++) {
		const struct entry *e = &w->e[s];

		if (!e->used)
			continue;
		if (e->state.listed)
			rule(LISTED_ONLY_ATTACHED,
			     e->state.phase == BGP_RD_ENTRY_ATTACHED &&
				     w->owner == BGP_RD_OWNER_LIVE,
			     what);
		if (bgp_rd_entry_releasable(&e->state, w->owner))
			rule(NO_LOST_RELEASE, e->state.listed && w->pending, what);
		n = 0;
		for (i = 0; i < w->listed; i++)
			n += w->list[i] == s;
		rule(LISTED_ONCE, n == (e->state.listed ? 1u : 0u), what);
		if (w->owner != BGP_RD_OWNER_LIVE)
			rule(WORK_BALANCED, !e->work, what);
		rule(HOLDS_COUNTED, e->state.holds == (uint32_t)e->holders + e->work + e->maker,
		     what);
	}
	for (i = 0; i < w->listed; i++)
		for (j = i + 1; j < w->listed; j++)
			rule(LISTED_ONCE, w->list[i] != w->list[j], what);
	for (root = 0; root < ROOTS; root++)
		for (rd = 0; rd < RDS; rd++) {
			n = 0;
			for (s = 0; s < SLOTS; s++)
				n += w->e[s].used && w->e[s].root == root && w->e[s].rd == rd &&
				     w->e[s].state.phase == BGP_RD_ENTRY_ATTACHED;
			rule(ONE_PER_RD, n <= 1, what);
		}
}

/* From w, the end of the owner without the release event, then every hold given back. */
static void check_end_recovers(const struct world *from)
{
	struct world w = *from;
	unsigned int s;

	owner_end(&w);
	owner_finish(&w);
	for (s = 0; s < SLOTS; s++) {
		while (w.e[s].used && w.e[s].holders) {
			w.e[s].holders--;
			step(&w, s, BGP_RD_ENTRY_EV_RELEASE, "late give back");
		}
		while (w.e[s].used && w.e[s].maker) {
			w.e[s].maker--;
			step(&w, s, BGP_RD_ENTRY_EV_RELEASE, "late give back");
		}
	}
	for (s = 0; s < SLOTS; s++)
		rule(END_RECOVERS, !w.e[s].used, "end of the owner");
	rule(END_RECOVERS, !w.listed && !w.pending, "end of the owner");
}

/* The events the world allows, numbered; false if event k does not apply to w. */
#define PER_SLOT 8
#define PER_RD	 2
#define GLOBAL	 3
#define EVENTS	 (SLOTS * PER_SLOT + ROOTS * RDS * PER_RD + GLOBAL)

static bool apply(struct world *w, unsigned int k, const char **what)
{
	if (k < SLOTS * PER_SLOT) {
		unsigned int s = k / PER_SLOT;
		struct entry *e = &w->e[s];
		bool attached = e->state.phase == BGP_RD_ENTRY_ATTACHED;

		if (!e->used)
			return false;
		switch (k % PER_SLOT) {
		case 0:
			*what = "a route node made by the maker";
			if (!e->maker || !attached || e->state.nodes >= MAX_NODES)
				return false;
			step(w, s, BGP_RD_ENTRY_EV_NODE_ADD, *what);
			return true;
		case 1:
			*what = "the maker done";
			if (!e->maker)
				return false;
			e->maker = 0;
			step(w, s, BGP_RD_ENTRY_EV_RELEASE, *what);
			return true;
		case 2:
			*what = "a route node gone";
			if (!e->state.nodes)
				return false;
			step(w, s, BGP_RD_ENTRY_EV_NODE_GONE, *what);
			return true;
		case 3:
			*what = "a holder takes a hold";
			if (!attached || e->holders >= MAX_HOLDERS ||
			    w->owner == BGP_RD_OWNER_ENDED)
				return false;
			e->holders++;
			step(w, s, BGP_RD_ENTRY_EV_HOLD, *what);
			return true;
		case 4:
			*what = "a holder gives back";
			if (!e->holders)
				return false;
			e->holders--;
			step(w, s, BGP_RD_ENTRY_EV_RELEASE, *what);
			return true;
		case 5:
			*what = "work queued";
			if (!attached || e->work || w->owner != BGP_RD_OWNER_LIVE)
				return false;
			e->work = 1;
			step(w, s, BGP_RD_ENTRY_EV_HOLD, *what);
			return true;
		case 6:
			*what = "queued work done";
			if (!e->work || w->owner != BGP_RD_OWNER_LIVE)
				return false;
			e->work = 0;
			step(w, s, BGP_RD_ENTRY_EV_RELEASE, *what);
			return true;
		case 7:
			*what = "a maker finds the entry";
			/* also while the owner ends: its deletion still looks routes up */
			if (!attached || e->maker || w->owner == BGP_RD_OWNER_ENDED)
				return false;
			e->maker = 1;
			step(w, s, BGP_RD_ENTRY_EV_HOLD, *what);
			return true;
		}
		return false;
	}
	k -= SLOTS * PER_SLOT;
	if (k < ROOTS * RDS * PER_RD) {
		unsigned int root = k / (RDS * PER_RD), rd = (k / PER_RD) % RDS, s;
		bool abandon = k % PER_RD;

		*what = abandon ? "a get made an entry and gave up before its root"
				: "a get made an entry";
		/*
		 * a get finds the entry in the root, empty or not, and makes one
		 * while the owner ends too: its deletion withdraws routes through
		 * the get
		 */
		if (w->owner == BGP_RD_OWNER_ENDED || find_attached(w, root, rd) >= 0)
			return false;
		for (s = 0; s < SLOTS && w->e[s].used; s++)
			;
		if (s == SLOTS)
			return false;
		memset(&w->e[s], 0, sizeof(w->e[s]));
		w->e[s].used = true;
		w->e[s].root = root;
		w->e[s].rd = rd;
		w->e[s].maker = 1;
		step(w, s, BGP_RD_ENTRY_EV_MADE, *what);
		if (abandon) {
			w->e[s].maker = 0;
			step(w, s, BGP_RD_ENTRY_EV_RELEASE, *what);
			rule(NO_FREE_WHILE_HELD, !w->e[s].used, *what);
			return true;
		}
		step(w, s, BGP_RD_ENTRY_EV_LINK, *what);
		return true;
	}
	k -= ROOTS * RDS * PER_RD;
	switch (k) {
	case 0:
		*what = "the release event runs";
		if (!w->pending || w->owner != BGP_RD_OWNER_LIVE)
			return false;
		run_event(w);
		return true;
	case 1:
		*what = "the owner ends";
		/* a maker is synchronous: the end does not come in its middle */
		if (w->owner != BGP_RD_OWNER_LIVE || any_maker(w))
			return false;
		owner_end(w);
		return true;
	case 2:
		*what = "the owner is finished";
		if (w->owner != BGP_RD_OWNER_ENDING)
			return false;
		owner_finish(w);
		return true;
	}
	return false;
}

/* Whether the model expects ev in before to be refused. */
static bool refused_by_model(const struct bgp_rd_entry_state *before, enum bgp_rd_entry_event ev)
{
	switch (before->phase) {
	case BGP_RD_ENTRY_DESTROYED:
		return true;
	case BGP_RD_ENTRY_DETACHED:
		if (ev == BGP_RD_ENTRY_EV_HOLD || ev == BGP_RD_ENTRY_EV_LINK ||
		    ev == BGP_RD_ENTRY_EV_TEARDOWN || ev == BGP_RD_ENTRY_EV_NODE_ADD)
			return true;
		break;
	case BGP_RD_ENTRY_NEW:
	case BGP_RD_ENTRY_ATTACHED:
		break;
	}
	if (ev == BGP_RD_ENTRY_EV_LINK && before->phase != BGP_RD_ENTRY_NEW)
		return true;
	return (ev == BGP_RD_ENTRY_EV_RELEASE && !before->holds) ||
	       (ev == BGP_RD_ENTRY_EV_NODE_GONE && !before->nodes) ||
	       (ev == BGP_RD_ENTRY_EV_POP && !before->listed);
}

/* Every event against one entry state and owner phase. */
static void check_refusals_of(const struct bgp_rd_entry_state *start, enum bgp_rd_owner_phase owner)
{
	struct bgp_rd_entry_state st;
	unsigned int ev, act;

	for (ev = 0; ev < BGP_RD_ENTRY_EVENTS; ev++) {
		st = *start;
		act = bgp_rd_entry_step(&st, owner, ev);
		if (refused_by_model(start, ev))
			rule(INVALID_REFUSED,
			     act == BGP_RD_ENTRY_INVALID && !memcmp(&st, start, sizeof(st)),
			     "refusal table");
		if (start->phase == BGP_RD_ENTRY_DETACHED)
			rule(DETACHED_UNREACHABLE,
			     !(act & BGP_RD_ENTRY_LIST) && st.phase != BGP_RD_ENTRY_ATTACHED,
			     "refusal table");
	}
}

/* Every event in every phase against the transition table the model expects. */
static void check_refusals(void)
{
	static const enum bgp_rd_entry_phase phases[] = {
		BGP_RD_ENTRY_NEW,
		BGP_RD_ENTRY_ATTACHED,
		BGP_RD_ENTRY_DETACHED,
		BGP_RD_ENTRY_DESTROYED,
	};
	struct bgp_rd_entry_state st;
	unsigned int p, holds, nodes, owner;

	for (p = 0; p < array_size(phases); p++)
		for (holds = 0; holds < 2; holds++)
			for (nodes = 0; nodes < 2; nodes++)
				for (owner = 0; owner < 3; owner++) {
					memset(&st, 0, sizeof(st));
					st.phase = phases[p];
					st.holds = holds;
					st.nodes = phases[p] == BGP_RD_ENTRY_NEW ? 0 : nodes;
					check_refusals_of(&st, owner);
				}
}

/*
 * Queued work holds an entry like any holder. Its hold at the end of the
 * owner: the teardown takes the entry out and leaves it to the work. With a
 * named holder too, the last of both ends it, whichever lets go first.
 */
static void check_queue_last(void)
{
	static const char *const orders[] = { "named holder first", "queued work first" };
	struct bgp_rd_entry_state st;
	unsigned int order, a;
	char what[128];

	for (order = 0; order < 3; order++) {
		bool named = order > 0;

		memset(&st, 0, sizeof(st));
		bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_MADE);
		bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_LINK);
		bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_NODE_ADD);
		/* the work, the named holder, then the maker gives back */
		bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_HOLD);
		if (named)
			bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_HOLD);
		bgp_rd_entry_step(&st, BGP_RD_OWNER_LIVE, BGP_RD_ENTRY_EV_RELEASE);
		snprintfrr(what, sizeof(what), "queued work%s%s",
			   named ? ", a named holder, " : "", named ? orders[order - 1] : "");
		a = bgp_rd_entry_step(&st, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_TEARDOWN);
		rule(QUEUE_LAST, a == BGP_RD_ENTRY_DETACH && st.phase == BGP_RD_ENTRY_DETACHED,
		     what);
		/* the work keeps its destination: its node goes when it lets go */
		if (order == 1) {
			a = bgp_rd_entry_step(&st, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_RELEASE);
			rule(QUEUE_LAST, a == 0 && st.holds == 1, what);
		}
		a = bgp_rd_entry_step(&st, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_NODE_GONE);
		rule(QUEUE_LAST, a == 0, what);
		if (order == 2) {
			a = bgp_rd_entry_step(&st, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_RELEASE);
			rule(QUEUE_LAST, a == 0 && st.holds == 1, what);
		}
		a = bgp_rd_entry_step(&st, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_RELEASE);
		rule(QUEUE_LAST, a == BGP_RD_ENTRY_DESTROY && st.phase == BGP_RD_ENTRY_DESTROYED,
		     what);
	}
}

/* The states seen, by their encoding, in an open hash. */
#define SEEN_SIZE (1u << 22)
static uint64_t *seen;

static uint64_t encode(const struct world *w)
{
	uint64_t key = (uint64_t)w->owner | (uint64_t)w->pending << 2;
	unsigned int s, i, shift = 3;

	for (i = 0; i < SLOTS; i++, shift += 2)
		key |= (uint64_t)(i < w->listed ? w->list[i] : SLOTS) << shift;
	for (s = 0; s < SLOTS; s++, shift += 15) {
		const struct entry *e = &w->e[s];

		if (!e->used)
			continue;
		key |= (uint64_t)(1 | e->root << 1 | e->rd << 2 | e->state.phase << 3 |
				  e->state.listed << 5 | e->state.nodes << 6 | e->holders << 8 |
				  e->work << 10 | e->maker << 11)
		       << shift;
	}
	return key + 1;
}

static bool seen_add(uint64_t key)
{
	uint64_t h = key * 0x9e3779b97f4a7c15ull;
	unsigned int i = h >> 42;

	while (seen[i]) {
		if (seen[i] == key)
			return false;
		i = (i + 1) & (SEEN_SIZE - 1);
	}
	seen[i] = key;
	return true;
}

int main(void)
{
	static struct world queue[1u << 19];
	unsigned int head = 0, tail = 0, k, r, other;
	unsigned long states = 0, steps = 0;
	struct world w, next;
	const char *what;
	int failed = 0;

	seen = calloc(SEEN_SIZE, sizeof(*seen));
	assert(seen);
	memset(&w, 0, sizeof(w));
	seen_add(encode(&w));
	queue[tail++] = w;
	while (head != tail) {
		w = queue[head++ % array_size(queue)];
		states++;
		check_end_recovers(&w);
		for (k = 0; k < EVENTS; k++) {
			next = w;
			what = "";
			if (!apply(&next, k, &what))
				continue;
			steps++;
			check_world(&next, what);
			if (k < SLOTS * PER_SLOT && w.e[k / PER_SLOT].used) {
				other = !w.e[k / PER_SLOT].root;
				rule(ROOTS_APART, same_entries_of_root(&w, &next, other), what);
			}
			if (!seen_add(encode(&next)))
				continue;
			assert(tail - head < array_size(queue));
			queue[tail++ % array_size(queue)] = next;
		}
	}
	check_refusals();
	check_queue_last();

	printf("rd entry model: %lu states, %lu events\n", states, steps);
	for (r = 0; r < RULES; r++) {
		if (!broken[r]) {
			printf("rd entry model, %s: OK\n", rules[r]);
			continue;
		}
		printf("rd entry model, %s: failed %lu times, first at: %s\n", rules[r], broken[r],
		       first_broken[r]);
		failed = 1;
	}
	free(seen);
	return failed;
}
