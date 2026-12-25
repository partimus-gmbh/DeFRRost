// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What paths hold while everything around them changes.
 *
 * The first world: a received route, its copy in the VPN table and the import
 * of that in a second VRF, with the entries of the source's instance, its
 * requests to zebra and zebra's answers. The route comes with every kind of
 * next hop, goes and comes back before it is reaped, is dampened, the import
 * check and the neighbor's single-hop rule change with nobody asked, the
 * device of the source's VRF goes down and its walk comes later, the
 * connection to zebra is lost, the instance ends. An answer is handed to the
 * paths of its entry in both orders, and a step of that can remove the path in
 * hand. The same runs as a view, which has no copies.
 *
 * The second world: a route that is the VPN form of an EVPN route, a network,
 * and the imports of both in an instance with an import check of its own.
 *
 * Every state is reached breadth first and takes every event, so every
 * sequence is covered. The rules below hold after each. What a path should
 * hold is worked out here a second time, from the world and not by the
 * function under test. Then the same with one fault at a time: each has to
 * break the rule named with it.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_path_nht.h"

enum rule {
	HOLDS_WHAT_IT_ASKS = 0,
	OUT_HOLDS_NOTHING,
	COPY_ON_SOURCE_ENTRY,
	QUESTION_STAYS,
	IN_HAND_STAYS,
	VERDICT_IS_THE_ANSWER,
	NOTHING_OF_A_FREED_INSTANCE,
	MOVED_IS_SELECTED,
	RULES,
};

static const char *const rule_names[RULES] = {
	[HOLDS_WHAT_IT_ASKS] = "a path compared last with what is true now holds what it asks for",
	[OUT_HOLDS_NOTHING] = "a path out of its table holds nothing, no entry is without a path",
	[COPY_ON_SOURCE_ENTRY] = "a copy that was written is on its source's entry",
	[QUESTION_STAYS] = "no entry changes its question",
	[IN_HAND_STAYS] = "the path in hand stays on the entry of the walk",
	[VERDICT_IS_THE_ANSWER] = "a path is valid as the last answer to its entry says",
	[NOTHING_OF_A_FREED_INSTANCE] = "no path holds an entry of an instance that was freed",
	[MOVED_IS_SELECTED] = "a copy that moved to another entry is selected again",
};

enum fault {
	FAULT_NONE = 0,
	REAP_KEEPS,
	MARK_RELEASES,
	OLD_LEFT_FIRST,
	PEER_OF_THE_COPY,
	SOURCE_ENTRY_NOT_ASKED,
	MOVE_NOT_REPORTED,
	REFUSAL_LAST,
	VIEW_FORGOTTEN,
	PROJECTION_SINGLE_HOP,
	IMPORTER_SETS_CHECK,
	ANSWER_PASSES_COPY,
	FREE_LEAVES_OTHERS,
	FAULTS,
};

static const struct {
	const char *name;
	enum rule breaks;
} faults[FAULTS] = {
	[REAP_KEEPS] = { "the reap of a source does not let go", OUT_HOLDS_NOTHING },
	[MARK_RELEASES] = { "a path lets go when it is marked", IN_HAND_STAYS },
	[OLD_LEFT_FIRST] = { "the old entry is left before the new one is found",
			     OUT_HOLDS_NOTHING },
	[PEER_OF_THE_COPY] = { "a copy asks by its own peer", COPY_ON_SOURCE_ENTRY },
	[SOURCE_ENTRY_NOT_ASKED] = { "a copy asks its source's peer and not its entry",
				     COPY_ON_SOURCE_ENTRY },
	[MOVE_NOT_REPORTED] = { "a move is not reported", MOVED_IS_SELECTED },
	[REFUSAL_LAST] = { "a copy is refused only where it asks for no entry",
			   HOLDS_WHAT_IT_ASKS },
	[VIEW_FORGOTTEN] = { "a path of a view waits for an answer", VERDICT_IS_THE_ANSWER },
	[PROJECTION_SINGLE_HOP] = { "the VPN form of an EVPN route has its neighbor's rule",
				    HOLDS_WHAT_IT_ASKS },
	[IMPORTER_SETS_CHECK] = { "an importer writes its check to the network's entry",
				  QUESTION_STAYS },
	[ANSWER_PASSES_COPY] = { "an answer passes over a copy", VERDICT_IS_THE_ANSWER },
	[FREE_LEAVES_OTHERS] = { "the end of an instance leaves paths of other instances",
				 NOTHING_OF_A_FREED_INSTANCE },
};

static enum fault fault;
static unsigned long broken[RULES];

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r]++;
}

/* The first world */

enum { SOURCE = 0, COPY, IMPORT, NPATH };
enum phase { OUT = 0, IN, MARKED };
/* the route's next hop: one of two addresses, ... */
enum next_hop {
	HOP_X = 0,
	HOP_Y,
	/* the first one, while its copies get one of the other family */
	HOP_OTHER_FAMILY,
	/* the first one, not tracked, and the second one, which is the prefix too */
	HOP_UNTRACKED,
	HOP_ITSELF,
	NHOPS,
};
enum life { RUNS = 0, ENDING, FREED };
enum answer { UNASKED = 0, ASKED, GOOD, BAD };

/* an entry's question: which address, and whether it has to be connected */
#define NKEY		     4
#define KEY(address, single) ((address) + 2 * (single) + 1)
#define KEY_ADDRESS(key)     (((key) - 1) & 1)
#define KEY_SINGLE(key)	     (((key) - 1) & 2)

struct world {
	uint8_t hop, life;
	/* the neighbor's rule and the import check of all instances */
	bool single, import_check;
	/* the device of the source's VRF, and its walk is still to come */
	bool up, walk;
	bool connected;
	bool dampened;
	struct {
		uint8_t phase;
		/* a key, 0 for none */
		uint8_t holds;
		/* a setting changed since it was compared */
		bool stale;
		bool valid;
	} path[NPATH];
	struct {
		bool there;
		uint8_t answer;
	} entry[NKEY + 1];
};

/* the world is one instance with its copies, or a view without */
static bool view;
/* the path whose step of a walk runs, NPATH for none */
static unsigned int in_hand;

static uint8_t address_of(const struct world *w)
{
	return w->hop == HOP_Y || w->hop == HOP_ITSELF;
}

static bool refused(const struct world *w)
{
	return !w->up || w->life != RUNS;
}

/* What path i should hold, worked out from the world alone. */
static uint8_t should_hold(const struct world *w, unsigned int i)
{
	uint8_t source = w->path[SOURCE].holds;

	if (i == SOURCE) {
		if (w->hop == HOP_UNTRACKED || (w->hop == HOP_ITSELF && w->import_check))
			return 0;
		return KEY(address_of(w), w->single);
	}
	if (refused(w) || w->hop == HOP_OTHER_FAMILY)
		return 0;
	if (source && KEY_ADDRESS(source) != address_of(w))
		source = 0;
	if (w->hop == HOP_UNTRACKED && !source)
		return 0;
	if (w->hop == HOP_ITSELF && w->import_check)
		return 0;
	return source ? source : KEY(address_of(w), w->single);
}

/* The verdict on path i, which holds what it should. */
static bool should_be_valid(const struct world *w, unsigned int i)
{
	uint8_t key = w->path[i].holds;

	if (key)
		return view || w->entry[key].answer == GOOD;
	return w->hop == HOP_UNTRACKED && (i == SOURCE || !refused(w));
}

static bool registered(const struct world *w, uint8_t address)
{
	return w->entry[KEY(address, 0)].there || w->entry[KEY(address, 1)].there;
}

static void ask(struct world *w, uint8_t key)
{
	if (!view && w->connected && w->entry[key].answer == UNASKED)
		w->entry[key].answer = ASKED;
}

static void release(struct world *w, uint8_t key)
{
	if (!key)
		return;
	for (unsigned int j = 0; j < NPATH; j++)
		if (w->path[j].holds == key)
			return;
	w->entry[key].there = false;
	w->entry[key].answer = UNASKED;
}

/* path i holds nothing any more */
static void let_go(struct world *w, unsigned int i)
{
	uint8_t key = w->path[i].holds;

	w->path[i].holds = 0;
	release(w, key);
}

static void facts_of(const struct world *w, unsigned int i, struct bgp_path_nht_facts *facts)
{
	uint8_t source = w->path[SOURCE].holds;

	*facts = (struct bgp_path_nht_facts){
		.kind = i == SOURCE ? BGP_PNHT_RECEIVED : BGP_PNHT_COPY,
		.table = i == COPY ? BGP_PNHT_TABLE_VPN : BGP_PNHT_TABLE_UNICAST,
		.removed = w->path[i].phase == MARKED,
		.import_check = w->import_check,
		.untracked = w->hop == HOP_UNTRACKED,
		.own_next_hop = w->hop == HOP_ITSELF,
		.single_hop = w->single,
	};
	if (i == SOURCE)
		return;
	facts->refused = refused(w);
	facts->source = BGP_PNHT_SOURCE_RECEIVED;
	facts->source_valid = w->path[SOURCE].valid;
	facts->other_family = w->hop == HOP_OTHER_FAMILY;
	if (source) {
		facts->holds = KEY_ADDRESS(source) == address_of(w) ? BGP_PNHT_HOLDS_ADDRESS
								    : BGP_PNHT_HOLDS_OTHER;
		facts->entry_single_hop = KEY_SINGLE(source);
	}
	if (fault == PEER_OF_THE_COPY) {
		facts->holds = BGP_PNHT_HOLDS_NONE;
		facts->single_hop = false;
	}
	if (fault == SOURCE_ENTRY_NOT_ASKED)
		facts->holds = BGP_PNHT_HOLDS_NONE;
}

/* Compare path i with what it asks for. Returns whether it moved. */
static bool compare(struct world *w, unsigned int i)
{
	struct bgp_path_nht_facts facts;
	struct bgp_path_nht_want want;
	struct bgp_path_nht_step step;
	uint8_t wants = 0, held = w->path[i].holds;
	bool had[2] = { registered(w, 0), registered(w, 1) }, ended[2] = {};

	rule(IN_HAND_STAYS, i != in_hand);
	facts_of(w, i, &facts);
	want = bgp_path_nht_want(&facts);
	if (fault == REFUSAL_LAST && facts.refused) {
		facts.refused = false;
		if (bgp_path_nht_want(&facts).ask == BGP_PNHT_ASK_SOURCE)
			want = bgp_path_nht_want(&facts);
	}
	if (want.ask == BGP_PNHT_ASK_NO_WORD)
		return false;
	if (want.ask != BGP_PNHT_ASK_NONE)
		wants = KEY(address_of(w), want.single_hop);

	step = bgp_path_nht_step(held, wants, held && w->entry[held].answer != UNASKED);
	if (fault == OLD_LEFT_FIRST && held && wants && step.moved) {
		static const enum bgp_path_nht_do early[] = { BGP_PNHT_DO_RELEASE, BGP_PNHT_DO_FIND,
							      BGP_PNHT_DO_ASK, BGP_PNHT_DO_MOVE,
							      BGP_PNHT_DO_METRIC };

		w->path[i].holds = 0;
		memcpy(step.actions, early, sizeof(early));
	}
	for (unsigned int a = 0; a < step.n; a++) {
		switch (step.actions[a]) {
		case BGP_PNHT_DO_FIND:
			w->entry[wants].there = true;
			break;
		case BGP_PNHT_DO_MOVE:
			w->path[i].holds = wants;
			break;
		case BGP_PNHT_DO_RELEASE:
			release(w, held);
			break;
		case BGP_PNHT_DO_ASK:
			ask(w, wants);
			break;
		case BGP_PNHT_DO_METRIC:
		case BGP_PNHT_DO_NOTHING:
			break;
		}
		for (unsigned int x = 0; x < 2; x++)
			ended[x] = ended[x] || (had[x] && !registered(w, x));
	}
	/* a request that ended and is there again is another one */
	for (unsigned int x = 0; x < 2; x++)
		rule(OUT_HOLDS_NOTHING, !ended[x] || !registered(w, x));

	if (want.ask == BGP_PNHT_ASK_NONE)
		w->path[i].valid = want.valid;
	else
		w->path[i].valid = bgp_path_nht_verdict(view && fault != VIEW_FORGOTTEN,
							w->entry[wants].answer == GOOD);
	w->path[i].stale = false;
	return step.moved && fault != MOVE_NOT_REPORTED;
}

static void mark(struct world *w, unsigned int i)
{
	if (w->path[i].phase != IN)
		return;
	w->path[i].phase = MARKED;
	w->path[i].valid = w->path[i].stale = false;
	if (fault == MARK_RELEASES)
		let_go(w, i);
}

/* Copy i is written from the path before it, or goes with it. */
static void write_copy(struct world *w, unsigned int i)
{
	uint8_t source = w->path[SOURCE].holds, before = w->path[i].holds;
	bool selected;

	if (view)
		return;
	if (w->path[i - 1].phase != IN || (i == COPY && w->dampened)) {
		mark(w, i);
	} else {
		w->path[i].phase = IN;
		selected = compare(w, i);
		rule(MOVED_IS_SELECTED, selected || w->path[i].holds == before);
		if (source && KEY_ADDRESS(source) == address_of(w) && should_hold(w, i))
			rule(COPY_ON_SOURCE_ENTRY, w->path[i].holds == source);
	}
	if (i == COPY)
		write_copy(w, IMPORT);
}

/* The answer about an entry, handed to its paths. "marks" is removed by its step. */
static void answer(struct world *w, uint8_t key, bool good, bool copies_first, unsigned int marks)
{
	w->entry[key].answer = good ? GOOD : BAD;
	for (unsigned int n = 0; n < NPATH; n++) {
		unsigned int i = copies_first ? NPATH - 1 - n : n;

		if (w->path[i].phase != IN || w->path[i].holds != key)
			continue;
		if (fault == ANSWER_PASSES_COPY && i == COPY && copies_first)
			continue;
		w->path[i].valid = view || (good && (i == SOURCE || !refused(w)));
		in_hand = i;
		if (i == marks)
			mark(w, i);
		if (i < IMPORT)
			write_copy(w, i + 1);
		in_hand = NPATH;
		rule(IN_HAND_STAYS, w->path[i].holds == key);
	}
}

/* Something changed that the paths from "first" on read. */
static void setting_changed(struct world *w, unsigned int first)
{
	for (unsigned int i = first; i < NPATH; i++)
		w->path[i].stale = w->path[i].phase == IN;
}

/* The instance is freed: whoever is still on an entry of it is taken off. */
static void instance_free(struct world *w)
{
	w->life = FREED;
	for (unsigned int i = 0; i < NPATH; i++)
		if (fault != FREE_LEAVES_OTHERS || i == SOURCE)
			let_go(w, i);
}

#define ANSWERS (NKEY * 2 * 2 * (NPATH + 1))
#define EVENTS	(NHOPS + 14 + ANSWERS)

/* Event number e. False: it cannot happen in this state. */
static bool event(struct world *w, unsigned int e)
{
	if (e < NHOPS) { /* the route comes, is changed, or is back before its reap */
		if (w->life != RUNS)
			return false;
		w->hop = e;
		w->path[SOURCE].phase = IN;
		compare(w, SOURCE);
		write_copy(w, COPY);
		return true;
	}
	e -= NHOPS;
	switch (e) {
	case 0: /* it goes, and its copies with it */
		if (w->path[SOURCE].phase != IN)
			return false;
		mark(w, SOURCE);
		write_copy(w, COPY);
		return true;
	case 1:
	case 2:
	case 3:
		if (w->path[e - 1].phase != MARKED)
			return false;
		if (fault != REAP_KEEPS || e - 1 != SOURCE)
			let_go(w, e - 1);
		w->path[e - 1].phase = OUT;
		if (e - 1 == SOURCE)
			w->dampened = false;
		return true;
	case 4:
		w->single = !w->single;
		setting_changed(w, SOURCE);
		return true;
	case 5:
		w->import_check = !w->import_check;
		setting_changed(w, SOURCE);
		return true;
	case 6:
		w->up = !w->up;
		w->walk = true;
		setting_changed(w, COPY);
		return !view;
	case 7: /* the walk of the device writes the copies again */
		if (!w->walk)
			return false;
		w->walk = false;
		if (w->path[SOURCE].phase == IN)
			write_copy(w, COPY);
		return true;
	case 8: /* dampening: the route stays, its copies go, and come when it is used again */
	case 9:
		if (w->path[SOURCE].phase != IN || w->dampened == (e == 8))
			return false;
		w->dampened = e == 8;
		write_copy(w, COPY);
		return true;
	case 10:
		if (!w->connected)
			return false;
		w->connected = false;
		for (uint8_t key = 1; key <= NKEY; key++)
			if (w->entry[key].answer == ASKED)
				w->entry[key].answer = UNASKED;
		return true;
	case 11:
		if (w->connected)
			return false;
		w->connected = true;
		for (uint8_t key = 1; key <= NKEY; key++)
			if (w->entry[key].there)
				ask(w, key);
		return true;
	case 12:
		if (w->life != RUNS)
			return false;
		w->life = ENDING;
		setting_changed(w, COPY);
		return true;
	case 13:
		if (w->life != ENDING || w->path[SOURCE].phase != OUT)
			return false;
		instance_free(w);
		return true;
	}
	e -= 14;
	if (e < ANSWERS) {
		uint8_t key = 1 + e % NKEY;
		unsigned int marks = e / (NKEY * 4);

		if (!w->connected || w->entry[key].answer == UNASKED)
			return false;
		if (marks < NPATH && w->path[marks].phase != IN)
			return false;
		answer(w, key, (e / NKEY) & 1, (e / NKEY) & 2, marks);
		return true;
	}
	return false;
}

static void judge(const struct world *w)
{
	bool used[NKEY + 1] = {};

	for (unsigned int i = 0; i < NPATH; i++) {
		uint8_t key = w->path[i].holds;

		used[key] = true;
		if (w->path[i].phase == OUT)
			rule(OUT_HOLDS_NOTHING, !key);
		if (w->life == FREED)
			rule(NOTHING_OF_A_FREED_INSTANCE, !key);
		if (w->path[i].phase != IN)
			continue;
		if (!w->path[i].stale)
			rule(HOLDS_WHAT_IT_ASKS, key == should_hold(w, i));
		if (i != SOURCE && (w->walk || w->life != RUNS))
			continue;
		if (key || !w->path[i].stale)
			rule(VERDICT_IS_THE_ANSWER, w->path[i].valid == should_be_valid(w, i));
	}
	for (uint8_t key = 1; key <= NKEY; key++) {
		rule(OUT_HOLDS_NOTHING, w->entry[key].there == used[key]);
		rule(OUT_HOLDS_NOTHING, view || !w->entry[key].there || !w->connected ||
						w->entry[key].answer != UNASKED);
	}
}

static uint64_t code(const struct world *w)
{
	uint64_t code = w->hop;

#define PUT(value, bits) (code = code << (bits) | (value))
	PUT(w->life, 2);
	PUT(w->single, 1);
	PUT(w->import_check, 1);
	PUT(w->up, 1);
	PUT(w->walk, 1);
	PUT(w->connected, 1);
	PUT(w->dampened, 1);
	for (unsigned int i = 0; i < NPATH; i++) {
		PUT(w->path[i].phase, 2);
		PUT(w->path[i].holds, 3);
		PUT(w->path[i].stale, 1);
		PUT(w->path[i].valid, 1);
	}
	for (uint8_t key = 1; key <= NKEY; key++) {
		PUT(w->entry[key].there, 1);
		PUT(w->entry[key].answer, 2);
	}
#undef PUT
	/* never 0, which is a free place */
	return code << 1 | 1;
}

/* every state that was reached, by its code */
#define SLOTS (1U << 22)
static uint64_t slots[SLOTS];
static struct world queue[SLOTS / 2];

static bool is_new(uint64_t code)
{
	uint32_t at = (code * UINT64_C(0x9e3779b97f4a7c15)) >> 42;

	while (slots[at]) {
		if (slots[at] == code)
			return false;
		at = (at + 1) % SLOTS;
	}
	slots[at] = code;
	return true;
}

static void walk(unsigned long *states, unsigned long *events)
{
	size_t head = 0, tail = 0;

	memset(slots, 0, sizeof(slots));
	in_hand = NPATH;
	queue[tail] = (struct world){ .up = true, .connected = true };
	is_new(code(&queue[tail++]));
	while (head < tail) {
		const struct world from = queue[head++];

		for (unsigned int e = 0; e < EVENTS; e++) {
			struct world to = from;

			if (!event(&to, e))
				continue;
			(*events)++;
			judge(&to);
			if (!is_new(code(&to)))
				continue;
			assert(tail < array_size(queue));
			queue[tail++] = to;
		}
	}
	*states += tail;
}

/* The second world: no entry of a VPN form, one with the exact rule for a network */

enum { FORM = 0, FORM_IMPORT, NETWORK, NETWORK_IMPORT };

struct small {
	/* the neighbor that sent the EVPN route is a single-hop one */
	bool single;
	/* the import check of the network's instance and of the importing one */
	bool check, importer_check;
	/* the import of the VPN form is there, on an entry that has to be connected */
	bool form, form_connected;
	/* the network is there, on an entry, whose rule is the exact one */
	bool network, network_entry, exact;
	bool network_good, network_valid, import_valid;
};

static void small_write_network_import(struct small *s)
{
	struct bgp_path_nht_facts facts = {
		.kind = BGP_PNHT_COPY,
		.source = BGP_PNHT_SOURCE_NETWORK,
		.source_valid = s->network_valid,
		.import_check = s->importer_check,
	};
	struct bgp_path_nht_want want = bgp_path_nht_want(&facts);

	rule(HOLDS_WHAT_IT_ASKS, want.ask == BGP_PNHT_ASK_NONE);
	s->import_valid = want.valid;
	if (fault == IMPORTER_SETS_CHECK && s->network_entry)
		s->exact = s->importer_check;
}

static void small_set_network(struct small *s)
{
	struct bgp_path_nht_facts facts = { .kind = BGP_PNHT_NETWORK, .import_check = s->check };
	struct bgp_path_nht_want want = bgp_path_nht_want(&facts);

	s->network = true;
	if (want.ask == BGP_PNHT_ASK_PREFIX && !s->network_entry)
		s->exact = true;
	s->network_entry = want.ask == BGP_PNHT_ASK_PREFIX;
	s->network_valid = s->network_entry ? s->network_good : want.valid;
	small_write_network_import(s);
}

static bool small_event(struct small *s, unsigned int e)
{
	struct bgp_path_nht_facts facts = {
		.kind = BGP_PNHT_COPY,
		.source = fault == PROJECTION_SINGLE_HOP ? BGP_PNHT_SOURCE_RECEIVED
							 : BGP_PNHT_SOURCE_PROJECTION,
		.single_hop = s->single,
	};
	struct bgp_path_nht_want want;

	switch (e) {
	case 0:
		s->single = !s->single;
		return true;
	case 1:
		want = bgp_path_nht_want(&facts);
		rule(HOLDS_WHAT_IT_ASKS, want.ask == BGP_PNHT_ASK_SOURCE && !want.single_hop);
		s->form = true;
		s->form_connected = want.single_hop;
		return true;
	case 2:
		s->form = s->form_connected = false;
		return true;
	case 3: /* the instance's check is switched, and its networks are set again */
		s->check = !s->check;
		if (s->network)
			small_set_network(s);
		return true;
	case 4: /* the importer's, and its imports are written again */
		s->importer_check = !s->importer_check;
		if (s->network)
			small_write_network_import(s);
		return true;
	case 5:
		small_set_network(s);
		return true;
	case 6:
		s->network = s->network_entry = s->exact = false;
		s->network_valid = s->import_valid = false;
		return true;
	case 7: /* the route to the network comes or goes */
		s->network_good = !s->network_good;
		if (s->network_entry)
			s->network_valid = s->network_good;
		if (s->network)
			small_write_network_import(s);
		return true;
	}
	return false;
}

static void small_judge(const struct small *s)
{
	rule(QUESTION_STAYS, !s->network_entry || s->exact);
	if (!s->network)
		return;
	rule(HOLDS_WHAT_IT_ASKS, s->network_entry == s->check);
	rule(VERDICT_IS_THE_ANSWER, s->network_valid == (!s->check || s->network_good));
	rule(VERDICT_IS_THE_ANSWER, s->import_valid == s->network_valid);
}

static unsigned int small_code(const struct small *s)
{
	return s->single | s->check << 1 | s->importer_check << 2 | s->form << 3 |
	       s->form_connected << 4 | s->network << 5 | s->network_entry << 6 | s->exact << 7 |
	       s->network_good << 8 | s->network_valid << 9 | s->import_valid << 10;
}

static void small_walk(unsigned long *states, unsigned long *events)
{
	static bool seen[1 << 11];
	static struct small list[1 << 11];
	unsigned int head = 0, tail = 0;

	memset(seen, 0, sizeof(seen));
	list[tail++] = (struct small){};
	seen[0] = true;
	while (head < tail) {
		const struct small from = list[head++];

		for (unsigned int e = 0; e < 8; e++) {
			struct small to = from;

			small_event(&to, e);
			(*events)++;
			small_judge(&to);
			if (seen[small_code(&to)])
				continue;
			seen[small_code(&to)] = true;
			list[tail++] = to;
		}
	}
	*states += tail;
}

static void walks(unsigned long *states, unsigned long *events)
{
	memset(broken, 0, sizeof(broken));
	*states = *events = 0;
	for (unsigned int v = 0; v < 2; v++) {
		view = v;
		walk(states, events);
	}
	small_walk(states, events);
}

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	unsigned long states, events;
	char name[128];

	walks(&states, &events);
	printf("%lu states, %lu events\n", states, events);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walks(&states, &events);
		snprintfrr(name, sizeof(name), "fault found: %s", faults[fault].name);
		check(name, broken[faults[fault].breaks]);
		for (unsigned int r = 0; r < RULES; r++)
			if (broken[r])
				printf("  breaks: %s\n", rule_names[r]);
	}
	return failed;
}
