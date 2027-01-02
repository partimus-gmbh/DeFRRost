// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_rnh_entry_word() and zebra_rnh_look_step(): what zebra says about a
 * next hop while the route it resolves over changes hands.
 *
 * Two enumerations:
 * - the tables: every input of the two functions;
 * - the walk: a model of one prefix of the RIB, of a route that covers it, of
 *   the dataplane and of one registration. Its events are the owner's add and
 *   delete, the RIB's look at the prefix with a next hop that is active or not,
 *   the dataplane's results, good and bad, the covering route's coming and
 *   going, and the client's register. The walk takes every event in every state
 *   until there is no new state, so it has every order of them. The
 *   registration is evaluated where zebra does it: behind a result by who is
 *   tracked at the prefix or above it, when the node of the prefix goes by who
 *   is tracked at it, and at a register. Nothing else ends a silence, there is
 *   no time in it.
 *
 * The program walks also with functions that have one fault each, and checks
 * that the invariant named for the fault breaks.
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

/* what the walk is made with */
struct rules {
	enum zebra_rnh_entry_word (*word)(const struct zebra_rnh_entry *entry);
	enum zebra_rnh_look_step (*step)(const struct zebra_rnh_look *look);
	bool stays; /* a silent registration stays tracked where it was */
};

/* where the registration is tracked, and what its client was told */
enum { AT_TOP, AT_COVER, AT_NODE };
enum { TOLD_NOTHING, TOLD_NODE, TOLD_COVER, TOLD_NONE };

#define MAX_SENT 3

/* All of it fits into 27 bits. */
struct world {
	/* the entry the RIB sent to the dataplane last */
	uint32_t fib : 1;
	uint32_t removed : 1;
	uint32_t queued : 1;
	uint32_t installed : 1;
	uint32_t next : 1;    /* the owner's new entry, the RIB did not look yet */
	uint32_t useless : 1; /* an entry without an active next hop */
	uint32_t pending : 1; /* the prefix is in the RIB's queue */
	uint32_t sent : 2;    /* requests without a result ... */
	uint32_t adds : 3;    /* ... the oldest is bit 0: an add, or a delete ... */
	uint32_t own : 3;     /* ... and it is the entry's */
	uint32_t kernel : 1;  /* the kernel has the route */
	uint32_t refused : 1; /* the dataplane refused the last request */
	uint32_t cover : 1;
	uint32_t asked : 1;
	uint32_t told : 2;
	uint32_t at : 2;
	uint32_t silent : 1;
	uint32_t owed : 1;
	uint32_t route : 1; /* the last answer is a route */
	uint32_t unused : 6;
};

#define STATE_BITS 26

enum event_type {
	EV_OWNER_ADDS,
	EV_OWNER_DELETES,
	EV_RIB,
	EV_RIB_INACTIVE,
	EV_RESULT_GOOD,
	EV_RESULT_BAD,
	EV_COVER,
	EV_REGISTER,
	EV_MAX,
};

/* The invariants, a bit each */
enum {
	/* nobody hears of another route or of none while the kernel has the owner's */
	INV_KERNEL_HAS_IT = 1 << 0,
	/* with no work left the client has the true answer to its last question */
	INV_AT_REST = 1 << 1,
	/* a route that is told is in the kernel, or a request of its owner is on its way */
	INV_TRUE_ROUTE = 1 << 2,
	/* a request without a result can only be of an entry that says nothing */
	INV_HAS_A_RESULT = 1 << 3,
};

static uint32_t pack(const struct world *w)
{
	uint32_t key;

	memcpy(&key, w, sizeof(key));
	return key;
}

static bool delete_is_sent(const struct world *w)
{
	return (~w->adds & ((1 << w->sent) - 1)) != 0;
}

/* the owner has a route, as far as it said, and what the kernel has is its */
static bool owner_has_it(const struct world *w)
{
	return !w->refused && (w->next || (w->fib && !w->removed));
}

/* zebra evaluates the registration */
static unsigned int look(struct world *w, const struct rules *rules, bool force)
{
	const struct zebra_rnh_entry entry = {
		.selected = w->fib,
		.removed = w->removed,
		.uninstall = true,
		.queued = w->queued,
		.installed = w->installed,
	};
	enum zebra_rnh_entry_word word = w->fib ? rules->word(&entry) : ZEBRA_RNH_ENTRY_NOTHING;
	unsigned int resolved = TOLD_NONE, broken = 0;
	struct zebra_rnh_look facts = {};
	enum zebra_rnh_look_step step;

	if (!w->asked)
		return 0;

	if (word == ZEBRA_RNH_ENTRY_ANSWERS)
		resolved = TOLD_NODE;
	else if (word == ZEBRA_RNH_ENTRY_NOTHING && w->cover)
		resolved = TOLD_COVER;

	facts.resolved = resolved != TOLD_NONE;
	facts.silent = word == ZEBRA_RNH_ENTRY_SILENT;
	facts.answered = w->route;
	facts.owed = w->owed;
	facts.force = force;
	step = rules->step(&facts);
	if (step == ZEBRA_RNH_LOOK_WAIT) {
		w->silent = true;
		w->owed |= force;
		if (!rules->stays)
			w->at = AT_NODE;
		return 0;
	}
	w->silent = false;
	w->owed = false;
	w->at = resolved == TOLD_NODE ? AT_NODE : resolved == TOLD_COVER ? AT_COVER : AT_TOP;
	if (step == ZEBRA_RNH_LOOK_NOTHING ||
	    (step == ZEBRA_RNH_LOOK_COMPARE && w->told == resolved))
		return 0;

	if (resolved != TOLD_NODE && w->kernel && owner_has_it(w) && !delete_is_sent(w))
		broken |= INV_KERNEL_HAS_IT;
	if (resolved == TOLD_NODE && !w->kernel)
		broken |= INV_TRUE_ROUTE;
	w->told = resolved;
	w->route = resolved != TOLD_NONE;
	return broken;
}

/* the RIB keeps the node of the prefix while it waits in the queue */
static bool has_node(const struct world *w)
{
	return w->fib || w->next || w->useless || w->pending;
}

static bool send_to_dataplane(struct world *w, bool add)
{
	if (w->sent == MAX_SENT)
		return false;
	/* the requests before are those of an entry that is replaced or gone */
	w->own = add ? 1 << w->sent : 0;
	if (add)
		w->adds |= 1 << w->sent;
	w->sent++;
	return true;
}

/* The RIB looks at the prefix */
static bool rib_looks(struct world *w, const struct rules *rules, bool active, unsigned int *broken)
{
	bool goes = w->fib && w->removed;

	if (!w->pending || (!active && !w->next))
		return false;
	if (w->next && active) {
		if (!send_to_dataplane(w, true))
			return false;
		w->refused = false;
		w->fib = true;
		w->queued = true;
		w->installed = false;
		w->useless = false;
	} else {
		if (goes && !send_to_dataplane(w, false))
			return false;
		if (goes)
			w->fib = w->queued = w->installed = false;
		w->useless = w->next;
	}
	w->removed = false;
	w->next = false;
	w->pending = false;
	if (!has_node(w) && w->at == AT_NODE)
		*broken |= look(w, rules, false);
	return true;
}

/* One event, false when it cannot happen in this state */
static bool take(struct world *w, enum event_type ev, const struct rules *rules,
		 unsigned int *broken)
{
	bool add, own;

	switch (ev) {
	case EV_OWNER_ADDS:
	case EV_OWNER_DELETES:
		if (ev == EV_OWNER_DELETES && !w->fib && !w->next && !w->useless)
			return false;
		w->removed = w->fib;
		w->useless = false;
		w->next = ev == EV_OWNER_ADDS;
		w->pending = true;
		return true;
	case EV_RIB:
	case EV_RIB_INACTIVE:
		return rib_looks(w, rules, ev == EV_RIB, broken);
	case EV_RESULT_GOOD:
	case EV_RESULT_BAD:
		if (!w->sent)
			return false;
		add = w->adds & 1;
		own = w->own & 1;
		w->adds >>= 1;
		w->own >>= 1;
		w->sent--;
		if (ev == EV_RESULT_GOOD)
			w->kernel = add;
		if (own) {
			w->queued = false;
			w->installed = ev == EV_RESULT_GOOD;
		}
		/* the kernel keeps what it had, which is not the owner's last word */
		if (ev == EV_RESULT_BAD && (own || !add))
			w->refused = true;
		/* the result of a delete goes no way up without who is tracked here */
		if (has_node(w) && (add || w->at == AT_NODE))
			*broken |= look(w, rules, false);
		return true;
	case EV_COVER:
		w->cover = !w->cover;
		if (w->at != AT_NODE)
			*broken |= look(w, rules, false);
		return true;
	case EV_REGISTER:
		w->asked = true;
		*broken |= look(w, rules, true);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

/* What holds in a state */
static unsigned int state_broken(const struct world *w)
{
	unsigned int truth = w->installed ? TOLD_NODE : w->cover ? TOLD_COVER : TOLD_NONE;
	unsigned int broken = 0;

	if (w->queued && !w->own)
		broken |= INV_HAS_A_RESULT;
	if (w->asked && !w->pending && !w->sent && (w->silent || w->owed || w->told != truth))
		broken |= INV_AT_REST;
	return broken;
}

/* Every state that the events reach. Returns the invariants that broke. */
static unsigned int walk(const struct rules *rules, unsigned int *states)
{
	uint8_t *seen = calloc(1, 1 << (STATE_BITS - 3));
	size_t head = 0, tail = 0, room = 1 << 16;
	struct world *todo = malloc(room * sizeof(*todo));
	struct world first = {};
	unsigned int broken = 0;
	unsigned int ev;

	assert(seen && todo);
	seen[0] = 1;
	todo[tail++] = first;

	while (head < tail) {
		struct world w = todo[head++];

		for (ev = 0; ev < EV_MAX; ev++) {
			struct world next = w;
			uint32_t key;

			if (!take(&next, ev, rules, &broken))
				continue;
			broken |= state_broken(&next);
			key = pack(&next);
			assert(key < 1U << STATE_BITS);
			if (seen[key >> 3] & (1 << (key & 7)))
				continue;
			seen[key >> 3] |= 1 << (key & 7);
			if (tail == room) {
				room *= 2;
				todo = realloc(todo, room * sizeof(*todo));
				assert(todo);
			}
			todo[tail++] = next;
		}
	}
	*states = tail;
	free(seen);
	free(todo);
	return broken;
}

static bool table_of_the_entry(void)
{
	unsigned int bits;
	bool ok = true;

	for (bits = 0; bits < 32; bits++) {
		const struct zebra_rnh_entry entry = {
			.selected = bits & 1,
			.removed = bits & 2,
			.uninstall = bits & 4,
			.queued = bits & 8,
			.installed = bits & 16,
		};
		bool counts = (bits & 1) && (bits & 6) != 2;
		enum zebra_rnh_entry_word want = ZEBRA_RNH_ENTRY_NOTHING;

		if (counts && (bits & 16))
			want = ZEBRA_RNH_ENTRY_ANSWERS;
		else if (counts && (bits & 8))
			want = ZEBRA_RNH_ENTRY_SILENT;
		if (zebra_rnh_entry_word(&entry) != want)
			ok = false;
	}
	return ok;
}

static bool table_of_the_look(void)
{
	unsigned int bits;
	bool ok = true;

	for (bits = 0; bits < 32; bits++) {
		const struct zebra_rnh_look look = {
			.resolved = bits & 1,
			.answered = bits & 2,
			.owed = bits & 4,
			.force = bits & 8,
			.silent = bits & 16,
		};
		enum zebra_rnh_look_step want = ZEBRA_RNH_LOOK_COMPARE;

		if (bits & 16)
			want = ZEBRA_RNH_LOOK_WAIT;
		else if (bits & 12)
			want = ZEBRA_RNH_LOOK_TELL;
		else if (!(bits & 3))
			want = ZEBRA_RNH_LOOK_NOTHING;
		if (zebra_rnh_look_step(&look) != want)
			ok = false;
	}
	return ok;
}

/* functions with a fault */

static enum zebra_rnh_entry_word queued_is_passed_over(const struct zebra_rnh_entry *entry)
{
	enum zebra_rnh_entry_word word = zebra_rnh_entry_word(entry);

	return word == ZEBRA_RNH_ENTRY_SILENT ? ZEBRA_RNH_ENTRY_NOTHING : word;
}

static enum zebra_rnh_entry_word removed_is_passed_over(const struct zebra_rnh_entry *entry)
{
	return entry->removed ? ZEBRA_RNH_ENTRY_NOTHING : zebra_rnh_entry_word(entry);
}

static enum zebra_rnh_entry_word refused_is_silent(const struct zebra_rnh_entry *entry)
{
	return entry->installed ? ZEBRA_RNH_ENTRY_ANSWERS : ZEBRA_RNH_ENTRY_SILENT;
}

static enum zebra_rnh_entry_word queued_answers(const struct zebra_rnh_entry *entry)
{
	return entry->installed || entry->queued ? ZEBRA_RNH_ENTRY_ANSWERS
						 : ZEBRA_RNH_ENTRY_NOTHING;
}

static enum zebra_rnh_look_step owed_is_forgotten(const struct zebra_rnh_look *look)
{
	struct zebra_rnh_look other = *look;

	other.owed = false;
	return zebra_rnh_look_step(&other);
}

static const struct {
	const char *name;
	struct rules rules;
	unsigned int breaks;
} faults[] = {
	{ "an entry with the dataplane is passed over",
	  { queued_is_passed_over, zebra_rnh_look_step, false },
	  INV_KERNEL_HAS_IT },
	{ "an entry that goes is passed over",
	  { removed_is_passed_over, zebra_rnh_look_step, false },
	  INV_KERNEL_HAS_IT },
	{ "nothing is said of an entry the dataplane refused",
	  { refused_is_silent, zebra_rnh_look_step, false },
	  INV_AT_REST },
	{ "an entry answers before it is in the kernel",
	  { queued_answers, zebra_rnh_look_step, false },
	  INV_TRUE_ROUTE },
	{ "the answer owed is forgotten",
	  { zebra_rnh_entry_word, owed_is_forgotten, false },
	  INV_AT_REST },
	{ "a silent registration stays tracked where it was",
	  { zebra_rnh_entry_word, zebra_rnh_look_step, true },
	  INV_AT_REST },
};

int main(int argc, char **argv)
{
	static const struct rules rules = { zebra_rnh_entry_word, zebra_rnh_look_step, false };
	unsigned int broken, states;
	char name[128];
	size_t i;

	static_assert(sizeof(struct world) == sizeof(uint32_t), "a world is its key");

	check("every entry has its word", table_of_the_entry());
	check("every look has its step", table_of_the_look());

	broken = walk(&rules, &states);
	fprintf(stderr, "%u states\n", states);
	check("the walk has more than a thousand states", states > 1000);
	check("every request of an entry has a result", !(broken & INV_HAS_A_RESULT));
	check("no other route and not none is told while the kernel has the owner's",
	      !(broken & INV_KERNEL_HAS_IT));
	check("a route that is told is in the kernel", !(broken & INV_TRUE_ROUTE));
	check("with no work left the answer is given and true", !(broken & INV_AT_REST));

	for (i = 0; i < array_size(faults); i++) {
		snprintfrr(name, sizeof(name), "fault seen: %s", faults[i].name);
		check(name, walk(&faults[i].rules, &states) & faults[i].breaks);
	}

	return failed;
}
