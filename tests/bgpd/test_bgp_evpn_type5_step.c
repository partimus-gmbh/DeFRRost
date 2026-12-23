// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The EVPN IP prefix route (type 5) of a source, a path of a tenant's unicast
 * table: whether it is due (type5_wish()), and what to do with the one that is
 * there (type5_step()). Both are pure.
 *
 * The question is asked over every combination of its facts and compared with
 * a second statement of the rules.
 *
 * The step runs in a model: one prefix of one tenant, its source, the routes
 * made from it with their links, and the route of the same prefix that has no
 * source (default-originate, a subnet of zebra). Every sequence of up to
 * DEPTH events is run and the invariants are looked at after each event:
 *
 *  one live route    a source has at most one live route
 *  a source          a live route made from a path has a link, its source is
 *                    there, and a link leads to a route that is there
 *  the RD            a live route is under the RD of its tenant
 *  the L3VNI         there is no live route without an L3VNI, whatever waits
 *  as wished         while no selection of the prefix waits, the live route is
 *                    what the question wants, where it wants it, with the
 *                    value of the source
 *  without a source  the route without a source is there if and only if the
 *                    configuration or zebra wants it
 *
 * The same sequences are run with one rule of the model left out, for each
 * rule: the invariant that hangs on it has to fail.
 *
 * A walk over the tenant asks each prefix, or it leaves one whose selection
 * waits to that selection, as in best path mode where the selected path has
 * been removed. The sequences are run in both ways.
 */

#include <zebra.h>

/* The rules */

enum type5_mode {
	MODE_OFF,
	MODE_BEST_PATH,
	MODE_GATEWAY,
	MODE_MAX,
};

struct type5_facts {
	bool ending; /* no EVPN instance, or it or the tenant's is deleted */
	enum type5_mode mode;
	bool unusable;	  /* removed, history or damped */
	bool unreachable; /* announces its prefix as unreachable */
	bool suppressed;  /* by an aggregate */
	bool selected;
	bool evpn_import; /* imported from EVPN, no route of the tenant's own */
	bool l3vni;	  /* the tenant has a live L3VNI and an RD */
	bool map_denies;  /* the export map, asked last */
};

enum type5_wish {
	WISH_NONE,
	WISH_ROUTE,
};

static unsigned int map_asked;

static bool map_denies(const struct type5_facts *f)
{
	map_asked++;
	return f->map_denies;
}

static enum type5_wish type5_wish(const struct type5_facts *f)
{
	if (f->ending)
		return WISH_NONE;
	if (f->mode == MODE_OFF)
		return WISH_NONE;
	if (f->unusable || f->unreachable)
		return WISH_NONE;
	if (f->suppressed)
		return WISH_NONE;
	if (f->mode == MODE_BEST_PATH && !f->selected)
		return WISH_NONE;
	if (f->evpn_import)
		return WISH_NONE;
	if (!f->l3vni)
		return WISH_NONE;
	if (map_denies(f))
		return WISH_NONE;
	return WISH_ROUTE;
}

/* The route of a source as the lookup finds it */
enum type5_found {
	FOUND_NONE,
	FOUND_SAME,	 /* live, in its place, with the value of the source */
	FOUND_DIFFERENT, /* live, in its place, with another value */
	FOUND_ELSEWHERE, /* live, under another RD or in another instance */
	FOUND_REMOVED,	 /* in its place, removed and not reaped */
	FOUND_MAX,
};

enum type5_action {
	DO_NOTHING,
	DO_MAKE,
	DO_WRITE,
	DO_REMOVE,
	DO_REMOVE_AND_LOOK, /* removed there, then the next lookup decides */
	DO_RESTORE,	    /* and write */
};

static enum type5_action type5_step(enum type5_wish wish, enum type5_found found)
{
	switch (found) {
	case FOUND_NONE:
		return wish == WISH_ROUTE ? DO_MAKE : DO_NOTHING;
	case FOUND_SAME:
		return wish == WISH_ROUTE ? DO_NOTHING : DO_REMOVE;
	case FOUND_DIFFERENT:
		return wish == WISH_ROUTE ? DO_WRITE : DO_REMOVE;
	case FOUND_ELSEWHERE:
		return wish == WISH_ROUTE ? DO_REMOVE_AND_LOOK : DO_REMOVE;
	case FOUND_REMOVED:
		return wish == WISH_ROUTE ? DO_RESTORE : DO_NOTHING;
	case FOUND_MAX:
		break;
	}
	assert(!"a state of the route that is none");
	return DO_NOTHING;
}

/* The question over every combination of its facts */

/* One line of the question, left out to see that the comparison finds it */
enum line {
	LINE_ALL_THERE,
	LINE_ENDING,
	LINE_MODE_OFF,
	LINE_UNUSABLE,
	LINE_UNREACHABLE,
	LINE_SUPPRESSED,
	LINE_SELECTED,
	LINE_EVPN_IMPORT,
	LINE_L3VNI,
	LINE_MAP,
	LINE_COUNT,
};

static const char *const line_names[LINE_COUNT] = {
	[LINE_ENDING] = "the end of an instance",
	[LINE_MODE_OFF] = "the mode off",
	[LINE_UNUSABLE] = "removed, history and damped",
	[LINE_UNREACHABLE] = "a prefix announced as unreachable",
	[LINE_SUPPRESSED] = "suppressed by an aggregate",
	[LINE_SELECTED] = "best path mode takes the selected path",
	[LINE_EVPN_IMPORT] = "imported from EVPN",
	[LINE_L3VNI] = "no L3VNI",
	[LINE_MAP] = "the export map",
};

static enum type5_wish wish_without(struct type5_facts f, enum line line)
{
	switch (line) {
	case LINE_ENDING:
		f.ending = false;
		break;
	case LINE_MODE_OFF:
		if (f.mode == MODE_OFF)
			f.mode = MODE_GATEWAY;
		break;
	case LINE_UNUSABLE:
		f.unusable = false;
		break;
	case LINE_UNREACHABLE:
		f.unreachable = false;
		break;
	case LINE_SUPPRESSED:
		f.suppressed = false;
		break;
	case LINE_SELECTED:
		f.selected = true;
		break;
	case LINE_EVPN_IMPORT:
		f.evpn_import = false;
		break;
	case LINE_L3VNI:
		f.l3vni = true;
		break;
	case LINE_MAP:
		f.map_denies = false;
		break;
	case LINE_ALL_THERE:
	case LINE_COUNT:
		break;
	}
	return type5_wish(&f);
}

/*
 * The number of combinations where the question answers wrongly without line.
 * A route is due in one combination of each mode, but for "selected", which
 * gateway mode does not ask. The map is asked only where the rest lets the
 * source pass.
 */
static unsigned int question_errors(enum line line)
{
	unsigned int errors = 0;

	for (unsigned int bits = 0; bits < 1U << 8; bits++) {
		for (int mode = MODE_OFF; mode < MODE_MAX; mode++) {
			/* the bits in the order of the fields, each set one a reason for none */
			struct type5_facts f = {
				.ending = bits & 1,
				.mode = mode,
				.unusable = bits & 2,
				.unreachable = bits & 4,
				.suppressed = bits & 8,
				.selected = !(bits & 16),
				.evpn_import = bits & 32,
				.l3vni = !(bits & 64),
				.map_denies = bits & 128,
			};
			unsigned int against = mode == MODE_GATEWAY ? bits & ~16U : bits;
			bool asks_map = mode != MODE_OFF && (against & 127) == 0;
			bool due = mode != MODE_OFF && against == 0;

			map_asked = 0;
			if ((wish_without(f, line) == WISH_ROUTE) != due)
				errors++;
			else if (line == LINE_ALL_THERE && map_asked != asks_map)
				errors++;
		}
	}
	return errors;
}

/* The model */

#define DEPTH 6
/* at the start one, and at most two more with each event */
#define ROUTES 16

struct route {
	bool there;
	bool live;
	bool from_path;
	uint8_t rd;
	uint8_t instance;
	uint8_t value;
};

struct world {
	/* the tenant */
	uint8_t rd;
	uint8_t instance;
	bool l3vni;
	/* default-originate or a subnet of zebra */
	bool unsourced;
	/* the source: its facts let it pass, its value, its links */
	bool source;
	bool passes;
	uint8_t value;
	uint16_t links;
	/* a selection of the prefix waits, and a walk leaves the prefix to it */
	bool waits;
	bool walk_leaves;
	struct route routes[ROUTES];
};

/* A rule of the model that is left out */
enum fault {
	FAULT_NONE,
	FAULT_NO_PASS,
	FAULT_SAME_WITHOUT_VALUE,
	FAULT_RESTORE_WITHOUT_WRITE,
	FAULT_REMOVED_BEFORE_LIVE,
	FAULT_MAKE_BESIDE_ELSEWHERE,
	FAULT_SOURCE_ENDS_ALONE,
	FAULT_SOURCE_TAKES_ONE_LINK,
	FAULT_ROUTE_LEAVES_LINK,
	FAULT_RD_LEAVES_WAITING,
	FAULT_ROLE_WITHOUT_WALK,
	FAULT_L3VNI_LEAVES_WAITING,
	FAULT_L3VNI_LEAVES_UNSOURCED,
	FAULT_UNSOURCED_TAKES_SOURCED,
	FAULT_MAX,
};

enum invariant {
	HOLDS,
	ONE_LIVE,
	HAS_SOURCE,
	UNDER_THE_RD,
	WITH_L3VNI,
	AS_WISHED,
	WITHOUT_SOURCE,
};

static const struct {
	const char *name;
	enum invariant breaks;
} faults[FAULT_MAX] = {
	[FAULT_NO_PASS] = { "a selection without the pass", AS_WISHED },
	[FAULT_SAME_WITHOUT_VALUE] = { "\"same\" without the value", AS_WISHED },
	[FAULT_RESTORE_WITHOUT_WRITE] = { "a route restored and not written", AS_WISHED },
	[FAULT_REMOVED_BEFORE_LIVE] = { "the removed route found before the live one", ONE_LIVE },
	[FAULT_MAKE_BESIDE_ELSEWHERE] = { "a route made beside one elsewhere", ONE_LIVE },
	[FAULT_SOURCE_ENDS_ALONE] = { "the end of a source leaves its route", HAS_SOURCE },
	[FAULT_SOURCE_TAKES_ONE_LINK] = { "the end of a source takes one link of two", HAS_SOURCE },
	[FAULT_ROUTE_LEAVES_LINK] = { "the end of a route leaves its link", HAS_SOURCE },
	[FAULT_RD_LEAVES_WAITING] = { "a new RD leaves a source that waits", UNDER_THE_RD },
	[FAULT_ROLE_WITHOUT_WALK] = { "another EVPN instance without the walk", AS_WISHED },
	[FAULT_L3VNI_LEAVES_WAITING] = { "the end of the L3VNI leaves a source that waits",
					 WITH_L3VNI },
	[FAULT_L3VNI_LEAVES_UNSOURCED] = { "the end of the L3VNI leaves the route without a source",
					   WITHOUT_SOURCE },
	[FAULT_UNSOURCED_TAKES_SOURCED] = { "a route with a source taken for one without",
					    WITHOUT_SOURCE },
};

static enum fault fault;

static bool in_place(const struct world *w, const struct route *r)
{
	return r->rd == w->rd && r->instance == w->instance;
}

static struct route *route_make(struct world *w, bool from_path)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (w->routes[i].there || CHECK_FLAG(w->links, 1U << i))
			continue;
		w->routes[i] = (struct route){
			.there = true,
			.live = true,
			.from_path = from_path,
			.rd = w->rd,
			.instance = w->instance,
			.value = from_path ? w->value : 0,
		};
		if (from_path)
			SET_FLAG(w->links, 1U << i);
		return &w->routes[i];
	}
	assert(!"more routes than a sequence can make");
	return NULL;
}

/* The live route of the source, else the removed one in the wanted place. */
static struct route *source_route(struct world *w)
{
	struct route *live = NULL, *removed = NULL;

	for (unsigned int i = 0; i < ROUTES; i++) {
		struct route *r = &w->routes[i];

		if (!CHECK_FLAG(w->links, 1U << i))
			continue;
		if (r->live)
			live = r;
		else if (in_place(w, r))
			removed = r;
	}
	if (fault == FAULT_REMOVED_BEFORE_LIVE && removed)
		return removed;
	return live ? live : removed;
}

static enum type5_found found_state(const struct world *w, const struct route *r)
{
	if (!r)
		return FOUND_NONE;
	if (!r->live)
		return FOUND_REMOVED;
	if (!in_place(w, r))
		return FOUND_ELSEWHERE;
	if (r->value == w->value || fault == FAULT_SAME_WITHOUT_VALUE)
		return FOUND_SAME;
	return FOUND_DIFFERENT;
}

static enum type5_wish source_wish(const struct world *w)
{
	struct type5_facts f = {
		.mode = MODE_GATEWAY,
		.suppressed = !w->passes,
		.l3vni = w->l3vni,
	};

	return type5_wish(&f);
}

/* The pass over the prefix. Returns the number of changes. */
static unsigned int pass(struct world *w)
{
	unsigned int changes = 0;
	enum type5_action action;
	struct route *r;

	if (!w->source)
		return 0;
	do {
		r = source_route(w);
		action = type5_step(source_wish(w), found_state(w, r));
		changes += action != DO_NOTHING;
		switch (action) {
		case DO_NOTHING:
			break;
		case DO_MAKE:
			route_make(w, true);
			break;
		case DO_WRITE:
			r->value = w->value;
			break;
		case DO_RESTORE:
			r->live = true;
			if (fault != FAULT_RESTORE_WITHOUT_WRITE)
				r->value = w->value;
			break;
		case DO_REMOVE_AND_LOOK:
			if (fault == FAULT_MAKE_BESIDE_ELSEWHERE) {
				route_make(w, true);
				return changes;
			}
			r->live = false;
			break;
		case DO_REMOVE:
			r->live = false;
			break;
		}
	} while (action == DO_REMOVE_AND_LOOK);
	return changes;
}

static struct route *unsourced_route(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		struct route *r = &w->routes[i];

		if (r->there && r->live && in_place(w, r) &&
		    (!r->from_path || fault == FAULT_UNSOURCED_TAKES_SOURCED))
			return r;
	}
	return NULL;
}

/* The route without a source, as it is wanted now. */
static void unsourced_ask(struct world *w)
{
	struct route *r = unsourced_route(w);
	bool wanted = w->unsourced && w->l3vni;

	if (wanted && !r)
		route_make(w, false);
	else if (!wanted && r)
		r->live = false;
}

static void unsourced_withdraw(struct world *w)
{
	struct route *r = unsourced_route(w);

	if (r)
		r->live = false;
}

/* The walk over the tenant. */
static void walk(struct world *w)
{
	if (!w->waits || !w->walk_leaves)
		pass(w);
	unsourced_ask(w);
}

/* The walk after which nothing is left: before the RD changes or the L3VNI ends. */
static void removal_walk(struct world *w, bool leaves_waiting)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (w->waits && leaves_waiting)
			break;
		if (CHECK_FLAG(w->links, 1U << i))
			w->routes[i].live = false;
	}
	if (fault != FAULT_L3VNI_LEAVES_UNSOURCED)
		unsourced_withdraw(w);
}

/* The source is reaped: its live route goes and it lets go of every link. */
static void source_ends(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (!CHECK_FLAG(w->links, 1U << i))
			continue;
		if (fault != FAULT_SOURCE_ENDS_ALONE)
			w->routes[i].live = false;
		UNSET_FLAG(w->links, 1U << i);
		if (fault == FAULT_SOURCE_TAKES_ONE_LINK)
			break;
	}
	w->source = false;
	w->waits = false;
}

/* The selection of the EVPN table: the removed routes are reaped. */
static void evpn_selects(struct world *w)
{
	for (unsigned int i = 0; i < ROUTES; i++) {
		if (!w->routes[i].there || w->routes[i].live)
			continue;
		w->routes[i].there = false;
		if (fault != FAULT_ROUTE_LEAVES_LINK)
			UNSET_FLAG(w->links, 1U << i);
	}
}

enum event {
	EV_FACT,	 /* a fact of the source changes, it passes or not */
	EV_VALUE,	 /* its value changes, or changes back */
	EV_SELECTION,	 /* the prefix is selected */
	EV_SOURCE_ENDS,	 /* the source is reaped */
	EV_SOURCE_COMES, /* a new one */
	EV_EVPN_SELECTS, /* the EVPN table selects */
	EV_RD_NEXT,	 /* another RD of three */
	EV_RD_BACK,	 /* the one before */
	EV_ROLE,	 /* another EVPN instance of two */
	EV_L3VNI,	 /* the L3VNI goes or comes */
	EV_UNSOURCED,	 /* default-originate or a subnet comes or goes */
	EV_MAX,
};

static const char *const event_names[EV_MAX] = {
	"fact",	   "value",   "selection", "source ends", "source comes",     "evpn selects",
	"next rd", "rd back", "role",	   "l3vni",	  "without a source",
};

/* False where the event cannot happen. */
static bool run_event(struct world *w, enum event ev)
{
	switch (ev) {
	case EV_FACT:
		if (!w->source)
			return false;
		w->passes = !w->passes;
		w->waits = true;
		return true;
	case EV_VALUE:
		if (!w->source)
			return false;
		w->value = !w->value;
		w->waits = true;
		return true;
	case EV_SELECTION:
		if (!w->waits)
			return false;
		w->waits = false;
		if (fault != FAULT_NO_PASS)
			pass(w);
		return true;
	case EV_SOURCE_ENDS:
		if (!w->source)
			return false;
		source_ends(w);
		return true;
	case EV_SOURCE_COMES:
		if (w->source)
			return false;
		w->source = true;
		w->passes = true;
		w->waits = true;
		return true;
	case EV_EVPN_SELECTS:
		evpn_selects(w);
		return true;
	case EV_RD_NEXT:
	case EV_RD_BACK:
		removal_walk(w, fault == FAULT_RD_LEAVES_WAITING);
		w->rd = (w->rd + (ev == EV_RD_NEXT ? 1 : 2)) % 3;
		walk(w);
		return true;
	case EV_ROLE:
		/* the L3VNI ends in the old instance first */
		unsourced_withdraw(w);
		w->instance = !w->instance;
		if (fault == FAULT_ROLE_WITHOUT_WALK)
			unsourced_ask(w);
		else
			walk(w);
		return true;
	case EV_L3VNI:
		if (w->l3vni)
			removal_walk(w, fault == FAULT_L3VNI_LEAVES_WAITING);
		w->l3vni = !w->l3vni;
		if (w->l3vni)
			walk(w);
		return true;
	case EV_UNSOURCED:
		w->unsourced = !w->unsourced;
		unsourced_ask(w);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

static enum invariant broken(const struct world *w)
{
	unsigned int live = 0, unsourced = 0;
	const struct route *route = NULL;
	bool due = w->source && w->passes && w->l3vni;

	for (unsigned int i = 0; i < ROUTES; i++) {
		const struct route *r = &w->routes[i];
		bool linked = CHECK_FLAG(w->links, 1U << i);

		if (linked && (!w->source || !r->there || !r->from_path))
			return HAS_SOURCE;
		if (!r->there || !r->live)
			continue;
		if (!r->from_path) {
			unsourced += in_place(w, r) ? 1 : 2;
			continue;
		}
		if (!linked)
			return HAS_SOURCE;
		live++;
		route = r;
	}
	if (live > 1)
		return ONE_LIVE;
	if (route && route->rd != w->rd)
		return UNDER_THE_RD;
	if (route && !w->l3vni)
		return WITH_L3VNI;
	if (unsourced != (w->unsourced && w->l3vni))
		return WITHOUT_SOURCE;
	if (w->waits)
		return HOLDS;
	if (live != due)
		return AS_WISHED;
	if (route && (!in_place(w, route) || route->value != w->value))
		return AS_WISHED;
	return HOLDS;
}

static unsigned long sequences;
static enum event trail[DEPTH];

/*
 * Every sequence of events from w on. Returns the first invariant that fails,
 * trail then ends with the event it failed at.
 */
static enum invariant run_from(const struct world *w, unsigned int depth, unsigned int *length)
{
	for (int ev = 0; ev < EV_MAX; ev++) {
		struct world next = *w;
		enum invariant found;

		if (!run_event(&next, ev))
			continue;
		sequences++;
		trail[depth] = ev;
		*length = depth + 1;
		found = broken(&next);
		if (found != HOLDS)
			return found;
		/* what has been asked is not asked twice */
		if (!fault && !next.waits) {
			struct world again = next;

			if (pass(&again))
				return AS_WISHED;
		}
		if (depth + 1 == DEPTH)
			continue;
		found = run_from(&next, depth + 1, length);
		if (found != HOLDS)
			return found;
	}
	return HOLDS;
}

static enum invariant run_all(enum fault left_out, bool walk_leaves, unsigned int *length)
{
	struct world w = {
		.walk_leaves = walk_leaves,
		.l3vni = true,
		.source = true,
		.passes = true,
	};

	fault = left_out;
	sequences = 0;
	*length = 0;
	pass(&w);
	return run_from(&w, 0, length);
}

static int failed;

static void result(bool ok, const char *what, const char *name)
{
	printf("%s%s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void print_trail(enum invariant found, unsigned int length)
{
	printf("invariant %d fails after:", found);
	for (unsigned int i = 0; i < length; i++)
		printf(" %s%s", event_names[trail[i]], i + 1 < length ? "," : "\n");
}

/* Every pair of a wish and a found route, written by hand. */
static bool step_table(void)
{
	static const enum type5_action table[FOUND_MAX][2] = {
		[FOUND_NONE] = { DO_NOTHING, DO_MAKE },
		[FOUND_SAME] = { DO_REMOVE, DO_NOTHING },
		[FOUND_DIFFERENT] = { DO_REMOVE, DO_WRITE },
		[FOUND_ELSEWHERE] = { DO_REMOVE, DO_REMOVE_AND_LOOK },
		[FOUND_REMOVED] = { DO_NOTHING, DO_RESTORE },
	};
	bool ok = true;

	for (int found = 0; found < FOUND_MAX; found++)
		for (int wish = WISH_NONE; wish <= WISH_ROUTE; wish++)
			ok = type5_step(wish, found) == table[found][wish] && ok;
	return ok;
}

int main(int argc, char **argv)
{
	enum invariant found;
	unsigned int length;

	result(question_errors(LINE_ALL_THERE) == 0,
	       "the question, every combination of its facts", "");
	for (int line = LINE_ENDING; line < LINE_COUNT; line++)
		result(question_errors(line) != 0,
		       "the question without the line: ", line_names[line]);

	result(step_table(), "the step, every wish and every route", "");
	found = run_all(FAULT_NONE, false, &length);
	if (found != HOLDS)
		print_trail(found, length);
	printf("%lu sequences of up to %d events\n", sequences, DEPTH);
	result(found == HOLDS, "every sequence of events", "");
	found = run_all(FAULT_NONE, true, &length);
	if (found != HOLDS)
		print_trail(found, length);
	result(found == HOLDS, "every sequence, walks leave a prefix that waits", "");
	for (int f = FAULT_NONE + 1; f < FAULT_MAX; f++) {
		found = run_all(f, true, &length);
		if (found != faults[f].breaks)
			print_trail(found, length);
		result(found == faults[f].breaks, "found: ", faults[f].name);
	}
	return failed;
}
