// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an answer about a next hop does to a path that is on the entry, and who
 * is told.
 *
 * First the function alone, over every combination of what is known of the path
 * and of the answer. Then a world of one next hop with two ways: a route of a
 * neighbor that is exported to the VPN with a label by its way and its metric,
 * is told to others with that metric, and has a prefix in BGP-LS, and a route
 * of a VPN neighbor that a VRF imports by a map that can write the metric. The
 * answers change, an interface starts or stops to forward MPLS, the map is
 * another one, the neighbor restarts or goes, its route goes and comes, and the
 * selections run early or late. Every state is reached breadth first and takes
 * every event. Where no selection waits, everybody has what a route that comes
 * now would give. Then the same with one wrong rule at a time: each has to
 * break the statement named with it.
 */

#include <zebra.h>

#include "jhash.h"

/*
 * The function
 */

struct bgp_path_answer_facts {
	/* it is gone, or kept only as history of dampening */
	bool gone;
	/* its neighbor is, the clearing takes it */
	bool session_over;
	bool was_valid, valid;
	/* a graceful restart keeps it */
	bool kept;
	/* a gateway of the tenant comes back, and nobody would import again */
	bool gateway;
	/* what the answer changed: the ways, the metric */
	bool ways, metric;
	/* the route of an instance that exports to the VPN, no copy */
	bool source;
	/* the export's label is the one of the next hop */
	bool label_by_way;
	/* a VPN route of a neighbor, whose imports have entries of their own */
	bool vpn_received;
};

enum {
	/* told to zebra and the neighbors again although it stays selected */
	ANSWER_MARK = 1 << 0,
	/* the kept route goes, with all that was made of it */
	ANSWER_END = 1 << 1,
	/* its flag, its imports, its export and who listens */
	ANSWER_VERDICT = 1 << 2,
	/* its export runs again */
	ANSWER_EXPORT = 1 << 3,
	/* the import maps that read the metric are asked again */
	ANSWER_IMPORT_MAPS = 1 << 4,
	ANSWER_SELECT = 1 << 5,
};

static unsigned int bgp_path_answer(const struct bgp_path_answer_facts *facts)
{
	unsigned int does = 0;

	if (facts->gone || facts->session_over)
		return 0;
	if (facts->was_valid && !facts->valid && facts->kept && !facts->gateway)
		return ANSWER_END;
	if (facts->ways || facts->metric)
		does |= ANSWER_MARK | ANSWER_SELECT;
	if (facts->was_valid != facts->valid)
		return does | ANSWER_VERDICT | ANSWER_SELECT;
	if (facts->valid && facts->source &&
	    (facts->metric || (facts->ways && facts->label_by_way)))
		does |= ANSWER_EXPORT;
	if (facts->valid && facts->vpn_received && facts->metric)
		does |= ANSWER_IMPORT_MAPS;
	return does;
}

#define FACTS 11

static bool every_case(void)
{
	for (unsigned int bits = 0; bits < (1U << FACTS); bits++) {
		const struct bgp_path_answer_facts facts = {
			.gone = bits & (1 << 0),
			.session_over = bits & (1 << 1),
			.was_valid = bits & (1 << 2),
			.valid = bits & (1 << 3),
			.kept = bits & (1 << 4),
			.gateway = bits & (1 << 5),
			.ways = bits & (1 << 6),
			.metric = bits & (1 << 7),
			.source = bits & (1 << 8),
			.label_by_way = bits & (1 << 9),
			.vpn_received = bits & (1 << 10),
		};
		const unsigned int does = bgp_path_answer(&facts);
		const bool differs = facts.was_valid != facts.valid;
		const bool changed = facts.ways || facts.metric;

		if (facts.gone || facts.session_over) {
			if (does)
				return false;
			continue;
		}
		if (does & ANSWER_END) {
			/* the end says it all, and only a loss leads to it */
			if (does != ANSWER_END || !facts.kept || facts.valid || facts.gateway)
				return false;
			continue;
		}
		/* a kept route that loses its next hop does not stay */
		if (facts.kept && differs && !facts.valid && !facts.gateway)
			return false;
		if (!!(does & ANSWER_VERDICT) != differs)
			return false;
		if (!!(does & ANSWER_SELECT) != (differs || changed))
			return false;
		if (!!(does & ANSWER_MARK) != changed)
			return false;
		/* a verdict exports already: never twice */
		if ((does & ANSWER_VERDICT) && (does & (ANSWER_EXPORT | ANSWER_IMPORT_MAPS)))
			return false;
		if ((does & (ANSWER_EXPORT | ANSWER_IMPORT_MAPS)) && !(facts.valid && changed))
			return false;
	}
	return true;
}

/*
 * The world
 */

enum fault {
	NO_FAULT = 0,
	SWITCH_ASKS_NOBODY,
	SWITCH_ASKS_ONE_WAY,
	NO_MARK,
	MARK_ONLY_IF_STILL_VALID,
	NO_SELECTION,
	END_KEEPS_LINK_STATE,
	END_KEEPS_EXPORT,
	KEPT_IS_ONLY_INVALID,
	EXPORT_NOT_FOR_METRIC,
	EXPORT_NOT_FOR_WAYS,
	IMPORT_MAPS_NOT_ASKED,
	IMPORT_MAPS_ONLY_WHERE_VALID,
	GONE_IS_JUDGED,
	OVER_IS_JUDGED,
	COMES_BACK_UNTOLD,
	VERDICT_NOT_EXPORTED,
	MAP_ASKS_NOBODY,
	WAYS_NOT_NOTICED,
	METRIC_NOT_NOTICED,
	FAULTS,
};

enum statement { VERDICTS = 0, LINK_STATE, EXPORTED, IN_ZEBRA, TOLD, WRITTEN, STATEMENTS };

static const char *const statements[STATEMENTS] = {
	[VERDICTS] = "a path is valid as its next hop is",
	[LINK_STATE] = "a route has a prefix in BGP-LS as long as it is there",
	[EXPORTED] = "the export has the metric and the label of now",
	[IN_ZEBRA] = "zebra has the ways of now",
	[TOLD] = "the neighbors have the metric of now",
	[WRITTEN] = "the import has what its map writes now",
};

static const struct {
	const char *name;
	enum statement breaks;
} faults[FAULTS] = {
	[NO_FAULT] = { "none", STATEMENTS },
	[SWITCH_ASKS_NOBODY] = { "an interface's setting asks nobody", VERDICTS },
	[SWITCH_ASKS_ONE_WAY] = { "it asks only where the next hop has one way", VERDICTS },
	[NO_MARK] = { "a path that stays selected is not marked", IN_ZEBRA },
	[MARK_ONLY_IF_STILL_VALID] = { "one lost and back in a burst is not marked", IN_ZEBRA },
	[NO_SELECTION] = { "an answer that keeps the verdict does not select", IN_ZEBRA },
	[END_KEEPS_LINK_STATE] = { "a kept route goes without its BGP-LS prefix", LINK_STATE },
	[END_KEEPS_EXPORT] = { "a kept route goes without its export", EXPORTED },
	[KEPT_IS_ONLY_INVALID] = { "a kept route stays, not valid", VERDICTS },
	[EXPORT_NOT_FOR_METRIC] = { "the export does not follow the metric", EXPORTED },
	[EXPORT_NOT_FOR_WAYS] = { "the export does not follow the ways", EXPORTED },
	[IMPORT_MAPS_NOT_ASKED] = { "the import maps are not asked", WRITTEN },
	[IMPORT_MAPS_ONLY_WHERE_VALID] = { "they are asked for valid imports alone", WRITTEN },
	[GONE_IS_JUDGED] = { "a route that waits for its reap is judged", VERDICTS },
	[OVER_IS_JUDGED] = { "a route that waits for its clearing is judged", VERDICTS },
	[COMES_BACK_UNTOLD] = { "a route that comes back is not marked", IN_ZEBRA },
	[VERDICT_NOT_EXPORTED] = { "a new verdict is not exported", EXPORTED },
	[MAP_ASKS_NOBODY] = { "another import map asks nobody", WRITTEN },
	[WAYS_NOT_NOTICED] = { "an answer with other ways alone is no change", IN_ZEBRA },
	[METRIC_NOT_NOTICED] = { "an answer with another metric alone is no change", TOLD },
};

static enum fault fault;
static unsigned long broken[STATEMENTS];

static void state_that(enum statement s, bool holds)
{
	if (!holds)
		broken[s]++;
}

/* the route: not there, there, there and its session over, kept, flagged removed */
enum phase { OUT = 0, IN, OVER, KEPT, REMOVED };

/* The one next hop has the ways X and Y, a bit each, and a metric with them */
struct world {
	uint8_t ways, metric, mpls;
	/* the route: its state, and what zebra, the neighbors, the VPN and BGP-LS have */
	uint8_t phase, valid, marked, queued, link_state;
	uint8_t in_zebra, told;
	uint8_t copy, copy_metric, copy_label;
	/* it was not valid when the restart began to keep it */
	uint8_t kept_lost;
	/* the import of the VPN route, whose map writes the metric or not */
	uint8_t map, import_valid, import_marked, import_queued, import_writes;
	uint8_t import_in_zebra, import_told;
};

static bool import_forwards(const struct world *w)
{
	return w->ways & w->mpls;
}

static void export(struct world *w)
{
	w->copy = w->valid && (w->phase == IN || w->phase == KEPT || w->phase == OVER);
	w->copy_metric = w->copy ? w->metric : 0;
	w->copy_label = w->copy ? w->ways : 0;
}

static void route_ends(struct world *w)
{
	w->phase = REMOVED;
	w->valid = false;
	w->queued = true;
	w->link_state = false;
	w->kept_lost = false;
	export(w);
}

static void import_written(struct world *w)
{
	w->import_writes = w->map ? w->metric : 0;
	w->import_marked = true;
	w->import_queued = true;
}

static void apply_to_route(struct world *w, bool ways, bool metric)
{
	const struct bgp_path_answer_facts facts = {
		.gone = w->phase == OUT || (w->phase == REMOVED && fault != GONE_IS_JUDGED),
		.session_over = w->phase == OVER && fault != OVER_IS_JUDGED,
		.was_valid = w->valid,
		.valid = w->ways != 0,
		.kept = w->phase == KEPT && fault != KEPT_IS_ONLY_INVALID,
		.ways = ways,
		.metric = metric,
		.source = true,
		.label_by_way = true,
	};
	unsigned int does = bgp_path_answer(&facts);

	if (does & ANSWER_END) {
		const uint8_t link_state = w->link_state, copy = w->copy;

		route_ends(w);
		if (fault == END_KEEPS_LINK_STATE)
			w->link_state = link_state;
		if (fault == END_KEEPS_EXPORT)
			w->copy = copy;
		return;
	}
	if ((does & ANSWER_MARK) && fault != NO_MARK &&
	    !(fault == MARK_ONLY_IF_STILL_VALID && facts.was_valid != facts.valid))
		w->marked = true;
	if (does & ANSWER_VERDICT) {
		w->valid = facts.valid;
		if (fault != VERDICT_NOT_EXPORTED)
			export(w);
	}
	if ((does & ANSWER_EXPORT) && !(fault == EXPORT_NOT_FOR_METRIC && !ways) &&
	    !(fault == EXPORT_NOT_FOR_WAYS && !metric))
		export(w);
	if ((does & ANSWER_SELECT) && (fault != NO_SELECTION || (does & ANSWER_VERDICT)))
		w->queued = true;
}

static void apply_to_import(struct world *w, bool ways, bool metric)
{
	/* the VPN route, valid whatever its next hop is: the import has its own entry */
	const struct bgp_path_answer_facts vpn = {
		.was_valid = true,
		.valid = true,
		.ways = ways,
		.metric = metric,
		.vpn_received = true,
	};
	const struct bgp_path_answer_facts import = {
		.was_valid = w->import_valid,
		.valid = import_forwards(w),
		.ways = ways,
		.metric = metric,
	};
	unsigned int does = bgp_path_answer(&import);

	if ((does & ANSWER_MARK) && fault != NO_MARK)
		w->import_marked = true;
	if (does & ANSWER_VERDICT)
		w->import_valid = import.valid;
	if ((does & ANSWER_SELECT) && (fault != NO_SELECTION || (does & ANSWER_VERDICT)))
		w->import_queued = true;

	if ((bgp_path_answer(&vpn) & ANSWER_IMPORT_MAPS) && w->map &&
	    fault != IMPORT_MAPS_NOT_ASKED &&
	    (w->import_valid || fault != IMPORT_MAPS_ONLY_WHERE_VALID))
		import_written(w);
}

static void evaluate(struct world *w, bool ways, bool metric)
{
	apply_to_route(w, ways, metric);
	apply_to_import(w, ways, metric);
}

static void route_selected(struct world *w)
{
	bool was = w->in_zebra;

	w->queued = false;
	if (w->phase == REMOVED)
		w->phase = OUT;
	if (!w->valid) {
		w->in_zebra = 0;
		w->told = 0;
	} else if (!was || w->marked) {
		w->in_zebra = w->ways;
		w->told = w->metric;
	}
	w->marked = false;
}

static void import_selected(struct world *w)
{
	bool was = w->import_in_zebra;

	w->import_queued = false;
	if (!w->import_valid) {
		w->import_in_zebra = 0;
		w->import_told = 0;
	} else if (!was || w->import_marked) {
		w->import_in_zebra = w->ways;
		w->import_told = 1 + w->import_writes;
	}
	w->import_marked = false;
}

enum event {
	/* the ways 0 to 3 with the metric 1, then with 2 */
	ANSWER = 0,
	ANSWERS = 8,
	SWITCH_X = ANSWERS,
	SWITCH_Y,
	SWITCH_MAP,
	SENT,
	WITHDRAWN,
	RESTARTS,
	GOES,
	CLEARED,
	ROUTE_SELECTED,
	IMPORT_SELECTED,
	EVENTS,
};

static bool happens(struct world *w, enum event ev)
{
	uint8_t ways, metric, bit;
	bool was_out;

	if (ev < ANSWERS) {
		ways = ev & 3;
		metric = ways ? 1 + ev / 4 : 0;
		if (!ways && ev / 4)
			return false;
		bit = w->ways != ways;
		was_out = w->metric != metric;
		w->ways = ways;
		w->metric = metric;
		evaluate(w, bit && fault != WAYS_NOT_NOTICED,
			 was_out && fault != METRIC_NOT_NOTICED);
		return true;
	}
	switch (ev) {
	case SWITCH_X:
	case SWITCH_Y:
		bit = ev == SWITCH_X ? 1 : 2;
		w->mpls ^= bit;
		if (fault == SWITCH_ASKS_NOBODY)
			return true;
		if (fault == SWITCH_ASKS_ONE_WAY ? w->ways == bit : w->ways & bit)
			evaluate(w, false, false);
		return true;
	case SWITCH_MAP:
		w->map = !w->map;
		if (fault != MAP_ASKS_NOBODY)
			import_written(w);
		return true;
	case SENT:
		if (w->phase == OVER)
			return false;
		was_out = w->phase == OUT || w->phase == REMOVED;
		/* one that comes back can find itself selected */
		if (w->phase == REMOVED && fault != COMES_BACK_UNTOLD)
			w->marked = true;
		w->phase = IN;
		w->kept_lost = false;
		w->link_state = true;
		if (!was_out)
			return true;
		w->valid = w->ways != 0;
		export(w);
		w->queued = true;
		return true;
	case WITHDRAWN:
		if (w->phase != IN)
			return false;
		route_ends(w);
		return true;
	case RESTARTS:
		if (w->phase != IN)
			return false;
		w->phase = KEPT;
		w->kept_lost = !w->valid;
		return true;
	case GOES:
		if (w->phase != IN)
			return false;
		w->phase = OVER;
		return true;
	case CLEARED:
		if (w->phase != OVER && w->phase != KEPT)
			return false;
		route_ends(w);
		return true;
	case ROUTE_SELECTED:
		if (!w->queued)
			return false;
		route_selected(w);
		return true;
	case IMPORT_SELECTED:
		if (!w->import_queued)
			return false;
		import_selected(w);
		return true;
	case ANSWER:
	case EVENTS:
		break;
	}
	return false;
}

/* Between two events: what holds at once, and what holds once the selections have run */
static void looked_at(const struct world *before, const struct world *w)
{
	const bool there = w->phase == IN || w->phase == KEPT;
	const bool held = before->phase == OVER && w->phase == OVER;

	if (there) {
		state_that(VERDICTS, w->valid == (w->ways != 0));
		state_that(VERDICTS, w->phase != KEPT || w->valid || w->kept_lost);
	}
	/* nothing is done about a route that others take away */
	state_that(VERDICTS, !held || w->valid == before->valid);
	state_that(VERDICTS, there || w->phase == OVER || !w->valid);
	state_that(VERDICTS, w->import_valid == import_forwards(w));
	state_that(LINK_STATE, w->link_state == (there || w->phase == OVER));
	if (w->phase != OVER) {
		state_that(EXPORTED, w->copy == (there && w->ways));
		state_that(EXPORTED, w->copy_metric == (w->copy ? w->metric : 0));
		state_that(EXPORTED, w->copy_label == (w->copy ? w->ways : 0));
	}
	state_that(WRITTEN, w->import_writes == (w->map ? w->metric : 0));
	if (!w->queued && w->phase != OVER) {
		state_that(IN_ZEBRA, w->in_zebra == (w->valid ? w->ways : 0));
		state_that(TOLD, w->told == (w->valid ? w->metric : 0));
	}
	if (!w->import_queued) {
		state_that(IN_ZEBRA, w->import_in_zebra == (w->import_valid ? w->ways : 0));
		state_that(TOLD, w->import_told == (w->import_valid ? 1 + w->import_writes : 0));
	}
}

/*
 * Breadth first
 */

#define SLOTS (1U << 20)

static struct world *reached;
static uint32_t *slots, nreached;

static void reach(const struct world *w)
{
	uint32_t at = jhash(w, sizeof(*w), 0) & (SLOTS - 1);

	for (; slots[at]; at = (at + 1) & (SLOTS - 1))
		if (!memcmp(&reached[slots[at] - 1], w, sizeof(*w)))
			return;
	assert(nreached < SLOTS / 2);
	reached[nreached++] = *w;
	slots[at] = nreached;
}

static unsigned long steps;

static void run(void)
{
	struct world start;

	memset(slots, 0, SLOTS * sizeof(*slots));
	memset(broken, 0, sizeof(broken));
	memset(&start, 0, sizeof(start));
	nreached = 0;
	steps = 0;
	reach(&start);
	for (uint32_t i = 0; i < nreached; i++)
		for (enum event ev = 0; ev < EVENTS; ev++) {
			const struct world before = reached[i];
			struct world w = before;

			if (!happens(&w, ev))
				continue;
			steps++;
			looked_at(&before, &w);
			/* a wrong rule is found at its first wrong state */
			if (fault != NO_FAULT && broken[faults[fault].breaks])
				return;
			reach(&w);
		}
}

static bool failed;

static void report(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	fflush(stdout);
	failed = failed || !ok;
}

int main(void)
{
	bool right = true;

	reached = calloc(SLOTS / 2, sizeof(*reached));
	slots = calloc(SLOTS, sizeof(*slots));
	assert(reached && slots);

	report("the function, every combination", every_case());

	run();
	printf("%u states, %lu steps\n", nreached, steps);
	for (unsigned int s = 0; s < STATEMENTS; s++)
		if (broken[s]) {
			printf("  broken: %s\n", statements[s]);
			right = false;
		}
	report("the world, every order of the events", right);

	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		run();
		report(faults[fault].name, broken[faults[fault].breaks] != 0);
	}
	free(reached);
	free(slots);
	return failed;
}
