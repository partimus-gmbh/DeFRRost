// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The end of a restart of all of bgpd (bgpd -K) while commits change what it
 * waits for (bgpd/bgp_gr_table.h).
 *
 * Two underlay instances and a tenant: ONE and TWO have an L2VPN EVPN table, TWO
 * a unicast table as well, and one of the two has the EVPN role, or none. RED
 * has a unicast table with imports of EVPN routes. The model asks the real
 * functions where bgpd does. Every state that can be reached is visited, and
 * every event is tried in it: the load ends or its time is up, mgmtd's first
 * configuration comes late, commits delete an instance, make one, give the role
 * and take it, neighbors come up and send End-of-RIB, the timers, the end of
 * each thing that holds a table, and the looks. Behind each one:
 *
 * - the restart is not over before the configuration is read, nor while a table
 *   of an instance that stays is open;
 * - no wait and no second tier opens in an instance whose own restart is over;
 * - a timer of the wait runs only for a table that counts as open;
 * - when time alone goes on, the restart ends, and every table with it.
 *
 * Then one rule is left out at a time, and the checks have to find it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_gr_table.h"

enum { ONE, TWO, RED, INSTANCES, NOBODY = INSTANCES };
enum { ONE_EVPN, TWO_EVPN, TWO_UNICAST, RED_UNICAST, TABLES };

static const int instance_of[TABLES] = { ONE, TWO, TWO, RED };

enum fault {
	NO_FAULT,
	/* the end is looked for when a table completes, and at no other time */
	LOOK_AT_COMPLETION_ONLY,
	/* a wait can open as long as the restart goes on */
	RESTART_OPENS_WAITS,
	/* the restart does not wait for the load */
	LOAD_NOT_AWAITED,
	/* it waits for the end mark of the load, which a time that is up does not set */
	LOAD_BY_ITS_MARK,
	/* it does not wait for the first configuration of mgmtd */
	LATE_CONFIGURATION_UNSEEN,
	/* a second tier begins for a table that never opened */
	SECOND_TIER_UNOPENED,
	/* the tables of an instance that is deleted count */
	DELETED_COUNTS,
	/* nobody looks at the EVPN wait when the role goes */
	ROLE_GOES_UNSEEN,
	FAULTS,
};

/* What a model of a run is about. */
struct world {
	/* bgpd was started with -K, else its instances restart alone */
	bool daemon;
	/* the load of the files ends before mgmtd's first configuration comes */
	bool late;
	/* a neighbor of each table is behind another one */
	bool multihop;
	/* what holds a table behind the wait for its neighbors */
	enum bgp_gr_table_hold hold;
};

struct table {
	bool opened, first_over, first_run, second_over, second_run, complete;
	/* what the world has behind the wait */
	bool held;
};

enum load { LOAD_RUNS, LOAD_ENDED, LOAD_TIME_UP };

struct model {
	enum load load;
	bool configured;
	bool restart_over;
	int role;
	/* RED has an import that waits for the end of the EVPN wait */
	bool import_deferred;
	/* the instance is there, its startup time runs */
	bool exists[INSTANCES], startup[INSTANCES];
	struct table t[TABLES];
};

enum event_kind {
	/* these need nobody but time */
	LOAD_TIME_ENDS,
	LOOK,
	IMPORTS_SELECTED,
	STARTUP_ENDS,
	FIRST_TIMER = STARTUP_ENDS + INSTANCES,
	SECOND_TIMER = FIRST_TIMER + TABLES,
	HOLD_ENDS = SECOND_TIMER + TABLES,
	TIME_EVENTS = HOLD_ENDS + TABLES,
	LOAD_ENDS = TIME_EVENTS,
	CONFIGURATION_COMES,
	IMPORT_COMES,
	COMMIT_ROLE,
	COMMIT_DELETES = COMMIT_ROLE + INSTANCES,
	COMMIT_MAKES = COMMIT_DELETES + INSTANCES,
	NEIGHBOR_COMES = COMMIT_MAKES + INSTANCES,
	END_OF_RIB = NEIGHBOR_COMES + TABLES,
	EVENTS = END_OF_RIB + TABLES,
};

static struct world w;
static enum fault fault;
static struct model m;
/* found while an event runs */
static const char *wrong_opening;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static bool load_over(void)
{
	if (fault == LOAD_NOT_AWAITED)
		return true;
	if (fault == LOAD_BY_ITS_MARK && m.load != LOAD_ENDED)
		return false;
	return m.load != LOAD_RUNS && (m.configured || fault == LATE_CONFIGURATION_UNSEEN);
}

static bool neighbors_awaited(int i)
{
	for (int t = 0; t < TABLES; t++)
		if (instance_of[t] == i && (m.t[t].first_run || m.t[t].second_run))
			return true;
	return false;
}

static bool can_open(int i)
{
	const struct bgp_gr_window window = {
		.startup = m.startup[i],
		.loading = w.daemon && !m.restart_over &&
			   (!load_over() || fault == RESTART_OPENS_WAITS),
		.neighbors_awaited = w.daemon && !m.restart_over && neighbors_awaited(i),
	};

	if (!bgp_gr_window_open(&window))
		return false;
	for (int t = 0; t < TABLES; t++)
		if (instance_of[t] == i && !(m.t[t].first_over && m.t[t].second_over))
			return true;
	return false;
}

static int evpn_table(void)
{
	return m.role == ONE ? ONE_EVPN : TWO_EVPN;
}

static bool evpn_wait_ended(void)
{
	const struct table *t = &m.t[evpn_table()];

	if (m.role == NOBODY)
		return true;
	return t->opened ? t->complete : !can_open(m.role);
}

/* what the instance itself has to say about it, without the functions */
static bool own_restart_over(int i)
{
	return !m.startup[i] &&
	       (!w.daemon || (m.load != LOAD_RUNS && m.configured && !neighbors_awaited(i)));
}

static bool opens(enum bgp_gr_opener opener, int at, bool neighbors)
{
	struct table *t = &m.t[at];
	const struct bgp_gr_wait wait = {
		.opened = t->opened || fault == SECOND_TIER_UNOPENED,
		.first_tier_over = t->first_over,
		.first_timer_runs = t->first_run,
		.second_tier_over = t->second_over,
		.second_timer_runs = t->second_run,
		.complete = t->complete,
		.can_open = m.load != LOAD_RUNS && can_open(instance_of[at]),
	};

	if (!m.exists[instance_of[at]] || !bgp_gr_wait_opens(opener, &wait))
		return false;
	/* the wait of RED for EVPN is that of another instance */
	if (opener != BGP_GR_OPENER_EVPN_WAIT && opener != BGP_GR_OPENER_SECOND_TIER &&
	    own_restart_over(instance_of[at]))
		wrong_opening = "a wait opens in an instance whose restart is over";
	if (opener == BGP_GR_OPENER_SECOND_TIER) {
		t->second_run = true;
		return true;
	}
	*t = (struct table){
		.opened = true,
		.first_run = neighbors,
		.first_over = !neighbors,
		.second_over = !neighbors,
		.held = w.hold != BGP_GR_HOLD_NONE,
	};
	return true;
}

static bool counts(int at)
{
	const struct table *t = &m.t[at];

	return t->opened && !t->complete && (m.exists[instance_of[at]] || fault == DELETED_COUNTS);
}

static void look(void)
{
	bool open = false;

	for (int at = 0; at < TABLES; at++)
		open |= counts(at);
	if (w.daemon && bgp_gr_restart_over(load_over(), open))
		m.restart_over = true;
}

/* bgp_gr_table_step() */
static bool step(int at)
{
	struct table *t = &m.t[at];
	const bool unicast_of_red = at == RED_UNICAST;
	struct bgp_gr_table facts;

	if (!m.exists[instance_of[at]])
		return false;
	if (t->first_over)
		t->first_run = false;
	if (t->first_over && !t->second_over && !t->second_run &&
	    !(w.multihop && opens(BGP_GR_OPENER_SECOND_TIER, at, true)))
		t->second_over = true;
	facts = (struct bgp_gr_table){
		.opened = t->opened,
		.complete = t->complete,
		.first_tier_over = t->first_over,
		.tiers_over = t->second_over,
		.installing = t->held && w.hold == BGP_GR_HOLD_INSTALLATION,
		.deferred = (t->held && w.hold == BGP_GR_HOLD_SELECTION) ||
			    (unicast_of_red && m.import_deferred),
		.work_open = t->held && w.hold == BGP_GR_HOLD_ANSWERS,
		.evpn_wait = unicast_of_red ? !evpn_wait_ended()
					    : (at != TWO_UNICAST && !t->opened &&
					       can_open(instance_of[at])),
	};
	if (bgp_gr_table_hold(&facts) != BGP_GR_HOLD_NONE)
		return false;
	t->complete = true;
	if (fault == LOOK_AT_COMPLETION_ONLY)
		look();
	return true;
}

/* bgp_gr_evpn_wait_check() */
static void evpn_look(void)
{
	bool completed;

	do {
		struct table *red = &m.t[RED_UNICAST];

		if (!evpn_wait_ended())
			return;
		completed = m.role != NOBODY && step(evpn_table());
		/* the imports are selected in turns behind this */
		if (m.import_deferred && m.exists[RED])
			(void)opens(BGP_GR_OPENER_EVPN_WAIT, RED_UNICAST, false);
		else if (red->first_over && !red->complete)
			completed |= step(RED_UNICAST);
	} while (completed);
}

static void goes_on(int at)
{
	(void)step(at);
	if (instance_of[at] == m.role)
		evpn_look();
}

static void commit_ends(void)
{
	if (m.role != NOBODY)
		(void)opens(BGP_GR_OPENER_EVPN_ROLE, evpn_table(), true);
	if (fault != ROLE_GOES_UNSEEN)
		evpn_look();
}

static void load_ends(enum load how)
{
	/* the hooks of the instances run in front of the mark */
	for (int at = 0; at < TABLES; at++)
		if (m.startup[instance_of[at]] || w.daemon)
			(void)opens(BGP_GR_OPENER_LOAD, at, instance_of[at] != RED);
	m.load = how;
	evpn_look();
	commit_ends();
}

static void instances_come(void)
{
	for (int i = 0; i < INSTANCES; i++)
		m.exists[i] = m.startup[i] = true;
	m.role = ONE;
	m.configured = true;
}

static bool commit(unsigned int event)
{
	int i = (event - COMMIT_ROLE) % INSTANCES;

	if (!m.configured)
		return false;
	if (event < COMMIT_DELETES) {
		/* RED cannot have it: that one is the commit that takes it away */
		if (i == RED)
			i = NOBODY;
		if (m.role == i || (i != NOBODY && !m.exists[i]))
			return false;
		m.role = i;
	} else if (event < COMMIT_MAKES) {
		if (!m.exists[i])
			return false;
		m.exists[i] = m.startup[i] = false;
		if (m.role == i)
			m.role = NOBODY;
		if (i == RED)
			m.import_deferred = false;
		/* its tables are there until the last one lets go of it, without a timer */
		for (int at = 0; at < TABLES; at++)
			if (instance_of[at] == i)
				m.t[at].first_run = m.t[at].second_run = false;
	} else {
		if (m.exists[i])
			return false;
		m.exists[i] = m.startup[i] = true;
		for (int at = 0; at < TABLES; at++)
			if (instance_of[at] == i)
				m.t[at] = (struct table){};
	}
	commit_ends();
	return true;
}

static bool wait_ends(int at)
{
	struct table *t = &m.t[at];

	t->first_run = t->second_run = false;
	t->first_over = t->second_over = true;
	goes_on(at);
	return true;
}

static bool of_a_table(unsigned int event)
{
	int at = (event - FIRST_TIMER) % TABLES;
	struct table *t;

	if (event >= NEIGHBOR_COMES)
		at = (event - NEIGHBOR_COMES) % TABLES;
	t = &m.t[at];
	if (!m.exists[instance_of[at]])
		return false;

	if (event < SECOND_TIMER) {
		if (!t->first_run)
			return false;
		t->first_run = false;
		t->first_over = true;
		goes_on(at);
		return true;
	}
	if (event < HOLD_ENDS)
		return t->second_run && wait_ends(at);
	if (event < TIME_EVENTS) {
		if (!t->held || !t->first_over)
			return false;
		t->held = false;
		goes_on(at);
		return true;
	}
	/* a session: no neighbor starts before the load is over, RED has none */
	if (at == RED_UNICAST || m.load == LOAD_RUNS)
		return false;
	if (event < END_OF_RIB) {
		if (can_open(instance_of[at]))
			return opens(BGP_GR_OPENER_NEIGHBOR, at, true);
		return false;
	}
	/* an End-of-RIB ends a table that never opened too, while one can open */
	if (!t->first_run && !t->second_run && (t->first_over || !can_open(instance_of[at])))
		return false;
	if (t->first_over || !w.multihop)
		return wait_ends(at);
	/* without a wait it has no tiers: the one that is left can still open it */
	if (!t->opened && fault != SECOND_TIER_UNOPENED)
		return false;
	/* it was the last one of the neighbors that are near */
	t->first_run = false;
	t->first_over = true;
	t->second_over = !opens(BGP_GR_OPENER_SECOND_TIER, at, true);
	goes_on(at);
	return true;
}

/* false: it cannot happen now */
static bool happens(unsigned int event)
{
	switch (event) {
	case LOAD_TIME_ENDS:
	case LOAD_ENDS:
		if (m.load != LOAD_RUNS)
			return false;
		load_ends(event == LOAD_ENDS ? LOAD_ENDED : LOAD_TIME_UP);
		return true;
	case CONFIGURATION_COMES:
		if (m.configured || m.load == LOAD_RUNS)
			return false;
		instances_come();
		commit_ends();
		return true;
	case LOOK:
		if (!w.daemon || m.restart_over || fault == LOOK_AT_COMPLETION_ONLY)
			return false;
		look();
		return m.restart_over;
	case IMPORT_COMES:
		if (!m.exists[RED] || m.import_deferred || evpn_wait_ended())
			return false;
		m.import_deferred = true;
		return true;
	case IMPORTS_SELECTED:
		if (!m.import_deferred || !evpn_wait_ended())
			return false;
		m.import_deferred = false;
		return wait_ends(RED_UNICAST);
	default:
		break;
	}
	if (event < FIRST_TIMER) {
		if (!m.startup[event - STARTUP_ENDS])
			return false;
		m.startup[event - STARTUP_ENDS] = false;
		evpn_look();
		return true;
	}
	if (event >= COMMIT_ROLE && event < NEIGHBOR_COMES)
		return commit(event);
	return of_a_table(event);
}

/* Nobody but time does anything any more. NULL: all has ended */
static const char *time_ends_all(void)
{
	const struct model before = m;
	const char *wrong = NULL;
	bool any = true;
	int rounds = 0;

	while (any && rounds++ < 100) {
		any = false;
		for (unsigned int event = 0; event < TIME_EVENTS; event++)
			any |= happens(event);
	}
	if (any)
		wrong = "something goes on without an end";
	for (int at = 0; at < TABLES; at++)
		if (m.exists[instance_of[at]] && m.t[at].opened && !m.t[at].complete)
			wrong = "a table waits without an end";
	/* a mgmtd that never comes is not a matter of time, and there is no instance */
	if (!wrong && w.daemon && m.configured && !m.restart_over)
		wrong = "the restart has no end";
	m = before;
	return wrong;
}

static const char *wrong_behind(const struct model *before)
{
	if (wrong_opening)
		return wrong_opening;
	for (int at = 0; at < TABLES; at++) {
		const struct table *t = &m.t[at];

		if ((t->first_run || t->second_run) && (!t->opened || t->complete))
			return "a timer runs for a table that is not open";
		if (m.restart_over && !before->restart_over && t->opened && !t->complete &&
		    m.exists[instance_of[at]])
			return "the restart is over with a table that is open";
	}
	if (m.restart_over && !before->restart_over && (m.load == LOAD_RUNS || !m.configured))
		return "the restart is over before the configuration is read";
	return time_ends_all();
}

#define SEEN_SIZE  (1 << 22)
#define STATES_MAX (1 << 21)
static struct model *seen, *todo;
static bool *used;
static size_t states;

static bool is_new(void)
{
	uint32_t at = jhash(&m, sizeof(m), 0) % SEEN_SIZE;

	while (used[at]) {
		if (!memcmp(&seen[at], &m, sizeof(m)))
			return false;
		at = (at + 1) % SEEN_SIZE;
	}
	used[at] = true;
	seen[at] = m;
	return true;
}

/* the first thing that is wrong in a state that can be reached, NULL: nothing */
static const char *visit_all(void)
{
	/* how each was reached, to tell of what is wrong */
	static struct {
		size_t from;
		unsigned int event;
	} by[STATES_MAX];
	const char *wrong = NULL;
	size_t next = 0;

	memset(used, 0, SEEN_SIZE * sizeof(*used));
	memset(&m, 0, sizeof(m));
	m.role = NOBODY;
	if (!w.late)
		instances_come();
	(void)is_new();
	by[0].from = SIZE_MAX;
	todo[0] = m;
	states = 1;

	while (next < states && !wrong) {
		const struct model from = todo[next++];

		for (unsigned int event = 0; event < EVENTS && !wrong; event++) {
			m = from;
			wrong_opening = NULL;
			if (!happens(event) || !is_new())
				continue;
			wrong = wrong_behind(&from);
			if (wrong && fault == NO_FAULT) {
				printf("  backwards from there: %u", event);
				for (size_t at = next - 1; by[at].from != SIZE_MAX;
				     at = by[at].from)
					printf(", %u", by[at].event);
				printf("\n");
			}
			if (states == STATES_MAX)
				return "more states than there is room for";
			by[states].from = next - 1;
			by[states].event = event;
			todo[states++] = m;
		}
	}
	return wrong;
}

static void functions(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 8; bits++) {
		const struct bgp_gr_window window = {
			.startup = bits & 1,
			.loading = bits & 2,
			.neighbors_awaited = bits & 4,
		};

		ok &= bgp_gr_window_open(&window) == (bits != 0);
	}
	result("what lets a wait open", ok);

	ok = bgp_gr_restart_over(true, false) && !bgp_gr_restart_over(true, true) &&
	     !bgp_gr_restart_over(false, false) && !bgp_gr_restart_over(false, true);
	result("when the restart is over", ok);
}

int main(void)
{
	static const char *const says[FAULTS] = {
		[LOOK_AT_COMPLETION_ONLY] = "only a table that completes ends the restart",
		[RESTART_OPENS_WAITS] = "the restart lets waits open",
		[LOAD_NOT_AWAITED] = "the restart does not wait for the load",
		[LOAD_BY_ITS_MARK] = "a load whose time is up does not count",
		[LATE_CONFIGURATION_UNSEEN] = "the first configuration is not waited for",
		[SECOND_TIER_UNOPENED] = "a table that never opened gets a second tier",
		[DELETED_COUNTS] = "the tables of a deleted instance count",
		[ROLE_GOES_UNSEEN] = "nobody looks when the role goes",
	};
	static const struct {
		enum bgp_gr_table_hold hold;
		const char *name;
	} holds[] = {
		{ BGP_GR_HOLD_NONE, "the neighbors" },
		{ BGP_GR_HOLD_INSTALLATION, "the installation" },
		{ BGP_GR_HOLD_SELECTION, "the selection" },
		{ BGP_GR_HOLD_ANSWERS, "zebra's answers" },
	};
	static const char *const starts[] = {
		"the instances restart",
		"bgpd restarts",
		"bgpd restarts, mgmtd is late",
	};
	bool found[FAULTS] = {};

	seen = XCALLOC(MTYPE_TMP, SEEN_SIZE * sizeof(*seen));
	todo = XCALLOC(MTYPE_TMP, STATES_MAX * sizeof(*todo));
	used = XCALLOC(MTYPE_TMP, SEEN_SIZE * sizeof(*used));

	functions();
	for (size_t start = 0; start < array_size(starts); start++) {
		for (size_t hold = 0; hold < array_size(holds); hold++) {
			const char *wrong = NULL;
			size_t all = 0;
			char line[128];

			w.daemon = start > 0;
			w.late = start == 2;
			w.hold = holds[hold].hold;
			for (int far = 0; far < 2; far++) {
				w.multihop = far;
				fault = NO_FAULT;
				if (!wrong)
					wrong = visit_all();
				all += states;
				for (fault = NO_FAULT + 1; fault < FAULTS; fault++)
					if (!found[fault])
						found[fault] = visit_all() != NULL;
			}
			snprintfrr(line, sizeof(line), "%s, held by %s", starts[start],
				   holds[hold].name);
			printf("  %zu states%s%s\n", all, wrong ? ", " : "", wrong ? wrong : "");
			result(line, !wrong);
		}
	}
	for (int f = NO_FAULT + 1; f < FAULTS; f++) {
		char line[128];

		snprintfrr(line, sizeof(line), "the checks find it when %s", says[f]);
		result(line, found[f]);
	}

	XFREE(MTYPE_TMP, seen);
	XFREE(MTYPE_TMP, todo);
	XFREE(MTYPE_TMP, used);
	return failed;
}
