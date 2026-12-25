// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The EVPN wait while commits move it (bgpd/bgp_gr_table.h).
 *
 * Two instances have an L2VPN EVPN table and a neighbor each, a tenant imports
 * from the one that has the role. The model asks the real functions where bgpd
 * does. Every state that can be reached is visited and every event is tried in
 * it: the ends of the load and of the startup, commits that move the role, the
 * mode, the neighbor or nothing, sessions, End-of-RIBs, a neighbor that goes
 * outside a commit, the timers and the turns of the selection. Behind each one:
 *
 * - no wait is open, or counts as one that can still open, without an end of its
 *   own: a timer or a selection that runs;
 * - a table with a neighbor to wait for does not end in front of the load;
 * - a commit about something else changes nothing;
 * - a commit that moves the wait to a neighbor that owes End-of-RIB leaves the
 *   tenant waiting for it, unless the startup is over and the table never waited;
 * - with the timers alone everything ends.
 *
 * Then one question is left out at a time, and the checks have to find it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"
#include "printfrr.h"

#include "bgpd/bgp_gr_table.h"

enum { A, B, INSTANCES };

enum fault {
	NO_FAULT,
	/* a table that never opened is left to the neighbors that come up */
	FIRST_OPENING_LEFT_OUT,
	/* every commit counts as a move */
	EVERY_COMMIT_MOVES,
	/* no commit counts as one */
	NO_COMMIT_MOVES,
	/* nobody looks when a neighbor goes outside a commit */
	DEPARTURE_UNSEEN,
	/* a table that never opened ends with a neighbor left to wait for */
	UNOPENED_ENDS,
	FAULTS,
};

/* What a model of a run is about. */
struct world {
	/* bgpd itself restarts gracefully, else the instances start */
	bool daemon;
	enum bgp_gr_distance distance;
};

struct table {
	bool opened, first_over, first_run, second_over, second_run, complete;
	/* a timer ended a tier, and the routes are selected in turns */
	bool selecting;
};

struct instance {
	bool restarter;
	/* another family of it has not ended: opened with a timer, or not */
	bool other_waits, other_timer;
	/* a neighbor with that family alone has a session */
	bool other_up;
	/* its neighbor with the family, and one that is not written */
	bool neighbor, dynamic, up, owes;
	/* a session came while a wait could open */
	bool session_seen;
	/* what the last look found */
	bool awaits;
	struct table t;
};

struct model {
	bool loaded, startup, role_b;
	bool tenant_opened, tenant_complete;
	struct instance i[INSTANCES];
};

enum event_kind {
	LOAD_ENDS,
	WINDOW_ENDS,
	COMMIT_ELSEWHERE,
	COMMIT_ROLE,
	/* these to an instance each */
	COMMIT_RESTARTER,
	COMMIT_NEIGHBOR = COMMIT_RESTARTER + INSTANCES,
	RANGE_NEIGHBOR = COMMIT_NEIGHBOR + INSTANCES,
	RANGE_NEIGHBOR_GOES = RANGE_NEIGHBOR + INSTANCES,
	SESSION = RANGE_NEIGHBOR_GOES + INSTANCES,
	END_OF_RIB = SESSION + INSTANCES,
	FIRST_TIMER = END_OF_RIB + INSTANCES,
	SECOND_TIMER = FIRST_TIMER + INSTANCES,
	SELECTED = SECOND_TIMER + INSTANCES,
	OTHER_FAMILY_ENDS = SELECTED + INSTANCES,
	OTHER_SESSION = OTHER_FAMILY_ENDS + INSTANCES,
	EVENTS = OTHER_SESSION + INSTANCES,
};

static struct world w;
static enum fault fault;
static struct model m;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static int role(void)
{
	return m.role_b ? B : A;
}

static bool window_open(int i)
{
	const struct table *t = &m.i[i].t;
	const struct bgp_gr_window window = {
		.startup = m.startup,
		.loading = w.daemon && !m.loaded,
		.neighbors_awaited = w.daemon && (t->first_run || t->second_run ||
						  (m.i[i].other_waits && m.i[i].other_timer)),
	};

	return bgp_gr_window_open(&window);
}

static bool can_open(int i)
{
	const struct table *t = &m.i[i].t;

	return window_open(i) && m.i[i].restarter &&
	       (m.i[i].other_waits || !t->first_over || !t->second_over);
}

static bool evpn_wait_ended(void)
{
	const struct table *t = &m.i[role()].t;

	return t->opened ? t->complete : !can_open(role());
}

static enum bgp_gr_distance distance_of(const struct instance *in)
{
	if (w.distance == BGP_GR_DISTANCE_UNKNOWN && in->up)
		return BGP_GR_MULTIHOP;
	return w.distance;
}

static struct bgp_gr_awaited awaited(int i)
{
	const struct instance *in = &m.i[i];
	const enum bgp_gr_distance distance = distance_of(in);
	struct bgp_gr_awaited a = { .heard = in->other_up };

	if (!in->neighbor && !in->dynamic)
		return a;
	if (!in->owes) {
		a.heard |= in->up;
		return a;
	}
	a.direct = distance == BGP_GR_DIRECT;
	a.unknown = distance == BGP_GR_DISTANCE_UNKNOWN;
	a.multihop = distance == BGP_GR_MULTIHOP;
	return a;
}

static bool opens(enum bgp_gr_opener opener, int i)
{
	const struct bgp_gr_awaited a = awaited(i);
	struct table *t = &m.i[i].t;
	const struct bgp_gr_wait wait = {
		.opened = t->opened,
		.first_tier_over = t->first_over,
		.first_timer_runs = t->first_run,
		.second_tier_over = t->second_over,
		.second_timer_runs = t->second_run,
		.complete = t->complete,
		.can_open = m.loaded && can_open(i),
		.owing = bgp_gr_wait_end(true, &a) == BGP_GR_WAIT_GOES_ON,
		.unsaid = true,
		.imports_wait = m.tenant_opened && !m.tenant_complete,
	};

	if (!bgp_gr_wait_opens(opener, &wait))
		return false;
	if (opener == BGP_GR_OPENER_SECOND_TIER)
		t->second_run = true;
	else
		*t = (struct table){ .opened = true, .first_run = true };
	return true;
}

/* bgp_gr_evpn_wait_check() */
static void ends_look(void)
{
	if (evpn_wait_ended())
		m.tenant_complete |= m.tenant_opened;
}

/* bgp_gr_table_step() of a table without routes left */
static void go_on(int i)
{
	const struct bgp_gr_awaited a = awaited(i);
	struct table *t = &m.i[i].t;

	t->first_run &= !t->first_over;
	if (!t->second_over && !t->second_run) {
		if (bgp_gr_wait_end(true, &a) != BGP_GR_WAIT_GOES_ON ||
		    !opens(BGP_GR_OPENER_SECOND_TIER, i))
			t->second_over = true;
	}
	t->complete |= t->first_over && t->second_over && (t->opened || !can_open(i));
	ends_look();
}

/* bgp_gr_check_path_select() */
static void check(int i)
{
	const struct bgp_gr_awaited a = awaited(i);
	struct table *t = &m.i[i].t;

	if (t->first_over && !t->second_run)
		return;
	switch (bgp_gr_wait_end(t->first_over, &a)) {
	case BGP_GR_WAIT_GOES_ON:
		return;
	case BGP_GR_FIRST_TIER_ENDS:
		if (!t->opened && fault != UNOPENED_ENDS)
			return;
		t->first_run = false;
		t->first_over = true;
		if (opens(BGP_GR_OPENER_SECOND_TIER, i))
			return;
		t->second_over = true;
		go_on(i);
		return;
	case BGP_GR_WAIT_ENDS:
		t->first_run = t->second_run = false;
		t->first_over = t->second_over = true;
		go_on(i);
		return;
	}
}

/* bgp_gr_commit_ends() */
static void look(void)
{
	for (int i = 0; i < INSTANCES; i++) {
		const bool before = m.i[i].awaits;

		m.i[i].awaits = i == role() && m.i[i].neighbor && m.i[i].restarter;
		if (i != role())
			continue;
		if (fault != FIRST_OPENING_LEFT_OUT && opens(BGP_GR_OPENER_EVPN_ROLE, i))
			continue;
		if (fault != NO_COMMIT_MOVES && m.i[i].awaits &&
		    (!before || fault == EVERY_COMMIT_MOVES))
			(void)opens(BGP_GR_OPENER_EVPN_MOVE, i);
	}
	for (int i = 0; i < INSTANCES; i++)
		if (m.i[i].t.first_run || m.i[i].t.second_run)
			check(i);
	ends_look();
}

/* false: it cannot happen now */
static bool happens(unsigned int event)
{
	struct instance *in = &m.i[event % INSTANCES];
	int i = event % INSTANCES;
	struct table *t = &in->t;

	static_assert(!(COMMIT_RESTARTER % INSTANCES), "an event and its instance");
	/* the sessions of an instance do not wait for a load that comes later */
	if (event != LOAD_ENDS && event < OTHER_FAMILY_ENDS && !m.loaded)
		return false;
	if (event == LOAD_ENDS) {
		if (m.loaded)
			return false;
		m.loaded = true;
		m.tenant_opened = true;
		for (i = 0; i < INSTANCES; i++)
			if ((m.startup || w.daemon) && m.i[i].restarter) {
				(void)opens(BGP_GR_OPENER_LOAD, i);
				m.i[i].other_timer = true;
			}
		look();
	} else if (event == WINDOW_ENDS) {
		if (!m.startup)
			return false;
		m.startup = false;
		ends_look();
	} else if (event == COMMIT_ELSEWHERE) {
		look();
	} else if (event == COMMIT_ROLE) {
		m.role_b = !m.role_b;
		look();
	} else if (event < COMMIT_NEIGHBOR) {
		/* graceful restart is new: the session is, too */
		in->restarter = !in->restarter;
		in->owes = in->restarter && (in->neighbor || in->dynamic);
		in->up = false;
		look();
	} else if (event < RANGE_NEIGHBOR) {
		if (in->dynamic)
			return false;
		in->neighbor = !in->neighbor;
		in->owes = in->neighbor && in->restarter;
		in->up = false;
		look();
	} else if (event < RANGE_NEIGHBOR_GOES) {
		if (in->neighbor || in->dynamic || !in->restarter)
			return false;
		in->dynamic = in->owes = true;
		look();
	} else if (event < SESSION) {
		if (!in->dynamic)
			return false;
		in->dynamic = in->owes = in->up = false;
		if (fault != DEPARTURE_UNSEEN)
			look();
	} else if (event < END_OF_RIB) {
		if ((!in->neighbor && !in->dynamic) || in->up || !in->restarter)
			return false;
		in->up = true;
		in->session_seen |= can_open(i);
		in->owes = window_open(i) || t->first_run || t->second_run || t->selecting;
		if (can_open(i))
			(void)opens(BGP_GR_OPENER_NEIGHBOR, i);
		if (t->first_run || t->second_run)
			check(i);
	} else if (event < FIRST_TIMER) {
		if (!in->up || !in->owes)
			return false;
		in->owes = false;
		if (t->first_run || t->second_run)
			check(i);
	} else if (event < SECOND_TIMER) {
		if (!t->first_run)
			return false;
		t->first_run = false;
		t->first_over = t->selecting = true;
		in->owes &= !bgp_gr_timer_gives_up(false, in->session_seen, distance_of(in));
	} else if (event < SELECTED) {
		if (!t->second_run)
			return false;
		t->second_run = false;
		t->second_over = t->selecting = true;
		in->owes &= !bgp_gr_timer_gives_up(true, in->session_seen, distance_of(in));
	} else if (event < OTHER_FAMILY_ENDS) {
		if (!t->selecting)
			return false;
		t->selecting = false;
		go_on(i);
	} else if (event < OTHER_SESSION) {
		if (!in->other_waits || !in->other_timer)
			return false;
		in->other_waits = false;
		ends_look();
	} else {
		/* with bgpd -K no neighbor starts before the load */
		if (!in->other_waits || in->other_up || !can_open(i) || (w.daemon && !m.loaded))
			return false;
		in->other_up = in->other_timer = true;
		check(i);
	}
	return true;
}

static bool wait_has_an_end(void)
{
	if (!m.loaded)
		return true;
	for (int i = 0; i < INSTANCES; i++) {
		const struct table *t = &m.i[i].t;

		if (t->opened && !t->complete && !t->first_run && !t->second_run && !t->selecting)
			return false;
	}
	return m.i[role()].t.opened || evpn_wait_ended();
}

/* Nobody but the timers does anything any more. */
static bool timers_end_all(void)
{
	const struct model before = m;
	bool ended;

	for (int turn = 0; turn < 8; turn++)
		for (unsigned int event = FIRST_TIMER; event < OTHER_FAMILY_ENDS; event++)
			(void)happens(event);
	ended = !m.loaded || m.tenant_complete;
	m = before;
	return ended;
}

static const char *wrong_behind(unsigned int event, const struct model *before)
{
	const struct bgp_gr_awaited a = awaited(role());

	if (!wait_has_an_end())
		return "a wait without an end";
	for (int i = 0; i < INSTANCES; i++)
		if (!m.loaded && m.i[i].restarter && m.i[i].neighbor && m.i[i].owes &&
		    !m.i[i].t.opened && !can_open(i))
			return "a table ended in front of the load, with a neighbor to wait for";
	if (event == COMMIT_ELSEWHERE && memcmp(before, &m, sizeof(m)))
		return "a commit about something else changes a wait";
	if ((event == COMMIT_ROLE || (event >= COMMIT_NEIGHBOR && event < RANGE_NEIGHBOR)) &&
	    before->loaded && (before->startup || m.i[role()].t.opened) &&
	    !before->tenant_complete && m.tenant_complete && m.i[role()].awaits &&
	    bgp_gr_wait_end(true, &a) == BGP_GR_WAIT_GOES_ON)
		return "the tenant does not wait for the neighbor the commit brought";
	if (!timers_end_all())
		return "the timers do not end all";
	return NULL;
}

#define SEEN_SIZE (1 << 22)
static struct model *seen;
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
	static struct model todo[1 << 21];
	/* how each was reached, to tell of what is wrong */
	static struct {
		size_t from;
		unsigned int event;
	} by[1 << 21];
	const char *wrong = NULL;
	size_t next = 0;

	memset(used, 0, SEEN_SIZE * sizeof(*used));
	states = 0;
	/* every way in which the load can begin */
	for (unsigned int bits = 0; bits < 64; bits++) {
		memset(&m, 0, sizeof(m));
		m.startup = true;
		for (int i = 0; i < INSTANCES; i++) {
			m.i[i].restarter = bits & (1 << i);
			m.i[i].neighbor = bits & (4 << i);
			m.i[i].owes = m.i[i].neighbor && m.i[i].restarter;
			m.i[i].other_waits = bits & (16 << i);
		}
		if (is_new()) {
			by[states].from = SIZE_MAX;
			todo[states++] = m;
		}
	}
	while (next < states && !wrong) {
		const struct model from = todo[next++];

		for (unsigned int event = 0; event < EVENTS && !wrong; event++) {
			m = from;
			if (!happens(event))
				continue;
			wrong = wrong_behind(event, &from);
			if (wrong && fault == NO_FAULT) {
				printf("  backwards from there: %u", event);
				for (size_t at = next - 1; by[at].from != SIZE_MAX;
				     at = by[at].from)
					printf(", %u", by[at].event);
				printf("\n");
			}
			if (is_new()) {
				if (states == array_size(todo))
					return "more states than there is room for";
				by[states].from = next - 1;
				by[states].event = event;
				todo[states++] = m;
			}
		}
	}
	return wrong;
}

static void distances(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 16; bits++) {
		const struct bgp_gr_distance_facts facts = {
			.external = bits & 1,
			.multihop_configured = bits & 2,
			.session_known = bits & 4,
			.session_direct = bits & 8,
		};
		enum bgp_gr_distance is = bgp_gr_distance(&facts);

		if (bits & 1)
			ok &= is == (bits & 2 ? BGP_GR_MULTIHOP : BGP_GR_DIRECT);
		else if (bits & 4)
			ok &= is == (bits & 8 ? BGP_GR_DIRECT : BGP_GR_MULTIHOP);
		else
			ok &= is == BGP_GR_DISTANCE_UNKNOWN;
	}
	result("how far away a neighbor is", ok);
}

static void wait_ends(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 32; bits++) {
		const struct bgp_gr_awaited a = {
			.direct = bits & 1,
			.unknown = bits & 2,
			.multihop = bits & 4,
			.heard = bits & 8,
		};
		bool first_over = bits & 16;
		enum bgp_gr_wait_end is = bgp_gr_wait_end(first_over, &a);

		if (!(bits & 7))
			ok &= is == BGP_GR_WAIT_ENDS;
		else if (first_over || (bits & 1) || (bits & (2 | 8)) == 2)
			ok &= is == BGP_GR_WAIT_GOES_ON;
		else
			ok &= is == BGP_GR_FIRST_TIER_ENDS;
	}
	result("what ends when these neighbors are left", ok);
}

static void timer_gives_up(void)
{
	static const enum bgp_gr_distance all[] = { BGP_GR_DIRECT, BGP_GR_DISTANCE_UNKNOWN,
						    BGP_GR_MULTIHOP };
	bool ok = true;

	for (size_t i = 0; i < array_size(all); i++) {
		ok &= bgp_gr_timer_gives_up(true, false, all[i]);
		ok &= bgp_gr_timer_gives_up(true, true, all[i]);
		ok &= bgp_gr_timer_gives_up(false, false, all[i]);
		ok &= bgp_gr_timer_gives_up(false, true, all[i]) == (all[i] == BGP_GR_DIRECT);
	}
	result("whom the timer of a tier gives up", ok);
}

int main(void)
{
	static const char *const says[FAULTS] = {
		[FIRST_OPENING_LEFT_OUT] = "nobody opens a table that never opened",
		[EVERY_COMMIT_MOVES] = "every commit is a move",
		[NO_COMMIT_MOVES] = "no commit is a move",
		[DEPARTURE_UNSEEN] = "nobody sees a neighbor go",
		[UNOPENED_ENDS] = "a table that never opened ends for a multihop neighbor",
	};
	static const char *const how_far[] = {
		[BGP_GR_DIRECT] = "direct",
		[BGP_GR_DISTANCE_UNKNOWN] = "of unknown distance",
		[BGP_GR_MULTIHOP] = "multihop",
	};
	bool found[FAULTS] = {};

	seen = XCALLOC(MTYPE_TMP, SEEN_SIZE * sizeof(*seen));
	used = XCALLOC(MTYPE_TMP, SEEN_SIZE * sizeof(*used));

	distances();
	wait_ends();
	timer_gives_up();
	for (unsigned int kind = 0; kind < 6; kind++) {
		const char *wrong;
		char line[128];

		w.daemon = kind & 1;
		w.distance = (enum bgp_gr_distance)(kind / 2);
		fault = NO_FAULT;
		wrong = visit_all();
		snprintfrr(line, sizeof(line), "every order, neighbors %s%s", how_far[w.distance],
			   w.daemon ? ", bgpd restarts gracefully" : "");
		printf("  %zu states%s%s\n", states, wrong ? ", " : "", wrong ? wrong : "");
		result(line, !wrong);
		for (fault = NO_FAULT + 1; fault < FAULTS; fault++)
			if (!found[fault])
				found[fault] = visit_all() != NULL;
	}
	for (int f = NO_FAULT + 1; f < FAULTS; f++) {
		char line[128];

		snprintfrr(line, sizeof(line), "the checks find it when %s", says[f]);
		result(line, found[f]);
	}

	XFREE(MTYPE_TMP, seen);
	XFREE(MTYPE_TMP, used);
	return failed;
}
