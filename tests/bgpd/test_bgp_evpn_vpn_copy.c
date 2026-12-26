// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The copy of an EVPN IP prefix route in the VPN table
 * (bgpd/bgp_evpn_vpn_copy.h):
 *
 * - every combination of the facts against the answer;
 * - every order of up to WALK_EVENTS asks, holds, releases and events against
 *   what each ask is due: a walk behind it, and no walk that nobody asked for;
 * - a model of one route, one VRF that imports it and the default instance,
 *   through every order of events, in a hold and outside of one. It has few
 *   states, and each one that any order leads to is looked at. When all that is
 *   due has run, the copy is there exactly if it is wanted, as the route is now,
 *   and one more look at it does nothing.
 *
 * In the model nobody looks at the route but those who are told to: the route's
 * own change, the walk and the prune. So it also says who has to ask. Each place
 * that asks is left out once, alone, and a shortest order that ends wrong has to
 * have come by that place.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_vpn_copy.h"
#include "bgpd/bgp_evpn_vrf_import.h"

#define WALK_EVENTS 9

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The answer said in words, not as the code has it. */
static bool wanted_by_hand(unsigned int bits)
{
	const char *facts = (const char[]){
		bits & 1 ? 'r' : '-',  bits & 2 ? 'v' : '-',   bits & 4 ? 'w' : '-',
		bits & 8 ? 'f' : '-',  bits & 16 ? 't' : '-',  bits & 32 ? 'd' : '-',
		bits & 64 ? 'k' : '-', bits & 128 ? 'i' : '-', '\0'
	};

	return !strcmp(facts, "rv-ftdk-") || !strcmp(facts, "rv-ftd-i") ||
	       !strcmp(facts, "rv-ftdki");
}

static void facts_checks(void)
{
	bool ok = true;

	for (unsigned int bits = 0; bits < 256; bits++) {
		const struct evpn_vpn_copy_facts facts = {
			.received = bits & 1,
			.valid = bits & 2,
			.removed = bits & 4,
			.vpn_form = bits & 8,
			.route_target = bits & 16,
			.table = bits & 32,
			.keeps_all = bits & 64,
			.imported = bits & 128,
		};

		ok &= evpn_vpn_copy_wanted(&facts) == wanted_by_hand(bits);
	}
	check("every combination of the facts", ok);
}

/* ------------------------------------------------------------------ */
/* the walks that are due                                             */
/* ------------------------------------------------------------------ */

enum walk_event {
	/* a writer asks for one family, or the other */
	ASK_A,
	ASK_B,
	HOLD,
	RELEASE,
	/* the event loop runs the event */
	EVENT,
	WALK_EVENT_KINDS,
};

struct walks_model {
	struct evpn_vpn_walks walks;
	bool held;
	/* asked for since the last walk of the family, in this hold or outside of one */
	uint32_t open, in_hold, outside;
	bool event;
};

static bool walked(struct walks_model *m, uint32_t families, uint32_t due)
{
	m->open &= ~families;
	m->outside &= ~families;
	return families == due;
}

static bool walk_event_right(struct walks_model *m, enum walk_event event)
{
	const uint32_t family = event == ASK_A ? 1 : 2;
	uint32_t now, due;

	switch (event) {
	case ASK_A:
	case ASK_B:
		m->open |= family;
		*(m->held ? &m->in_hold : &m->outside) |= family;
		m->event |= evpn_vpn_walk_ask(&m->walks, family, m->held);
		break;
	case HOLD:
		m->held = true;
		break;
	case RELEASE:
		m->held = false;
		/* what was asked for outside of the hold alone stays the event's */
		due = m->in_hold;
		m->in_hold = 0;
		if (!walked(m, evpn_vpn_walk_release(&m->walks), due))
			return false;
		break;
	case EVENT:
		m->event = false;
		now = evpn_vpn_walk_event(&m->walks, m->held);
		if (m->held) {
			m->in_hold |= m->outside;
			m->outside = 0;
			return !now;
		}
		due = m->outside;
		if (!walked(m, now, due))
			return false;
		break;
	case WALK_EVENT_KINDS:
		break;
	}
	/* whatever is open has somebody who comes for it */
	return !m->open || m->event || m->held;
}

static bool walk_orders_right(const struct walks_model *m, unsigned int depth)
{
	if (depth == WALK_EVENTS)
		return true;
	for (enum walk_event event = 0; event < WALK_EVENT_KINDS; event++) {
		struct walks_model next = *m;

		if ((event == HOLD && m->held) || (event == RELEASE && !m->held) ||
		    (event == EVENT && !m->event))
			continue;
		if (!walk_event_right(&next, event) || !walk_orders_right(&next, depth + 1))
			return false;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* the model                                                          */
/* ------------------------------------------------------------------ */

/* Who does not ask, though the answer can be another one. */
enum fault {
	NONE,
	/* for its own route */
	SENT_NOT_ASKED,
	WITHDRAWN_NOT_ASKED,
	NEXT_HOP_NOT_ASKED,
	/* for the walk */
	IMPORT_NOT_ASKED,
	TARGETS_NOT_ASKED,
	MAP_NOT_ASKED,
	DEVICE_NOT_ASKED,
	KEEPS_ALL_NOT_ASKED,
	INSTANCE_NOT_ASKED_HELD,
	INSTANCE_NOT_ASKED_ALONE,
	/* no import asks in a hold, its release compares the interest with that of its take */
	HOLD_COMPARES,
	/* the walk of the event is done by the next release, whoever holds */
	RELEASE_TAKES_ALL,
	/* for the prune */
	IMPORT_END_NOT_ASKED,
	MAP_END_NOT_ASKED,
	DEVICE_END_NOT_ASKED,
	KEEPS_ALL_END_NOT_ASKED,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NONE] = "every order of events",
	[SENT_NOT_ASKED] = "found: a route that comes or changes does not ask",
	[WITHDRAWN_NOT_ASKED] = "found: a withdrawal does not ask",
	[NEXT_HOP_NOT_ASKED] = "found: a next hop does not ask",
	[IMPORT_NOT_ASKED] = "found: an import that begins does not ask",
	[TARGETS_NOT_ASKED] = "found: an import with other route targets does not ask",
	[MAP_NOT_ASKED] = "found: an import whose route-map is defined does not ask",
	[DEVICE_NOT_ASKED] = "found: a VRF that comes in the kernel does not ask",
	[KEEPS_ALL_NOT_ASKED] = "found: the table that keeps all from now on does not ask",
	[INSTANCE_NOT_ASKED_HELD] = "found: a default instance made in a hold does not ask",
	[INSTANCE_NOT_ASKED_ALONE] =
		"found: a default instance made outside of a hold does not ask",
	[HOLD_COMPARES] = "found: a release compares the interest with that of the take",
	[RELEASE_TAKES_ALL] = "found: a hold that asked for nothing walks",
	[IMPORT_END_NOT_ASKED] = "found: an import that ends does not ask",
	[MAP_END_NOT_ASKED] = "found: an import whose route-map goes does not ask",
	[DEVICE_END_NOT_ASKED] = "found: a VRF that leaves the kernel does not ask",
	[KEEPS_ALL_END_NOT_ASKED] = "found: the table that keeps all no longer does not ask",
};

enum event {
	/* the route: sent as before, with other attributes, with an encapsulation, withdrawn */
	SENT,
	SENT_CHANGED,
	SENT_ENCAPSULATED,
	WITHDRAWN,
	/* its next hop is lost or back */
	NEXT_HOP,
	/* the VRF imports, or not any more. It names the route target of the route, or another */
	IMPORT,
	TARGETS,
	/* the route-map that the import names is defined, or not any more */
	MAP,
	/* the device of the VRF comes or goes */
	DEVICE,
	/* the VPN table keeps all, or not any more */
	KEEPS_ALL,
	/* the default instance comes or goes */
	INSTANCE,
	/* a commit: outside of one, a change of the configuration above is one of its own */
	COMMIT_BEGINS,
	COMMIT_ENDS,
	/* a hold around something else, as a VRF that comes takes for its RD */
	OTHER_HOLD,
	/* the event loop: what is due outside of a hold, the selection of the VPN table */
	LOOP,
	SELECTION,
	EVENTS,
};

struct model {
	/* the route, differs: the copy was made of another one */
	uint32_t there : 1;
	uint32_t usable : 1;
	uint32_t encapsulated : 1;
	uint32_t differs : 1;
	/* the VRF */
	uint32_t imports : 1;
	uint32_t targets : 1;
	uint32_t map : 1;
	uint32_t device : 1;
	/* the default instance */
	uint32_t instance : 1;
	uint32_t keeps_all : 1;
	/* the copy, enum evpn_vrf_copy_state */
	uint32_t copy : 2;
	/* asked for, and not done yet */
	uint32_t walk_at_release : 1;
	uint32_t walk_by_event : 1;
	uint32_t prune_due : 1;
	/* a hold, who asked for the walk in it, and what it found at its take */
	uint32_t hold : 1;
	uint32_t asked_in_hold : 1;
	uint32_t imported_before : 1;
	uint32_t keeps_all_before : 1;
	/* the place of the fault was passed, and something wrong was seen on the way */
	uint32_t left_out : 1;
	uint32_t wrong : 1;
};

#define STATE_BITS 21

union state {
	struct model model;
	uint32_t number;
};

static enum fault fault;
/* the copy was written, for the look that has to write nothing */
static bool written;

/* The import runs, whatever it names: as vpn_leak_from_vpn_active(). */
static bool interested(const struct model *m)
{
	return m->imports && m->map && m->device;
}

static bool wanted(const struct model *m)
{
	const struct evpn_vpn_copy_facts facts = {
		.received = true,
		.valid = m->usable,
		.removed = !m->there,
		.vpn_form = !m->encapsulated,
		.route_target = true,
		.table = m->instance,
		.keeps_all = m->keeps_all,
		.imported = interested(m) && m->targets,
	};

	return evpn_vpn_copy_wanted(&facts);
}

/* The one writer of the copy. */
static void look(struct model *m)
{
	switch (evpn_vrf_copy_action(m->copy, wanted(m), !m->differs)) {
	case EVPN_VRF_COPY_NOTHING:
		return;
	case EVPN_VRF_COPY_MAKE:
	case EVPN_VRF_COPY_UPDATE:
	case EVPN_VRF_COPY_RESTORE:
		m->copy = EVPN_VRF_COPY_LIVE;
		m->differs = 0;
		break;
	case EVPN_VRF_COPY_REMOVE:
		m->copy = EVPN_VRF_COPY_REMOVED;
		break;
	}
	written = true;
}

/* The place without does nothing if it is the fault. */
static bool left_out(struct model *m, enum fault without)
{
	if (fault != without)
		return false;
	m->left_out = 1;
	return true;
}

static struct evpn_vpn_walks walks_of(const struct model *m)
{
	return (struct evpn_vpn_walks){ m->walk_at_release, m->walk_by_event };
}

static void walks_are(struct model *m, struct evpn_vpn_walks walks)
{
	m->walk_at_release = walks.at_release;
	m->walk_by_event = walks.by_event;
}

static void walk_ask(struct model *m, enum fault without)
{
	struct evpn_vpn_walks walks = walks_of(m);

	if (left_out(m, without))
		return;
	evpn_vpn_walk_ask(&walks, 1, m->hold);
	walks_are(m, walks);
	m->asked_in_hold |= m->hold;
}

static void prune_ask(struct model *m, enum fault without)
{
	if (!left_out(m, without))
		m->prune_due = 1;
}

static void due_run(struct model *m, bool walk)
{
	if (walk && m->there)
		look(m);
	/* the prune looks at the copies alone */
	if (m->prune_due && m->copy == EVPN_VRF_COPY_LIVE)
		look(m);
	m->prune_due = 0;
}

static void hold_taken(struct model *m)
{
	m->hold = 1;
	m->asked_in_hold = 0;
	m->imported_before = interested(m) && m->targets;
	m->keeps_all_before = m->instance && m->keeps_all;
}

static void hold_released(struct model *m)
{
	struct evpn_vpn_walks walks = walks_of(m);
	bool walk;

	/* as vpn_leak_interest_grew() asks for the neighbors of the VPN */
	if (fault == HOLD_COMPARES && m->instance && !m->keeps_all && !m->keeps_all_before &&
	    interested(m) && m->targets && !m->imported_before) {
		walks.at_release = 1;
		m->asked_in_hold = 1;
	}
	if (fault == RELEASE_TAKES_ALL && walks.by_event) {
		walks.at_release = 1;
		m->left_out = 1;
	}
	walk = evpn_vpn_walk_release(&walks);
	walks_are(m, walks);
	/* a walk is for what was asked for in this hold */
	if (walk && !m->asked_in_hold)
		m->wrong = 1;
	m->hold = m->asked_in_hold = m->imported_before = m->keeps_all_before = 0;
	due_run(m, walk);
}

static void loop_runs(struct model *m)
{
	struct evpn_vpn_walks walks = walks_of(m);
	const bool walk = evpn_vpn_walk_event(&walks, false);

	walks_are(m, walks);
	due_run(m, walk);
}

static void route_sent(struct model *m, bool changed, bool encapsulated)
{
	/* the same route again is dropped at its receipt */
	if (m->there && !changed && m->encapsulated == encapsulated)
		return;
	if (!m->there)
		m->usable = 1;
	/* what is not the copy's any more */
	if (changed || m->encapsulated != encapsulated)
		m->differs = 1;
	m->there = 1;
	m->encapsulated = encapsulated;
	if (!left_out(m, SENT_NOT_ASKED))
		look(m);
}

/* A bit of the VRF turns: its import ended before and begins behind it, if it runs. */
static void vrf_changes(struct model *m, enum event event)
{
	static const struct {
		enum fault ends, begins;
	} places[EVENTS] = {
		[IMPORT] = { IMPORT_END_NOT_ASKED, IMPORT_NOT_ASKED },
		/* the import goes on, and its walk ends the copy as well: one of the two is enough */
		[TARGETS] = { FAULTS, TARGETS_NOT_ASKED },
		[MAP] = { MAP_END_NOT_ASKED, MAP_NOT_ASKED },
		[DEVICE] = { DEVICE_END_NOT_ASKED, DEVICE_NOT_ASKED },
	};

	if (interested(m))
		prune_ask(m, places[event].ends);
	if (event == IMPORT)
		m->imports ^= 1;
	else if (event == TARGETS)
		m->targets ^= 1;
	else if (event == MAP)
		m->map ^= 1;
	else
		m->device ^= 1;
	if (interested(m) && !(m->hold && left_out(m, HOLD_COMPARES)))
		walk_ask(m, places[event].begins);
}

static void keeps_all_changes(struct model *m)
{
	m->keeps_all ^= 1;
	if (m->keeps_all)
		walk_ask(m, KEEPS_ALL_NOT_ASKED);
	else
		prune_ask(m, KEEPS_ALL_END_NOT_ASKED);
}

static void instance_changes(struct model *m)
{
	m->instance ^= 1;
	m->keeps_all = m->instance;
	/* the table goes with the paths in it */
	if (!m->instance)
		m->copy = EVPN_VRF_COPY_ABSENT;
	else
		walk_ask(m, m->hold ? INSTANCE_NOT_ASKED_HELD : INSTANCE_NOT_ASKED_ALONE);
}

/* A change of the configuration, in the commit that runs or in one of its own. */
static void configured(struct model *m, enum event event)
{
	const bool alone = !m->hold;

	if (alone)
		hold_taken(m);
	if (event == KEEPS_ALL)
		keeps_all_changes(m);
	else
		vrf_changes(m, event);
	if (alone)
		hold_released(m);
}

static void happens(struct model *m, enum event event)
{
	switch (event) {
	case SENT:
		route_sent(m, false, false);
		break;
	case SENT_CHANGED:
		route_sent(m, true, false);
		break;
	case SENT_ENCAPSULATED:
		route_sent(m, false, true);
		break;
	case WITHDRAWN:
		m->there = 0;
		if (!left_out(m, WITHDRAWN_NOT_ASKED))
			look(m);
		break;
	case NEXT_HOP:
		m->usable ^= 1;
		if (!left_out(m, NEXT_HOP_NOT_ASKED))
			look(m);
		break;
	case IMPORT:
	case TARGETS:
	case KEEPS_ALL:
		configured(m, event);
		break;
	case MAP:
	case DEVICE:
		vrf_changes(m, event);
		break;
	case INSTANCE:
		instance_changes(m);
		break;
	case COMMIT_BEGINS:
		hold_taken(m);
		break;
	case COMMIT_ENDS:
		hold_released(m);
		break;
	case OTHER_HOLD:
		/* in a commit it is not the outermost one */
		if (m->hold)
			break;
		hold_taken(m);
		hold_released(m);
		break;
	case LOOP:
		loop_runs(m);
		break;
	case SELECTION:
		m->copy = EVPN_VRF_COPY_ABSENT;
		break;
	case EVENTS:
		break;
	}
	/* without a live copy there is nothing to differ from */
	if (m->copy != EVPN_VRF_COPY_LIVE)
		m->differs = 0;
}

/* An event that can not happen now. */
static bool impossible(const struct model *m, enum event event)
{
	switch (event) {
	case WITHDRAWN:
	case NEXT_HOP:
		return !m->there;
	case KEEPS_ALL:
		return !m->instance;
	case COMMIT_BEGINS:
		return m->hold;
	case COMMIT_ENDS:
		return !m->hold;
	/* a commit is one turn of the loop */
	case LOOP:
		return m->hold || (!m->walk_by_event && !m->prune_due);
	case SELECTION:
		return m->hold || m->copy != EVPN_VRF_COPY_REMOVED;
	case SENT:
	case SENT_CHANGED:
	case SENT_ENCAPSULATED:
	case IMPORT:
	case TARGETS:
	case MAP:
	case DEVICE:
	case INSTANCE:
	case OTHER_HOLD:
	case EVENTS:
		break;
	}
	return false;
}

/* All that is due runs in the state: m is a copy. */
static bool right(struct model m)
{
	if (m.wrong)
		return false;
	/* at any time: no route, no copy */
	if (!m.there && m.copy == EVPN_VRF_COPY_LIVE)
		return false;
	if (m.hold)
		hold_released(&m);
	loop_runs(&m);
	if (m.wrong || wanted(&m) != (m.copy == EVPN_VRF_COPY_LIVE))
		return false;
	if (m.copy == EVPN_VRF_COPY_LIVE && m.differs)
		return false;
	written = false;
	look(&m);
	return !written;
}

/* how each state was reached first: from + 1 and the event, 0 is not yet */
static uint32_t *reached_from;
static uint8_t *reached_by;
static uint32_t *queue;

static void order_print(uint32_t number)
{
	if (reached_from[number] - 1 == number)
		return;
	order_print(reached_from[number] - 1);
	printf(" %u", reached_by[number]);
}

/*
 * Every state that an order of events leads to, the nearest first. The first
 * wrong one ends the search: true if that is due, false if there is none.
 */
static bool wrong_found(unsigned int *states)
{
	/* a VRF of the kernel without a route-map, the rest comes by the events */
	const union state begin = { .model = { .device = 1, .map = 1, .targets = 1 } };
	uint32_t first = 0, last = 0;

	memset(reached_from, 0, sizeof(*reached_from) << STATE_BITS);
	reached_from[begin.number] = begin.number + 1;
	queue[last++] = begin.number;
	while (first < last) {
		const union state state = { .number = queue[first++] };

		if (!right(state.model)) {
			printf("  %s by the events", fault == NONE ? "WRONG" : "seen");
			order_print(state.number);
			printf("\n");
			*states = first;
			/* the place that is left out is on the way */
			return fault == NONE || state.model.left_out;
		}
		for (enum event event = 0; event < EVENTS; event++) {
			union state next = state;

			if (impossible(&state.model, event))
				continue;
			happens(&next.model, event);
			if (reached_from[next.number])
				continue;
			reached_from[next.number] = state.number + 1;
			reached_by[next.number] = event;
			queue[last++] = next.number;
		}
	}
	*states = last;
	return false;
}

static void model_checks(void)
{
	unsigned int states;

	reached_from = calloc(1U << STATE_BITS, sizeof(*reached_from));
	reached_by = calloc(1U << STATE_BITS, sizeof(*reached_by));
	queue = calloc(1U << STATE_BITS, sizeof(*queue));
	assert(reached_from && reached_by && queue);
	assert(sizeof(struct model) == sizeof(uint32_t));
	for (fault = NONE; fault < FAULTS; fault++) {
		check(fault_names[fault], wrong_found(&states) == (fault != NONE));
		if (fault == NONE)
			printf("states %u\n", states);
	}
	free(reached_from);
	free(reached_by);
	free(queue);
}

int main(int argc, char **argv)
{
	const struct walks_model begin = {};

	facts_checks();
	check("every order of asks, holds and events", walk_orders_right(&begin, 0));
	model_checks();
	return failed;
}
