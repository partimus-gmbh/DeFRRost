// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which segment a received route of a host belongs to
 * (bgp_evpn_es_host_fate_decide(), bgpd/bgp_evpn_es_answer.h).
 *
 * The decision is checked for every set of facts. Then one route and two
 * segments are run through every event from every state that events lead to.
 * bgpd is a model of what bgp_evpn_mh.c does behind each event. The route has to
 * be on the segment it names whenever EVPN runs, and selected by what that
 * segment is now. The same runs with a part of the model left out have to find
 * that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_es_answer.h"

/* The segments, by what the route names: 0 is none. */
#define SEGMENTS 2

enum there { ROUTE_NONE, ROUTE_LIVE, ROUTE_REMOVED };

struct state {
	/* EVPN runs over the instance of the table */
	bool runs;
	/* zebra has the segment, and what its hosts were told last */
	bool local[SEGMENTS + 1], told[SEGMENTS + 1];
	/* the route: its next hop resolves, a bridge domain takes it */
	enum there there;
	bool valid, wanted;
	int names, linked;
	/* its selection waits, and what it was selected by */
	bool due, by_local;
};

enum event_kind {
	E_ON,
	E_OFF,
	E_LOCAL_1,
	E_LOCAL_2,
	E_GONE_1,
	E_GONE_2,
	E_RECEIVED_0,
	E_RECEIVED_1,
	E_RECEIVED_2,
	E_NEXTHOP_LOST,
	E_NEXTHOP_BACK,
	E_WITHDRAWN,
	E_REAPED,
	E_KEPT_OUT,
	E_LET_IN,
	E_SELECTED,
	E_COUNT
};

static const char *const event_names[E_COUNT] = {
	[E_ON] = "EVPN on",
	[E_OFF] = "EVPN off",
	[E_LOCAL_1] = "segment 1 local",
	[E_LOCAL_2] = "segment 2 local",
	[E_GONE_1] = "segment 1 gone",
	[E_GONE_2] = "segment 2 gone",
	[E_RECEIVED_0] = "received without a segment",
	[E_RECEIVED_1] = "received on segment 1",
	[E_RECEIVED_2] = "received on segment 2",
	[E_NEXTHOP_LOST] = "next hop lost",
	[E_NEXTHOP_BACK] = "next hop back",
	[E_WITHDRAWN] = "withdrawn",
	[E_REAPED] = "reaped",
	[E_KEPT_OUT] = "no bridge domain takes it",
	[E_LET_IN] = "a bridge domain takes it",
	[E_SELECTED] = "selected",
};

/* A part of the model that is left out or in the wrong place. */
enum fault {
	NO_FAULT,
	F_WANTED_ALONE,
	F_VALID_ALONE,
	F_ON_WITHOUT_WALK,
	F_ON_NOT_ASKED,
	F_OFF_STAYS,
	F_OFF_ASKED_LATE,
	F_OFF_LOOKED_AT_AGAIN,
	F_LOCAL_WITHOUT_EVPN,
	F_COUNT
};

static const char *const fault_names[F_COUNT] = {
	[F_WANTED_ALONE] = "a route that no bridge domain takes is not looked at",
	[F_VALID_ALONE] = "a route without a next hop is not looked at",
	[F_ON_WITHOUT_WALK] = "the routes in the table are not looked at when EVPN comes",
	[F_ON_NOT_ASKED] = "the hosts are not asked when EVPN comes",
	[F_OFF_STAYS] = "the routes stay on their segments when EVPN goes",
	[F_OFF_ASKED_LATE] = "the routes leave their segments before they are asked",
	[F_OFF_LOOKED_AT_AGAIN] = "a setting that goes with EVPN has a route join again",
	[F_LOCAL_WITHOUT_EVPN] = "a segment is local without EVPN",
};

static enum fault fault;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* The model of bgpd. */

static bool local(const struct state *s, int segment)
{
	return bgp_evpn_es_answer_local(segment,
					s->local[segment] &&
						(s->runs || fault == F_LOCAL_WITHOUT_EVPN),
					false, false);
}

/* Behind each change of the route, and for each route when EVPN comes or goes. */
static void route_look(struct state *s, bool runs)
{
	const struct bgp_evpn_es_host_facts facts = {
		.runs = runs,
		.removed = s->there == ROUTE_REMOVED,
		.names = s->names,
		.linked = s->linked,
		.linked_there = s->linked == s->names,
	};

	if (s->there == ROUTE_NONE)
		return;
	switch (bgp_evpn_es_host_fate_decide(&facts)) {
	case BGP_EVPN_ES_HOST_STAYS:
		return;
	case BGP_EVPN_ES_HOST_LEAVES:
		s->linked = 0;
		return;
	case BGP_EVPN_ES_HOST_JOINS:
		s->linked = s->names;
		return;
	}
}

/* The import of a route that changed. */
static void route_pass(struct state *s)
{
	if ((fault == F_WANTED_ALONE && !s->wanted) || (fault == F_VALID_ALONE && !s->valid))
		return;
	route_look(s, s->runs);
}

static void hosts_look(struct state *s, int segment)
{
	if (!bgp_evpn_es_ask_local(s->told[segment], local(s, segment)))
		return;
	s->told[segment] = local(s, segment);
	if (s->linked == segment)
		s->due = true;
}

static void segments_look(struct state *s)
{
	for (int segment = 1; segment <= SEGMENTS; segment++)
		hosts_look(s, segment);
}

static void evpn_on(struct state *s)
{
	s->runs = true;
	if (fault != F_ON_WITHOUT_WALK)
		route_look(s, true);
	if (fault != F_ON_NOT_ASKED)
		segments_look(s);
}

static void evpn_off(struct state *s)
{
	s->runs = false;
	if (fault != F_OFF_ASKED_LATE)
		segments_look(s);
	if (fault != F_OFF_STAYS)
		route_look(s, false);
	segments_look(s);
	if (fault == F_OFF_LOOKED_AT_AGAIN)
		route_look(s, true);
}

static void route_received(struct state *s, int names)
{
	s->there = ROUTE_LIVE;
	s->names = names;
	route_pass(s);
	s->due = true;
}

/* Whether event can come in the state s. */
static bool can_come(const struct state *s, enum event_kind event)
{
	if (event == E_ON || event == E_OFF)
		return s->runs == (event == E_OFF);
	if (event == E_WITHDRAWN)
		return s->there == ROUTE_LIVE;
	/* by the selection behind its withdrawal */
	return event != E_REAPED || s->there == ROUTE_REMOVED;
}

static void step(struct state *s, enum event_kind event)
{
	switch (event) {
	case E_ON:
		evpn_on(s);
		break;
	case E_OFF:
		evpn_off(s);
		break;
	case E_LOCAL_1:
	case E_LOCAL_2:
		s->local[1 + event - E_LOCAL_1] = true;
		hosts_look(s, 1 + event - E_LOCAL_1);
		break;
	case E_GONE_1:
	case E_GONE_2:
		s->local[1 + event - E_GONE_1] = false;
		hosts_look(s, 1 + event - E_GONE_1);
		break;
	case E_RECEIVED_0:
	case E_RECEIVED_1:
	case E_RECEIVED_2:
		route_received(s, event - E_RECEIVED_0);
		break;
	case E_NEXTHOP_LOST:
	case E_NEXTHOP_BACK:
		s->valid = event == E_NEXTHOP_BACK;
		route_pass(s);
		s->due = true;
		break;
	case E_WITHDRAWN:
		s->there = ROUTE_REMOVED;
		s->due = true;
		break;
	case E_REAPED:
		s->there = ROUTE_NONE;
		s->names = s->linked = 0;
		s->due = s->by_local = false;
		break;
	case E_KEPT_OUT:
	case E_LET_IN:
		s->wanted = event == E_LET_IN;
		route_pass(s);
		break;
	case E_SELECTED:
		if (s->due)
			s->by_local = local(s, s->names);
		s->due = false;
		break;
	case E_COUNT:
		break;
	}
	/* a segment that nobody holds is freed with what its hosts were told */
	for (int segment = 1; segment <= SEGMENTS; segment++)
		if (!s->local[segment] && s->linked != segment)
			s->told[segment] = false;
}

/* What has to hold in every state, said without the model's functions. */
static bool holds(const struct state *s)
{
	const bool is_local = s->runs && s->names && s->local[s->names];

	if (!s->runs && s->linked)
		return false;
	if (s->there != ROUTE_LIVE)
		return true;
	if (s->linked != (s->runs ? s->names : 0))
		return false;
	return s->due || s->by_local == is_local;
}

/* The runs: a state is a number, those that events lead to are gone through once each. */
#define STATE_BITS 16

static unsigned int state_number(const struct state *s)
{
	unsigned int n = s->runs;

	for (int segment = 1; segment <= SEGMENTS; segment++)
		n = n << 2 | s->local[segment] << 1 | s->told[segment];
	n = n << 2 | s->there;
	n = n << 2 | s->names;
	n = n << 2 | s->linked;
	return n << 4 | s->valid << 3 | s->wanted << 2 | s->due << 1 | s->by_local;
}

static bool runs(unsigned int *states)
{
	static struct state queue[1U << STATE_BITS];
	static bool seen[1U << STATE_BITS];
	unsigned int first = 0, last = 0;
	struct state next;

	memset(seen, 0, sizeof(seen));
	queue[last++] = (struct state){ .valid = true, .wanted = true };
	seen[state_number(&queue[0])] = true;
	for (; first < last; first++)
		for (int event = 0; event < E_COUNT; event++) {
			if (!can_come(&queue[first], event))
				continue;
			next = queue[first];
			step(&next, event);
			if (!holds(&next)) {
				if (fault == NO_FAULT)
					printf("  from %x: %s\n", state_number(&queue[first]),
					       event_names[event]);
				return false;
			}
			if (seen[state_number(&next)])
				continue;
			seen[state_number(&next)] = true;
			queue[last++] = next;
		}
	*states = last;
	return true;
}

/* Every set of facts: where the route has to be, and so what it does. */
static void fate_table(void)
{
	enum { NOWHERE, ELSEWHERE, THERE } is, due;
	enum bgp_evpn_es_host_fate fate;
	bool ok = true;

	for (int i = 0; i < 24; i++) {
		struct bgp_evpn_es_host_facts facts = {
			.runs = i & 1,
			.removed = i & 2,
			.names = i & 4,
			.linked = i >= 8,
			.linked_there = i >= 16,
		};

		is = i >> 3;
		/* a route that names no segment is on none that it names */
		if (is == THERE && !facts.names)
			continue;
		due = !facts.runs ? NOWHERE : facts.removed ? is : facts.names ? THERE : NOWHERE;
		fate = bgp_evpn_es_host_fate_decide(&facts);
		ok &= fate == (is == due	? BGP_EVPN_ES_HOST_STAYS
			       : due == NOWHERE ? BGP_EVPN_ES_HOST_LEAVES
						: BGP_EVPN_ES_HOST_JOINS);
	}
	result("what a route does about its segment", ok);
}

int main(int argc, char **argv)
{
	unsigned int states = 0;
	char name[200];

	fate_table();
	result("every event from every state", runs(&states));
	printf("  %u states\n", states);
	for (fault = NO_FAULT + 1; fault < F_COUNT; fault++) {
		snprintfrr(name, sizeof(name), "found: %s", fault_names[fault]);
		result(name, !runs(&states));
	}
	return failed ? 1 : 0;
}
