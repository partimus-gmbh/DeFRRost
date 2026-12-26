// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * When a tenant without an L3VNI imports: every sequence of events, over a
 * model of what bgpd has. The tenant's entry has an L3VNI, none, or is gone.
 * EVPN, the tenant's instance and its Linux VRF go and come, the VRF with
 * another number too. The start and the end of an import are modelled as bgpd
 * does them, and either can be asked for in a state where it cannot be done:
 * that is an error. Behind every event the tenant is in the map of route
 * targets exactly while it imports, and its table has what it is to have.
 */

#include <zebra.h>

#include "lib/printfrr.h"
#include "bgpd/bgp_evpn_consumer.h"

enum entry { GONE, WITH_L3VNI, CONSUMER };

struct world {
	uint8_t entry;
	bool evpn;
	/* the instance, its number (0: none), and that its import runs */
	bool instance, runs;
	uint8_t vrf;
	/* the instance is in the map, and has the routes under this number */
	bool mapped;
	uint8_t routes;
	/* the L3VNI is published in the instance: it has the same map and table */
	bool l3vni;
	bool wrong;
};

enum fault {
	NONE,
	/* the import runs without the Linux VRF */
	NO_VRF,
	/* the end of the entry is no occasion */
	NO_RETIRE,
	/* a VRF that comes is no occasion */
	NO_BACK,
	/* the end takes the tenant out of the map first */
	UNMAPS_FIRST,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NO_VRF] = "a consumer imports without its Linux VRF",
	[NO_RETIRE] = "the end of the entry leaves the import",
	[NO_BACK] = "the return of the Linux VRF starts nothing",
	[UNMAPS_FIRST] = "the end leaves the map in front of the routes",
};

static enum fault fault;

enum event {
	WRITE_L3VNI,
	WRITE_CONSUMER,
	DELETE,
	EVPN_OFF,
	EVPN_ON,
	VRF_GOES,
	VRF_COMES,
	VRF_COMES_AS_ANOTHER,
	INSTANCE_NEW,
	COMMIT,
	EVENTS,
};

static const char *const event_names[EVENTS] = {
	[WRITE_L3VNI] = "l3vni",
	[WRITE_CONSUMER] = "no l3vni",
	[DELETE] = "no entry",
	[EVPN_OFF] = "evpn off",
	[EVPN_ON] = "evpn on",
	[VRF_GOES] = "the vrf goes",
	[VRF_COMES] = "the vrf comes",
	[VRF_COMES_AS_ANOTHER] = "the vrf comes with another number",
	[INSTANCE_NEW] = "a new instance",
	[COMMIT] = "a commit",
};

static void import_start(struct world *w)
{
	/* a route that comes in without the number is an error each */
	if (w->runs || w->mapped || w->routes || !w->instance || (!w->vrf && fault != NO_VRF))
		w->wrong = true;
	w->mapped = true;
	w->routes = w->vrf;
	w->runs = true;
}

static void import_end(struct world *w)
{
	if (!w->runs || !w->instance)
		w->wrong = true;
	if (fault == UNMAPS_FIRST)
		w->mapped = false;
	/* the walk that takes the routes out finds them by the map */
	if (w->mapped)
		w->routes = 0;
	w->mapped = false;
	w->runs = false;
}

/* Every event ends here. vrf: the number is there behind it, declared: so is the entry */
static void decide(struct world *w, bool declared, bool vrf)
{
	const struct bgp_evpn_consumer_facts facts = {
		.declared = declared,
		.evpn = w->evpn,
		.instance = w->instance,
		.vrf = vrf || fault == NO_VRF,
	};

	switch (bgp_evpn_consumer_decide(&facts, w->runs)) {
	case BGP_EVPN_CONSUMER_START:
		import_start(w);
		break;
	case BGP_EVPN_CONSUMER_END:
		import_end(w);
		break;
	case BGP_EVPN_CONSUMER_NOTHING:
		break;
	}
}

/* zebra's add and delete of the L3VNI, which follow the declaration at once */
static void l3vni_settle(struct world *w)
{
	const bool serves = w->entry == WITH_L3VNI && w->evpn && w->instance && w->vrf;

	if (serves && !w->l3vni) {
		if (w->runs || w->mapped || w->routes)
			w->wrong = true;
		w->mapped = true;
		w->routes = w->vrf;
	} else if (!serves && w->l3vni) {
		w->mapped = false;
		w->routes = 0;
	}
	w->l3vni = serves;
}

static void entry_is(struct world *w, enum entry entry)
{
	/* the object of before ends whole, then the new one is made */
	if (w->entry != entry) {
		if (w->entry == CONSUMER && fault != NO_RETIRE)
			decide(w, false, w->vrf);
		w->entry = GONE;
		l3vni_settle(w);
	}
	w->entry = entry;
	l3vni_settle(w);
	if (entry == CONSUMER)
		decide(w, true, w->vrf);
}

static void evpn_is(struct world *w, bool on)
{
	w->evpn = on;
	l3vni_settle(w);
	if (w->entry == CONSUMER)
		decide(w, true, w->vrf);
}

static void vrf_is(struct world *w, uint8_t number)
{
	/* it goes while the instance still has the number, a new number is an end and a start */
	if (w->vrf && w->vrf != number) {
		if (w->entry == CONSUMER)
			decide(w, true, false);
		w->vrf = 0;
		l3vni_settle(w);
	}
	if (!number || w->vrf == number)
		return;
	w->vrf = number;
	l3vni_settle(w);
	if (w->entry == CONSUMER && fault != NO_BACK)
		decide(w, true, true);
}

static struct world after(struct world w, enum event event)
{
	switch (event) {
	case WRITE_L3VNI:
		entry_is(&w, WITH_L3VNI);
		break;
	case WRITE_CONSUMER:
		entry_is(&w, CONSUMER);
		break;
	case DELETE:
		entry_is(&w, GONE);
		break;
	case EVPN_OFF:
	case EVPN_ON:
		evpn_is(&w, event == EVPN_ON);
		break;
	case VRF_GOES:
		vrf_is(&w, 0);
		break;
	case VRF_COMES:
		vrf_is(&w, 1);
		break;
	case VRF_COMES_AS_ANOTHER:
		vrf_is(&w, 2);
		break;
	case INSTANCE_NEW:
		/* all that was in the old one goes with it, and the commit goes on */
		w.runs = w.mapped = w.l3vni = false;
		w.routes = 0;
		w.instance = true;
		entry_is(&w, w.entry);
		break;
	case COMMIT:
		entry_is(&w, w.entry);
		break;
	case EVENTS:
		break;
	}
	return w;
}

static bool right(const struct world *w)
{
	const bool there = w->evpn && w->instance && w->vrf;
	const bool consumes = there && w->entry == CONSUMER;
	const bool has = there && w->entry != GONE;

	return !w->wrong && w->runs == consumes && w->mapped == has &&
	       w->routes == (has ? w->vrf : 0);
}

static unsigned long walked;

/* Every sequence of left events from w, each world checked. The first that is wrong is said */
static bool walk(struct world w, int left, const char *way)
{
	char text[400];

	walked++;
	if (!right(&w)) {
		printf("%s: runs %d, mapped %d, routes %d\n", way, w.runs, w.mapped, w.routes);
		return false;
	}
	if (!left)
		return true;
	for (int event = 0; event < EVENTS; event++) {
		snprintfrr(text, sizeof(text), "%s, %s", way, event_names[event]);
		if (!walk(after(w, event), left - 1, text))
			return false;
	}
	return true;
}

static bool rows(void)
{
	for (unsigned int i = 0; i < 32; i++) {
		const struct bgp_evpn_consumer_facts facts = {
			.declared = i & 1,
			.evpn = i & 2,
			.instance = i & 4,
			.vrf = i & 8,
		};
		const bool runs = i & 16, all = (i & 15) == 15;
		const enum bgp_evpn_consumer_do expected = all == runs ? BGP_EVPN_CONSUMER_NOTHING
							   : all       ? BGP_EVPN_CONSUMER_START
								       : BGP_EVPN_CONSUMER_END;

		if (bgp_evpn_consumer_decide(&facts, runs) != expected)
			return false;
	}
	return true;
}

static bool say(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	return ok;
}

int main(int argc, char **argv)
{
	const struct world start = { .evpn = true, .instance = true, .vrf = 1 };
	const int events = argc > 1 ? atoi(argv[1]) : 5;
	bool ok = say("it imports while all of it is there", rows());

	ok = say("every sequence of events", walk(start, events, "start")) && ok;
	for (fault = NONE + 1; fault < FAULTS; fault++)
		ok = say(fault_names[fault], !walk(start, 4, "start")) && ok;
	fprintf(stderr, "%lu worlds\n", walked);
	return !ok;
}
