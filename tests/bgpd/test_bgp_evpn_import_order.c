// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The walks that give bridge domains and tenants the routes that came before
 * them (bgpd/bgp_evpn_import.h), in every order of events: a bridge domain and a
 * tenant that go live, end and change their route target, three routes that come,
 * go and change theirs, before, at and behind the place of the walk, the end of the
 * tenant's transport, the instance whose routes a tenant imports, that transport as
 * another instance and back, and the walk itself, which stops after each route. Every
 * sequence of LENGTH events runs, from a node with all routes and from an empty one.
 *
 * The routes and the two are a model of this program. A route that comes or goes
 * finds them by itself, as in bgpd. The bridge domain is one of the first instance,
 * whatever the tenant's transport is. Only the first one has routes.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_import.h"

/* the bridge domain and the tenant */
#define DOMAINS	  2
#define TENANT	  1
#define INSTANCES 2
#define ROUTES	3
#define LENGTH	6

struct domain {
	struct evpn_import_member member;
	bool live;
	int target;
	bool has[ROUTES];
};

static struct {
	struct evpn_import import[INSTANCES];
	/* the instance whose routes the tenant imports */
	int transport;
	struct domain domain[DOMAINS];
	struct {
		bool there;
		int target;
	} route[ROUTES];
	/* the first route that the walk of an instance did not see yet */
	int place[INSTANCES];
	/* begins of walks that somebody asked for, at most */
	uint64_t asks;
} now;

enum rule {
	R_WHOLE,
	R_NONE_TOO_MANY,
	R_LEFT,
	R_DUE,
	R_ENDS,
	R_WALKS,
	RULES,
};

static const char *const rule_names[RULES] = {
	[R_WHOLE] = "one that waits for no walk has every route it imports",
	[R_NONE_TOO_MANY] = "none has a route that is gone or has another route target",
	[R_LEFT] = "one that is not live is in no walk",
	[R_DUE] = "a step is due while one waits, and only then",
	[R_ENDS] = "without events two walks serve everybody",
	[R_WALKS] = "those that wait together cost one walk",
};

static bool broken[RULES], any_broken;
static int sequence[LENGTH], length;
static bool from_full;

enum event {
	EV_STEP,
	EV_INSTANCE_ENDS,
	EV_TRANSPORT_MOVES,
	EV_DOMAIN,
	EV_DOMAIN_TARGET = EV_DOMAIN + DOMAINS,
	EV_ROUTE = EV_DOMAIN_TARGET + DOMAINS,
	EV_ROUTE_TARGET = EV_ROUTE + ROUTES,
	EVENTS = EV_ROUTE_TARGET + ROUTES,
};

static void rule(enum rule which, bool holds)
{
	if (holds || broken[which])
		return;
	broken[which] = any_broken = true;
	printf("%s: from %s:", rule_names[which], from_full ? "full" : "empty");
	for (int i = 0; i < length; i++)
		printf(" %d", sequence[i]);
	printf("\n");
}

static bool is_tenant(const struct domain *domain)
{
	return domain == &now.domain[TENANT];
}

/* The instance whose routes are for it. */
static int instance_of(const struct domain *domain)
{
	return is_tenant(domain) ? now.transport : 0;
}

static bool imports(const struct domain *domain, int route)
{
	return domain->live && !instance_of(domain) && now.route[route].there &&
	       now.route[route].target == domain->target;
}

/* What bgpd does with a route that came, went or changed. */
static void route_told(int route)
{
	for (int i = 0; i < DOMAINS; i++)
		now.domain[i].has[route] = imports(&now.domain[i], route);
}

static void ask(struct domain *domain)
{
	evpn_import_ask(&now.import[instance_of(domain)], &domain->member);
	now.asks++;
}

static void leave(struct domain *domain)
{
	evpn_import_leave(&now.import[instance_of(domain)], &domain->member);
}

/* A step of one route, as the event of bgpd that has no time left. */
static void step(int instance)
{
	struct evpn_import *import = &now.import[instance];
	const int routes = instance ? 0 : ROUTES;
	int *place = &now.place[instance];

	switch (evpn_import_next(import)) {
	case EVPN_IMPORT_REST:
		return;
	case EVPN_IMPORT_BEGIN:
		evpn_import_begin(import);
		*place = 0;
		break;
	case EVPN_IMPORT_GO_ON:
		break;
	}
	while (*place < routes && !now.route[*place].there)
		(*place)++;
	if (*place == routes) {
		evpn_import_end(import);
		return;
	}
	for (int i = 0; i < DOMAINS; i++)
		if (now.domain[i].member.state == EVPN_IMPORT_WALKED &&
		    imports(&now.domain[i], *place))
			now.domain[i].has[*place] = true;
	(*place)++;
}

static void domain_ends(struct domain *domain)
{
	leave(domain);
	domain->live = false;
	memset(domain->has, 0, sizeof(domain->has));
}

/* What a tenant has is of the instance before, and it needs the routes of the new one. */
static void transport_moves(void)
{
	struct domain *tenant = &now.domain[TENANT];

	now.transport = !now.transport;
	memset(tenant->has, 0, sizeof(tenant->has));
	if (tenant->live)
		ask(tenant);
}

static void act(int event)
{
	struct domain *domain;
	int route;

	if (event == EV_STEP) {
		for (int i = 0; i < INSTANCES; i++)
			step(i);
	} else if (event == EV_INSTANCE_ENDS) {
		evpn_import_leave_all(&now.import[now.transport]);
		for (int i = 0; i < DOMAINS; i++)
			if (instance_of(&now.domain[i]) == now.transport)
				domain_ends(&now.domain[i]);
	} else if (event == EV_TRANSPORT_MOVES) {
		transport_moves();
	} else if (event < EV_DOMAIN_TARGET) {
		domain = &now.domain[event - EV_DOMAIN];
		if (domain->live) {
			domain_ends(domain);
		} else {
			domain->live = true;
			ask(domain);
		}
	} else if (event < EV_ROUTE) {
		domain = &now.domain[event - EV_DOMAIN_TARGET];
		domain->target = !domain->target;
		for (route = 0; route < ROUTES; route++)
			domain->has[route] = domain->has[route] && imports(domain, route);
		if (domain->live)
			ask(domain);
	} else if (event < EV_ROUTE_TARGET) {
		route = event - EV_ROUTE;
		now.route[route].there = !now.route[route].there;
		route_told(route);
	} else {
		route = event - EV_ROUTE_TARGET;
		now.route[route].target = !now.route[route].target;
		route_told(route);
	}
}

static uint64_t walks(void)
{
	uint64_t sum = 0;

	for (int i = 0; i < INSTANCES; i++)
		sum += now.import[i].walks;
	return sum;
}

static void check(void)
{
	size_t open[INSTANCES] = {};

	for (int i = 0; i < DOMAINS; i++) {
		const struct domain *domain = &now.domain[i];
		const bool done = domain->member.state == EVPN_IMPORT_DONE;

		open[instance_of(domain)] += !done;
		rule(R_LEFT, domain->live || done);
		for (int route = 0; route < ROUTES; route++) {
			rule(R_NONE_TOO_MANY, !domain->has[route] || imports(domain, route));
			if (done)
				rule(R_WHOLE, domain->has[route] == imports(domain, route));
		}
	}
	for (int i = 0; i < INSTANCES; i++)
		rule(R_DUE,
		     open[i] == evpn_import_open(&now.import[i]) &&
			     (evpn_import_next(&now.import[i]) != EVPN_IMPORT_REST) == !!open[i]);
	rule(R_WALKS, walks() <= now.asks);
}

static void start(bool full)
{
	memset(&now, 0, sizeof(now));
	for (int i = 0; i < INSTANCES; i++)
		evpn_import_init(&now.import[i]);
	from_full = full;
	for (int route = 0; route < ROUTES; route++) {
		now.route[route].there = full;
		/* the second one is for the other route target */
		now.route[route].target = route == 1;
	}
	if (!full)
		return;
	for (int i = 0; i < DOMAINS; i++) {
		now.domain[i].live = true;
		ask(&now.domain[i]);
	}
	/* they waited together */
	now.asks = 1;
}

static bool rests(void)
{
	return evpn_import_next(&now.import[0]) == EVPN_IMPORT_REST &&
	       evpn_import_next(&now.import[1]) == EVPN_IMPORT_REST;
}

static void drain(void)
{
	uint64_t before[INSTANCES];
	/* the rest of one walk and a whole one */
	int steps = 2 * (ROUTES + 1);

	for (int i = 0; i < INSTANCES; i++)
		before[i] = now.import[i].walks;
	while (!rests() && steps--)
		for (int i = 0; i < INSTANCES; i++)
			step(i);
	rule(R_ENDS, rests() && now.import[0].walks <= before[0] + 1 &&
			     now.import[1].walks <= before[1] + 1);
	check();
	for (int i = 0; i < DOMAINS; i++)
		leave(&now.domain[i]);
	for (int i = 0; i < INSTANCES; i++)
		evpn_import_fini(&now.import[i]);
}

/*
 * The sequence whose number is given in the base of the events. false: a rule is
 * broken, and the lists can be so too: nothing runs behind it.
 */
static bool run(bool full, unsigned long number)
{
	start(full);
	for (length = 0; length < LENGTH; number /= EVENTS) {
		sequence[length++] = number % EVENTS;
		act(sequence[length - 1]);
		check();
		if (any_broken)
			return false;
	}
	drain();
	return !any_broken;
}

int main(int argc, char **argv)
{
	unsigned long sequences = 1;
	bool all_ok = true;

	for (int i = 0; i < LENGTH; i++)
		sequences *= EVENTS;
	for (unsigned long number = 0; number < sequences; number++)
		if (!run(true, number) || !run(false, number))
			break;
	for (int i = 0; i < RULES; i++) {
		printf("%s: %s\n", rule_names[i], broken[i] ? "failed" : "OK");
		all_ok = all_ok && !broken[i];
	}
	return all_ok ? 0 : 1;
}
