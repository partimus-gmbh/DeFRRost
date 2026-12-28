// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The walks that give bridge domains the routes that came before them
 * (bgpd/bgp_evpn_import.h), in every order of events: two bridge domains that
 * go live, end and change their route target, three routes that come, go and
 * change theirs, before, at and behind the place of the walk, the end of the
 * instance, and the walk itself, which stops after each route. Every sequence of
 * LENGTH events runs, from a node with all routes and from an empty one.
 *
 * The routes and the bridge domains are a model of this program. A route that
 * comes or goes finds the bridge domains by itself, as in bgpd.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_import.h"

#define DOMAINS 2
#define ROUTES	3
#define LENGTH	6

struct domain {
	struct evpn_import_member member;
	bool live;
	int target;
	bool has[ROUTES];
};

static struct {
	struct evpn_import import;
	struct domain domain[DOMAINS];
	struct {
		bool there;
		int target;
	} route[ROUTES];
	/* the first route that the walk did not see yet */
	int place;
	/* begins of walks that a bridge domain asked for, at most */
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
	[R_WHOLE] = "a bridge domain that waits for no walk has every route it imports",
	[R_NONE_TOO_MANY] = "none has a route that is gone or has another route target",
	[R_LEFT] = "one that is not live is in no walk",
	[R_DUE] = "a step is due while a bridge domain waits, and only then",
	[R_ENDS] = "without events two walks serve everybody",
	[R_WALKS] = "bridge domains that wait together cost one walk",
};

static bool broken[RULES];
static int sequence[LENGTH], length;
static bool from_full;

enum event {
	EV_STEP,
	EV_INSTANCE_ENDS,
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
	broken[which] = true;
	printf("%s: from %s:", rule_names[which], from_full ? "full" : "empty");
	for (int i = 0; i < length; i++)
		printf(" %d", sequence[i]);
	printf("\n");
}

static bool imports(const struct domain *domain, int route)
{
	return domain->live && now.route[route].there && now.route[route].target == domain->target;
}

/* What bgpd does with a route that came, went or changed. */
static void route_told(int route)
{
	for (int i = 0; i < DOMAINS; i++)
		now.domain[i].has[route] = imports(&now.domain[i], route);
}

static void ask(struct domain *domain)
{
	evpn_import_ask(&now.import, &domain->member);
	now.asks++;
}

/* A step of one route, as the event of bgpd that has no time left. */
static void step(void)
{
	switch (evpn_import_next(&now.import)) {
	case EVPN_IMPORT_REST:
		return;
	case EVPN_IMPORT_BEGIN:
		evpn_import_begin(&now.import);
		now.place = 0;
		break;
	case EVPN_IMPORT_GO_ON:
		break;
	}
	while (now.place < ROUTES && !now.route[now.place].there)
		now.place++;
	if (now.place == ROUTES) {
		evpn_import_end(&now.import);
		return;
	}
	for (int i = 0; i < DOMAINS; i++)
		if (now.domain[i].member.state == EVPN_IMPORT_WALKED &&
		    imports(&now.domain[i], now.place))
			now.domain[i].has[now.place] = true;
	now.place++;
}

static void domain_ends(struct domain *domain)
{
	domain->live = false;
	memset(domain->has, 0, sizeof(domain->has));
	evpn_import_leave(&now.import, &domain->member);
}

static void act(int event)
{
	struct domain *domain;
	int route;

	if (event == EV_STEP) {
		step();
	} else if (event == EV_INSTANCE_ENDS) {
		evpn_import_leave_all(&now.import);
		for (int i = 0; i < DOMAINS; i++)
			domain_ends(&now.domain[i]);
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

static void check(void)
{
	size_t open = 0;

	for (int i = 0; i < DOMAINS; i++) {
		const struct domain *domain = &now.domain[i];
		const bool done = domain->member.state == EVPN_IMPORT_DONE;

		open += !done;
		rule(R_LEFT, domain->live || done);
		for (int route = 0; route < ROUTES; route++) {
			rule(R_NONE_TOO_MANY, !domain->has[route] || imports(domain, route));
			if (done)
				rule(R_WHOLE, domain->has[route] == imports(domain, route));
		}
	}
	rule(R_DUE, open == evpn_import_open(&now.import) &&
			    (evpn_import_next(&now.import) != EVPN_IMPORT_REST) == (open > 0));
	rule(R_WALKS, now.import.walks <= now.asks);
}

static void start(bool full)
{
	memset(&now, 0, sizeof(now));
	evpn_import_init(&now.import);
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

static void drain(void)
{
	const uint64_t walks = now.import.walks;
	/* the rest of one walk and a whole one */
	int steps = 2 * (ROUTES + 1);

	while (evpn_import_next(&now.import) != EVPN_IMPORT_REST && steps--)
		step();
	rule(R_ENDS,
	     evpn_import_next(&now.import) == EVPN_IMPORT_REST && now.import.walks <= walks + 1);
	check();
	for (int i = 0; i < DOMAINS; i++)
		evpn_import_leave(&now.import, &now.domain[i].member);
	evpn_import_fini(&now.import);
}

/* The sequence whose number is given in the base of the events. */
static void run(bool full, unsigned long number)
{
	start(full);
	for (length = 0; length < LENGTH; number /= EVENTS) {
		sequence[length++] = number % EVENTS;
		act(sequence[length - 1]);
		check();
	}
	drain();
}

int main(int argc, char **argv)
{
	unsigned long sequences = 1;
	bool all_ok = true;

	for (int i = 0; i < LENGTH; i++)
		sequences *= EVENTS;
	for (unsigned long number = 0; number < sequences; number++) {
		run(true, number);
		run(false, number);
	}
	for (int i = 0; i < RULES; i++) {
		printf("%s: %s\n", rule_names[i], broken[i] ? "failed" : "OK");
		all_ok = all_ok && !broken[i];
	}
	return all_ok ? 0 : 1;
}
