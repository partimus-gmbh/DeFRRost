// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The gateway IP of a prefix route in a tenant, as bgp_evpn_gateway_place() says
 * where its host has to be known.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * First every row of the facts against the rules written another way. Then every
 * state that a tenant without an L3VNI and one gateway can come to, each with
 * every event: whether the gateway is resolved is kept, and it is judged again
 * behind the events that bgpd judges it at. Behind every event it is what a look
 * at everything says. An event whose judgement is left out has to be found.
 */

#include <zebra.h>

#include "lib/printfrr.h"
#include "bgpd/bgp_evpn_gateway.h"

#define SVI	  5
#define L3VNI_SVI 6
#define DEVICE	  7

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- the rows ---- */

static bool row_right(const struct bgp_evpn_gateway_facts *f)
{
	const enum bgp_evpn_gateway_place place = bgp_evpn_gateway_place(f);
	const bool reached = f->resolves && f->ifindex;
	const bool over_l3vni = !f->bd && f->ifindex == f->l3vni_svi;

	return (place == BGP_EVPN_GATEWAY_BD) == (reached && f->bd && f->bd_of_tenant) &&
	       (place == BGP_EVPN_GATEWAY_TENANT_BDS) == (reached && over_l3vni) &&
	       (place == BGP_EVPN_GATEWAY_OWN_TABLE) ==
		       (reached && !f->bd && !over_l3vni && f->consumer && f->host_route);
}

static void every_row(void)
{
	static const ifindex_t ifindexes[] = { 0, SVI, L3VNI_SVI, DEVICE };
	unsigned int wrong = 0;

	for (unsigned int bits = 0; bits < 64; bits++)
		for (size_t i = 0; i < array_size(ifindexes); i++) {
			const struct bgp_evpn_gateway_facts f = {
				.resolves = bits & 1,
				.ifindex = ifindexes[i],
				.bd = bits & 2,
				.bd_of_tenant = bits & 4,
				.l3vni_svi = bits & 8 ? L3VNI_SVI : 0,
				.consumer = bits & 16,
				.host_route = bits & 32,
			};

			wrong += !row_right(&f);
		}
	printf("%u rows wrong\n", wrong);
	check("every row of the facts", !wrong);
}

/* ---- a tenant without an L3VNI and one gateway ---- */

enum answer { NOT_REACHED, OVER_SVI, BY_HOST_ROUTE, BY_COVERING_ROUTE, ANSWERS };

struct world {
	bool resolves;
	bool consumer;
	/* the tenant's table has the copy of the host's route */
	bool copy;
	/* the bridge domain has the host, and its SVI is in the tenant's VRF */
	bool bd_host;
	bool bd_svi;
	uint8_t answer;
	/* what bgpd keeps */
	bool resolved;
};

#define WORLDS (1u << 8)

static unsigned int number(const struct world *w)
{
	return w->resolves | w->consumer << 1 | w->copy << 2 | w->bd_host << 3 | w->bd_svi << 4 |
	       w->answer << 5 | w->resolved << 7;
}

static struct world numbered(unsigned int n)
{
	return (struct world){ n & 1, n & 2, n & 4, n & 8, n & 16, (n >> 5) & 3, n & 128 };
}

static bool judged(const struct world *w)
{
	const struct bgp_evpn_gateway_facts f = {
		.resolves = w->resolves,
		.ifindex = w->answer == NOT_REACHED ? 0
			   : w->answer == OVER_SVI  ? SVI
						    : DEVICE,
		.bd = w->answer == OVER_SVI && w->bd_svi,
		/* a tenant that is no consumer has no L3VNI here, so no bridge domain of its own */
		.bd_of_tenant = w->consumer && w->bd_svi,
		.consumer = w->consumer,
		.host_route = w->answer == BY_HOST_ROUTE,
	};

	switch (bgp_evpn_gateway_place(&f)) {
	case BGP_EVPN_GATEWAY_NOWHERE:
	case BGP_EVPN_GATEWAY_TENANT_BDS:
		return false;
	case BGP_EVPN_GATEWAY_BD:
		return w->bd_host;
	case BGP_EVPN_GATEWAY_OWN_TABLE:
		return w->copy;
	}
	return false;
}

enum event { SETTING, IMPORT, COPY, BD_HOST, BD_SVI, ANSWER, EVENTS };

static const char *const event_names[EVENTS] = {
	[SETTING] = "the setting",
	[IMPORT] = "the import starts or ends",
	[COPY] = "a copy comes or goes",
	[BD_HOST] = "a host of the bridge domain comes or goes",
	[BD_SVI] = "the bridge domain gets or loses its SVI",
	[ANSWER] = "an answer of zebra",
};

/* The world behind what. The import has the copies: without it there are none. */
static struct world after(struct world w, enum event what, uint8_t answer, enum event left_out)
{
	switch (what) {
	case SETTING:
		w.resolves = !w.resolves;
		break;
	case IMPORT:
		w.consumer = !w.consumer;
		w.copy = false;
		break;
	case COPY:
		w.copy = w.consumer && !w.copy;
		break;
	case BD_HOST:
		w.bd_host = !w.bd_host;
		break;
	case BD_SVI:
		w.bd_svi = !w.bd_svi;
		break;
	case ANSWER:
		w.answer = answer;
		break;
	case EVENTS:
		break;
	}
	/* a tenant that does not import is asked at the start, the end and the answer alone */
	if (what != left_out && (w.consumer || what == IMPORT || what == ANSWER))
		w.resolved = judged(&w);
	return w;
}

/* The worlds that can be reached and are wrong. left_out: EVENTS for none. */
static unsigned int wrong_worlds(enum event left_out, unsigned int *seen)
{
	unsigned int queue[WORLDS], head = 0, tail = 0, wrong = 0;
	bool known[WORLDS] = {};
	const struct world start = {};

	queue[tail++] = number(&start);
	known[number(&start)] = true;
	while (head < tail) {
		const struct world w = numbered(queue[head++]);

		wrong += w.resolved != judged(&w);
		for (int event = 0; event < EVENTS; event++)
			for (uint8_t a = 0; a < (event == ANSWER ? ANSWERS : 1); a++) {
				const struct world next = after(w, event, a, left_out);

				if (known[number(&next)])
					continue;
				known[number(&next)] = true;
				queue[tail++] = number(&next);
			}
	}
	*seen = tail;
	return wrong;
}

static void walk(void)
{
	unsigned int seen, wrong = wrong_worlds(EVENTS, &seen);
	char text[128];

	printf("%u worlds, %u wrong\n", seen, wrong);
	check("every world of a tenant without an L3VNI", seen > 64 && !wrong);
	for (int event = 0; event < EVENTS; event++) {
		snprintfrr(text, sizeof(text), "left out and found: %s", event_names[event]);
		check(text, wrong_worlds(event, &seen) > 0);
	}
}

int main(void)
{
	every_row();
	walk();
	return failed;
}
