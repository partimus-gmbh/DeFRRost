// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a pass does with the copies of one route (bgpd/bgp_evpn_import_plan.h),
 * for seven places of two bridge domains, two tenants and a segment:
 *
 * - every set of places that want the route, against every state each place can
 *   be in, for each scope, with each place named once and twice;
 * - every sequence of two passes from a route without copies, with and without
 *   the reap between them.
 *
 * The model gives each end and each step to its place, as the pass does. The
 * end of a route is the pass with no wanted place.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_import_plan.h"
#include "bgpd/bgp_evpn_vrf_import.h"

#define PLACES 7

enum target { BD1, BD2, RED, BLUE, SEGMENT, TARGETS };

static const char targets[TARGETS];

static const struct {
	enum target target;
	enum evpn_import_part part;
	uint8_t vtep;
} places[PLACES] = {
	/* the A-D route of a neighbor in a bridge domain, under two next hops */
	{ BD1, EVPN_IMPORT_IP_TABLE, 1 }, { BD1, EVPN_IMPORT_IP_TABLE, 2 },
	{ BD1, EVPN_IMPORT_MAC_TABLE },	  { BD2, EVPN_IMPORT_IP_TABLE, 1 },
	{ RED, EVPN_IMPORT_TENANT },	  { BLUE, EVPN_IMPORT_TENANT },
	{ SEGMENT, EVPN_IMPORT_SEGMENT },
};

#define ALL ((1 << TARGETS) - 1)

/* the targets a pass can be for */
static const unsigned int scopes[] = {
	ALL, 1 << RED | 1 << BLUE, 1 << BD1, 1 << RED, 1 << SEGMENT,
};

struct model {
	enum evpn_vrf_copy_state state[PLACES];
};

enum rule {
	R_WANTED,
	R_OUTSIDE,
	R_IN_PLACE,
	R_ONCE,
	R_LIVE,
	R_ORDER,
	RULES,
};

static const char *const rule_names[RULES] = {
	[R_WANTED] = "a place in the scope has a live copy exactly if it wants the route",
	[R_OUTSIDE] = "a copy outside of the scope is as before",
	[R_IN_PLACE] = "a copy that is wanted before and after does not end",
	[R_ONCE] = "a place takes one step, however often it is named",
	[R_LIVE] = "a copy ends once",
	[R_ORDER] = "ends and steps come in their order",
};

static unsigned long broken[RULES], passes;

static void expect(enum rule rule, bool holds)
{
	if (!holds)
		broken[rule]++;
}

static struct evpn_import_place place_of(int i)
{
	struct evpn_import_place place = {
		.target = &targets[places[i].target],
		.part = places[i].part,
	};

	if (places[i].vtep) {
		place.vtep.ipa_type = IPADDR_V4;
		place.vtep.ipaddr_v4.s_addr = htonl(0xc0000200 | places[i].vtep);
	}
	return place;
}

static int index_of(const struct evpn_import_place *place)
{
	for (int i = 0; i < PLACES; i++) {
		struct evpn_import_place at = place_of(i);

		if (at.target == place->target && at.part == place->part &&
		    ipaddr_is_same(&at.vtep, &place->vtep))
			return i;
	}
	abort();
}

static bool in(unsigned int scope, int i)
{
	return scope & (1U << places[i].target);
}

/* The class of targets a place is of: bridge domains, tenants, segments. */
static int class_of(int i)
{
	return places[i].part == EVPN_IMPORT_MAC_TABLE ? (int)EVPN_IMPORT_IP_TABLE
						       : (int)places[i].part;
}

/* One pass: the places of wants that are in the scope want the route. */
static void pass(struct model *model, unsigned int wants, unsigned int scope, bool twice)
{
	const struct model before = *model;
	struct evpn_import_want want[2 * PLACES] = {};
	struct evpn_import_have have[PLACES] = {};
	unsigned int ended = 0, stepped = 0;
	size_t n_want = 0, n_have = 0;
	struct evpn_import_plan plan;
	int last;

	passes++;
	for (int i = 0; i < PLACES; i++)
		if (wants & (1U << i) && in(scope, i))
			want[n_want++].place = place_of(i);
	if (twice)
		for (int i = PLACES - 1; i >= 0; i--)
			if (wants & (1U << i) && in(scope, i))
				want[n_want++].place = place_of(i);
	/* the record names the copies in the order they were made in, any order */
	for (int i = PLACES - 1; i >= 0; i--) {
		if (model->state[i] == EVPN_VRF_COPY_ABSENT)
			continue;
		have[n_have].place = place_of(i);
		have[n_have].live = model->state[i] == EVPN_VRF_COPY_LIVE;
		have[n_have].in_scope = in(scope, i);
		n_have++;
	}

	plan = evpn_import_plan(want, n_want, have, n_have);

	last = -1;
	for (size_t n = 0; n < plan.ends; n++) {
		int i = index_of(&have[n].place);

		expect(R_LIVE, model->state[i] == EVPN_VRF_COPY_LIVE);
		expect(R_ORDER, (int)places[i].part >= last);
		last = places[i].part;
		model->state[i] = EVPN_VRF_COPY_REMOVED;
		ended |= 1U << i;
	}
	last = -1;
	for (size_t n = 0; n < plan.steps; n++) {
		int i = index_of(&want[n].place);

		expect(R_ONCE, !(stepped & (1U << i)));
		expect(R_ORDER, class_of(i) >= last);
		if (n && class_of(i) == last)
			expect(R_ORDER, i > index_of(&want[n - 1].place));
		last = class_of(i);
		stepped |= 1U << i;
		if (evpn_vrf_copy_action(model->state[i], true, false) != EVPN_VRF_COPY_REMOVE)
			model->state[i] = EVPN_VRF_COPY_LIVE;
	}

	for (int i = 0; i < PLACES; i++) {
		bool wanted = wants & (1U << i);

		if (!in(scope, i)) {
			expect(R_OUTSIDE, model->state[i] == before.state[i] &&
						  !((ended | stepped) & (1U << i)));
			continue;
		}
		expect(R_WANTED, (model->state[i] == EVPN_VRF_COPY_LIVE) == wanted);
		if (wanted && before.state[i] == EVPN_VRF_COPY_LIVE)
			expect(R_IN_PLACE, !(ended & (1U << i)));
	}
}

static void reap(struct model *model)
{
	for (int i = 0; i < PLACES; i++)
		if (model->state[i] == EVPN_VRF_COPY_REMOVED)
			model->state[i] = EVPN_VRF_COPY_ABSENT;
}

/* The number of states of all places, each a digit. */
static unsigned int states(void)
{
	unsigned int n = 1;

	for (int i = 0; i < PLACES; i++)
		n *= 3;
	return n;
}

static void one_pass(void)
{
	static const enum evpn_vrf_copy_state digits[] = {
		EVPN_VRF_COPY_ABSENT,
		EVPN_VRF_COPY_REMOVED,
		EVPN_VRF_COPY_LIVE,
	};
	struct model model;

	for (unsigned int start = 0; start < states(); start++)
		for (unsigned int wants = 0; wants < 1U << PLACES; wants++)
			for (size_t scope = 0; scope < array_size(scopes); scope++) {
				for (int i = 0, n = start; i < PLACES; i++, n /= 3)
					model.state[i] = digits[n % 3];
				pass(&model, wants, scopes[scope], start & 1);
			}
}

static void two_passes(void)
{
	for (unsigned int first = 0; first < 1U << PLACES; first++)
		for (unsigned int second = 0; second < 1U << PLACES; second++)
			for (size_t scope = 0; scope < array_size(scopes); scope++)
				for (int reaped = 0; reaped < 2; reaped++) {
					struct model model = {};

					for (int i = 0; i < PLACES; i++)
						model.state[i] = EVPN_VRF_COPY_ABSENT;
					pass(&model, first, ALL, false);
					pass(&model, second, scopes[scope], true);
					if (reaped)
						reap(&model);
					pass(&model, first, ALL, true);
				}
}

int main(int argc, char **argv)
{
	int failed = 0;

	one_pass();
	two_passes();
	for (int rule = 0; rule < RULES; rule++) {
		printf("%s: %s\n", rule_names[rule], broken[rule] ? "failed" : "OK");
		if (broken[rule]) {
			printf("  %lu times in %lu passes\n", broken[rule], passes);
			failed = 1;
		}
	}
	return failed;
}
