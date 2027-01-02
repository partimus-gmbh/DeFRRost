// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The book of scheduled RIB updates (zebra/zebra_rib_update.c).
 *
 * The cases by name first. Then every sequence of one to three requests of
 * one kind of event, each for one route type or for all of them, with the
 * walk running after any of them: only the first request after a run
 * schedules a walk, the walk visits every type a request since the last
 * run asked for and no other, and nothing waits after it runs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/log.h"
#include "zebra/zebra_rib_update.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Whether a walk of types visits exactly the types of wanted[] */
static bool visits(rib_update_types_t types, const bool wanted[ZEBRA_ROUTE_MAX])
{
	for (int t = 0; t < ZEBRA_ROUTE_MAX; t++)
		if (rib_update_types_has(types, t) != wanted[t]) {
			fprintf(stderr, "  type %d (%s): walked %d, asked %d\n", t,
				zebra_route_string(t), rib_update_types_has(types, t), wanted[t]);
			return false;
		}
	return true;
}

/* A request for type, as the requests so far asked for: wanted[] grows */
static void ask(bool wanted[ZEBRA_ROUTE_MAX], int type)
{
	for (int t = 0; t < ZEBRA_ROUTE_MAX; t++)
		if (type == ZEBRA_ROUTE_ALL || type == t)
			wanted[t] = true;
}

/*
 * The types a request may name: every route type and ZEBRA_ROUTE_ALL. The
 * index ZEBRA_ROUTE_MAX stands for ZEBRA_ROUTE_ALL.
 */
#define TYPES (ZEBRA_ROUTE_MAX + 1)

static int type_at(int i)
{
	return i == ZEBRA_ROUTE_MAX ? ZEBRA_ROUTE_ALL : i;
}

/*
 * One sequence: the requests types[0..n), the walk runs after the request
 * at run_after (or not at all when run_after is n).
 */
static bool one_sequence(const int *types, int n, int run_after)
{
	struct rib_update_pending pending = {};
	bool wanted[ZEBRA_ROUTE_MAX] = {};
	bool waiting = false;

	for (int i = 0; i < n; i++) {
		bool scheduled = rib_update_request(&pending, types[i]);

		if (scheduled == waiting) {
			fprintf(stderr, "  request %d (%d): scheduled %d with a walk waiting %d\n",
				i, types[i], scheduled, waiting);
			return false;
		}
		waiting = true;
		ask(wanted, types[i]);
		if (i == run_after) {
			if (!visits(rib_update_run(&pending), wanted)) {
				fprintf(stderr, "  after request %d of %d\n", i, n);
				return false;
			}
			memset(wanted, 0, sizeof(wanted));
			waiting = false;
		}
	}
	if (!waiting)
		return !pending.scheduled && pending.types == 0;
	return visits(rib_update_run(&pending), wanted) && !pending.scheduled;
}

static unsigned int every_sequence(void)
{
	unsigned int checked = 0;
	int types[3];

	for (int n = 1; n <= 3; n++) {
		unsigned int sequences = 1;

		for (int i = 0; i < n; i++)
			sequences *= TYPES;
		for (unsigned int s = 0; s < sequences; s++) {
			unsigned int k = s;

			for (int i = 0; i < n; i++, k /= TYPES)
				types[i] = type_at(k % TYPES);
			for (int run_after = 0; run_after <= n; run_after++) {
				if (!one_sequence(types, n, run_after))
					return 0;
				checked++;
			}
		}
	}
	return checked;
}

#define SEQUENCES (2 * TYPES + 3 * TYPES * TYPES + 4 * TYPES * TYPES * TYPES)

int main(int argc, char **argv)
{
	struct rib_update_pending pending = {};
	bool wanted[ZEBRA_ROUTE_MAX] = {};
	unsigned int checked;

	check("the first request schedules a walk of its type",
	      rib_update_request(&pending, ZEBRA_ROUTE_BGP));
	check("a second request of the same kind schedules none",
	      !rib_update_request(&pending, ZEBRA_ROUTE_ALL));
	ask(wanted, ZEBRA_ROUTE_ALL);
	check("the waiting walk visits every type when a later request asks for all",
	      visits(rib_update_run(&pending), wanted));
	check("nothing waits after the walk ran", !pending.scheduled && pending.types == 0);

	memset(wanted, 0, sizeof(wanted));
	rib_update_request(&pending, ZEBRA_ROUTE_BGP);
	rib_update_request(&pending, ZEBRA_ROUTE_STATIC);
	ask(wanted, ZEBRA_ROUTE_BGP);
	ask(wanted, ZEBRA_ROUTE_STATIC);
	check("two requests of two types: the walk visits both and no other",
	      visits(rib_update_run(&pending), wanted));

	rib_update_request(&pending, ZEBRA_ROUTE_ALL);
	rib_update_cancel(&pending);
	check("a cancelled walk leaves nothing waiting", !pending.scheduled && pending.types == 0);
	check("a request after a cancel schedules again",
	      rib_update_request(&pending, ZEBRA_ROUTE_KERNEL));
	rib_update_cancel(&pending);

	checked = every_sequence();
	printf("%u sequences checked\n", checked);
	check("every sequence of up to three requests walks what was asked", checked == SEQUENCES);

	return failed;
}
