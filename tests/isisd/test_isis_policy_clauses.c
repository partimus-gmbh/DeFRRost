// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of isisd for a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "isisd/isisd.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"
#include "tests/lib/policy_rows.h"

/* The rows need the library and nothing else of the daemon. */
DEFINE_MGROUP(ISISD, "isisd");

/* the highest metric of isisd is the last but one */
static const uint32_t numbers[] = { 0, 1, 63, 64, 16777215, MAX_WIDE_PATH_METRIC, UINT32_MAX };

/* A route has one object, whatever its family is. */
static const char *const routes[] = { "203.0.113.0/24", "2001:db8:c::/48" };

static struct prefix prefix;
static struct isis_ext_info object;

static void route_new(const char *route)
{
	assert(str2prefix(route, &prefix));
	object = (struct isis_ext_info){ .origin = 1, .metric = 10, .distance = 115, .tag = 5 };
}

static bool tags(void)
{
	bool ok = true;

	for (size_t r = 0; r < array_size(routes); r++)
		for (size_t t = 0; t < array_size(numbers); t++)
			for (size_t a = 0; a < array_size(numbers); a++) {
				route_new(routes[r]);
				object.tag = numbers[t];
				if (isis_policy_tag.holds(&numbers[a], &prefix, &object) !=
				    (a == t))
					ok = fault("%s, tag %u, asked %u", routes[r], numbers[t],
						   numbers[a]);
			}
	return ok;
}

static bool metrics(void)
{
	bool ok = true;

	for (size_t r = 0; r < array_size(routes); r++)
		for (size_t m = 0; m < array_size(numbers); m++) {
			route_new(routes[r]);
			isis_policy_set_metric.change(&numbers[m], &prefix, &object);
			if (object.metric != numbers[m] || object.tag != 5 ||
			    object.distance != 115 || object.origin != 1)
				ok = fault("%s, metric %u, set %u", routes[r], object.metric,
					   numbers[m]);
		}
	return ok;
}

static bool asked_policy(void)
{
	bool ok = true;

	for (unsigned int accept = 0; accept < 2; accept++) {
		route_new(routes[0]);
		ok &= asks_policy(&object, &isis_policy_route_ops, &isis_policy_set_metric,
				  number_new(isis_policy_value_new, 0), accept);
		if (object.metric != (accept ? 0 : 10) || object.tag != 5)
			ok = fault("the metric behind a policy that %s is %u",
				   accept ? "accepts" : "rejects", object.metric);
	}
	return ok;
}

static bool as_checked(void)
{
	static const enum policy_place places[] = { POLICY_PLACE_ISIS_REDISTRIBUTE };

	return rows_as_checked(places, array_size(places), isis_policy_condition_types,
			       isis_policy_action_types);
}

int main(void)
{
	check("the tag", tags());
	check("the metric", metrics());
	check("what an asked policy leaves of the metric", asked_policy());
	check("a row for each leaf that the check takes", as_checked());
	return rows_failed;
}
