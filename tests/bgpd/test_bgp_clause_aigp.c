// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * action aigp-metric { set, add, remove }, for a route with the attribute and
 * without it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* What stands in the route: no attribute, or a number. */
static bool metric_due(const char *what, bool there, uint64_t due)
{
	bool got = bgp_attr_exists(&route.working, BGP_ATTR_AIGP);

	if (got != there || !!bgp_attr_get_aigp_tlvs(&route.working) != there)
		return fault("%s, %s: the attribute is %s", kind_names[route.kind], what,
			     got ? "there" : "gone");
	return !there || bgp_attr_get_aigp_metric(&route.working) == due ||
	       fault("%s, %s: %" PRIu64 ", not %" PRIu64, kind_names[route.kind], what,
		     bgp_attr_get_aigp_metric(&route.working), due);
}

static bool every_number(void)
{
	static const uint64_t numbers[] = {
		0, 1, 50, UINT32_MAX, (uint64_t)UINT32_MAX + 1, UINT64_MAX - 1, UINT64_MAX
	};
	struct bgp_policy_aigp_value value = {};
	uint64_t had, number;
	bool there, ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t n = 0; n < (array_size(numbers) + 1) * array_size(numbers); n++) {
			there = n / array_size(numbers) > 0;
			had = there ? numbers[n / array_size(numbers) - 1] : 0;
			number = numbers[n % array_size(numbers)];
			route_new(kind, SAFI_UNICAST);
			if (there)
				bgp_attr_set_aigp_metric(&route.stored, had);
			route.stored.med = 30;

			ask_export();
			value.metric = number;
			value.igp = false;
			change(&bgp_policy_set_aigp_metric, &value);
			ok &= metric_due("set", true, number);
			change(&bgp_policy_remove_aigp_metric, NULL);
			ok &= metric_due("set, then remove", false, 0);
			change(&bgp_policy_remove_aigp_metric, NULL);
			ok &= metric_due("remove twice", false, 0);
			ask_end();

			ask_export();
			change(&bgp_policy_add_aigp_metric, &number);
			ok &= metric_due("add", true,
					 had > UINT64_MAX - number ? UINT64_MAX : had + number);
			ask_end();

			/* without an IGP metric it is that of the route, as set before */
			ask_export();
			route.working.med = 40;
			value.igp = true;
			change(&bgp_policy_set_aigp_metric, &value);
			ok &= metric_due("set igp", true, 40);
			ask_end();

			ask_export();
			ok &= metric_due("nothing", there, had);
			ask_end();
			route_end();
		}
	return ok;
}

static void metric_from_aigp(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->path.attr->med = bgp_attr_get_aigp_metric(obj->path.attr);
}

/* metric { set aigp } beside aigp-metric { remove } moves the number, in any order of writing. */
static bool moved(void)
{
	static const struct policy_action_type metric = {
		.name = "metric",
		.rank = BGP_POLICY_RANK_METRIC,
		.change = metric_from_aigp,
	};
	struct policy_route question = { .ops = &bgp_policy_route_ops };
	bool ok = true;

	for (unsigned int i = 0; i < 2; i++) {
		struct policy_statement *statement = policy_statement_new("TEST");
		struct policy_builder *builder = policy_builder_new();

		policy_builder_entry(builder, "1", POLICY_ACCEPT);
		policy_builder_action(builder, i ? &metric : &bgp_policy_remove_aigp_metric, NULL);
		policy_builder_action(builder, i ? &bgp_policy_remove_aigp_metric : &metric, NULL);
		policy_statement_exchange(statement, policy_builder_finish(builder));
		policy_statements_answer(&statement, 1);
		route_new(KIND_IPV4, SAFI_UNICAST);
		bgp_attr_set_aigp_metric(&route.stored, 77);
		ask_export();
		question.prefix = &route.prefix;
		question.match = &route.obj;
		question.set = &route.obj;
		ok &= policy_apply(&statement, 1, &question, NULL);
		ok &= route.working.med == 77 || fault("the metric is %u", route.working.med);
		ok &= metric_due("moved", false, 0);
		ask_end();
		route_end();
		policy_statement_free(statement);
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause aigp");
	check("every number over every number", every_number());
	check("behind the metric of the same entry", moved());
	return finish();
}
