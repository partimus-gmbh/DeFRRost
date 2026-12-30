// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of ospfd for a policy: every change of the metric
 * over every metric of a route, alone and behind an earlier entry.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "libospf.h"
#include "vrf.h"

#include "tests/lib/policy_rows.h"
#include "ospfd/ospf_policy_clauses.h"

/* The rows need the library and nothing else of the daemon. */
DEFINE_MGROUP(OSPFD, "ospfd");

/* eth1 is 1 and eth2 is 2 in the default VRF, eth3 is 3 in this one */
#define OTHER_VRF 7

/* that of a route that zebra gave without a tag */
#define TAG 5

static struct prefix prefix;
static struct ospf_policy_object object;

static const uint32_t numbers[] = { 0,	  1,	    19,	      20,	21,
				    1000, 16777214, 16777215, 16777216, UINT32_MAX };

static void route_new(uint32_t table_metric, uint32_t default_metric)
{
	memset(&object, 0, sizeof(object));
	object.table_metric = table_metric;
	object.default_metric = default_metric;
	object.tag = TAG;
}

static bool holds(const struct policy_condition_type *type, const void *value)
{
	return type->holds(value, &prefix, &object);
}

static void change(const struct policy_action_type *type, uint32_t value)
{
	type->change(&value, &prefix, &object);
}

static int64_t cut(int64_t metric)
{
	return metric < 0 ? 0 : metric > OSPF_LS_INFINITY ? OSPF_LS_INFINITY : metric;
}

static bool metric_is(const char *what, uint32_t had, uint32_t number, int64_t due)
{
	return (object.has_metric && object.metric == due) ||
	       fault("%s %u over %u: %s %u, not %" PRId64, what, number, had,
		     object.has_metric ? "it is" : "not set,", object.metric, due);
}

/* had is the metric of the routing table, or what an earlier entry set. */
static bool changes(void)
{
	bool ok = true;

	for (size_t h = 0; h < array_size(numbers); h++)
		for (size_t n = 0; n < array_size(numbers); n++)
			for (unsigned int earlier = 0; earlier < 2; earlier++) {
				const uint32_t number = numbers[n];
				/* what an action set is cut already */
				const uint32_t had = earlier ? cut(numbers[h]) : numbers[h];

				for (unsigned int kind = 0; kind < 3; kind++) {
					route_new(earlier ? 77 : had, 33);
					if (earlier)
						change(&ospf_policy_set_metric, numbers[h]);
					if (kind == 0) {
						change(&ospf_policy_set_metric, number);
						ok &= metric_is("set", had, number, cut(number));
					} else if (kind == 1) {
						change(&ospf_policy_add_metric, number);
						ok &= metric_is("add", had, number,
								cut((int64_t)had + number));
					} else {
						change(&ospf_policy_subtract_metric, number);
						ok &= metric_is("subtract", had, number,
								cut((int64_t)had - number));
					}
				}
			}
	return ok;
}

/* A bound alone is one of the metric that the route is advertised with. */
static bool bounds(void)
{
	bool ok = true;

	for (size_t h = 0; h < array_size(numbers); h++)
		for (size_t n = 0; n < array_size(numbers); n++)
			for (unsigned int earlier = 0; earlier < 2; earlier++)
				for (unsigned int upper = 0; upper < 2; upper++) {
					const uint32_t number = numbers[n];
					const uint32_t had = earlier ? cut(numbers[h]) : numbers[h];
					const bool moves = upper ? had > number : had < number;

					route_new(55, earlier ? 77 : had);
					if (earlier)
						change(&ospf_policy_set_metric, numbers[h]);
					change(upper ? &ospf_policy_maximum_metric
						     : &ospf_policy_minimum_metric,
					       number);
					if (moves)
						ok &= metric_is(upper ? "maximum" : "minimum", had,
								number, cut(number));
					else if (earlier)
						ok &= metric_is("within the bound", had, number,
								had);
					else if (object.has_metric)
						ok = fault("%u is within the bound %u and set",
							   had, number);
				}
	return ok;
}

/*
 * The bounds of an entry run behind its change, in whatever order they were
 * written, and count for that entry alone.
 */
static bool one_entry(void)
{
	static const struct {
		uint32_t change, minimum, maximum, due;
	} cases[] = {
		{ 5, 20, 50, 20 },
		{ 30, 20, 50, 30 },
		{ 500, 20, 50, 50 },
		{ 50, 20, 20, 20 },
	};
	const struct policy_action_type *const types[] = { &ospf_policy_set_metric,
							   &ospf_policy_minimum_metric,
							   &ospf_policy_maximum_metric };
	struct policy_route route = {
		.prefix = &prefix, .match = &object, .set = &object, .ops = &ospf_policy_route_ops
	};
	struct policy_statement *statement;
	struct policy_builder *builder;
	bool ok = true;

	for (size_t c = 0; c < array_size(cases); c++)
		for (unsigned int first = 0; first < 6; first++) {
			const uint32_t values[] = { cases[c].change, cases[c].minimum,
						    cases[c].maximum };

			builder = policy_builder_new();
			policy_builder_entry(builder, "bounded", POLICY_NEXT_ENTRY);
			for (unsigned int i = 0; i < 3; i++) {
				const unsigned int at = (first + i * (first < 3 ? 1 : 2)) % 3;

				policy_builder_action(builder, types[at],
						      number_new(ospf_policy_value_new,
								 values[at]));
			}
			if (first % 2) {
				policy_builder_entry(builder, "later", POLICY_NEXT_ENTRY);
				policy_builder_action(builder, &ospf_policy_set_metric,
						      number_new(ospf_policy_value_new, 7));
			}
			policy_builder_entry(builder, "end", POLICY_ACCEPT);
			statement = statement_of("BOUNDS", builder);
			policy_statements_answer(&statement, 1);
			route_new(55, 66);
			ok &= policy_apply(&statement, 1, &route, NULL);
			ok &= metric_is(first % 2 ? "the entry behind" : "the order", values[0],
					first, first % 2 ? 7 : cases[c].due);
			policy_statement_free(statement);
		}
	return ok;
}

static bool next_hops(void)
{
	static const struct {
		const char *next_hop, *due;
	} hops[] = {
		{ "192.0.2.1", "192.0.2.1" },
		{ "0.0.0.0", "0.0.0.0" },
		{ "2001:db8::1", "2001:db8::1" },
		{ "::ffff:192.0.2.1", "192.0.2.1" },
		{ NULL, NULL },
	};
	static const struct {
		const char *address, *prefix;
	} asked[] = {
		{ "192.0.2.1", "192.0.2.0/24" }, { "192.0.2.2", "192.0.2.2/32" },
		{ "0.0.0.0", "0.0.0.0/32" },	 { "2001:db8::1", "2001:db8::/32" },
		{ "::", "fe80::/10" },
	};
	struct policy_prefix_list list, empty = {};
	struct ipaddr value;
	bool ok = true, due;

	for (size_t a = 0; a < array_size(asked); a++) {
		list = list_of(asked[a].prefix, POLICY_PREFIX_ORLONGER);
		memset(&value, 0, sizeof(value));
		assert(!str2ipaddr(asked[a].address, &value));
		for (size_t h = 0; h < array_size(hops); h++) {
			route_new(0, 0);
			if (hops[h].next_hop)
				assert(!str2ipaddr(hops[h].next_hop, &object.next_hop));
			due = hops[h].due && strmatch(hops[h].due, asked[a].address);
			if (holds(&ospf_policy_next_hop_address, &value) != due)
				ok = fault("next hop %s, address %s", hops[h].next_hop ?: "none",
					   asked[a].address);
			if (holds(&ospf_policy_next_hop_prefix_list, &list) != due)
				ok = fault("next hop %s, list %s", hops[h].next_hop ?: "none",
					   asked[a].prefix);
			if (holds(&ospf_policy_next_hop_prefix_list, &empty))
				ok = fault("next hop %s, a list without content",
					   hops[h].next_hop ?: "none");
		}
		list_end(&list);
	}
	route_new(0, 0);
	ok &= !holds(&ospf_policy_next_hop_blackhole, NULL) || fault("no next hop, no blackhole");
	object.blackhole = true;
	ok &= holds(&ospf_policy_next_hop_blackhole, NULL) || fault("a blackhole");
	return ok;
}

/* The index and the VRF of the route are those of the interface. */
static bool interfaces(void)
{
	static const char *const asked[] = { "eth1", "eth2", "eth3", "eth4", "any" };
	bool ok = true, due;

	for (ifindex_t ifindex = 0; ifindex < 5; ifindex++)
		for (size_t a = 0; a < array_size(asked); a++)
			for (unsigned int other = 0; other < 2; other++) {
				route_new(0, 0);
				object.ifindex = ifindex;
				object.vrf_id = other ? OTHER_VRF : VRF_DEFAULT;
				due = a < 3 && ifindex == (ifindex_t)a + 1 && other == (a == 2);
				if (holds(&ospf_policy_next_hop_interface, asked[a]) != due)
					ok = fault("interface %d, asked %s, VRF %u", ifindex,
						   asked[a], object.vrf_id);
			}
	return ok;
}

/* A condition sees the tag that an earlier entry set. */
static bool tags(void)
{
	const uint32_t of_route = TAG;
	bool ok = true;

	for (size_t t = 0; t < array_size(numbers); t++) {
		route_new(0, 0);
		ok &= holds(&ospf_policy_tag, &of_route) || fault("the tag of the route");
		change(&ospf_policy_set_tag, numbers[t]);
		ok &= object.tag == numbers[t] || fault("tag %u, set %u", object.tag, numbers[t]);
		for (size_t a = 0; a < array_size(numbers); a++)
			if (holds(&ospf_policy_tag, &numbers[a]) != (a == t))
				ok = fault("tag %u, asked %u", numbers[t], numbers[a]);
	}
	return ok;
}

static bool metric_types(void)
{
	bool ok = true;

	route_new(0, 0);
	for (uint32_t i = 0; i < 4; i++) {
		change(&ospf_policy_set_metric_type, i % 2 + 1);
		if (object.metric_type != i % 2 + 1 || object.has_metric)
			ok = fault("type-%u is %u", i % 2 + 1, object.metric_type);
	}
	return ok;
}

static bool asked_policy(void)
{
	bool ok = true;

	for (unsigned int accept = 0; accept < 2; accept++) {
		route_new(20, 30);
		ok &= asks_policy(&object, &ospf_policy_route_ops, &ospf_policy_set_metric,
				  number_new(ospf_policy_value_new, 0), accept);
		if (object.has_metric != accept || object.metric || object.table_metric != 20)
			ok = fault("the metric behind a policy that %s",
				   accept ? "accepts" : "rejects");
	}
	return ok;
}

static bool as_checked(void)
{
	static const enum policy_place places[] = { POLICY_PLACE_OSPF_REDISTRIBUTE,
						    POLICY_PLACE_OSPF_DEFAULT };

	return rows_as_checked(places, array_size(places), ospf_policy_condition_types,
			       ospf_policy_action_types);
}

int main(void)
{
	assert(str2prefix("203.0.113.0/24", &prefix));
	vrf_init(NULL, NULL, NULL, NULL);
	vrf_get(OTHER_VRF, "other");
	if_set_index(if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME), 1);
	if_set_index(if_get_by_name("eth2", VRF_DEFAULT, VRF_DEFAULT_NAME), 2);
	if_set_index(if_get_by_name("eth3", OTHER_VRF, "other"), 3);

	check("set, add and subtract over every metric", changes());
	check("a minimum and a maximum over every metric", bounds());
	check("the bounds of one entry, in every order of writing", one_entry());
	check("the next hop, by its own family", next_hops());
	check("the interface of the next hop, in its VRF", interfaces());
	check("the tag, also one that was set before", tags());
	check("the type of the metric", metric_types());
	check("what an asked policy leaves of the metric", asked_policy());
	check("a row for each leaf that the check takes", as_checked());
	return rows_failed;
}
