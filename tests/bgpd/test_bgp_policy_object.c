// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The object that the clauses of a policy read and write: who sent the route and
 * who gets it at each place, and the copy of it for a called statement.
 *
 * A statement that calls another one keeps what that one changed when it accepts,
 * and has the route as before when it does not (lib/policy_statement.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_own_as_grant.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* Where the route came from and goes to, NULL for nobody. */
static bool between(const char *where, const struct peer *from, const struct peer *to)
{
	if (route.obj.received_from != from)
		return fault("%s: the sender is %s", where,
			     route.obj.received_from ? route.obj.received_from->host : "nobody");
	if (route.obj.sent_to != to)
		return fault("%s: the receiver is %s", where,
			     route.obj.sent_to ? route.obj.sent_to->host : "nobody");
	return true;
}

static bool neighbors(void)
{
	struct bgp_path_info_extra_vrfleak leak = {};
	struct bgp_path_info parent = { .peer = &sender };
	bool ok = true;

	route_new(KIND_IPV4, SAFI_UNICAST);
	ask_receipt();
	ok &= between("receipt", &sender, NULL);
	ask_end();
	ask_export();
	ok &= between("export", &sender, &receiver);
	ok &= route.obj.stored == &route.stored || fault("export: not the path in the table");
	ask_end();

	/* a route of this router, which no place names a sender for */
	route.path.peer = &self;
	bgp_policy_object_make(&route.obj, route.dest, &route.path, &self, NULL, &route.stored);
	ok &= between("own route", &self, NULL);
	bgp_policy_object_drop(&route.obj);

	/* a place that names this router for a path of a neighbor */
	route.path.peer = &sender;
	bgp_policy_object_make(&route.obj, route.dest, &route.path, &self, NULL, &route.stored);
	ok &= between("a path in the table", &sender, NULL);
	bgp_policy_object_drop(&route.obj);

	/* leaked from another VRF: the entry is this router's, the route is not */
	route.path.peer = &self;
	route.path.sub_type = BGP_ROUTE_IMPORTED;
	route.extra.vrfleak = &leak;
	leak.parent = &parent;
	ask_export();
	ok &= between("export of a leaked route", &sender, &receiver);
	ask_end();
	route.extra.vrfleak = NULL;
	route_end();
	return ok;
}

static bool metric_is(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return obj->path.attr->med == *(const uint32_t *)value;
}

/* what an entry allows, no more than its address is asked here */
static struct bgp_own_as_grant allowed;

/*
 * A number, a part of the attribute, the color beside it, the next hop and what
 * is allowed.
 */
static void all_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	struct community *old = bgp_attr_get_community(obj->path.attr);

	obj->path.attr->med = 7;
	bgp_attr_set_community(obj->path.attr, community_str2com("65001:7"));
	if (old && !old->refcnt)
		community_free(&old);
	obj->path.extra->srte_color = 7;
	obj->next_hop_set = true;
	obj->next_hop_addresses = true;
	obj->came_known = true;
	obj->came.mp_nexthop_len = 7;
	obj->own_as_grant = &allowed;
}

static const struct policy_condition_type metric = { .name = "metric", .holds = metric_is };
static const struct policy_action_type set = {
	.name = "set",
	.change = all_set,
	.answers = 1U << POLICY_ASK_CHANGES,
};

/*
 * entry 1: from policy CALLED, accept. entry 2: accept. CALLED: entry 1 sets
 * all and goes on, entry 2 asks for the metric that was set, or for another.
 */
static bool called(bool accepts, enum kind kind)
{
	struct policy_statement *outer = policy_statement_new("OUTER");
	struct policy_statement *inner = policy_statement_new("CALLED");
	struct policy_statement *all[] = { outer, inner };
	struct policy_builder *builder = policy_builder_new();
	static uint32_t numbers[] = { 7, 8 };
	struct policy_route question = { .ops = &bgp_policy_route_ops };
	struct policy_result result;
	const char *text;
	bool ok = true;

	policy_builder_entry(builder, "1", POLICY_NEXT_ENTRY);
	policy_builder_action(builder, &set, NULL);
	policy_builder_entry(builder, "2", POLICY_ACCEPT);
	policy_builder_condition(builder, &metric, &numbers[accepts ? 0 : 1]);
	policy_statement_exchange(inner, policy_builder_finish(builder));
	builder = policy_builder_new();
	policy_builder_entry(builder, "1", POLICY_ACCEPT);
	policy_builder_call(builder, inner);
	policy_builder_entry(builder, "2", POLICY_ACCEPT);
	policy_statement_exchange(outer, policy_builder_finish(builder));
	policy_statements_answer(all, array_size(all));

	route_new(kind, SAFI_UNICAST);
	route.stored.med = 1;
	bgp_attr_set_community(&route.stored, community_str2com("65001:1"));
	ask_export();
	question.prefix = &route.prefix;
	question.match = &route.obj;
	question.set = &route.obj;

	ok &= policy_apply(&outer, 1, &question, &result) || fault("not accepted");
	ok &= result.entry == (accepts ? 0 : 1) || fault("entry %u decided", result.entry);
	ok &= route.working.med == (accepts ? 7 : 1) ||
	      fault("the metric is %u", route.working.med);
	text = community_str(bgp_attr_get_community(&route.working), false);
	ok &= strmatch(text, accepts ? "65001:7" : "65001:1") || fault("the community is %s", text);
	ok &= route.obj.extra.srte_color == (accepts ? 7 : 0) ||
	      fault("the color is %u", route.obj.extra.srte_color);
	ok &= (route.obj.next_hop_set == accepts && route.obj.next_hop_addresses == accepts &&
	       route.obj.came_known == accepts &&
	       route.obj.came.mp_nexthop_len == (accepts ? 7 : 0)) ||
	      fault("the next hop");
	ok &= route.obj.own_as_grant == (accepts ? &allowed : NULL) || fault("what is allowed");
	ok &= route.obj.path.attr == &route.working && route.obj.path.extra == &route.obj.extra;
	/* the route in the table is asked for nothing */
	text = community_str(bgp_attr_get_community(&route.stored), false);
	ok &= (route.stored.med == 1 && strmatch(text, "65001:1")) || fault("the table changed");
	ask_end();
	route_end();
	policy_statement_free(outer);
	policy_statement_free(inner);
	return ok;
}

static int rpki_status(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	/* as the module does, which asks the instance of the neighbor */
	return peer->bgp ? RPKI_VALID : RPKI_NOT_BEING_USED;
}

static int aspa_status(struct peer *peer, struct attr *attr, int direction)
{
	return peer->bgp ? ASPA_VALID : ASPA_NOT_BEING_USED;
}

static const struct bgp_policy_number round_trip_time = {
	.source = BGP_POLICY_NUMBER_ROUND_TRIP_TIME,
};
static const struct bgp_policy_number one = { .number = 1 };
static const struct bgp_policy_as_path_replace replace_any = { .any = true };
static const struct bgp_policy_link_bandwidth bandwidths[] = {
	{ .type = BGP_POLICY_BANDWIDTH_VALUE, .bandwidth = 10 },
	{ .type = BGP_POLICY_BANDWIDTH_MULTIPATHS },
};
static const uint32_t valid = RPKI_VALID;
static const struct bgp_policy_aspa_value aspa_valid = { BGP_ASPA_UPSTREAM, ASPA_VALID };
static struct ipaddr some_address;
static struct policy_prefix_list every_address;

/* Every clause that asks for a neighbor, a condition or an action each. */
static const struct {
	const struct policy_condition_type *condition;
	const struct policy_action_type *action;
	const void *value;
} neighbor_clauses[] = {
	{ .condition = &bgp_policy_received_from_address, .value = &some_address },
	{ .condition = &bgp_policy_received_from_interface, .value = "eth1" },
	{ .condition = &bgp_policy_received_from_group, .value = "eth1" },
	{ .condition = &bgp_policy_received_from_prefix_list, .value = &every_address },
	{ .condition = &bgp_policy_received_from_this_router },
	{ .condition = &bgp_policy_sent_to_address, .value = &some_address },
	{ .condition = &bgp_policy_sent_to_interface, .value = "eth2" },
	{ .condition = &bgp_policy_sent_to_group, .value = "eth2" },
	{ .condition = &bgp_policy_next_hop_interface, .value = "eth1" },
	{ .condition = &bgp_policy_rpki, .value = &valid },
	{ .condition = &bgp_policy_aspa, .value = &aspa_valid },
	{ .action = &bgp_policy_set_next_hop_peer_address },
	{ .action = &bgp_policy_replace_as_path, .value = &replace_any },
	{ .action = &bgp_policy_set_metric, .value = &round_trip_time },
	{ .action = &bgp_policy_add_metric, .value = &round_trip_time },
	{ .action = &bgp_policy_subtract_metric, .value = &round_trip_time },
	{ .action = &bgp_policy_set_local_preference, .value = &round_trip_time },
	{ .action = &bgp_policy_add_local_preference, .value = &round_trip_time },
	{ .action = &bgp_policy_subtract_local_preference, .value = &round_trip_time },
	/* they begin at the default of the instance */
	{ .action = &bgp_policy_add_local_preference, .value = &one },
	{ .action = &bgp_policy_subtract_local_preference, .value = &one },
	{ .action = &bgp_policy_set_link_bandwidth, .value = &bandwidths[0] },
	{ .action = &bgp_policy_set_link_bandwidth, .value = &bandwidths[1] },
};

/* A condition does not hold, an action changes nothing. No path of a table is without one. */
static bool without_neighbor(size_t at)
{
	const struct policy_condition_type *condition = neighbor_clauses[at].condition;
	const struct policy_action_type *action = neighbor_clauses[at].action;
	const void *value = neighbor_clauses[at].value;
	struct attr *before, *after;
	bool ok = true;

	route_new(KIND_IPV4, SAFI_UNICAST);
	/* an interface to ask for, and a path that is the best one */
	route.stored.nh_ifindex = 1;
	aspath_unintern(&route.stored.aspath);
	route.stored.aspath = as_path("65001 65002", true);
	bgp_path_info_flags_copy(&route.path,
				 &(struct bgp_path_info){ .flags = BGP_PATH_COPY_OF_SELECTED });
	route.path.peer = NULL;
	bgp_attr_working_copy(&route.working, &route.stored);
	bgp_policy_object_over(&route.obj, route.dest, &route.path, NULL, NULL, &route.working);
	if (condition && holds(condition, value))
		ok = fault("%s holds", condition->name);
	if (action) {
		before = bgp_attr_intern(&route.working);
		bgp_attr_working_copy(&route.working, before);
		change(action, value);
		after = bgp_attr_intern(&route.working);
		if (after != before)
			ok = fault("%s changes the route", action->name);
		bgp_attr_unintern(&after);
		bgp_attr_unintern(&before);
		route.working = (struct attr){};
	}
	ask_end();
	route_end();
	return ok;
}

static bool without_neighbors(void)
{
	bool ok = true;

	some_address = address("192.0.2.1");
	every_address = list_of("0.0.0.0/0 ::/0");
	hook_register(bgp_rpki_prefix_status, rpki_status);
	hook_register(bgp_aspa_path_status, aspa_status);
	for (size_t i = 0; i < array_size(neighbor_clauses); i++)
		ok &= without_neighbor(i);
	list_free(&every_address);
	return ok;
}

int main(void)
{
	setup("test bgp policy object");
	check("who sent the route and who gets it", neighbors());
	check("a called statement that accepts",
	      called(true, KIND_IPV4) && called(true, KIND_PREFIX_IPV4));
	check("a called statement that does not",
	      called(false, KIND_IPV4) && called(false, KIND_PREFIX_IPV4));
	check("a clause that needs a neighbor and has none", without_neighbors());
	return finish();
}
