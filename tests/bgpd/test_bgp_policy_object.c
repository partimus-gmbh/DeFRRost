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
#include "bgpd/bgp_community.h"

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

/* A number, a part of the attribute, the color beside it and the next hop. */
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

int main(void)
{
	setup("test bgp policy object");
	check("who sent the route and who gets it", neighbors());
	check("a called statement that accepts",
	      called(true, KIND_IPV4) && called(true, KIND_PREFIX_IPV4));
	check("a called statement that does not",
	      called(false, KIND_IPV4) && called(false, KIND_PREFIX_IPV4));
	return finish();
}
