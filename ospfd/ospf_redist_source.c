// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which route of a prefix ospfd announces, of those that zebra gave it for
 * redistribution
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "table.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_redist_source.h"
#include "ospfd/ospf_zebra.h"

/* zebra gives one route in the place of the other */
static bool same_place(const struct ospf_given_route *a, const struct ospf_given_route *b)
{
	return a->numbered_table == b->numbered_table &&
	       (!a->numbered_table || a->instance == b->instance);
}

static bool same_route(const struct ospf_given_route *a, const struct ospf_given_route *b)
{
	return same_place(a, b) && a->type == b->type && a->instance == b->instance;
}

/* The default route has a type of its own, but a numbered table is named by its instance. */
static bool is_of(const struct ospf_given_route *route, uint8_t type, unsigned short instance)
{
	return (route->numbered_table ? ZEBRA_ROUTE_TABLE_DIRECT : route->type) == type &&
	       route->instance == instance;
}

static bool goes_before(const struct ospf_given_route *a, const struct ospf_given_route *b)
{
	if (a->numbered_table != b->numbered_table)
		return b->numbered_table;
	return a->instance < b->instance;
}

/* Whether the redistribution accepts the route. ei is as if it was the source. */
static bool is_accepted_as(struct ospf *ospf, struct prefix_ipv4 p,
			   const struct ospf_given_route *route, struct external_info *ei)
{
	*ei = (struct external_info){
		.ospf = ospf,
		.type = route->type,
		.instance = route->instance,
		.p = p,
		.ifindex = route->ifindex,
		.nexthop = route->nexthop,
		.tag = route->tag,
		.orig_tag = route->tag,
		.metric = route->metric,
	};

	return ospf_redistribute_check(ospf, ei, NULL);
}

static bool is_accepted(struct ospf *ospf, struct prefix_ipv4 p,
			const struct ospf_given_route *route)
{
	struct external_info ei;

	return is_accepted_as(ospf, p, route, &ei);
}

/* The number of the source among the routes of the prefix, a darr that has one. */
static unsigned int source_of(struct ospf *ospf, struct prefix_ipv4 p,
			      const struct ospf_given_route *routes)
{
	unsigned int source = 0;
	bool accepted = false;

	for (unsigned int i = 0; i < darr_len(routes); i++) {
		bool this_one = is_accepted(ospf, p, &routes[i]);

		if (i &&
		    (this_one == accepted ? !goes_before(&routes[i], &routes[source]) : accepted))
			continue;
		source = i;
		accepted = this_one;
	}
	return source;
}

/* The route that is announced, or would be if its redistribution accepted it. */
static bool source_now(struct ospf *ospf, struct prefix_ipv4 p, struct ospf_given_route *route)
{
	const struct external_info *ei;
	const struct ospf_external *ext;
	struct listnode *node;

	for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
		if (!ospf->external[type])
			continue;
		for (ALL_LIST_ELEMENTS_RO(ospf->external[type], node, ext)) {
			ei = ospf_external_info_lookup(ospf, type, ext->instance, &p);
			/* that of the setting is not from zebra */
			if (!ei || ei->default_always)
				continue;
			*route = (struct ospf_given_route){
				.type = type,
				.instance = ext->instance,
				.numbered_table = ei->numbered_table,
				.ifindex = ei->ifindex,
				.nexthop = ei->nexthop,
				.tag = ei->orig_tag,
				.metric = ei->metric,
				.told = ei->told,
			};
			return true;
		}
	}
	return false;
}

/* The routes that wait for the prefix leave the table, a darr that is the caller's. */
static struct ospf_given_route *waiting_take(struct ospf *ospf, struct prefix_ipv4 p)
{
	struct route_node *rn = route_node_lookup(ospf->redist_waiting, (struct prefix *)&p);
	struct ospf_given_route *routes;

	if (!rn)
		return NULL;
	routes = rn->info;
	rn->info = NULL;
	route_unlock_node(rn);
	route_unlock_node(rn);
	return routes;
}

static void waiting_put(struct ospf *ospf, struct prefix_ipv4 p, struct ospf_given_route *routes)
{
	if (!darr_len(routes)) {
		darr_free(routes);
		return;
	}
	/* the lock of the lookup is that of the content */
	route_node_get(ospf->redist_waiting, (struct prefix *)&p)->info = routes;
}

/*
 * The routes, a darr that has one, are all that the prefix has. stays is the one
 * among them that is the source up to now, NULL if that is none of them.
 */
static void settle(struct ospf *ospf, struct prefix_ipv4 p, struct ospf_given_route *routes,
		   const struct ospf_given_route *stays)
{
	unsigned int number = source_of(ospf, p, routes);
	const struct ospf_given_route source = routes[number];

	darr_remove(routes, number);
	waiting_put(ospf, p, routes);
	if (!stays || !same_route(stays, &source))
		ospf_redistributed_route_set(ospf, p, &source);
	ospf_default_ask_again(ospf);
}

void ospf_redist_source_given(struct ospf *ospf, struct prefix_ipv4 p,
			      const struct ospf_given_route *route)
{
	struct ospf_given_route *routes;
	struct ospf_given_route now;
	bool stays;

	/* there is one of the own table at most */
	if (!route->numbered_table && !ospf->redist[ZEBRA_ROUTE_TABLE_DIRECT]) {
		ospf_redistributed_route_set(ospf, p, route);
		return;
	}

	routes = waiting_take(ospf, p);
	for (unsigned int i = 0; i < darr_len(routes); i++)
		if (same_place(&routes[i], route)) {
			darr_remove(routes, i);
			break;
		}
	stays = source_now(ospf, p, &now) && !same_place(&now, route);
	if (stays)
		*darr_append(routes) = now;
	*darr_append(routes) = *route;
	settle(ospf, p, routes, stays ? &now : NULL);
}

bool ospf_redist_source_ended(struct ospf *ospf, struct prefix_ipv4 p,
			      const struct ospf_given_route *route)
{
	struct ospf_given_route *routes = waiting_take(ospf, p);
	struct ospf_given_route now;

	if (!routes)
		return false;
	for (unsigned int i = 0; i < darr_len(routes); i++)
		if (same_route(&routes[i], route)) {
			darr_remove(routes, i);
			waiting_put(ospf, p, routes);
			ospf_default_ask_again(ospf);
			return true;
		}
	if (!source_now(ospf, p, &now) || !same_route(&now, route)) {
		waiting_put(ospf, p, routes);
		return false;
	}
	settle(ospf, p, routes, NULL);
	return true;
}

bool ospf_redist_source_in_place_of(struct ospf *ospf, struct prefix_ipv4 p,
				    const struct ospf_given_route *route,
				    struct ospf_given_route *before)
{
	struct ospf_given_route *routes = waiting_take(ospf, p);
	const struct ospf_given_route *each;
	bool found = source_now(ospf, p, before) && same_place(before, route);

	darr_foreach_p (routes, each)
		if (same_place(each, route)) {
			*before = *each;
			found = true;
		}
	waiting_put(ospf, p, routes);
	return found;
}

/* The prefixes that a route waits for, a darr: what is done for one can change the table. */
static struct prefix_ipv4 *prefixes_waited_for(const struct ospf *ospf)
{
	struct prefix_ipv4 *prefixes = NULL;
	struct route_node *rn;

	for (rn = route_top(ospf->redist_waiting); rn; rn = route_next(rn))
		if (rn->info)
			prefix_copy(darr_append(prefixes), &rn->p);
	return prefixes;
}

void ospf_redist_source_withdrawn(struct ospf *ospf, uint8_t type, unsigned short instance)
{
	struct prefix_ipv4 *prefixes = prefixes_waited_for(ospf);
	struct ospf_given_route *routes;
	struct ospf_given_route now;
	const struct prefix_ipv4 *p;

	darr_foreach_p (prefixes, p) {
		routes = waiting_take(ospf, *p);
		for (unsigned int i = darr_len(routes); i-- > 0;)
			if (is_of(&routes[i], type, instance))
				darr_remove(routes, i);
		if (darr_len(routes) && source_now(ospf, *p, &now) && is_of(&now, type, instance))
			settle(ospf, *p, routes, NULL);
		else
			waiting_put(ospf, *p, routes);
	}
	if (darr_len(prefixes))
		ospf_default_ask_again(ospf);
	darr_free(prefixes);
}

void ospf_redist_source_again(struct ospf *ospf)
{
	struct prefix_ipv4 *prefixes = prefixes_waited_for(ospf);
	struct ospf_given_route *routes;
	struct ospf_given_route now;
	const struct prefix_ipv4 *p;
	bool stays;

	darr_foreach_p (prefixes, p) {
		routes = waiting_take(ospf, *p);
		stays = source_now(ospf, *p, &now);
		if (stays)
			*darr_append(routes) = now;
		settle(ospf, *p, routes, stays ? &now : NULL);
	}
	darr_free(prefixes);
}

void ospf_redist_source_forget_old(struct ospf *ospf)
{
	struct prefix_ipv4 *prefixes = prefixes_waited_for(ospf);
	struct ospf_given_route *routes;
	const struct prefix_ipv4 *p;

	darr_foreach_p (prefixes, p) {
		routes = waiting_take(ospf, *p);
		for (unsigned int i = darr_len(routes); i-- > 0;)
			if (zclient_told_before(routes[i].told))
				darr_remove(routes, i);
		waiting_put(ospf, *p, routes);
	}
	if (darr_len(prefixes))
		ospf_default_ask_again(ospf);
	darr_free(prefixes);
}

bool ospf_redist_source_waiting_lets_default(struct ospf *ospf,
					     const struct external_info *default_ei)
{
	const struct ospf_given_route *routes, *route;
	struct prefix_ipv4 p;
	struct external_info ei;
	struct route_node *rn;

	for (rn = route_top(ospf->redist_waiting); rn; rn = route_next(rn)) {
		routes = rn->info;
		prefix_copy(&p, &rn->p);
		darr_foreach_p (routes, route) {
			if (route->type == ZEBRA_ROUTE_OSPF)
				continue;
			/* with the tag that its redistribution gives it */
			(void)is_accepted_as(ospf, p, route, &ei);
			if (!ospf_external_info_apply_default_routemap(ospf, &ei, default_ei))
				continue;
			route_unlock_node(rn);
			return true;
		}
	}
	return false;
}

void ospf_redist_source_init(struct ospf *ospf)
{
	ospf->redist_waiting = route_table_init();
}

void ospf_redist_source_finish(struct ospf *ospf)
{
	const struct prefix_ipv4 none = { .family = AF_INET };
	struct prefix_ipv4 *prefixes;
	struct ospf_given_route *routes;
	struct ospf_given_route now;
	const struct prefix_ipv4 *p;

	prefixes = prefixes_waited_for(ospf);
	darr_foreach_p (prefixes, p) {
		routes = waiting_take(ospf, *p);
		darr_free(routes);
	}
	darr_free(prefixes);

	/* the end of its redistribution would bring the one of the setting back */
	if (source_now(ospf, none, &now) && now.numbered_table)
		ospf_external_info_delete(ospf, now.type, now.instance, none);
}
