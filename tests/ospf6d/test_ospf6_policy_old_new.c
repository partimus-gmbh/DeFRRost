// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of ospf6d against the policies that the converter makes of
 * them (tests/lib/policy_old_new.h): the verdict, and what a redistributed
 * route is announced with.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "libospf.h"
#include "privs.h"

#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6_routemap_nb.h"

#include "tests/lib/policy_old_new.h"

/* need these to link in libospf6 */
struct zebra_privs_t ospf6d_privs = {};
struct event_loop *master;

enum field { PREFIX, INTERFACE, TAG, METRIC, FIELDS };

static uint32_t *numbers;
static struct prefix *prefixes;
static struct interface **interfaces;
static struct ospf6 ospf6_instance;

static void values_drop(void)
{
	darr_free(numbers);
	darr_free(prefixes);
	darr_free(interfaces);
}

static void values_next(const struct old_new_values *values)
{
	const struct prefix *prefix;
	char **word;

	values_drop();
	numbers = values_edges(values, 90);
	assert(str2prefix("2001:db8:c::/48", darr_append(prefixes)));
	darr_foreach_p (values->prefixes, prefix)
		if (prefix->family == AF_INET6)
			*darr_append(prefixes) = *prefix;
	darr_foreach_p (values->words, word)
		if (value_interface(*word))
			*darr_append(interfaces) = value_interface(*word);
}

static bool is_place(enum policy_place place)
{
	return place == POLICY_PLACE_OSPF6_REDISTRIBUTE;
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	switch ((enum field)field) {
	case PREFIX:
		return darr_len(prefixes);
	case INTERFACE:
		return 1 + darr_len(interfaces);
	case TAG:
	case METRIC:
		return 1 + darr_len(numbers);
	case FIELDS:
		break;
	}
	return 1;
}

/* It stopped at 1, and a metric above the highest one was cut before the sum. */
static struct old_new_meant stopped = { "a sum of the metric that stops at 0 or at 16777215" };

static struct old_new_meant *const all_meant[] = { &stopped };

/* The policies as a place holds them. */
static struct policy_chain *chain_of(const struct old_new_ask *ask)
{
	const char *names[] = { ask->map };

	return policy_chain_hold_names(POLICY_STATEMENT, names, array_size(names));
}

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	struct policy_chain *chain = chain_of(ask);
	const struct prefix *prefix = &prefixes[choice[PREFIX]];
	struct ospf6_external_info info = {};
	struct ospf6_policy_object object;
	struct policy_result result = {};
	struct ospf6_route was = {};
	uint32_t cost;
	int entry;

	/* as ospf6_asbr_redistribute_add() */
	was.route_option = &info;
	was.ospf6 = &ospf6_instance;
	was.path.redistribute_cost = choice[METRIC] ? numbers[choice[METRIC] - 1] : 10;
	info.ifindex = choice[INTERFACE] ? interfaces[choice[INTERFACE] - 1]->ifindex : 0;
	info.tag = choice[TAG] ? numbers[choice[TAG] - 1] : 0;
	new->accept = ospf6_redistribute_policy(chain, &ospf6_instance, prefix, info.ifindex,
						info.tag, was.path.redistribute_cost, &object,
						&result);
	policy_chain_release(chain);
	old->accept = route_map_apply_ext(ask->old, prefix, &was, &was, &entry) == RMAP_PERMITMATCH;
	old->entry = old->accept && entry < 65536 ? entry : 0;

	if (new->accept && result.decider == POLICY_DECIDER_ENTRY && old->entry)
		new->entry = strtoul(policy_statement_entry_name(ask->new, result.entry), NULL, 10);
	/* the caller takes 0 for a cost that nobody set */
	cost = object.has_metric ? object.metric : 0;
	if (tell)
		printfrr("      route %pFX on %u tag %u metric %u\n        old metric %u type %u tag %u forwarding %pI6\n        new metric %u type %u tag %u forwarding %pI6\n",
			 prefix, object.ifindex, choice[TAG] ? numbers[choice[TAG] - 1] : 0,
			 object.table_metric, was.path.cost, was.path.metric_type, info.tag,
			 &info.forwarding, cost, object.metric_type, object.tag,
			 &object.forwarding);
	if (!old->accept || !new->accept)
		return true;
	if (was.path.cost != cost &&
	    metric_sum_leaves(ask->old, object.table_metric, 1, OSPF_LS_INFINITY)) {
		stopped.routes++;
		cost = was.path.cost;
	}
	return was.path.cost == cost && was.path.metric_type == object.metric_type &&
	       info.tag == object.tag && IPV6_ADDR_SAME(&info.forwarding, &object.forwarding);
}

OLD_NEW_SCHEMA(zebra_clauses, "frr-zebra-route-map");
OLD_NEW_SCHEMA(bgp_clauses, "frr-bgp-route-map");
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info,
	&frr_filter_info,
	&frr_route_map_info,
	&frr_ospf_route_map_info,
	&frr_ospf6_route_map_info,
	&zebra_clauses,
	&bgp_clauses,
	&pim_clauses,
	&render_policy_info,
};

static const struct old_new_daemon daemon_ospf6 = {
	.policy = &ospf6_policy_daemon,
	.modules = modules,
	.module_count = array_size(modules),
	.meant = all_meant,
	.meant_count = array_size(all_meant),
	.fields = FIELDS,
	.has = is_place,
	.begin = values_next,
	.count = field_count,
	.route = route_ask,
};

int main(void)
{
	master = event_master_create("test ospf6 policy old new");
	old_new_begin(master, &daemon_ospf6);
	ospf6_master_init(master);
	/* the node of the commands that ospf6_asbr_init() installs */
	ospf6_top_init();
	ospf6_asbr_init();
	ospf6_routemap_init();
	ospf6_instance.vrf_id = VRF_DEFAULT;
	check("every route is decided and changed alike", old_new_run(&daemon_ospf6));
	values_drop();
	old_new_end();
	return rows_failed;
}
