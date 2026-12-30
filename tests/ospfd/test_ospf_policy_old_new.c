// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of ospfd against the policies that the converter makes of
 * them (tests/lib/policy_old_new.h): the verdict, and what a redistributed
 * route is announced with.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "libospf.h"
#include "privs.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_routemap_nb.h"

#include "tests/lib/policy_old_new.h"

/* need these to link in libfrrospf */
struct zebra_privs_t ospfd_privs = {};
struct event_loop *master;

enum field { PREFIX, NEXT_HOP, INTERFACE, TAG, METRIC, FIELDS };

static uint32_t *numbers;
static struct prefix *prefixes;
/* the first is one, the second none */
static struct in_addr *next_hops;
static struct interface **interfaces;
static struct ospf ospf;

static void values_drop(void)
{
	darr_free(numbers);
	darr_free(prefixes);
	darr_free(next_hops);
	darr_free(interfaces);
}

static void values_next(const struct old_new_values *values)
{
	const struct ipaddr *address;
	const struct prefix *prefix;
	char **word;

	values_drop();
	numbers = values_edges(values, 90);
	assert(str2prefix("203.0.113.0/24", darr_append(prefixes)));
	darr_foreach_p (values->prefixes, prefix)
		if (prefix->family == AF_INET)
			*darr_append(prefixes) = *prefix;
	darr_append(next_hops)->s_addr = htonl(0xc0000201);
	darr_append(next_hops)->s_addr = INADDR_ANY;
	darr_foreach_p (values->addresses, address)
		if (IS_IPADDR_V4(address))
			*darr_append(next_hops) = address->ipaddr_v4;
	darr_foreach_p (values->words, word)
		if (value_interface(*word))
			*darr_append(interfaces) = value_interface(*word);
}

static bool is_place(enum policy_place place)
{
	return place == POLICY_PLACE_OSPF_REDISTRIBUTE || place == POLICY_PLACE_OSPF_DEFAULT;
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	switch ((enum field)field) {
	case PREFIX:
		return darr_len(prefixes);
	case NEXT_HOP:
		return darr_len(next_hops);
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

/* It wrapped around, and what was below 0 became the highest one. */
static struct old_new_meant wrapped = { "a sum of the metric that stops at 0 or at 16777215" };

static struct old_new_meant *const all_meant[] = { &wrapped };

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	struct policy_statement *chain[] = { ask->new };
	const struct prefix *prefix = &prefixes[choice[PREFIX]];
	struct external_info ei = { .ospf = &ospf, .type = ZEBRA_ROUTE_STATIC };
	struct ospf_route_map_object was = { .ei = &ei, .max_metric = OSPF_LS_INFINITY };
	struct ospf_policy_object object;
	struct policy_result result = {};
	struct policy_route asked;
	int32_t metric, type;
	int entry;

	ei.nexthop = next_hops[choice[NEXT_HOP]];
	ei.ifindex = choice[INTERFACE] ? interfaces[choice[INTERFACE] - 1]->ifindex : 0;
	ei.tag = ei.orig_tag = choice[TAG] ? numbers[choice[TAG] - 1] : 0;
	/* zebra gives any number */
	ei.metric = choice[METRIC] ? numbers[choice[METRIC] - 1] : 10;
	/* as ospf_route_map_object_init() */
	was.tag = ei.orig_tag;
	was.route_map_set.metric = was.route_map_set.metric_type = -1;
	old->accept = route_map_apply_ext(ask->old, prefix, &was, &was, &entry) == RMAP_PERMITMATCH;
	old->entry = old->accept && entry < 65536 ? entry : 0;

	object = (struct ospf_policy_object){
		.vrf_id = VRF_DEFAULT,
		.ifindex = ei.ifindex,
		.blackhole = !ei.nexthop.s_addr && !ei.ifindex,
		.table_metric = ei.metric,
		.default_metric = metric_value(&ospf, ei.type, ei.instance),
		.tag = ei.orig_tag,
	};
	if (ei.nexthop.s_addr) {
		SET_IPADDR_V4(&object.next_hop);
		object.next_hop.ipaddr_v4 = ei.nexthop;
	}
	asked = (struct policy_route){ .family = ask->family,
				       .prefix = prefix,
				       .match = &object,
				       .set = &object,
				       .ops = &ospf_policy_route_ops };
	new->accept = policy_apply(chain, 1, &asked, &result);
	if (new->accept && result.decider == POLICY_DECIDER_ENTRY && old->entry)
		new->entry = strtoul(policy_statement_entry_name(ask->new, result.entry), NULL, 10);
	metric = object.has_metric ? (int32_t)object.metric : -1;
	/* EXTERNAL_METRIC_TYPE_1 is 0 */
	type = (int32_t)object.metric_type - 1;
	if (tell)
		printfrr("      route %pFX by %pI4 on %u tag %u metric %u\n        old metric %d type %d tag %u\n        new metric %d type %d tag %u\n",
			 prefix, &ei.nexthop, ei.ifindex, ei.tag, ei.metric,
			 was.route_map_set.metric, was.route_map_set.metric_type, was.tag, metric,
			 type, object.tag);
	/* what it sets goes with the question about a default route */
	if (!old->accept || !new->accept || ask->place == POLICY_PLACE_OSPF_DEFAULT)
		return true;
	if (was.route_map_set.metric != metric &&
	    metric_sum_leaves(ask->old, ei.metric, 0, OSPF_LS_INFINITY)) {
		wrapped.routes++;
		metric = was.route_map_set.metric;
	}
	return was.route_map_set.metric == metric && was.route_map_set.metric_type == type &&
	       was.tag == object.tag;
}

OLD_NEW_SCHEMA(zebra_clauses, "frr-zebra-route-map");
OLD_NEW_SCHEMA(bgp_clauses, "frr-bgp-route-map");
OLD_NEW_SCHEMA(ospf6_clauses, "frr-ospf6-route-map");
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info,	     &frr_filter_info, &frr_route_map_info, &frr_ospf_route_map_info,
	&zebra_clauses,	     &bgp_clauses,     &ospf6_clauses,	    &pim_clauses,
	&render_policy_info,
};

static const struct old_new_daemon daemon_ospf = {
	.policy = &ospf_policy_daemon,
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
	master = event_master_create("test ospf policy old new");
	old_new_begin(master, &daemon_ospf);
	ospf_master_init(master);
	ospf_route_map_init();
	ospf.vrf_id = VRF_DEFAULT;
	ospf.default_metric = -1;
	check("every route is decided and changed alike", old_new_run(&daemon_ospf));
	values_drop();
	old_new_end();
	return rows_failed;
}
