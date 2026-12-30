// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of isisd against the policies that the converter makes of
 * them (tests/lib/policy_old_new.h): the verdict, and what a redistributed
 * route is announced with.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "isisd/isisd.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_routemap.h"

#include "tests/isisd/test_common.h"
#include "tests/lib/policy_old_new.h"

enum field { PREFIX, TAG, METRIC, FIELDS };

static uint32_t *numbers;
static struct prefix *prefixes[2];

static void values_drop(void)
{
	darr_free(numbers);
	darr_free(prefixes[0]);
	darr_free(prefixes[1]);
}

static void values_next(const struct old_new_values *values)
{
	const struct prefix *prefix;

	values_drop();
	numbers = values_edges(values, 90);
	assert(str2prefix("203.0.113.0/24", darr_append(prefixes[0])));
	assert(str2prefix("2001:db8:c::/48", darr_append(prefixes[1])));
	darr_foreach_p (values->prefixes, prefix)
		*darr_append(prefixes[prefix->family == AF_INET6]) = *prefix;
}

static bool is_place(enum policy_place place)
{
	return place == POLICY_PLACE_ISIS_REDISTRIBUTE;
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	if (field == PREFIX)
		return darr_len(prefixes[ask->family == POLICY_FAMILY_IPV6_UNICAST]);
	return 1 + darr_len(numbers);
}

/* The policies as a place holds them. */
static struct policy_chain *chain_of(const struct old_new_ask *ask)
{
	const char *names[] = { ask->map };

	return policy_chain_hold_names(POLICY_STATEMENT, names, array_size(names));
}

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	const struct prefix *prefix =
		&prefixes[ask->family == POLICY_FAMILY_IPV6_UNICAST][choice[PREFIX]];
	struct policy_chain *chain = chain_of(ask);
	/* as isis_redist_update_ext_reach() gives it, with the metric of the configuration */
	struct isis_ext_info was = {
		.origin = ZEBRA_ROUTE_STATIC,
		.metric = choice[METRIC] ? numbers[choice[METRIC] - 1] : 10,
		.distance = 115,
		.tag = choice[TAG] ? numbers[choice[TAG] - 1] : 0,
	};
	struct isis_ext_info object = was;
	struct policy_result result = {};
	int entry;

	if (tell)
		printfrr("      route %pFX metric %u tag %u\n", prefix, was.metric, was.tag);
	old->accept = route_map_apply_ext(ask->old, prefix, &was, &was, &entry) == RMAP_PERMITMATCH;
	old->entry = old->accept && entry < 65536 ? entry : 0;
	new->accept = isis_redistribute_policy(chain, prefix, &object, &result);
	policy_chain_release(chain);
	if (new->accept && result.decider == POLICY_DECIDER_ENTRY && old->entry)
		new->entry = strtoul(policy_statement_entry_name(ask->new, result.entry), NULL, 10);
	if (tell)
		printfrr("        old metric %u, new metric %u\n", was.metric, object.metric);
	if (!old->accept || !new->accept)
		return true;
	return was.metric == object.metric && was.tag == object.tag &&
	       was.distance == object.distance && was.origin == object.origin;
}

OLD_NEW_SCHEMA(zebra_clauses, "frr-zebra-route-map");
OLD_NEW_SCHEMA(bgp_clauses, "frr-bgp-route-map");
OLD_NEW_SCHEMA(ospf_clauses, "frr-ospf-route-map");
OLD_NEW_SCHEMA(ospf6_clauses, "frr-ospf6-route-map");
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info, &frr_filter_info, &frr_route_map_info, &zebra_clauses,	   &bgp_clauses,
	&ospf_clauses, &ospf6_clauses,	 &pim_clauses,	      &render_policy_info,
};

static const struct old_new_daemon daemon_isis = {
	.policy = &isis_policy_daemon,
	.modules = modules,
	.module_count = array_size(modules),
	.fields = FIELDS,
	.has = is_place,
	.begin = values_next,
	.count = field_count,
	.route = route_ask,
};

int main(void)
{
	master = event_master_create("test isis policy old new");
	old_new_begin(master, &daemon_isis);
	isis_master_init(master);
	isis_route_map_init();
	check("every route is decided and changed alike", old_new_run(&daemon_isis));
	values_drop();
	old_new_end();
	return rows_failed;
}
