// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of pimd and pim6d against the policies that the converter
 * makes of them (tests/lib/policy_old_new.h): the verdict. Built once for each
 * daemon.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the object of a clause is private to the file */
#include "pimd/pim_routemap.c"

#include "policy_chain.h"
#include "policy_check.h"

#include "pimd/pim_filter.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_policy_ask.h"
#include "pimd/pim_policy_clauses.h"

#include "tests/lib/policy_old_new.h"

/* pim_util.c wants it, nothing here does */
struct pim_router *router;

enum field { SOURCE, GROUP, INTERFACE, SOURCE_INTERFACE, FIELDS };

/* the first source is one, the second none */
static struct ipaddr *sources, *group_addresses;
static struct interface **interfaces;

static void values_drop(void)
{
	darr_free(sources);
	darr_free(group_addresses);
	darr_free(interfaces);
}

static void values_next(const struct old_new_values *values)
{
	static const char *const plains[] = {
#if PIM_IPV == 4
		"198.51.100.1",
		"0.0.0.0",
		"239.9.9.9",
#else
		"2001:db8:9::1",
		"::",
		"ff1e::99",
#endif
	};
	const struct ipaddr *address;
	char **word;

	values_drop();
	assert(!str2ipaddr(plains[0], darr_append(sources)));
	assert(!str2ipaddr(plains[1], darr_append(sources)));
	assert(!str2ipaddr(plains[2], darr_append(group_addresses)));
	darr_foreach_p (values->addresses, address) {
		if (ipaddr_family(address) != PIM_AF)
			continue;
		*darr_append(sources) = *address;
		*darr_append(group_addresses) = *address;
	}
	darr_foreach_p (values->words, word)
		if (value_interface(*word))
			*darr_append(interfaces) = value_interface(*word);
}

static bool is_place(enum policy_place place)
{
	return place == POLICY_PLACE_MULTICAST_FILTER;
}

/* a daemon has the joins of its family alone */
static bool is_family(enum policy_family family)
{
	return family ==
	       (PIM_IPV == 4 ? POLICY_FAMILY_IPV4_MULTICAST : POLICY_FAMILY_IPV6_MULTICAST);
}

static unsigned int field_count(const struct old_new_ask *ask, unsigned int field)
{
	switch ((enum field)field) {
	case SOURCE:
		return darr_len(sources);
	case GROUP:
		return darr_len(group_addresses);
	case INTERFACE:
	case SOURCE_INTERFACE:
		return 1 + darr_len(interfaces);
	case FIELDS:
		break;
	}
	return 1;
}

static bool route_ask(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new)
{
	const char *const names[] = { ask->map };
	struct prefix_sg sg = {
		.family = PIM_AF,
		.prefixlen = PIM_MAX_BITLEN,
		.src = sources[choice[SOURCE]],
		.grp = group_addresses[choice[GROUP]],
	};
	const pim_sgaddr addresses = {
#if PIM_IPV == 4
		.src = sg.src.ipaddr_v4,
		.grp = sg.grp.ipaddr_v4,
#else
		.src = sg.src.ipaddr_v6,
		.grp = sg.grp.ipaddr_v6,
#endif
	};
	struct interface *in = choice[INTERFACE] ? interfaces[choice[INTERFACE] - 1] : NULL;
	struct interface *from = choice[SOURCE_INTERFACE]
					 ? interfaces[choice[SOURCE_INTERFACE] - 1]
					 : NULL;
	const struct prefix prefix = { .family = PIM_AF };
	struct pim_rmap_info info;
	struct policy_chain *chain;

	/* a source or a group that is none is turned away before any map */
	if (!pim_filter_match(&(struct pim_filter_ref){}, &addresses, in, from))
		return true;
	info = (struct pim_rmap_info){ .sg = &sg, .interface = in, .source_interface = from };
	old->accept = route_map_apply(ask->old, &prefix, &info) == RMAP_PERMITMATCH;
	chain = policy_chain_hold_names(POLICY_STATEMENT, names, 1);
	new->accept = pim_policy_ask_filter(chain, &sg, in, from);
	policy_chain_release(chain);
	if (tell)
		printfrr("      source %pIA group %pIA on %s from %s\n", &sg.src, &sg.grp,
			 in ? in->name : "-", from ? from->name : "-");
	return true;
}

OLD_NEW_SCHEMA(zebra_clauses, "frr-zebra-route-map");
OLD_NEW_SCHEMA(bgp_clauses, "frr-bgp-route-map");
OLD_NEW_SCHEMA(ospf_clauses, "frr-ospf-route-map");
OLD_NEW_SCHEMA(ospf6_clauses, "frr-ospf6-route-map");
/* lib has the functions of its nodes */
OLD_NEW_SCHEMA(pim_clauses, "frr-pim-route-map");

static const struct frr_yang_module_info *const modules[] = {
	&frr_vrf_info, &frr_filter_info, &frr_route_map_info, &pim_clauses,	   &zebra_clauses,
	&bgp_clauses,  &ospf_clauses,	 &ospf6_clauses,      &render_policy_info,
};

static const struct old_new_daemon daemon_pim = {
	.policy = &pim_policy_daemon,
	.modules = modules,
	.module_count = array_size(modules),
	.fields = FIELDS,
	.has = is_place,
	.has_family = is_family,
	.begin = values_next,
	.count = field_count,
	.route = route_ask,
};

int main(void)
{
	struct event_loop *loop = event_master_create("test pim policy old new");

	old_new_begin(loop, &daemon_pim);
	pim_route_map_init();
	check("every route is decided and changed alike", old_new_run(&daemon_pim));
	values_drop();
	old_new_end();
	return rows_failed;
}
