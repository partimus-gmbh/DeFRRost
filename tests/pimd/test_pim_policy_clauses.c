// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions of pimd and pim6d for a policy. The program has no address
 * family of its own: a group and a source say theirs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"

#include "pimd/pim_policy_clauses.h"
#include "tests/lib/policy_rows.h"

static const struct flow {
	const char *source, *group;
} flows[] = {
	{ "192.0.2.1", "232.1.1.1" },
	/* (*,G) */
	{ "0.0.0.0", "239.1.1.1" },
	{ "2001:db8::1", "ff3e::1" },
	{ "::", "ff0e::1" },
};

static struct prefix prefix;
static struct prefix_sg sg;
static struct pim_policy_object object = { .sg = &sg };

static void flow_new(const struct flow *flow)
{
	memset(&sg, 0, sizeof(sg));
	assert(!str2ipaddr(flow->source, &sg.src) && !str2ipaddr(flow->group, &sg.grp));
	sg.family = ipaddr_family(&sg.src);
}

static bool holds(const struct policy_condition_type *type, const void *value)
{
	return type->holds(value, &prefix, &object);
}

static bool addresses(void)
{
	struct ipaddr source, group;
	bool ok = true;

	for (size_t f = 0; f < array_size(flows); f++)
		for (size_t a = 0; a < array_size(flows); a++) {
			flow_new(&flows[f]);
			memset(&source, 0, sizeof(source));
			memset(&group, 0, sizeof(group));
			assert(!str2ipaddr(flows[a].source, &source));
			assert(!str2ipaddr(flows[a].group, &group));
			if (holds(&pim_policy_source_address, &source) != (a == f) ||
			    holds(&pim_policy_group_address, &group) != (a == f) ||
			    holds(&pim_policy_source_address, &group) ||
			    holds(&pim_policy_group_address, &source))
				ok = fault("(%s, %s), asked (%s, %s)", flows[f].source,
					   flows[f].group, flows[a].source, flows[a].group);
		}
	return ok;
}

/* An entry takes each address below its prefix, whatever lengths it names. */
static bool lists(void)
{
	static const struct {
		const char *prefix;
		enum policy_prefix_type type;
		/* the flows whose source and whose group it takes, as bits */
		unsigned int sources, groups;
	} asked[] = {
		{ "192.0.2.0/24", POLICY_PREFIX_ORLONGER, 1, 0 },
		{ "192.0.2.0/24", POLICY_PREFIX_EXACT, 1, 0 },
		{ "232.0.0.0/8", POLICY_PREFIX_EXACT, 0, 1 },
		{ "224.0.0.0/4", POLICY_PREFIX_ORLONGER, 0, 3 },
		{ "0.0.0.0/0", POLICY_PREFIX_ORLONGER, 3, 3 },
		{ "2001:db8::/32", POLICY_PREFIX_EXACT, 4, 0 },
		{ "ff00::/8", POLICY_PREFIX_ORLONGER, 0, 12 },
		{ "::/0", POLICY_PREFIX_ORLONGER, 12, 12 },
		{ NULL, 0, 0, 0 },
	};
	struct policy_prefix_list list;
	bool ok = true;

	for (size_t a = 0; a < array_size(asked); a++) {
		list = list_of(asked[a].prefix, asked[a].type);
		for (size_t f = 0; f < array_size(flows); f++) {
			flow_new(&flows[f]);
			if (holds(&pim_policy_source_prefix_list, &list) !=
				    !!(asked[a].sources & 1U << f) ||
			    holds(&pim_policy_group_prefix_list, &list) !=
				    !!(asked[a].groups & 1U << f))
				ok = fault("(%s, %s), list %s", flows[f].source, flows[f].group,
					   asked[a].prefix ?: "without content");
		}
		list_end(&list);
	}
	return ok;
}

static bool interfaces(void)
{
	static const char *const names[] = { "eth1", "eth10", "eth2" };
	struct interface ifs[2] = { { .name = "eth1" }, { .name = "eth2" } };
	bool ok = true;

	flow_new(&flows[0]);
	for (unsigned int in = 0; in < 3; in++)
		for (unsigned int source = 0; source < 3; source++)
			for (size_t a = 0; a < array_size(names); a++) {
				object.interface = in < 2 ? &ifs[in] : NULL;
				object.source_interface = source < 2 ? &ifs[source] : NULL;
				if (holds(&pim_policy_interface, names[a]) !=
					    (in < 2 && a == in * 2) ||
				    holds(&pim_policy_source_interface, names[a]) !=
					    (source < 2 && a == source * 2))
					ok = fault("in on %u, source on %u, asked %s", in, source,
						   names[a]);
			}
	return ok;
}

static bool as_checked(void)
{
	static const enum policy_place places[] = { POLICY_PLACE_MULTICAST_FILTER };

	return rows_as_checked(places, array_size(places), pim_policy_condition_types, NULL);
}

int main(void)
{
	check("a source and a group, by family", addresses());
	check("a list of sources and of groups, by family", lists());
	check("the interfaces, by name", interfaces());
	check("a row for each leaf that the check takes", as_checked());
	return rows_failed;
}
