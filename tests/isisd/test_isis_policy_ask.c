// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What isisd asks the policies and the sets of prefixes that a place holds by
 * name. A redistribution has what an accept leaves of its copy of the route,
 * for both families. A set answers remote LFA about the ID of a router, which
 * is a host.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "plist.h"
#include "policy_check.h"
#include "policy_config.h"
#include "policy_prefix_set.h"
#include "qobj.h"

#include "isisd/isisd.h"
#include "isisd/isis_lfa.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"

#include "tests/isisd/test_common.h"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static uint32_t *number(uint32_t value)
{
	uint32_t *number = isis_policy_value_new(sizeof(*number));

	*number = value;
	return number;
}

static void define(const char *name, struct policy_builder *builder)
{
	policy_commit_begin();
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_commit_end();
}

static struct policy_chain *chain_of(const char *name)
{
	return policy_chain_hold_names(POLICY_STATEMENT, &name, 1);
}

static const struct isis_ext_info route = { .origin = ZEBRA_ROUTE_STATIC,
					    .metric = 10,
					    .distance = 115,
					    .tag = 5 };
static struct isis_ext_info info;

static bool redistributed(const char *name, const char *text)
{
	struct policy_chain *chain = chain_of(name);
	struct isis_ext_info again = route;
	struct policy_result result;
	struct prefix prefix;
	bool accept;

	info = route;
	assert(str2prefix(text, &prefix));
	accept = isis_redistribute_policy(chain, &prefix, &info, &result);
	/* nobody reads the result */
	if (result.accept != accept ||
	    isis_redistribute_policy(chain, &prefix, &again, NULL) != accept) {
		printf("   %s: another answer without a result\n", name);
		failed++;
	}
	policy_chain_release(chain);
	return accept;
}

/* The route with this metric, and else as it was. */
static bool is(uint32_t metric)
{
	if (info.metric == metric && info.origin == route.origin &&
	    info.distance == route.distance && info.tag == route.tag && info.table == route.table)
		return true;
	printf("   metric %u, tag %u\n", info.metric, (unsigned int)info.tag);
	return false;
}

static void define_metric(const char *name, uint32_t families, route_tag_t tag, uint32_t metric)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "metric", POLICY_ACCEPT);
	policy_builder_families(builder, families);
	policy_builder_condition(builder, &isis_policy_tag, number(tag));
	(void)policy_builder_action(builder, &isis_policy_set_metric, number(metric));
	define(name, builder);
}

static void chain_cases(void)
{
	static const char v4[] = "10.1.0.0/16", v6[] = "2001:db8:1::/48";
	struct policy_builder *builder = policy_builder_new();

	define_metric("IPV4", 1U << POLICY_FAMILY_IPV4_UNICAST, route.tag, 0);
	define_metric("IPV6", 1U << POLICY_FAMILY_IPV6_UNICAST, route.tag, 77);
	check("redistribute: an accept gives what the policy sets, a metric of 0 too",
	      redistributed("IPV4", v4) && is(0));
	check("redistribute: an entry for IPv6 is for the routes of IPv6 alone",
	      redistributed("IPV6", v6) && is(77) && !redistributed("IPV6", v4) &&
		      !redistributed("IPV4", v6));
	(void)policy_builder_default(builder, POLICY_ACCEPT);
	define("ALL", builder);
	check("redistribute: without an action the route is the same",
	      redistributed("ALL", v4) && is(route.metric));
	define_metric("OTHER", 1U << POLICY_FAMILY_IPV4_UNICAST, route.tag + 1, 77);
	check("redistribute: a route that no entry takes is rejected", !redistributed("OTHER", v4));
	check("redistribute: a name that nothing defines rejects", !redistributed("ABSENT", v4));
}

/* An entry of a set of prefixes, and of a list with the same meaning. */
static const struct form {
	const char *prefix;
	enum policy_prefix_type type;
	uint8_t min, max;
	uint8_t ge, le;
} forms[] = {
	{ "10.1.0.0/16", POLICY_PREFIX_EXACT },
	{ "10.1.0.0/16", POLICY_PREFIX_ORLONGER, .le = 32 },
	{ "10.1.0.0/16", POLICY_PREFIX_LONGER, .ge = 17 },
	{ "10.1.0.0/16", POLICY_PREFIX_THROUGH, .max = 24, .le = 24 },
	{ "10.1.0.0/16", POLICY_PREFIX_RANGE, .min = 24, .max = 28, .ge = 24, .le = 28 },
	{ "10.1.2.3/32", POLICY_PREFIX_EXACT },
	{ "0.0.0.0/0", POLICY_PREFIX_ORLONGER, .le = 32 },
};

/* what is asked, with and without the bits of a host */
static const char *const asked[] = {
	"10.1.2.3/32",
	"10.1.2.4/32",
	"10.2.0.1/32",
	"0.0.0.0/32",
};

static struct policy_config *prefixes_new(const char *name, const struct form *form)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct policy_config *config;
	struct prefix prefix;

	if (form) {
		assert(str2prefix(form->prefix, &prefix));
		assert(policy_prefix_builder_add(builder, &prefix, form->type, form->min,
						 form->max));
	}
	policy_commit_begin();
	config = policy_config_define(POLICY_PREFIXES, name);
	policy_config_prefixes_set(config, policy_prefix_builder_finish(builder, NULL));
	policy_config_settle();
	policy_commit_end();
	return config;
}

static bool takes(struct policy_config *prefixes, const char *text)
{
	struct prefix prefix;

	assert(str2prefix(text, &prefix));
	return isis_rlfa_prefixes_permit(prefixes, &prefix.u.prefix4);
}

static void prefixes_cases(void)
{
	struct policy_object *absent = policy_object_hold_name(POLICY_PREFIXES, 0,
							       POLICY_SPACE_CONFIG, "ABSENT");
	unsigned int taken = 0, left = 0;
	bool same = true;

	for (size_t i = 0; i < array_size(forms); i++) {
		struct orf_prefix orf = { .seq = 5, .ge = forms[i].ge, .le = forms[i].le };
		struct policy_config *set = prefixes_new("SET", &forms[i]);
		char name[] = "list";
		struct prefix_list *list;
		struct prefix prefix;

		assert(str2prefix(forms[i].prefix, &orf.p));
		assert(prefix_bgp_orf_set(name, AFI_IP, &orf, 1, 1) == CMD_SUCCESS);
		list = prefix_bgp_orf_lookup(AFI_IP, name);
		for (size_t k = 0; k < array_size(asked); k++) {
			bool answer = takes(set, asked[k]);

			assert(str2prefix(asked[k], &prefix));
			if (answer)
				taken++;
			else
				left++;
			if (answer != (prefix_list_apply(list, &prefix) == PREFIX_PERMIT)) {
				printf("   entry %zu, %s: %s\n", i, asked[k],
				       answer ? "taken" : "left");
				same = false;
			}
		}
		prefix_bgp_orf_remove_all(AFI_IP, name);
	}
	printf("   %u taken, %u left\n", taken, left);
	check("prefixes: a set takes what a prefix list with the same entry permits",
	      same && taken && left);
	check("prefixes: no filter takes every one", takes(NULL, asked[0]));
	check("prefixes: a name that nothing defines takes none",
	      !takes(policy_config_of(absent), asked[0]));
	check("prefixes: a set without an entry takes none",
	      !takes(prefixes_new("EMPTY", NULL), asked[0]));
	policy_object_release(absent);
}

int main(int argc, char **argv)
{
	qobj_init();
	cmd_init(1);
	master = event_master_create("test isis policy ask");
	isis_master_init(master);

	chain_cases();
	prefixes_cases();
	policy_config_end();
	return failed ? 1 : 0;
}
