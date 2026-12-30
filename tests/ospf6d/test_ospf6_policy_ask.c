// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospf6d asks the policies and the sets of prefixes that a place holds by
 * name. A redistribution has what an accept leaves of the route as zebra gave
 * it. A set answers an area about a route and an interface about an address of
 * its own, which has the bits of a host.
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
#include "privs.h"
#include "vrf.h"

#include "libospf.h"
#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_area.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_policy_clauses.h"

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static uint32_t *number(uint32_t value)
{
	uint32_t *number = ospf6_policy_value_new(sizeof(*number));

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

#define ZEBRA_TAG    5
#define TABLE_METRIC 10

static struct ospf6_policy_object object;

static bool redistributed(const char *name)
{
	static const struct ospf6 ospf6 = { .vrf_id = VRF_DEFAULT };
	struct policy_chain *chain = chain_of(name);
	struct ospf6_policy_object again;
	struct policy_result result;
	struct prefix prefix;
	bool accept;

	assert(str2prefix("2001:db8:1::/48", &prefix));
	accept = ospf6_redistribute_policy(chain, &ospf6, &prefix, 3, ZEBRA_TAG, TABLE_METRIC,
					   &object, &result);
	/* nobody reads the result */
	if (result.accept != accept ||
	    ospf6_redistribute_policy(chain, &ospf6, &prefix, 3, ZEBRA_TAG, TABLE_METRIC, &again,
				      NULL) != accept) {
		printf("   %s: another answer without a result\n", name);
		failed++;
	}
	policy_chain_release(chain);
	return accept;
}

static bool is(bool has_metric, uint32_t metric, uint8_t metric_type, route_tag_t tag)
{
	if (object.has_metric == has_metric && object.metric == metric &&
	    object.metric_type == metric_type && object.tag == tag)
		return true;
	printf("   has metric %d, metric %u, type %u, tag %u\n", object.has_metric, object.metric,
	       object.metric_type, (unsigned int)object.tag);
	return false;
}

static void chain_cases(void)
{
	struct policy_builder *builder = policy_builder_new();
	struct in6_addr *forwarding = ospf6_policy_value_new(sizeof(*forwarding));
	struct in6_addr address;

	assert(inet_pton(AF_INET6, "2001:db8::7", &address) == 1);
	*forwarding = address;
	policy_builder_entry(builder, "sets", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf6_policy_tag, number(ZEBRA_TAG));
	(void)policy_builder_action(builder, &ospf6_policy_set_metric, number(0));
	(void)policy_builder_action(builder, &ospf6_policy_set_metric_type, number(1));
	(void)policy_builder_action(builder, &ospf6_policy_set_tag, number(7));
	(void)policy_builder_action(builder, &ospf6_policy_set_forwarding_address, forwarding);
	define("SETS", builder);
	check("redistribute: an accept gives what the policy sets, a metric of 0 too",
	      redistributed("SETS") && is(true, 0, 1, 7) &&
		      IPV6_ADDR_SAME(&object.forwarding, &address));

	builder = policy_builder_new();
	(void)policy_builder_default(builder, POLICY_ACCEPT);
	define("ALL", builder);
	check("redistribute: without an action the route has the tag of zebra and no metric",
	      redistributed("ALL") && is(false, 0, 0, ZEBRA_TAG) &&
		      IN6_IS_ADDR_UNSPECIFIED(&object.forwarding));

	builder = policy_builder_new();
	policy_builder_entry(builder, "sum", POLICY_ACCEPT);
	(void)policy_builder_action(builder, &ospf6_policy_add_metric, number(3));
	define("SUM", builder);
	check("redistribute: a policy adds to the metric of the table",
	      redistributed("SUM") && is(true, TABLE_METRIC + 3, 0, ZEBRA_TAG));

	builder = policy_builder_new();
	policy_builder_entry(builder, "tag", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf6_policy_tag, number(ZEBRA_TAG + 1));
	define("OTHER", builder);
	check("redistribute: a route that no entry takes is rejected", !redistributed("OTHER"));
	check("redistribute: a name that nothing defines rejects", !redistributed("ABSENT"));
}

/* An entry of a set of prefixes, and of a list with the same meaning. */
static const struct form {
	const char *prefix;
	enum policy_prefix_type type;
	uint8_t min, max;
	uint8_t ge, le;
} forms[] = {
	{ "2001:db8:1::/48", POLICY_PREFIX_EXACT },
	{ "2001:db8:1::/48", POLICY_PREFIX_ORLONGER, .le = 128 },
	{ "2001:db8:1::/48", POLICY_PREFIX_LONGER, .ge = 49 },
	{ "2001:db8:1::/48", POLICY_PREFIX_THROUGH, .max = 64, .le = 64 },
	{ "2001:db8:1::/48", POLICY_PREFIX_RANGE, .min = 64, .max = 80, .ge = 64, .le = 80 },
	{ "2001:db8:1:2::/64", POLICY_PREFIX_EXACT },
	{ "::/0", POLICY_PREFIX_ORLONGER, .le = 128 },
};

/* what is asked, with and without the bits of a host */
static const char *const asked[] = {
	"2001:db8:1::/48",     "2001:db8:1:2::/64", "2001:db8:1:2::1/64", "2001:db8:1:2::1/128",
	"2001:db8:1:2:3::/80", "2001:db8::/32",	    "2001:db8:2::/48",	  "::/0",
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
	return ospf6_area_prefixes_permit(prefixes, &prefix);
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
		assert(prefix_bgp_orf_set(name, AFI_IP6, &orf, 1, 1) == CMD_SUCCESS);
		list = prefix_bgp_orf_lookup(AFI_IP6, name);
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
		prefix_bgp_orf_remove_all(AFI_IP6, name);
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
	master = event_master_create(NULL);
	cmd_init(1);
	ospf6_master_init(master);

	chain_cases();
	prefixes_cases();
	policy_config_end();
	return failed ? 1 : 0;
}
