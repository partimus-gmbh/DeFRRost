// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospfd asks the policies and the sets of prefixes that a place holds by
 * name. A redistribution has what an accept leaves of the route as zebra gave
 * it, and nothing of a reject. The policy of the default route reads a route
 * with the values of its own redistribution and gives it none. A set answers
 * an area about a route and an interface about a neighbor, which is a host.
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

#include "ospfd/ospfd.h"
#include "ospfd/ospf_abr.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_zebra.h"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static uint32_t *number(uint32_t value)
{
	uint32_t *number = ospf_policy_value_new(sizeof(*number));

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

enum { ZEBRA_TAG = 5, EARLIER_TAG = 9 };

static struct external_info ei;

/* What a redistribution writes about ei: nothing where the values of the caller are there. */
struct answer {
	bool accept;
	struct route_map_set_values set;
	route_tag_t tag;
};

static struct answer redistributed(const char *name)
{
	struct answer answer = { .set = { .metric = 1000, .metric_type = 1000 }, .tag = 1000 };
	struct policy_chain *chain = chain_of(name);
	struct policy_result result;

	answer.accept = ospf_redistribute_policy(chain, &ei, &answer.set, &answer.tag, &result);
	/* nobody reads the result */
	if (result.accept != answer.accept ||
	    ospf_redistribute_policy(chain, &ei, &answer.set, &answer.tag, NULL) != answer.accept)
		answer.tag = 2000;
	policy_chain_release(chain);
	return answer;
}

static bool is(struct answer answer, bool accept, int metric, int metric_type, route_tag_t tag)
{
	if (answer.accept == accept && answer.set.metric == metric &&
	    answer.set.metric_type == metric_type && answer.tag == tag)
		return true;
	printf("   accept %d, metric %d, type %d, tag %u\n", answer.accept, answer.set.metric,
	       answer.set.metric_type, (unsigned int)answer.tag);
	return false;
}

static bool default_originated(const char *name)
{
	struct policy_chain *chain = chain_of(name);
	bool accept = ospf_default_originate_policy(chain, &ei, NULL);

	policy_chain_release(chain);
	return accept;
}

/* An entry that sets all, of a type, and what is behind it. */
static void define_sets(const char *name, enum policy_type entry, enum policy_type behind)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "sets", entry);
	(void)policy_builder_action(builder, &ospf_policy_set_metric, number(0));
	(void)policy_builder_action(builder, &ospf_policy_set_metric_type, number(1));
	(void)policy_builder_action(builder, &ospf_policy_set_tag, number(7));
	(void)policy_builder_default(builder, behind);
	define(name, builder);
}

static void define_tag(const char *name, route_tag_t tag)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "tag", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf_policy_tag, number(tag));
	define(name, builder);
}

/* A next hop, an interface and a metric of the table that a policy reads. */
static void define_route(void)
{
	struct policy_builder *builder = policy_builder_new();
	struct ipaddr *address = ospf_policy_value_new(sizeof(*address));

	assert(!str2ipaddr("192.0.2.1", address));
	policy_builder_entry(builder, "route", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf_policy_next_hop_address, address);
	(void)policy_builder_action(builder, &ospf_policy_add_metric, number(3));
	policy_builder_entry(builder, "blackhole", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf_policy_next_hop_blackhole, NULL);
	define("ROUTE", builder);
}

static void chain_cases(void)
{
	struct external_info before;

	define_sets("SETS", POLICY_ACCEPT, POLICY_REJECT);
	check("redistribute: an accept gives what the policy sets, a metric of 0 too",
	      is(redistributed("SETS"), true, 0, EXTERNAL_METRIC_TYPE_1, 7));
	define_tag("ZEBRA", ZEBRA_TAG);
	check("redistribute: without an action the route has the tag of zebra and no metric",
	      is(redistributed("ZEBRA"), true, -1, -1, ZEBRA_TAG));
	define_tag("EARLIER", EARLIER_TAG);
	check("redistribute: a condition does not read the tag of an earlier walk",
	      is(redistributed("EARLIER"), false, 1000, 1000, 1000));
	define_sets("LATER", POLICY_NEXT_ENTRY, POLICY_REJECT);
	check("redistribute: a reject behind a change writes nothing",
	      is(redistributed("LATER"), false, 1000, 1000, 1000));
	check("redistribute: a name that nothing defines rejects",
	      is(redistributed("ABSENT"), false, 1000, 1000, 1000));

	define_route();
	check("redistribute: a policy reads the next hop and the metric of the table",
	      is(redistributed("ROUTE"), true, 13, -1, ZEBRA_TAG));
	ei.nexthop.s_addr = INADDR_ANY;
	check("redistribute: a route without a next hop and an interface is a blackhole",
	      is(redistributed("ROUTE"), true, -1, -1, ZEBRA_TAG));
	ei.ifindex = 3;
	check("redistribute: one with an interface is none",
	      is(redistributed("ROUTE"), false, 1000, 1000, 1000));

	before = ei;
	check("default: a condition reads the tag that the redistribution gave",
	      default_originated("EARLIER") && !default_originated("ZEBRA"));
	check("default: the route is the same behind a policy that sets",
	      default_originated("SETS") && !default_originated("LATER") &&
		      !memcmp(&before, &ei, sizeof(ei)));
	check("default: a name that nothing defines rejects", !default_originated("ABSENT"));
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
	"10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/24", "10.1.2.16/28", "10.1.2.3/32",
	"10.1.2.4/32", "10.0.0.0/8",  "10.2.0.0/16", "0.0.0.0/0",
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
	bool area;

	assert(str2prefix(text, &prefix));
	area = ospf_abr_prefixes_permit(prefixes, (struct prefix_ipv4 *)&prefix);
	/* a neighbor is asked about as a host */
	if (prefix.prefixlen == IPV4_MAX_BITLEN &&
	    ospf_neighbor_prefixes_permit(prefixes, prefix.u.prefix4) != area) {
		printf("   %s: a neighbor has another answer\n", text);
		failed++;
	}
	return area;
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
	static struct ospf ospf = { .vrf_id = VRF_DEFAULT, .default_metric = -1 };

	master = event_master_create(NULL);
	cmd_init(1);
	ospf_master_init(master);
	ei = (struct external_info){
		.ospf = &ospf,
		.type = ZEBRA_ROUTE_STATIC,
		.metric = 10,
		.tag = EARLIER_TAG,
		.orig_tag = ZEBRA_TAG,
	};
	assert(str2prefix_ipv4("10.0.0.0/24", &ei.p));
	inet_aton("192.0.2.1", &ei.nexthop);

	chain_cases();
	prefixes_cases();
	policy_config_end();
	return failed ? 1 : 0;
}
