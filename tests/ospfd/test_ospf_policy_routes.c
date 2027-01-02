// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospfd keeps of the policy of a redistribution and of the one that says
 * whether the default route is originated. The route of a redistribution has
 * what the last accept set and nothing of an earlier one or of a reject. The
 * policy of the default route is a condition on the routes it is asked about:
 * it changes neither them nor the default route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "log.h"
#include "printfrr.h"
#include "privs.h"
#include "policy_config.h"
#include "table.h"
#include "vrf.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_policy_bind.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_zebra.h"

#define ROUTE_METRIC 10
#define ROUTE_TAG    5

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

/* how the policy goes on behind the entry with the changes */
enum end { ACCEPTS, REJECTS, GONE, ENDS };

static const char *const end_names[ENDS] = {
	[ACCEPTS] = "an accept",
	[REJECTS] = "a reject behind the changes",
	[GONE] = "a policy that nothing defines",
};

#define MAP   "MAP"
#define UNSET -1

/* What the policy changes, UNSET for nothing. The type is 1 or 2. */
struct changes {
	int metric;
	int metric_type;
	int tag;
};

static void *number(int value)
{
	uint32_t *number = ospf_policy_value_new(sizeof(*number));

	*number = value;
	return number;
}

static struct policy_body *body_of(const struct changes *changes, enum end end)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "changes",
			     end == ACCEPTS ? POLICY_ACCEPT : POLICY_NEXT_ENTRY);
	if (changes->metric != UNSET)
		(void)policy_builder_action(builder, &ospf_policy_set_metric,
					    number(changes->metric));
	if (changes->metric_type != UNSET)
		(void)policy_builder_action(builder, &ospf_policy_set_metric_type,
					    number(changes->metric_type));
	if (changes->tag != UNSET)
		(void)policy_builder_action(builder, &ospf_policy_set_tag, number(changes->tag));
	(void)policy_builder_default(builder, POLICY_REJECT);
	return policy_builder_finish(builder);
}

/* A commit after which the policy MAP is this. */
static void policy_make(const struct changes *changes, enum end end)
{
	policy_commit_begin();
	if (end == GONE)
		policy_config_undefine(policy_config_find(POLICY_STATEMENT, MAP));
	else
		policy_config_statement_set(policy_config_define(POLICY_STATEMENT, MAP),
					    body_of(changes, end), NULL);
	policy_config_settle();
	policy_commit_end();
}

/* NULL: zebra says nothing new of the route */
static struct external_info *route_told(struct ospf *ospf, uint8_t type, const char *prefix,
					route_tag_t tag)
{
	struct in_addr nexthop = { .s_addr = INADDR_ANY };
	struct prefix_ipv4 p;

	assert(str2prefix_ipv4(prefix, &p));
	return ospf_external_info_add(ospf, type, 0, p, 0, nexthop, tag, ROUTE_METRIC);
}

static struct external_info *route_add(struct ospf *ospf, uint8_t type, const char *prefix)
{
	return route_told(ospf, type, prefix, ROUTE_TAG);
}

static bool has(const struct external_info *ei, int metric, int metric_type, route_tag_t tag)
{
	if (ROUTEMAP_METRIC(ei) == metric && ROUTEMAP_METRIC_TYPE(ei) == metric_type &&
	    ei->tag == tag)
		return true;
	printf("   metric %d, type %d, tag %u, expected %d, %d, %u\n", ROUTEMAP_METRIC(ei),
	       ROUTEMAP_METRIC_TYPE(ei), (unsigned int)ei->tag, metric, metric_type,
	       (unsigned int)tag);
	return false;
}

/* The redistribution asks MAP, which is this now, about the route. */
static bool redistributed(struct ospf *ospf, struct external_info *ei,
			  const struct changes *changes, enum end end, int *changed)
{
	policy_make(changes, end);
	ospf_policy_bind(&ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0)->policy, MAP);
	return ospf_redistribute_check(ospf, ei, changed);
}

static const struct changes all_sets = { 100, 1, 7 };
static const struct changes other_sets = { 33, 2, 8 };
static const struct changes none = { UNSET, UNSET, UNSET };

static void check_redistribution(struct ospf *ospf)
{
	static const struct changes zero = { 0, UNSET, UNSET };
	struct external_info *ei = route_add(ospf, ZEBRA_ROUTE_STATIC, "10.150.0.0/24");
	struct ospf_redist *red = ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0);
	struct external_info before;
	char what[128];
	int changed = 0;
	bool ok;

	ok = redistributed(ospf, ei, &all_sets, ACCEPTS, &changed);
	check("an accept gives the route what the policy sets",
	      ok && changed && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7));

	memcpy(&before, ei, sizeof(before));
	ok = redistributed(ospf, ei, &all_sets, ACCEPTS, &changed);
	check("the same accept again changes nothing",
	      ok && !changed && !memcmp(ei, &before, sizeof(before)));

	for (int end = REJECTS; end < ENDS; end++) {
		ok = !redistributed(ospf, ei, &other_sets, end, &changed);
		snprintfrr(what, sizeof(what), "%s leaves the route alone", end_names[end]);
		check(what, ok && !changed && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7) &&
				    !memcmp(ei, &before, sizeof(before)));
		/* what the next case starts from */
		redistributed(ospf, ei, &all_sets, ACCEPTS, NULL);
	}

	ok = redistributed(ospf, ei, &zero, ACCEPTS, NULL);
	check("a metric of 0 is a metric", ok && has(ei, 0, -1, ROUTE_TAG));

	redistributed(ospf, ei, &all_sets, ACCEPTS, NULL);
	ok = redistributed(ospf, ei, &none, ACCEPTS, &changed);
	check("a policy without a change gives the route its own values",
	      ok && changed && has(ei, -1, -1, ROUTE_TAG));

	redistributed(ospf, ei, &all_sets, ACCEPTS, NULL);
	ospf_policy_bind(&red->policy, NULL);
	ok = ospf_redistribute_check(ospf, ei, &changed);
	check("without a policy the route has its own values", ok && has(ei, -1, -1, ROUTE_TAG));
	check("a route that loses its policy is told as changed", changed);
	ospf_redistribute_check(ospf, ei, &changed);
	check("a route without a policy is told as unchanged", !changed);
}

/* zebra gives the route another tag while a policy sets one */
static void check_zebra_tag(struct ospf *ospf)
{
	static const char prefix[] = "10.152.0.0/24";
	static const struct changes tag_ten = { UNSET, UNSET, 10 };
	struct external_info *ei = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 1);
	struct external_info *told;
	bool ok;

	ok = redistributed(ospf, ei, &tag_ten, ACCEPTS, NULL) && has(ei, -1, -1, 10);
	told = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 1);
	check("the same tag of zebra is nothing new under a policy that sets one", ok && !told);
	if (told)
		ei = told;

	/* the policy has set it again */
	redistributed(ospf, ei, &tag_ten, ACCEPTS, NULL);
	told = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 10);
	check("a new tag of zebra is new, also the one that the policy sets", told);
	if (told)
		ei = told;
	ospf_policy_bind(&ospf_redist_lookup(ospf, ZEBRA_ROUTE_STATIC, 0)->policy, NULL);
	ok = ospf_redistribute_check(ospf, ei, NULL);
	check("without the policy the route has the new tag", ok && has(ei, -1, -1, 10));
}

static void check_default(struct ospf *ospf)
{
	struct external_info *ei, *default_ei;
	struct external_info before, default_before;
	struct ospf_redist *red;
	char what[128];
	bool ok;

	ospf->default_originate = DEFAULT_ORIGINATE_ZEBRA;
	ei = route_add(ospf, ZEBRA_ROUTE_STATIC, "10.151.0.0/24");
	default_ei = route_add(ospf, DEFAULT_ROUTE, "0.0.0.0/0");
	red = ospf_redist_add(ospf, DEFAULT_ROUTE, 0);
	assert(ei && default_ei);

	/* the route has values of its own redistribution */
	redistributed(ospf, ei, &all_sets, ACCEPTS, NULL);
	memcpy(&before, ei, sizeof(before));
	memcpy(&default_before, default_ei, sizeof(default_before));
	ospf_policy_bind(&ospf_redist_lookup(ospf, ZEBRA_ROUTE_STATIC, 0)->policy, NULL);

	for (int end = 0; end < ENDS; end++) {
		policy_make(&other_sets, end);
		ospf_policy_bind(&red->policy, MAP);
		ok = ospf_external_info_apply_default_routemap(ospf, ei, default_ei) ==
		     (end == ACCEPTS);
		snprintfrr(what, sizeof(what), "default: %s leaves the route alone",
			   end_names[end]);
		check(what, ok && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7) &&
				    !memcmp(ei, &before, sizeof(before)));
		snprintfrr(what, sizeof(what), "default: %s leaves the default route alone",
			   end_names[end]);
		check(what, !memcmp(default_ei, &default_before, sizeof(default_before)));
		memcpy(ei, &before, sizeof(before));
	}
	ospf_policy_bind(&red->policy, NULL);
}

/* An instance with a number asks the policy of its default route too. */
static void check_default_of_instance(void)
{
	struct ospf *ospf = ospf_new_alloc(3, VRF_DEFAULT_NAME);
	struct external_info *ei, *default_ei;

	ospf->default_originate = DEFAULT_ORIGINATE_ZEBRA;
	ei = route_add(ospf, ZEBRA_ROUTE_STATIC, "10.153.0.0/24");
	default_ei = route_add(ospf, DEFAULT_ROUTE, "0.0.0.0/0");
	assert(ei && default_ei);
	ospf_policy_bind(&ospf_redist_add(ospf, DEFAULT_ROUTE, 0)->policy, MAP);
	policy_make(&none, REJECTS);
	check("default: an instance with a number asks the policy",
	      !ospf_external_info_apply_default_routemap(ospf, ei, default_ei));
	policy_make(&none, ACCEPTS);
	check("default: and follows an accept",
	      ospf_external_info_apply_default_routemap(ospf, ei, default_ei));
}

/* A commit after which MAP accepts the routes that have the tag. */
static void policy_for_tag(route_tag_t tag)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "tag", POLICY_ACCEPT);
	policy_builder_condition(builder, &ospf_policy_tag, number(tag));
	(void)policy_builder_default(builder, POLICY_REJECT);
	policy_commit_begin();
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, MAP),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_commit_end();
}

/* The default route is there while a route of any instance is accepted, wherever it stands. */
static void check_default_of_all_instances(void)
{
	static const unsigned short instances[] = { 1, 2, 3 };
	struct ospf *ospf = ospf_new_alloc(4, VRF_DEFAULT_NAME);
	struct external_info *default_ei;
	struct in_addr nexthop = { .s_addr = INADDR_ANY };
	struct route_node *nodes[array_size(instances)];
	struct prefix_ipv4 p;
	unsigned int locks;
	bool there, ok = true, locked = true;

	ospf->default_originate = DEFAULT_ORIGINATE_ZEBRA;
	default_ei = route_add(ospf, DEFAULT_ROUTE, "0.0.0.0/0");
	assert(default_ei && str2prefix_ipv4("10.154.0.0/24", &p));
	ospf_policy_bind(&ospf_redist_add(ospf, DEFAULT_ROUTE, 0)->policy, MAP);
	/* the tag of a route is the number of its instance */
	for (size_t i = 0; i < array_size(instances); i++) {
		(void)ospf_external_info_add(ospf, ZEBRA_ROUTE_TABLE, instances[i], p, 0, nexthop,
					     instances[i], ROUTE_METRIC);
		nodes[i] = route_node_lookup(ospf_external_lookup(ospf, ZEBRA_ROUTE_TABLE,
								  instances[i])
						     ->external_info,
					     (struct prefix *)&p);
		assert(nodes[i]);
	}

	for (size_t i = 0; i < array_size(instances); i++) {
		policy_for_tag(instances[i]);
		locks = route_node_get_lock_count(nodes[i]);
		there = ospf_external_default_routemap_apply_walk(ospf,
								  ospf->external[ZEBRA_ROUTE_TABLE],
								  default_ei);
		if (!there)
			printf("   the route of instance %u alone is accepted, no default route\n",
			       instances[i]);
		ok = ok && there;
		locked = locked && route_node_get_lock_count(nodes[i]) == locks;
	}
	check("default: one instance of a type that accepts is enough", ok);
	check("default: the question holds no route", locked);
	policy_for_tag(99);
	check("default: no instance accepts",
	      !ospf_external_default_routemap_apply_walk(ospf, ospf->external[ZEBRA_ROUTE_TABLE],
							 default_ei));
	for (size_t i = 0; i < array_size(instances); i++)
		route_unlock_node(nodes[i]);
}

int main(int argc, char **argv)
{
	struct ospf *ospf;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf_master_init(master);
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);

	check_redistribution(ospf);
	check_zebra_tag(ospf);
	check_default(ospf);
	check_default_of_instance();
	check_default_of_all_instances();
	return failed ? 1 : 0;
}
