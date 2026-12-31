// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospf6d keeps of the policy of a redistribution: the route in its
 * external table has what the last accept set, a metric of 0 too, and nothing
 * of an earlier one. A route that the policy rejects is not in the table,
 * whatever was set before the reject. Nor is the route of another source that
 * the prefix had before: zebra tells of the one that has the place now.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "policy_config.h"
#include "policy_object.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "zclient.h"

#include "libospf.h"
#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_zebra.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_area.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_policy_bind.h"
#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6d.h"

#define ROUTE_METRIC 10
#define ROUTE_TAG    5

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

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

/* What the policy changes, UNSET and NULL for nothing. */
struct changes {
	int metric;
	int metric_type;
	int tag;
	const char *forwarding;
};

static void *number(int value)
{
	uint32_t *number = ospf6_policy_value_new(sizeof(*number));

	*number = value;
	return number;
}

static struct policy_body *body_of(const struct changes *changes, enum end end)
{
	struct policy_builder *builder = policy_builder_new();
	struct in6_addr *address;

	policy_builder_entry(builder, "changes",
			     end == ACCEPTS ? POLICY_ACCEPT : POLICY_NEXT_ENTRY);
	if (changes->metric != UNSET)
		(void)policy_builder_action(builder, &ospf6_policy_set_metric,
					    number(changes->metric));
	if (changes->metric_type != UNSET)
		(void)policy_builder_action(builder, &ospf6_policy_set_metric_type,
					    number(changes->metric_type));
	if (changes->tag != UNSET)
		(void)policy_builder_action(builder, &ospf6_policy_set_tag, number(changes->tag));
	if (changes->forwarding) {
		address = ospf6_policy_value_new(sizeof(*address));
		assert(inet_pton(AF_INET6, changes->forwarding, address) == 1);
		(void)policy_builder_action(builder, &ospf6_policy_set_forwarding_address, address);
	}
	(void)policy_builder_default(builder, POLICY_REJECT);
	return policy_builder_finish(builder);
}

static void policy_becomes(const struct changes *changes, enum end end)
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

/* The route that the redistribution leaves in the external table by this policy, NULL for none. */
static struct ospf6_route *redistributed(struct ospf6 *ospf6, const struct changes *changes,
					 enum end end)
{
	struct prefix p;

	policy_becomes(changes, end);
	assert(str2prefix("2001:db8:1::/48", &p));
	ospf6_asbr_redistribute_add(DEFAULT_ROUTE, 0, &p, 0, NULL, ROUTE_TAG, ospf6, ROUTE_METRIC);
	return ospf6_route_lookup(&p, ospf6->external_table);
}

static bool forwards_to(const struct ospf6_route *route, const char *address)
{
	const struct ospf6_external_info *info = route->route_option;
	struct in6_addr wanted;

	assert(inet_pton(AF_INET6, address, &wanted) == 1);
	return IN6_ARE_ADDR_EQUAL(&info->forwarding, &wanted);
}

static bool has(const struct ospf6_route *route, uint32_t cost, uint8_t metric_type,
		route_tag_t tag)
{
	const struct ospf6_external_info *info;

	if (!route) {
		printf("   no route\n");
		return false;
	}
	info = route->route_option;
	if (route->path.cost == cost && route->path.metric_type == metric_type && info->tag == tag)
		return true;
	printf("   cost %u, type %u, tag %u\n", route->path.cost, route->path.metric_type,
	       (unsigned int)info->tag);
	return false;
}

/* What zebra says of a prefix. */
enum word {
	/* redistributed without a policy */
	STATIC,
	/* redistributed by the policy */
	KERNEL_ACCEPTED,
	KERNEL_REFUSED,
	KERNEL_UNDEFINED,
	/* not redistributed, on its way when that ended */
	CONNECTED,
	/* the route that it told of last is gone */
	TAKEN_BACK,
	WORDS,
};

static const int type_of[WORDS] = {
	[STATIC] = ZEBRA_ROUTE_STATIC,	       [KERNEL_ACCEPTED] = ZEBRA_ROUTE_KERNEL,
	[KERNEL_REFUSED] = ZEBRA_ROUTE_KERNEL, [KERNEL_UNDEFINED] = ZEBRA_ROUTE_KERNEL,
	[CONNECTED] = ZEBRA_ROUTE_CONNECT,     [TAKEN_BACK] = ZEBRA_ROUTE_SYSTEM,
};

/* The type that is in the external table behind each word is that of the last one. */
static bool sources_follow(struct ospf6 *ospf6, const enum word *words, int count)
{
	static const struct changes changes = { UNSET, UNSET, UNSET };
	const struct ospf6_route *route;
	enum word told = TAKEN_BACK;
	struct prefix p;
	int has, wanted;

	assert(str2prefix("2001:db8:2::/48", &p));
	for (int i = 0; i < count; i++) {
		if (words[i] == TAKEN_BACK) {
			ospf6_asbr_redistribute_remove(type_of[told], 0, &p, ospf6);
		} else {
			policy_becomes(&changes, words[i] == KERNEL_REFUSED	? REJECTS
						 : words[i] == KERNEL_UNDEFINED ? GONE
										: ACCEPTS);
			ospf6_asbr_redistribute_add(type_of[words[i]], 0, &p, 0, NULL, ROUTE_TAG,
						    ospf6, ROUTE_METRIC);
		}
		told = words[i];

		route = ospf6_route_lookup(&p, ospf6->external_table);
		has = route ? ((const struct ospf6_external_info *)route->route_option)->type
			    : ZEBRA_ROUTE_SYSTEM;
		wanted = told == STATIC || told == KERNEL_ACCEPTED ? type_of[told]
								   : ZEBRA_ROUTE_SYSTEM;
		if (has == wanted)
			continue;
		printf("   words %d %d %d: type %d behind the number %d, wanted %d\n", words[0],
		       words[1], words[2], has, i, wanted);
		return false;
	}
	/* the next words begin with nothing */
	ospf6_asbr_redistribute_remove(type_of[told], 0, &p, ospf6);
	return true;
}

static void source_cases(struct ospf6 *ospf6)
{
	static const int asked[] = { ZEBRA_ROUTE_STATIC, ZEBRA_ROUTE_KERNEL };
	static struct ospf6_redist reds[array_size(asked)];
	enum word words[3];
	bool ok = true;

	/* never connected: what it registers is kept, nothing is sent */
	ospf6_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	ospf6_zclient->sock = -1;
	for (size_t i = 0; i < array_size(asked); i++) {
		ospf6->redist[asked[i]] = list_new();
		listnode_add(ospf6->redist[asked[i]], &reds[i]);
		vrf_bitmap_set(&ospf6_zclient->redist[AFI_IP6][asked[i]], VRF_DEFAULT);
	}
	ospf6_policy_bind(&reds[1].policy, MAP);

	for (int number = 0; ok && number < WORDS * WORDS * WORDS; number++) {
		words[0] = number / WORDS / WORDS;
		words[1] = number / WORDS % WORDS;
		words[2] = number % WORDS;
		ok = sources_follow(ospf6, words, array_size(words));
	}
	check("a prefix has the source that zebra told of last, or none", ok);
}

static bool list_exists(const char *name)
{
	return policy_object_find(POLICY_PREFIXES, 0, POLICY_SPACE_CONFIG, name) ||
	       policy_object_find(POLICY_ACCESS_LIST, AFI_IP6, POLICY_SPACE_CONFIG, name);
}

/* The lists of an area are its own from their configuration to the end of the area. */
static void area_list_cases(struct ospf6 *ospf6)
{
	struct ospf6_area *oa = ospf6_area_create(htonl(1), ospf6, OSPF6_AREA_FMT_DOTTEDQUAD);

	ospf6_prefixes_bind(&oa->prefixes_in, "IN");
	ospf6_prefixes_bind(&oa->prefixes_out, "OUT");
	access_list_bind(&oa->import_list, AFI_IP6, "IMPORT");
	access_list_bind(&oa->export_list, AFI_IP6, "EXPORT");
	ospf6_area_no_config_delete(oa);
	check("an area whose lists nothing defines is configured all the same",
	      listnode_lookup(ospf6->area_list, oa) && list_exists("IN") && list_exists("OUT") &&
		      list_exists("IMPORT") && list_exists("EXPORT"));
	ospf6_area_delete(oa);
	check("the lists of an area end with it", !list_exists("IN") && !list_exists("OUT") &&
							  !list_exists("IMPORT") &&
							  !list_exists("EXPORT"));
}

int main(int argc, char **argv)
{
	static const struct changes sets = { 100, 1, 7, "2001:db8::1" };
	static const struct changes none = { UNSET, UNSET, UNSET };
	static const struct changes zero = { 0, UNSET, UNSET };
	static struct ospf6_redist red = { .dmetric = { .type = 2, .value = 20 } };
	static struct ospf6 ospf6 = { .vrf_id = VRF_DEFAULT, .fd = -1 };
	struct ospf6_route *route;
	char what[128];

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf6_master_init(master);
	/* the node of the commands that ospf6_asbr_init() installs */
	ospf6_top_init();
	ospf6_asbr_init();

	ospf6.name = XSTRDUP(MTYPE_TMP, VRF_DEFAULT_NAME);
	ospf6.area_list = list_new();
	ospf6.lsdb = ospf6_lsdb_create(&ospf6);
	ospf6.lsdb_self = ospf6_lsdb_create(&ospf6);
	ospf6.external_table = OSPF6_ROUTE_TABLE_CREATE(GLOBAL, EXTERNAL_ROUTES);
	ospf6.external_table->scope = &ospf6;
	ospf6.rt_aggr_tbl = route_table_init();
	ospf6.external_id = OSPF6_EXT_INIT_LS_ID;
	ospf6.redist[DEFAULT_ROUTE] = list_new();
	ospf6.redistribute = 1;
	ospf6_policy_bind(&red.policy, MAP);
	listnode_add(ospf6.redist[DEFAULT_ROUTE], &red);

	route = redistributed(&ospf6, &sets, ACCEPTS);
	check("an accept gives the route what the policy sets",
	      has(route, 100, 1, 7) && forwards_to(route, "2001:db8::1"));
	route = redistributed(&ospf6, &none, ACCEPTS);
	check("a policy without a change gives the route its own values",
	      has(route, 20, 2, ROUTE_TAG) && forwards_to(route, "::"));
	check("a metric of 0 is a metric, for a route that is there",
	      has(redistributed(&ospf6, &zero, ACCEPTS), 0, 2, ROUTE_TAG));
	(void)redistributed(&ospf6, &zero, REJECTS);
	check("a metric of 0 is a metric, for a new route",
	      has(redistributed(&ospf6, &zero, ACCEPTS), 0, 2, ROUTE_TAG));
	for (int end = REJECTS; end < ENDS; end++) {
		snprintfrr(what, sizeof(what), "%s takes the route away", end_names[end]);
		check(what,
		      redistributed(&ospf6, &sets, ACCEPTS) && !redistributed(&ospf6, &sets, end));
		snprintfrr(what, sizeof(what), "%s leaves nothing for the next accept",
			   end_names[end]);
		check(what, has(redistributed(&ospf6, &none, ACCEPTS), 20, 2, ROUTE_TAG));
	}
	source_cases(&ospf6);
	area_list_cases(&ospf6);
	return failed ? 1 : 0;
}
