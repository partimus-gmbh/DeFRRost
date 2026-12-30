// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The default route that ospf6d announces: from every state of the setting, the
 * redistribution, the table, the policy and zebra's session each two events
 * behind each other, and after each event the external route and its LSA have
 * the values that the state asks for, whatever way led there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "printfrr.h"
#include "privs.h"
#include "policy_config.h"
#include "policy_object.h"
#include "vrf.h"
#include "zclient.h"

#include "libospf.h"
#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_zebra.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_default.h"
#include "ospf6d/ospf6_policy_bind.h"
#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6d.h"

#define ROUTE_TAG     77
#define OTHER_TAG     88
#define LEARNED_TAG   99
#define SETTING_TAG   0
#define NOT_ANNOUNCED (-1)
#define METRIC_ZEBRA  DEFAULT_DEFAULT_ORIGINATE_METRIC
#define METRIC_ALWAYS DEFAULT_DEFAULT_ALWAYS_METRIC

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static struct prefix default_prefix = { .family = AF_INET6 };
static struct ospf6 ospf6 = { .vrf_id = VRF_DEFAULT, .fd = -1 };
static struct ospf6_redist red = { .dmetric = { .type = -1, .value = -1 } };
static int failed;

enum policy {
	POLICY_IS_NONE,
	POLICY_IS_ROUTE_TAG,
	POLICY_IS_NOT_ROUTE_TAG,
	POLICY_IS_DENY,
	POLICY_IS_MISSING,
	POLICIES
};
static const char *const policy_names[POLICIES] = {
	[POLICY_IS_NONE] = NULL,
	[POLICY_IS_ROUTE_TAG] = "ROUTE-TAG",
	[POLICY_IS_NOT_ROUTE_TAG] = "NOT-ROUTE-TAG",
	[POLICY_IS_DENY] = "DENY",
	[POLICY_IS_MISSING] = "MISSING",
};

/* TABLE_LEARNED is the route that OSPFv3 itself brought into the table. */
enum table { TABLE_EMPTY, TABLE_ROUTE, TABLE_OTHER, TABLE_LEARNED, TABLES };
static const route_tag_t table_tags[TABLES] = { 0, ROUTE_TAG, OTHER_TAG, LEARNED_TAG };

/* What holds outside of ospf6d. */
static struct state {
	int originate;
	bool redistributed;
	enum table table;
	enum policy policy;
	bool session;
	/* the table lost its static route while the session was away */
	bool lost;
} now;

enum happens {
	LINE_NONE,
	LINE_PLAIN,
	LINE_ALWAYS,
	REDISTRIBUTE,
	NO_REDISTRIBUTE,
	TABLE_GETS_ROUTE,
	TABLE_GETS_OTHER,
	TABLE_GETS_LEARNED,
	TABLE_LOSES,
	POLICY_CHANGES,
	SESSION_ENDS = POLICY_CHANGES + POLICIES,
	SESSION_BACK,
	PROCESS_RESET,
	HAPPENS,
};

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static bool policy_accepts(enum policy policy, route_tag_t tag)
{
	switch (policy) {
	case POLICY_IS_NONE:
		return true;
	case POLICY_IS_ROUTE_TAG:
		return tag == ROUTE_TAG;
	case POLICY_IS_NOT_ROUTE_TAG:
		return tag != ROUTE_TAG;
	case POLICY_IS_DENY:
	case POLICY_IS_MISSING:
	case POLICIES:
		break;
	}
	return false;
}

static bool is_static(enum table table)
{
	return table == TABLE_ROUTE || table == TABLE_OTHER;
}

/* The tag that is announced in this state, asked without the way to it. */
static int wanted(const struct state *state)
{
	bool told = is_static(state->table) &&
		    (state->originate == DEFAULT_ORIGINATE_ZEBRA || state->redistributed);

	if (state->originate == DEFAULT_ORIGINATE_NONE)
		return NOT_ANNOUNCED;
	if (told && policy_accepts(state->policy, table_tags[state->table]))
		return table_tags[state->table];
	if (state->originate == DEFAULT_ORIGINATE_ALWAYS &&
	    policy_accepts(state->policy, SETTING_TAG))
		return SETTING_TAG;
	return NOT_ANNOUNCED;
}

/* What zebra has of the registrations of ospf6d: the default route, whatever its type is. */
static bool zebra_tells_default(void)
{
	return vrf_bitmap_check(&ospf6_zclient->default_information[AFI_IP6], VRF_DEFAULT);
}

static bool zebra_tells(void)
{
	return zebra_tells_default() ||
	       ospf6_zebra_is_redistribute(ZEBRA_ROUTE_STATIC, VRF_DEFAULT);
}

/* zebra has nothing to give to who asks now, and does not say so. */
static bool zebra_has_none(void)
{
	return now.table == TABLE_EMPTY || (now.table == TABLE_LEARNED && !zebra_tells_default());
}

static void zebra_tell(void)
{
	struct ospf6_default_table table = {
		.type = now.table == TABLE_LEARNED ? ZEBRA_ROUTE_OSPF6 : ZEBRA_ROUTE_STATIC,
		.ifindex = 5,
		.nexthop_num = 1,
		.tag = table_tags[now.table],
	};

	if (!now.session || !zebra_tells())
		return;
	if (zebra_has_none())
		ospf6_default_table_gone(&ospf6);
	else
		ospf6_default_table_set(&ospf6, &table);
}

static void policy_set(enum policy policy)
{
	now.policy = policy;
	ospf6_policy_bind(&red.policy, policy_names[policy]);
	ospf6_default_update(&ospf6);
}

static void originate_set(int originate)
{
	bool plain = now.originate == DEFAULT_ORIGINATE_ZEBRA;

	now.originate = originate;
	ospf6_default_originate_set(&ospf6, originate);
	/* zebra answers a registration with the route, but not with its absence */
	if (!plain && originate == DEFAULT_ORIGINATE_ZEBRA && !zebra_has_none())
		zebra_tell();
}

static void redistribute_set(bool on)
{
	vrf_bitmap_t *types = &ospf6_zclient->redist[AFI_IP6][ZEBRA_ROUTE_STATIC];

	if (on == now.redistributed)
		return;
	now.redistributed = on;
	if (on) {
		vrf_bitmap_set(types, VRF_DEFAULT);
		if (is_static(now.table))
			zebra_tell();
	} else {
		vrf_bitmap_unset(types, VRF_DEFAULT);
		ospf6_default_update(&ospf6);
	}
}

static void table_set(enum table table)
{
	if (table == now.table)
		return;
	if (!now.session && is_static(now.table) && !is_static(table))
		now.lost = true;
	now.table = table;
	zebra_tell();
}

static void happens(enum happens what)
{
	if (what >= POLICY_CHANGES && what < SESSION_ENDS) {
		policy_set(what - POLICY_CHANGES);
		return;
	}
	switch (what) {
	case LINE_NONE:
		originate_set(DEFAULT_ORIGINATE_NONE);
		break;
	case LINE_PLAIN:
		originate_set(DEFAULT_ORIGINATE_ZEBRA);
		break;
	case LINE_ALWAYS:
		originate_set(DEFAULT_ORIGINATE_ALWAYS);
		break;
	case REDISTRIBUTE:
		redistribute_set(true);
		break;
	case NO_REDISTRIBUTE:
		redistribute_set(false);
		break;
	case TABLE_GETS_ROUTE:
		table_set(TABLE_ROUTE);
		break;
	case TABLE_GETS_OTHER:
		table_set(TABLE_OTHER);
		break;
	case TABLE_GETS_LEARNED:
		table_set(TABLE_LEARNED);
		break;
	case TABLE_LOSES:
		table_set(TABLE_EMPTY);
		break;
	case SESSION_ENDS:
		now.session = false;
		break;
	case SESSION_BACK:
		if (now.session)
			break;
		now.session = true;
		if (!zebra_has_none())
			zebra_tell();
		break;
	case PROCESS_RESET:
		ospf6_default_reset(&ospf6);
		break;
	case POLICY_CHANGES:
	case HAPPENS:
		break;
	}
}

/* The tag of the one default LSA that is not taken out, NOT_ANNOUNCED for none. */
static int announced(uint32_t *metric, int *count)
{
	const struct ospf6_as_external_lsa *external;
	struct ospf6_lsa *lsa;
	int tag = NOT_ANNOUNCED;
	uint32_t net;

	*count = 0;
	for (ALL_LSDB_TYPED(ospf6.lsdb, htons(OSPF6_LSTYPE_AS_EXTERNAL), lsa)) {
		if (OSPF6_LSA_IS_MAXAGE(lsa))
			continue;
		(*count)++;
		external = lsa_after_header(lsa->header);
		*metric = OSPF6_ASBR_METRIC(external);
		tag = SETTING_TAG;
		if (CHECK_FLAG(external->bits_metric, OSPF6_ASBR_BIT_T)) {
			memcpy(&net, external + 1, sizeof(net));
			tag = ntohl(net);
		}
	}
	return tag;
}

static void print_state(const struct state *state)
{
	const struct ospf6_route *route = ospf6_route_lookup(&default_prefix, ospf6.external_table);
	const struct ospf6_external_info *info = route ? route->route_option : NULL;
	uint32_t metric = 0;
	int count, tag;

	tag = announced(&metric, &count);
	printf("   from line %d redistributed %d table %d policy %d session %d\n",
	       state->originate, state->redistributed, state->table, state->policy, state->session);
	printf("   now line %d redistributed %d table %d policy %d session %d, wanted tag %d\n",
	       now.originate, now.redistributed, now.table, now.policy, now.session, wanted(&now));
	printf("   route tag %d cost %d next hops %d, %d LSAs, tag %d metric %u\n",
	       route ? (int)info->tag : NOT_ANNOUNCED, route ? (int)route->path.cost : -1,
	       route ? (int)listcount(route->nh_list) : 0, count, tag, metric);
}

static bool as_wanted(void)
{
	const struct ospf6_route *route = ospf6_route_lookup(&default_prefix, ospf6.external_table);
	const struct ospf6_external_info *info = route ? route->route_option : NULL;
	int count, tag, want = wanted(&now);
	uint32_t metric = 0;

	tag = announced(&metric, &count);
	if (count != (route ? 1 : 0))
		return false;
	if (route && ((route_tag_t)tag != info->tag || metric != route->path.cost))
		return false;
	if (route &&
	    metric != (now.originate == DEFAULT_ORIGINATE_ZEBRA ? METRIC_ZEBRA : METRIC_ALWAYS))
		return false;

	/* zebra's word is missing: the last one holds, but the setting still does */
	if (!now.session || (now.lost && zebra_has_none())) {
		if (now.originate == DEFAULT_ORIGINATE_NONE)
			return !route;
		if (now.originate == DEFAULT_ORIGINATE_ALWAYS &&
		    policy_accepts(now.policy, SETTING_TAG))
			return route != NULL;
		return true;
	}
	/* one next hop, the one of the table, or none */
	if (route && tag != SETTING_TAG && listcount(route->nh_list) != 1)
		return false;
	return tag == want;
}

/* Nothing set, then each part of state behind the other. */
static void state_enter(const struct state *state)
{
	happens(SESSION_BACK);
	happens(LINE_NONE);
	happens(NO_REDISTRIBUTE);
	happens(TABLE_LOSES);
	ospf6.default_table = (struct ospf6_default_table){};
	now.lost = false;
	ospf6_lsdb_remove_all(ospf6.lsdb);
	ospf6_lsdb_remove_all(ospf6.lsdb_self);

	happens(POLICY_CHANGES + state->policy);
	originate_set(state->originate);
	redistribute_set(state->redistributed);
	table_set(state->table);
	if (!state->session)
		happens(SESSION_ENDS);
}

static bool from_state(const struct state *state, int *runs)
{
	for (int first = 0; first < HAPPENS; first++) {
		for (int second = 0; second < HAPPENS; second++) {
			state_enter(state);
			if (!as_wanted()) {
				print_state(state);
				return false;
			}
			for (int step = 0; step < 2; step++) {
				happens(step ? second : first);
				(*runs)++;
				if (as_wanted())
					continue;
				print_state(state);
				printf("   events %d %d, wrong behind %d\n", first, second,
				       step + 1);
				return false;
			}
		}
	}
	return true;
}

/* The order of the sources, by all that the choice sees. */
static bool sources_in_order(void)
{
	bool ok = true;

	for (int table = 0; table < 2; table++) {
		enum ospf6_default_source first = table ? OSPF6_DEFAULT_TABLE
							: OSPF6_DEFAULT_NOBODY;

		for (int asked = OSPF6_DEFAULT_NOBODY_YET; asked <= OSPF6_DEFAULT_NOBODY; asked++) {
			ok &= ospf6_default_next(DEFAULT_ORIGINATE_NONE, table, asked) ==
			      OSPF6_DEFAULT_NOBODY;
			ok &= ospf6_default_next(DEFAULT_ORIGINATE_ZEBRA, table, asked) ==
			      (asked == OSPF6_DEFAULT_NOBODY_YET ? first : OSPF6_DEFAULT_NOBODY);
		}
		ok &= ospf6_default_next(DEFAULT_ORIGINATE_ALWAYS, table,
					 OSPF6_DEFAULT_NOBODY_YET) ==
		      (table ? OSPF6_DEFAULT_TABLE : OSPF6_DEFAULT_SETTING);
		ok &= ospf6_default_next(DEFAULT_ORIGINATE_ALWAYS, table, OSPF6_DEFAULT_TABLE) ==
		      OSPF6_DEFAULT_SETTING;
		ok &= ospf6_default_next(DEFAULT_ORIGINATE_ALWAYS, table, OSPF6_DEFAULT_SETTING) ==
		      OSPF6_DEFAULT_NOBODY;
	}
	return ok;
}

/* A policy that says one thing for the tag of the route and one for every other. */
static void policy_make(enum policy policy, enum policy_type tagged, enum policy_type others)
{
	struct policy_builder *builder = policy_builder_new();
	uint32_t *tag = ospf6_policy_value_new(sizeof(*tag));

	*tag = ROUTE_TAG;
	policy_builder_entry(builder, "tagged", tagged);
	policy_builder_condition(builder, &ospf6_policy_tag, tag);
	(void)policy_builder_default(builder, others);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, policy_names[policy]),
				    policy_builder_finish(builder), NULL);
}

static void policies_make(void)
{
	policy_commit_begin();
	policy_make(POLICY_IS_ROUTE_TAG, POLICY_ACCEPT, POLICY_REJECT);
	policy_make(POLICY_IS_NOT_ROUTE_TAG, POLICY_REJECT, POLICY_ACCEPT);
	policy_make(POLICY_IS_DENY, POLICY_REJECT, POLICY_REJECT);
	policy_config_settle();
	policy_commit_end();
}

int main(int argc, char **argv)
{
	static const char *const lines[] = {
		[DEFAULT_ORIGINATE_NONE] = "no line",
		[DEFAULT_ORIGINATE_ZEBRA] = "a line without always",
		[DEFAULT_ORIGINATE_ALWAYS] = "always",
	};
	struct state state = {};
	int runs = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf6_master_init(master);
	/* the node of the commands that ospf6_asbr_init() installs */
	ospf6_top_init();
	ospf6_asbr_init();
	/* never connected: what it registers is kept, nothing is sent */
	ospf6_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	ospf6_zclient->sock = -1;

	ospf6.name = XSTRDUP(MTYPE_TMP, VRF_DEFAULT_NAME);
	ospf6.router_id = htonl(INADDR_LOOPBACK);
	ospf6.area_list = list_new();
	ospf6.lsdb = ospf6_lsdb_create(&ospf6);
	ospf6.lsdb_self = ospf6_lsdb_create(&ospf6);
	ospf6.external_table = OSPF6_ROUTE_TABLE_CREATE(GLOBAL, EXTERNAL_ROUTES);
	ospf6.external_table->scope = &ospf6;
	ospf6.rt_aggr_tbl = route_table_init();
	ospf6.external_id = OSPF6_EXT_INIT_LS_ID;
	ospf6.redist[DEFAULT_ROUTE] = list_new();
	listnode_add(ospf6.redist[DEFAULT_ROUTE], &red);
	/* the marker of the own protocol, which is no registration */
	vrf_bitmap_set(&ospf6_zclient->redist[AFI_IP6][ZEBRA_ROUTE_OSPF6], VRF_DEFAULT);
	now.session = true;
	policies_make();

	check("the table comes before the setting", sources_in_order());
	for (state.originate = 0; state.originate <= DEFAULT_ORIGINATE_ALWAYS; state.originate++) {
		char what[128];
		bool ok = true;

		for (int bits = 0; ok && bits < 2 * 2 * TABLES * POLICIES; bits++) {
			state.redistributed = bits & 1;
			state.session = bits & 2;
			state.table = (bits / 4) % TABLES;
			state.policy = bits / 4 / TABLES;
			ok = from_state(&state, &runs);
		}
		snprintfrr(what, sizeof(what), "two events from every state with %s",
			   lines[state.originate]);
		check(what, ok);
	}
	check("every pair of events ran",
	      runs == 3 * 2 * 2 * TABLES * POLICIES * HAPPENS * HAPPENS * 2);
	return failed ? 1 : 0;
}
