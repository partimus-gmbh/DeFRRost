// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which route ospfd announces for a prefix that zebra gave it more than one of:
 * the one of the VRF's own table, of which zebra tells one at a time, or one of a
 * numbered table that is redistributed (table-direct). The first in this order
 * whose policy accepts it, whatever came last. Every pair of events runs from
 * every state. The same for the policy of the default route, a condition on all
 * of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "policy_config.h"
#include "policy_object.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_lsdb.h"
#include "ospfd/ospf_policy_bind.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_zebra.h"

#define NOT_ANNOUNCED (-1)
#define PREFIX	      "198.51.100.0/24"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static struct ospf *ospf;
static int failed;

/* What the VRF's own table has. */
enum own {
	OWN_NONE,
	OWN_STATIC,
	OWN_KERNEL,
	/* not redistributed: zebra tells of it when that has ended just now, and of its end never */
	OWN_UNASKED,
	OWNS,
};

/* The sources with a policy: the static routes and the first numbered table. */
enum asked { ASKED_STATIC, ASKED_TABLE, ASKED };
static const char *const policies[ASKED] = { "STATIC", "TABLE" };

#define TABLES 2
/* the one with the lower number comes to zebra's client behind the other one too */
static const unsigned short table_ids[TABLES] = { 10, 20 };

static const int own_types[OWNS] = {
	[OWN_STATIC] = ZEBRA_ROUTE_STATIC,
	[OWN_KERNEL] = ZEBRA_ROUTE_KERNEL,
	[OWN_UNASKED] = ZEBRA_ROUTE_CONNECT,
};
/* the tag of a route says whose it is */
static const int own_tags[OWNS] = { [OWN_STATIC] = 1, [OWN_KERNEL] = 2, [OWN_UNASKED] = 3 };

static struct state {
	enum own own;
	bool table[TABLES];
	bool redistributed[TABLES];
	bool refused[ASKED];
} now;

enum happens {
	OWN_IS,
	TABLE_TURNS = OWN_IS + OWNS,
	REDISTRIBUTED_TURNS = TABLE_TURNS + TABLES,
	REFUSED_TURNS = REDISTRIBUTED_TURNS + TABLES,
	HAPPENS = REFUSED_TURNS + ASKED,
};

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static void zebra_tells_of(const char *prefix, uint8_t cmd, int type, unsigned short instance,
			   int tag, const struct zapi_nexthop *nexthop)
{
	struct zapi_route api = {
		.vrf_id = VRF_DEFAULT,
		.type = type,
		.instance = instance,
		.safi = SAFI_UNICAST,
		.nexthop_num = 1,
		.tag = tag,
	};

	assert(str2prefix(prefix, &api.prefix));
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
	api.nexthops[0] = *nexthop;

	stream_reset(ospf_zclient->ibuf);
	assert(zapi_route_encode(cmd, ospf_zclient->ibuf, &api) >= 0);
	stream_set_getp(ospf_zclient->ibuf, ZEBRA_HEADER_SIZE);
	ospf_zclient->handlers[cmd](cmd, ospf_zclient,
				    stream_get_endp(ospf_zclient->ibuf) - ZEBRA_HEADER_SIZE,
				    VRF_DEFAULT);
}

static void zebra_tells(uint8_t cmd, int type, unsigned short instance, int tag)
{
	const struct zapi_nexthop blackhole = { .type = NEXTHOP_TYPE_BLACKHOLE };

	zebra_tells_of(PREFIX, cmd, type, instance, tag, &blackhole);
}

/* zebra tells of the route that has the place now, or that the last one is gone. */
static void own_becomes(enum own own)
{
	const enum own before = now.own;

	now.own = own;
	if (own != OWN_NONE)
		zebra_tells(ZEBRA_REDISTRIBUTE_ROUTE_ADD, own_types[own], 0, own_tags[own]);
	else if (before != OWN_NONE && before != OWN_UNASKED)
		zebra_tells(ZEBRA_REDISTRIBUTE_ROUTE_DEL, own_types[before], 0, own_tags[before]);
}

static void table_told(int table)
{
	if (now.redistributed[table])
		zebra_tells(now.table[table] ? ZEBRA_REDISTRIBUTE_ROUTE_ADD
					     : ZEBRA_REDISTRIBUTE_ROUTE_DEL,
			    ZEBRA_ROUTE_TABLE_DIRECT, table_ids[table], table_ids[table]);
}

/* A commit, and what ospfd does behind it by its timer. */
static void policy_becomes(enum asked asked, bool refused)
{
	struct policy_builder *builder = policy_builder_new();
	struct event event;

	now.refused[asked] = refused;
	(void)policy_builder_default(builder, refused ? POLICY_REJECT : POLICY_ACCEPT);
	policy_commit_begin();
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, policies[asked]),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_commit_end();
	ospf_distribute_list_update(ospf,
				    asked == ASKED_STATIC ? ZEBRA_ROUTE_STATIC
							  : ZEBRA_ROUTE_TABLE_DIRECT,
				    asked == ASKED_STATIC ? 0 : table_ids[0]);
	while (ospf->t_distribute_update && event_fetch(master, &event))
		event_call(&event);
}

static void happens(int what)
{
	int which;

	if (what < TABLE_TURNS) {
		own_becomes(what - OWN_IS);
	} else if (what < REDISTRIBUTED_TURNS) {
		which = what - TABLE_TURNS;
		now.table[which] = !now.table[which];
		table_told(which);
	} else if (what < REFUSED_TURNS) {
		which = what - REDISTRIBUTED_TURNS;
		now.redistributed[which] = !now.redistributed[which];
		if (!now.redistributed[which])
			ospf_redistribute_withdraw(ospf, ZEBRA_ROUTE_TABLE_DIRECT,
						   table_ids[which]);
		else if (now.table[which])
			table_told(which);
	} else {
		which = what - REFUSED_TURNS;
		policy_becomes(which, !now.refused[which]);
	}
}

/* The tag of the LSA that is not taken out, NOT_ANNOUNCED for none. */
static int announced(int *count)
{
	struct route_node *rn;
	struct ospf_lsa *lsa;
	int tag = NOT_ANNOUNCED;

	*count = 0;
	LSDB_LOOP (EXTERNAL_LSDB(ospf), rn, lsa) {
		if (IS_LSA_MAXAGE(lsa))
			continue;
		(*count)++;
		tag = ntohl(((struct as_external_lsa *)lsa->data)->e[0].route_tag);
	}
	return tag;
}

static int wanted(void)
{
	if (now.own == OWN_KERNEL || (now.own == OWN_STATIC && !now.refused[ASKED_STATIC]))
		return own_tags[now.own];
	for (int i = 0; i < TABLES; i++)
		if (now.table[i] && now.redistributed[i] && (i || !now.refused[ASKED_TABLE]))
			return table_ids[i];
	return NOT_ANNOUNCED;
}

static bool as_wanted(void)
{
	int count, tag = announced(&count);

	if (tag == wanted() && count == (tag != NOT_ANNOUNCED))
		return true;
	printf("   now own %d, tables %d %d, redistributed %d %d, refused %d %d: wanted tag %d, %d LSAs, tag %d\n",
	       now.own, now.table[0], now.table[1], now.redistributed[0], now.redistributed[1],
	       now.refused[ASKED_STATIC], now.refused[ASKED_TABLE], wanted(), count, tag);
	return false;
}

/* The state whose number this is, from nothing: the last table first, the own one last. */
static void state_enter(int number)
{
	own_becomes(OWN_NONE);
	for (int i = 0; i < TABLES; i++) {
		if (!now.redistributed[i])
			happens(REDISTRIBUTED_TURNS + i);
		if (now.table[i])
			happens(TABLE_TURNS + i);
	}
	ospf_lsdb_delete_all(ospf->lsdb);

	for (int i = 0; i < ASKED; i++, number /= 2)
		if (now.refused[i] != number % 2)
			policy_becomes(i, number % 2);
	for (int i = TABLES - 1; i >= 0; i--, number /= 4) {
		if (!(number & 1))
			happens(REDISTRIBUTED_TURNS + i);
		if (number & 2)
			happens(TABLE_TURNS + i);
	}
	own_becomes(number);
}

#define STATES (2 * 2 * 4 * 4 * OWNS)

static bool from_state(int state, int *runs)
{
	for (int first = 0; first < HAPPENS; first++) {
		for (int second = 0; second < HAPPENS; second++) {
			state_enter(state);
			for (int step = 0; step <= 2; step++) {
				if (step)
					happens(step == 1 ? first : second);
				if (as_wanted())
					continue;
				printf("   from state %d, events %d %d, wrong behind %d\n", state,
				       first, second, step);
				return false;
			}
			(*runs)++;
		}
	}
	return true;
}

/* The end of a redistribution ends the default route of its table too. */
static void default_cases(void)
{
	const struct zapi_nexthop blackhole = { .type = NEXTHOP_TYPE_BLACKHOLE };
	int count;

	for (int originate = DEFAULT_ORIGINATE_ZEBRA; originate <= DEFAULT_ORIGINATE_ALWAYS;
	     originate++) {
		const bool always = originate == DEFAULT_ORIGINATE_ALWAYS;

		ospf_lsdb_delete_all(ospf->lsdb);
		ospf_redistribute_default_set(ospf, originate);
		for (int i = 0; i < TABLES; i++)
			zebra_tells_of("0.0.0.0/0", ZEBRA_REDISTRIBUTE_ROUTE_ADD,
				       ZEBRA_ROUTE_TABLE_DIRECT, table_ids[i], table_ids[i],
				       &blackhole);
		check(always ? "always: the default route of the first table"
			     : "the default route of the first table",
		      announced(&count) == table_ids[0] && count == 1);
		ospf_redistribute_withdraw(ospf, ZEBRA_ROUTE_TABLE_DIRECT, table_ids[0]);
		check(always ? "always: that of the other table follows it"
			     : "that of the other table follows it",
		      announced(&count) == table_ids[1] && count == 1);
		ospf_redistribute_withdraw(ospf, ZEBRA_ROUTE_TABLE_DIRECT, table_ids[1]);
		check(always ? "always: the one of the setting is the last"
			     : "none is left behind the last table",
		      announced(&count) == (always ? 0 : NOT_ANNOUNCED) && count == always);
		ospf_redistribute_default_set(ospf, DEFAULT_ORIGINATE_NONE);
	}
}

static void *number(int value)
{
	uint32_t *number = ospf_policy_value_new(sizeof(*number));

	*number = value;
	return number;
}

/*
 * The policy of the default route, which accepts the routes that have one tag: it is
 * announced while one of all that zebra gave is accepted, the ones that wait too.
 */
#define CONDITION "CONDITION"
#define NO_TAG	  0

static const struct condition_route {
	const char *prefix;
	int type;
	unsigned short instance;
	int tag;
} condition_routes[] = {
	/* those of a prefix in the order in which they are its source */
	{ "0.0.0.0/0", ZEBRA_ROUTE_STATIC, 0, 1 },
	{ "0.0.0.0/0", ZEBRA_ROUTE_TABLE_DIRECT, 10, 10 },
	{ "0.0.0.0/0", ZEBRA_ROUTE_TABLE_DIRECT, 20, 20 },
	{ PREFIX, ZEBRA_ROUTE_KERNEL, 0, 2 },
	{ PREFIX, ZEBRA_ROUTE_TABLE_DIRECT, 10, 11 },
};
#define CONDITION_ROUTES ((int)array_size(condition_routes))

enum condition_happens {
	CONDITION_ROUTE_TURNS,
	CONDITION_ACCEPTS_NONE = CONDITION_ROUTE_TURNS + CONDITION_ROUTES,
	CONDITION_ACCEPTS,
	CONDITION_HAPPENS = CONDITION_ACCEPTS + CONDITION_ROUTES,
};

static struct {
	bool there[CONDITION_ROUTES];
	int accepted;
} condition;

static void condition_happens(int what)
{
	const struct zapi_nexthop blackhole = { .type = NEXTHOP_TYPE_BLACKHOLE };
	struct policy_builder *builder;
	const struct condition_route *route;
	struct event event;

	if (what < CONDITION_ACCEPTS_NONE) {
		route = &condition_routes[what];
		condition.there[what] = !condition.there[what];
		zebra_tells_of(route->prefix,
			       condition.there[what] ? ZEBRA_REDISTRIBUTE_ROUTE_ADD
						     : ZEBRA_REDISTRIBUTE_ROUTE_DEL,
			       route->type, route->instance, route->tag, &blackhole);
	} else {
		condition.accepted = what == CONDITION_ACCEPTS_NONE
					     ? NO_TAG
					     : condition_routes[what - CONDITION_ACCEPTS].tag;
		builder = policy_builder_new();
		policy_builder_entry(builder, "tag", POLICY_ACCEPT);
		policy_builder_condition(builder, &ospf_policy_tag, number(condition.accepted));
		(void)policy_builder_default(builder, POLICY_REJECT);
		policy_commit_begin();
		policy_config_statement_set(policy_config_define(POLICY_STATEMENT, CONDITION),
					    policy_builder_finish(builder), NULL);
		policy_config_settle();
		policy_commit_end();
		ospf_distribute_list_update(ospf, DEFAULT_ROUTE, 0);
	}
	while ((ospf->t_distribute_update || ospf->t_default_routemap_timer) &&
	       event_fetch(master, &event))
		event_call(&event);
}

/* The tag of the default route, that of the first one for it. */
static int condition_wanted(void)
{
	bool accepted = false;

	for (int i = 0; i < CONDITION_ROUTES; i++)
		accepted |= condition.there[i] && condition_routes[i].tag == condition.accepted;
	for (int i = 0; accepted && i < CONDITION_ROUTES; i++)
		if (condition.there[i] && strmatch(condition_routes[i].prefix, "0.0.0.0/0"))
			return condition_routes[i].tag;
	return NOT_ANNOUNCED;
}

static bool condition_as_wanted(void)
{
	struct prefix_ipv4 none = { .family = AF_INET };
	struct ospf_lsa *lsa = ospf_external_info_find_lsa(ospf, &none);
	int tag = NOT_ANNOUNCED;

	if (lsa && !IS_LSA_MAXAGE(lsa))
		tag = ntohl(((struct as_external_lsa *)lsa->data)->e[0].route_tag);
	if (tag == condition_wanted())
		return true;
	printf("   now default routes %d %d %d, others %d %d, accepted %d: wanted tag %d, tag %d\n",
	       condition.there[0], condition.there[1], condition.there[2], condition.there[3],
	       condition.there[4], condition.accepted, condition_wanted(), tag);
	return false;
}

/* The state of these routes under this policy, from nothing. */
static void condition_enter(int there, int accepts)
{
	for (int i = 0; i < CONDITION_ROUTES; i++)
		if (condition.there[i])
			condition_happens(CONDITION_ROUTE_TURNS + i);
	ospf_lsdb_delete_all(ospf->lsdb);
	condition_happens(accepts);
	for (int i = 0; i < CONDITION_ROUTES; i++)
		if (there & (1 << i))
			condition_happens(CONDITION_ROUTE_TURNS + i);
}

static bool condition_from_state(int there, int accepts, int *runs)
{
	for (int first = 0; first < CONDITION_HAPPENS; first++) {
		for (int second = 0; second < CONDITION_HAPPENS; second++) {
			condition_enter(there, accepts);
			for (int step = 0; step <= 2; step++) {
				if (step)
					condition_happens(step == 1 ? first : second);
				if (condition_as_wanted())
					continue;
				printf("   from routes %#x policy %d, events %d %d, wrong behind %d\n",
				       there, accepts, first, second, step);
				return false;
			}
			(*runs)++;
		}
	}
	return true;
}

static void condition_cases(void)
{
	int runs = 0;

	ospf_policy_bind(&ospf_redist_add(ospf, DEFAULT_ROUTE, 0)->policy, CONDITION);
	condition_happens(CONDITION_ACCEPTS_NONE);
	ospf_redistribute_default_set(ospf, DEFAULT_ORIGINATE_ZEBRA);
	for (int accepts = CONDITION_ACCEPTS_NONE; accepts < CONDITION_HAPPENS; accepts++) {
		char what[128];
		bool ok = true;

		for (int there = 0; ok && there < 1 << CONDITION_ROUTES; there++)
			ok = condition_from_state(there, accepts, &runs);
		if (accepts == CONDITION_ACCEPTS_NONE)
			strlcpy(what, "a policy of the default route that accepts none",
				sizeof(what));
		else
			snprintfrr(what, sizeof(what),
				   "a policy of the default route that accepts tag %d",
				   condition_routes[accepts - CONDITION_ACCEPTS].tag);
		check(what, ok);
	}
	check("every pair of events ran under a policy of the default route",
	      runs == (1 << CONDITION_ROUTES) * (CONDITION_ROUTES + 1) * CONDITION_HAPPENS *
			      CONDITION_HAPPENS);
	ospf_redistribute_default_set(ospf, DEFAULT_ORIGINATE_NONE);
}

/* The next hop of a route of IPv4 can be one of IPv6. */
static void next_hop_case(void)
{
	struct zapi_nexthop nexthop = { .type = NEXTHOP_TYPE_IPV6_IFINDEX, .ifindex = 3 };
	const struct external_info *ei;
	struct prefix_ipv4 p;

	assert(inet_pton(AF_INET6, "fe80::1", &nexthop.gate.ipv6) == 1);
	assert(str2prefix_ipv4("203.0.113.0/24", &p));
	zebra_tells_of("203.0.113.0/24", ZEBRA_REDISTRIBUTE_ROUTE_ADD, ZEBRA_ROUTE_KERNEL, 0, 1,
		       &nexthop);
	ei = ospf_external_info_lookup(ospf, ZEBRA_ROUTE_KERNEL, 0, &p);
	check("a next hop of IPv6 is no address of IPv4",
	      ei && ei->ifindex == 3 && ei->nexthop.s_addr == INADDR_ANY);
}

int main(int argc, char **argv)
{
	static const char *const owns[OWNS] = { "no route", "a static route", "a kernel route",
						"a route that nobody asks for" };
	int runs = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf_master_init(master);
	/* never connected: what it registers is kept, nothing is sent */
	ospf_zebra_init(master, 0);
	ospf_zclient->sock = -1;
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);
	ospf->vrf_id = VRF_DEFAULT;
	ospf->router_id.s_addr = htonl(INADDR_LOOPBACK);
	/* a policy that changed is asked at once */
	ospf->min_ls_interval = 0;
	listnode_add(om->ospf, ospf);
	/* what zebra says is for the instance of its VRF */
	vrf_init(NULL, NULL, NULL, NULL);
	vrf_lookup_by_id(VRF_DEFAULT)->info = ospf;

	(void)ospf_redist_add(ospf, ZEBRA_ROUTE_KERNEL, 0);
	ospf_policy_bind(&ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0)->policy,
			 policies[ASKED_STATIC]);
	for (int i = 0; i < TABLES; i++)
		(void)ospf_redist_add(ospf, ZEBRA_ROUTE_TABLE_DIRECT, table_ids[i]);
	ospf_policy_bind(&ospf_redist_lookup(ospf, ZEBRA_ROUTE_TABLE_DIRECT, table_ids[0])->policy,
			 policies[ASKED_TABLE]);
	for (int i = 0; i < ASKED; i++)
		policy_becomes(i, false);

	for (enum own own = 0; own < OWNS; own++) {
		char what[128];
		bool ok = true;

		for (int bits = 0; ok && bits < STATES / OWNS; bits++)
			ok = from_state(own * (STATES / OWNS) + bits, &runs);
		snprintfrr(what, sizeof(what),
			   "two events from every state with %s in the own table", owns[own]);
		check(what, ok);
	}
	check("every pair of events ran", runs == STATES * HAPPENS * HAPPENS);
	own_becomes(OWN_NONE);
	for (int i = 0; i < TABLES; i++)
		if (now.table[i])
			happens(TABLE_TURNS + i);
	for (int i = 0; i < ASKED; i++)
		policy_becomes(i, false);
	default_cases();
	for (int i = 0; i < TABLES; i++) {
		struct ospf_redist *red = ospf_redist_add(ospf, ZEBRA_ROUTE_TABLE_DIRECT,
							  table_ids[i]);

		ospf_policy_bind(&red->policy, NULL);
	}
	condition_cases();
	next_hop_case();
	return failed ? 1 : 0;
}
