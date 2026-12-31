// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which route ospfd announces for a prefix that zebra gave it more than one of:
 * the one of the VRF's own table, of which zebra tells one at a time, or one of a
 * numbered table that is redistributed (table-direct). The first in this order
 * whose policy accepts it, whatever came last. Every pair of events runs from
 * every state.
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

static void zebra_tells(uint8_t cmd, int type, unsigned short instance, int tag)
{
	struct zapi_route api = {
		.vrf_id = VRF_DEFAULT,
		.type = type,
		.instance = instance,
		.safi = SAFI_UNICAST,
		.nexthop_num = 1,
		.tag = tag,
	};

	assert(str2prefix(PREFIX, &api.prefix));
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
	api.nexthops[0].type = NEXTHOP_TYPE_BLACKHOLE;

	stream_reset(ospf_zclient->ibuf);
	assert(zapi_route_encode(cmd, ospf_zclient->ibuf, &api) >= 0);
	stream_set_getp(ospf_zclient->ibuf, ZEBRA_HEADER_SIZE);
	ospf_zclient->handlers[cmd](cmd, ospf_zclient,
				    stream_get_endp(ospf_zclient->ibuf) - ZEBRA_HEADER_SIZE,
				    VRF_DEFAULT);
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
		snprintfrr(what, sizeof(what), "two events from every state with %s in the own table",
			   owns[own]);
		check(what, ok);
	}
	check("every pair of events ran", runs == STATES * HAPPENS * HAPPENS);
	return failed ? 1 : 0;
}
