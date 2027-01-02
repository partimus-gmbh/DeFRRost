// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra keeps of a route-map it asked about a next hop. The next hop is
 * a member of a group that other routes use as well: no walk writes into it,
 * whatever it decides. The source of "set src" comes back beside the answer
 * of a protocol's map, and only from a walk that accepts. A table import and
 * next hop tracking ask for the answer alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

#include "command.h"
#include "privs.h"
#include "qobj.h"

#include "zebra/rib.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_vrf.h"

#include "tests/lib/routemap_object.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

#define SOURCE "192.0.2.77"

enum user {
	PROTOCOL,
	IMPORT_TABLE,
	NEXT_HOP_TRACKING,
	USERS,
};

static const char *const user_names[USERS] = {
	[PROTOCOL] = "ip protocol",
	[IMPORT_TABLE] = "ip import-table",
	[NEXT_HOP_TRACKING] = "ip nht",
};

static struct zebra_vrf zvrf;
static int failed;

static void check(const char *who, const char *what, const char *then, bool ok)
{
	printf("%s: %s %s: %s\n", who, what, then, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The answer of the user's map, and the source that a protocol's map hands out. */
static route_map_result_t ask(enum user user, struct route_entry *re, struct nexthop *nexthop,
			      union g_addr *src)
{
	route_map_result_t ret = RMAP_DENYMATCH;
	struct prefix p;

	assert(str2prefix("10.1.0.0/24", &p));
	memset(src, 0, sizeof(*src));
	switch (user) {
	case PROTOCOL:
		ret = zebra_route_map_check(AFI_IP, re, &p, nexthop, &zvrf, src);
		break;
	case IMPORT_TABLE:
		ret = zebra_import_table_route_map_check(AFI_IP, re, &p, nexthop, OBJECT_MAP);
		break;
	case NEXT_HOP_TRACKING:
		ret = zebra_nht_route_map_check(AFI_IP, ZEBRA_ROUTE_BGP, &p, &zvrf, re, nexthop);
		break;
	case USERS:
		break;
	}
	return ret;
}

static void check_user(enum user user, enum object_end end, const struct object_set *sets)
{
	static const union g_addr none;
	struct route_entry re = { .type = ZEBRA_ROUTE_STATIC };
	struct nexthop nexthop, before;
	const char *who = user_names[user], *what;
	union g_addr src, wanted = {};
	route_map_result_t ret;

	what = sets[0].rule ? object_end_names[end] : "an accept without a source";
	memset(&nexthop, 0, sizeof(nexthop));
	nexthop.type = NEXTHOP_TYPE_IPV4;
	assert(inet_pton(AF_INET, "192.0.2.1", &nexthop.gate.ipv4) == 1);
	memcpy(&before, &nexthop, sizeof(before));
	assert(inet_pton(AF_INET, SOURCE, &wanted.ipv4) == 1);

	object_map(sets, end);

	ret = ask(user, &re, &nexthop, &src);
	assert(ret == (end == OBJECT_ACCEPT ? RMAP_PERMITMATCH : RMAP_DENYMATCH));
	check(who, what, "leaves the next hop alone", !memcmp(&nexthop, &before, sizeof(before)));
	if (user != PROTOCOL)
		return;
	if (end == OBJECT_ACCEPT && sets[0].rule)
		check(who, what, "gives the source", !memcmp(&src, &wanted, sizeof(src)));
	else
		check(who, what, "gives no source", !memcmp(&src, &none, sizeof(src)));
}

int main(int argc, char **argv)
{
	static const struct object_set source[] = { { "src", SOURCE }, {} };
	static const struct object_set nothing[] = { {} };
	struct zebra_rmap *const bound[] = { &zvrf.proto_rm[AFI_IP][ZEBRA_ROUTE_STATIC],
					     &zvrf.nht_rm[AFI_IP][ZEBRA_ROUTE_BGP] };
	const char *const name = OBJECT_MAP;

	qobj_init();
	cmd_init(0);
	/* a changed map starts a timer of zebra */
	zrouter.master = event_master_create("test zebra routemap object");
	zebra_route_map_init();
	for (unsigned int i = 0; i < array_size(bound); i++)
		route_map_chain_bind(&bound[i]->chain, &name, 1);

	for (int user = 0; user < USERS; user++) {
		for (int end = 0; end < OBJECT_ENDS; end++)
			check_user(user, end, source);
		check_user(user, OBJECT_ACCEPT, nothing);
	}

	for (unsigned int i = 0; i < array_size(bound); i++)
		route_map_chain_bind(&bound[i]->chain, NULL, 0);
	route_map_finish();
	event_master_free(zrouter.master);
	return failed ? 1 : 0;
}
