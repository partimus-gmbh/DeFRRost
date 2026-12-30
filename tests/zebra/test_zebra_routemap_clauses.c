// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-map clauses of zebra that speak about the prefix of a route: a
 * list or a prefix length of one family does not match a route of the other.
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

#include "tests/lib/routemap_family.h"
#include "tests/lib/routemap_takers.h"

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

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* match rule length on a route of that length */
static bool length_matches(const char *rule, const char *length, const char *route)
{
	struct prefix prefix;

	assert(str2prefix(route, &prefix));
	return clause_answer(rule, length, &prefix, NULL) == RMAP_MATCH;
}

int main(int argc, char **argv)
{
	qobj_init();
	cmd_init(0);
	/* a changed map starts a timer of zebra */
	zrouter.master = event_master_create("test zebra routemap clauses");
	prefix_list_init();
	access_list_init();
	zebra_route_map_init();
	family_lists();

	check("a clause of the other family is false, one with an empty list too",
	      !family_check(NULL));
	check("an IPv4 prefix length takes an IPv4 route",
	      length_matches("ip address prefix-len", "24", FAMILY_ROUTE4));
	check("an IPv4 prefix length does not take an IPv6 route",
	      !length_matches("ip address prefix-len", "32", FAMILY_ROUTE6));
	check("an IPv6 prefix length takes an IPv6 route",
	      length_matches("ipv6 address prefix-len", "32", FAMILY_ROUTE6));
	check("an IPv6 prefix length does not take an IPv4 route",
	      !length_matches("ipv6 address prefix-len", "24", FAMILY_ROUTE4));

	check("the values that each rule takes are those of the list, and the table says so",
	      routemap_takers_check(ROUTEMAP_DAEMON_ZEBRA));

	route_map_finish();
	access_list_reset();
	prefix_list_reset();
	event_master_free(zrouter.master);
	return failed ? 1 : 0;
}
