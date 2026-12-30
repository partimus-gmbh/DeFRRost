// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-map clauses of pimd and pim6d that speak about a source or a
 * group. Each daemon installs the clauses of both families: the ones of the
 * other family are false, whatever the first four bytes of an address say.
 * Built once for each daemon.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the object of a clause is private to the file */
#include "pimd/pim_routemap.c"

#include "qobj.h"
#include "pimd/pim_instance.h"

#include "tests/lib/routemap_family.h"
#include "tests/lib/routemap_takers.h"

/* pim_util.c wants it, nothing here does */
struct pim_router *router;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* 2001:db8:: and ff05:101:: have the four bytes of these IPv4 addresses, and the reverse */
#if PIM_IPV == 4
#define SOURCE	     "32.1.13.184"
#define GROUP	     "225.5.1.1"
#define OTHER_SOURCE "2001:db8::"
#define OTHER_GROUP  "e105:101::"
#define ANY_SOURCE   "0.0.0.0"
#define OWN(rule)    MULTICAST_IPV4_##rule
#else
#define SOURCE	     "2001:db8::"
#define GROUP	     "ff05:101::"
#define OTHER_SOURCE "32.1.13.184"
#define OTHER_GROUP  "255.5.1.1"
#define ANY_SOURCE   "::"
#define OWN(rule)    MULTICAST_IPV6_##rule
#endif

static void host_list(const char *name, const char *address)
{
	family_prefix_list(strchr(address, ':') ? AFI_IP6 : AFI_IP, name, address);
}

static bool matches_source(const char *rule, const char *arg, const char *source)
{
	pim_sgaddr sg;
	struct prefix_sg prefix_sg;
	struct pim_rmap_info info = { .sg = &prefix_sg };
	struct prefix prefix = { .family = PIM_AF };

	assert(inet_pton(PIM_AF, source, &sg.src) == 1 && inet_pton(PIM_AF, GROUP, &sg.grp) == 1);
	pim_sg_to_prefix(&sg, &prefix_sg);
	return clause_answer(rule, arg, &prefix, &info) == RMAP_MATCH;
}

static bool matches(const char *rule, const char *arg)
{
	return matches_source(rule, arg, SOURCE);
}

int main(int argc, char **argv)
{
	static const struct {
		const char *four, *six;
		/* what its argument names, and that of the other family */
		const char *own, *other;
	} rules[] = {
		{ MULTICAST_IPV4_SOURCE, MULTICAST_IPV6_SOURCE, SOURCE, OTHER_SOURCE },
		{ MULTICAST_IPV4_GROUP, MULTICAST_IPV6_GROUP, GROUP, OTHER_GROUP },
		{ MULTICAST_IPV4_SOURCE_LIST, MULTICAST_IPV6_SOURCE_LIST, "SRC", "SRC" },
		{ MULTICAST_IPV4_GROUP_LIST, MULTICAST_IPV6_GROUP_LIST, "GRP", "GRP" },
	};
	bool own_ok = true, other_ok = true, empty_ok = true;
	unsigned int i;

	qobj_init();
	cmd_init(0);
	prefix_list_init();
	pim_route_map_init();
	host_list("SRC", SOURCE);
	host_list("SRC", OTHER_SOURCE);
	host_list("GRP", GROUP);
	host_list("GRP", OTHER_GROUP);
	prefix_list_get(AFI_IP, 0, "EMPTY");
	prefix_list_get(AFI_IP6, 0, "EMPTY");

	for (i = 0; i < array_size(rules); i++) {
		const char *own = PIM_IPV == 4 ? rules[i].four : rules[i].six;
		const char *other = PIM_IPV == 4 ? rules[i].six : rules[i].four;

		if (!matches(own, rules[i].own)) {
			printf("   match %s %s is false\n", own, rules[i].own);
			own_ok = false;
		}
		if (matches(other, rules[i].other)) {
			printf("   match %s %s is true\n", other, rules[i].other);
			other_ok = false;
		}
		if (strmatch(rules[i].own, "SRC") || strmatch(rules[i].own, "GRP")) {
			if (matches(own, "EMPTY") || matches(other, "EMPTY")) {
				printf("   match %s or %s of an empty list is true\n", own, other);
				empty_ok = false;
			}
		}
	}
	check("a clause of the daemon's family matches", own_ok);
	check("a clause of the other family is false", other_ok);
	check("a list without an entry matches nothing", empty_ok);

	/* the manual: a (*,G) has the source 0.0.0.0, a map tells it from an (S,G) by that */
	host_list("ANY", ANY_SOURCE);
	check("the source of a (*,G) is the address zero",
	      matches_source(OWN(SOURCE), ANY_SOURCE, ANY_SOURCE) &&
		      matches_source(OWN(SOURCE_LIST), "ANY", ANY_SOURCE) &&
		      !matches(OWN(SOURCE), ANY_SOURCE) && !matches(OWN(SOURCE_LIST), "ANY"));

	check("the values that each rule takes are those of the list, and the table says so",
	      routemap_takers_check(PIM_IPV == 4 ? ROUTEMAP_DAEMON_PIMD : ROUTEMAP_DAEMON_PIM6D));

	pim_route_map_terminate();
	prefix_list_reset();
	return failed ? 1 : 0;
}
