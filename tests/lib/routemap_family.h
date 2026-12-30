// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The clauses of a route-map that name a list of one address family, asked
 * about a route of either family. A clause of the other family is false,
 * also where the bytes of the route would fit, and a prefix list without an
 * entry matches nothing. Shared by the programs of the daemons, which bring
 * the object their clauses read.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_LIB_ROUTEMAP_FAMILY_H
#define _TESTS_LIB_ROUTEMAP_FAMILY_H

#include "filter.h"
#include "plist.h"
#include "plist_int.h"
#include "routemap.h"

/* 2001:db8::/32 starts with the four bytes of 32.1.13.184 */
#define FAMILY_ROUTE4 "32.1.13.0/24"
#define FAMILY_ROUTE6 "2001:db8::/32"

static inline void family_prefix_list(afi_t afi, const char *name, const char *text)
{
	struct prefix_list *plist = prefix_list_get(afi, 0, name);
	struct prefix_list_entry *ple = prefix_list_entry_new();

	ple->seq = 5;
	ple->type = PREFIX_PERMIT;
	assert(str2prefix(text, &ple->prefix));
	ple->le = afi == AFI_IP ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	policy_object_edit(&plist->obj, NULL, ple);
}

/* A list with one permit of an address and a wildcard mask. */
static inline void family_wildcard_list(afi_t afi, const char *name, const char *address,
					const char *mask)
{
	struct access_list *list = access_list_get(afi, name);
	struct filter *filter = filter_new();

	filter->type = FILTER_PERMIT;
	filter->seq = 5;
	filter->cisco = 1;
	if (afi == AFI_IP) {
		assert(inet_pton(AF_INET, address, &filter->u.cfilter.addr) == 1);
		assert(inet_pton(AF_INET, mask, &filter->u.cfilter.addr_mask) == 1);
	} else {
		filter->u.cfilter.ipv6 = true;
		assert(inet_pton(AF_INET6, address, &filter->u.cfilter.addr6) == 1);
		assert(inet_pton(AF_INET6, mask, &filter->u.cfilter.addr6_mask) == 1);
	}
	policy_object_edit(&list->obj, NULL, filter);
}

static inline void family_lists(void)
{
	family_prefix_list(AFI_IP, "FOUR", "32.0.0.0/8");
	family_prefix_list(AFI_IP6, "SIX", "2001:db8::/32");
	prefix_list_get(AFI_IP, 0, "EMPTY");
	prefix_list_get(AFI_IP6, 0, "EMPTY");
	family_wildcard_list(AFI_IP, "FOUR", "32.1.0.0", "0.0.255.255");
	family_wildcard_list(AFI_IP6, "SIX", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
}

/* What the rule of this process called rule, given arg, says about prefix and object. */
static inline enum route_map_cmd_result_t clause_answer(const char *rule, const char *arg,
							const struct prefix *prefix, void *object)
{
	struct route_map *map = route_map_get("ONE-CLAUSE");
	struct route_map_index *entry = route_map_index_get(map, RMAP_PERMIT, 10);
	enum route_map_cmd_result_t answer = RMAP_ERROR;
	enum rmap_compile_rets ret;

	ret = route_map_add_match(entry, rule, arg, RMAP_EVENT_MATCH_ADDED);
	if (ret == RMAP_COMPILE_SUCCESS)
		answer = entry->match_list.head->cmd->func_apply(entry->match_list.head->value,
								 prefix, object);
	else
		printf("   match %s %s: %s\n", rule, arg,
		       ret == RMAP_RULE_MISSING ? "no such rule" : "refused");
	route_map_delete(map);
	return answer;
}

static const struct family_case {
	const char *rule;
	const char *list;
	/* of the routes FAMILY_ROUTE4 and FAMILY_ROUTE6 */
	bool four, six;
} family_cases[] = {
	{ "ip address prefix-list", "FOUR", true, false },
	{ "ip address prefix-list", "EMPTY", false, false },
	{ "ipv6 address prefix-list", "SIX", false, true },
	{ "ipv6 address prefix-list", "EMPTY", false, false },
	{ "ip address", "FOUR", true, false },
	{ "ipv6 address", "SIX", false, true },
};

/* The number of answers that are wrong, each printed, for the daemon's object. */
static inline unsigned int family_check(void *object)
{
	struct prefix four, six;
	unsigned int i, wrong = 0;
	bool got4, got6;

	assert(str2prefix(FAMILY_ROUTE4, &four) && str2prefix(FAMILY_ROUTE6, &six));
	for (i = 0; i < array_size(family_cases); i++) {
		const struct family_case *c = &family_cases[i];

		got4 = clause_answer(c->rule, c->list, &four, object) == RMAP_MATCH;
		got6 = clause_answer(c->rule, c->list, &six, object) == RMAP_MATCH;
		if (got4 != c->four) {
			printf("   match %s %s: %s on " FAMILY_ROUTE4 "\n", c->rule, c->list,
			       got4 ? "true" : "false");
			wrong++;
		}
		if (got6 != c->six) {
			printf("   match %s %s: %s on " FAMILY_ROUTE6 "\n", c->rule, c->list,
			       got6 ? "true" : "false");
			wrong++;
		}
	}
	return wrong;
}

#endif /* _TESTS_LIB_ROUTEMAP_FAMILY_H */
