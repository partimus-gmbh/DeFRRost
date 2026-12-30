// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * prefix-list, ipv4-prefix-length and ipv6-prefix-length: the prefix that a route
 * of each kind is about.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* NULL: about none */
static const char *const about[KINDS] = {
	[KIND_IPV4] = "203.0.113.0/24",	     [KIND_IPV6] = "2001:db8:c::/48",
	[KIND_MAC_IPV4] = "10.0.0.5/32",     [KIND_MAC_IPV6] = "2001:db8:a::5/128",
	[KIND_PREFIX_IPV4] = "10.20.0.0/16", [KIND_PREFIX_IPV6] = "2001:db8:b::/64",
	[KIND_FLOWSPEC] = "198.51.100.0/24",
};

static bool lengths(void)
{
	struct prefix p;
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++) {
		memset(&p, 0, sizeof(p));
		if (about[kind])
			assert(str2prefix(about[kind], &p));
		route_new(kind, SAFI_UNICAST);
		ask_receipt();
		for (uint32_t length = 0; length <= IPV6_MAX_BITLEN; length++) {
			ok &= holds(&bgp_policy_ipv4_prefix_length, &length) ==
				      (p.family == AF_INET && p.prefixlen == length) ||
			      fault("%s: IPv4, %u", kind_names[kind], length);
			ok &= holds(&bgp_policy_ipv6_prefix_length, &length) ==
				      (p.family == AF_INET6 && p.prefixlen == length) ||
			      fault("%s: IPv6, %u", kind_names[kind], length);
		}
		ask_end();
		route_end();
	}
	return ok;
}

static bool lists(void)
{
	struct policy_prefix_list list, none = {};
	bool ok = true;

	for (enum kind member = 0; member < KINDS; member++) {
		if (!about[member])
			continue;
		list = list_of(about[member]);
		for (enum kind kind = 0; kind < KINDS; kind++) {
			route_new(kind, SAFI_UNICAST);
			ask_receipt();
			ok &= holds(&bgp_policy_prefix_list, &list) == (kind == member) ||
			      fault("%s in the list of %s", kind_names[kind], about[member]);
			/* the engine leaves out by its index what lib's own condition says */
			if (kind == KIND_IPV4 || kind == KIND_IPV6)
				ok &= holds(&bgp_policy_prefix_list, &list) ==
				      holds(&policy_condition_prefix_list, &list);
			ok &= !holds(&bgp_policy_prefix_list, &none);
			ask_end();
			route_end();
		}
		list_free(&list);
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause prefix");
	check("every length of both families", lengths());
	check("a list with the prefix of one route", lists());
	return finish();
}
