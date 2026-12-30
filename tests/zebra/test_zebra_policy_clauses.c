// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of zebra for a policy, each over every kind of next
 * hop and of route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "nexthop.h"
#include "vrf.h"

#include "tests/lib/policy_rows.h"
#include "zebra/zebra_policy_clauses.h"

/* The rows need the library and nothing else of the daemon. */
DEFINE_MGROUP(ZEBRA, "zebra");

/* eth1 is 1 and eth2 is 2 in the default VRF, eth3 is 3 in this one */
#define OTHER_VRF 7

static struct prefix prefix;
static struct route_entry re;
static struct nexthop nexthop;
static struct zebra_policy_object object;

static bool holds(const struct policy_condition_type *type, const void *value)
{
	return type->holds(value, &prefix, &object);
}

static const struct hop {
	const char *name;
	enum nexthop_types_t type;
	const char *gate;
	ifindex_t ifindex;
	/* the address that a condition compares, NULL for none */
	const char *due;
} hops[] = {
	{ "IPv4", NEXTHOP_TYPE_IPV4, "192.0.2.1", 0, "192.0.2.1" },
	{ "IPv4 on eth2", NEXTHOP_TYPE_IPV4_IFINDEX, "198.51.100.1", 2, "198.51.100.1" },
	{ "IPv6", NEXTHOP_TYPE_IPV6, "2001:db8::1", 0, "2001:db8::1" },
	{ "link-local on eth1", NEXTHOP_TYPE_IPV6_IFINDEX, "fe80::1", 1, "fe80::1" },
	{ "mapped", NEXTHOP_TYPE_IPV6, "::ffff:192.0.2.1", 0, "192.0.2.1" },
	{ "mapped on eth1", NEXTHOP_TYPE_IPV6_IFINDEX, "::ffff:198.51.100.1", 1, "198.51.100.1" },
	{ "connected on eth1", NEXTHOP_TYPE_IFINDEX, NULL, 1, NULL },
	{ "blackhole", NEXTHOP_TYPE_BLACKHOLE, NULL, 0, NULL },
	{ "none", 0, NULL, 0, NULL },
};

/* Families of the route: the answer about a next hop is the same for both. */
static const char *const routes[] = { "203.0.113.0/24", "2001:db8:c::/48" };

static void ask_about(const struct hop *hop, const char *route)
{
	struct ipaddr gate;

	memset(&nexthop, 0, sizeof(nexthop));
	memset(&re, 0, sizeof(re));
	assert(str2prefix(route, &prefix));
	object = (struct zebra_policy_object){ .re = &re, .nexthop = hop->type ? &nexthop : NULL };
	nexthop.type = hop->type;
	nexthop.ifindex = hop->ifindex;
	/* octets that no kind of next hop without an address may read */
	memset(&nexthop.gate, 0xfe, sizeof(nexthop.gate));
	if (!hop->gate)
		return;
	assert(!str2ipaddr(hop->gate, &gate));
	if (IS_IPADDR_V4(&gate))
		nexthop.gate.ipv4 = gate.ipaddr_v4;
	else
		nexthop.gate.ipv6 = gate.ipaddr_v6;
}

static bool addresses(void)
{
	static const char *const asked[] = { "192.0.2.1",      "198.51.100.1", "2001:db8::1",
					     "fe80::1",	       "0.0.0.0",      "::",
					     "254.254.254.254" };
	struct ipaddr value;
	bool ok = true, due;

	for (size_t h = 0; h < array_size(hops); h++)
		for (size_t r = 0; r < array_size(routes); r++)
			for (size_t a = 0; a < array_size(asked); a++) {
				ask_about(&hops[h], routes[r]);
				memset(&value, 0, sizeof(value));
				assert(!str2ipaddr(asked[a], &value));
				due = hops[h].due && strmatch(hops[h].due, asked[a]);
				if (holds(&zebra_policy_next_hop_address, &value) != due)
					ok = fault("%s of %s, address %s", hops[h].name, routes[r],
						   asked[a]);
			}
	return ok;
}

static bool lists(void)
{
	static const struct {
		const char *prefix;
		enum policy_prefix_type type;
	} asked[] = {
		{ "192.0.2.0/24", POLICY_PREFIX_ORLONGER },
		/* the prefix itself, which no next hop is */
		{ "192.0.2.0/24", POLICY_PREFIX_EXACT },
		{ "198.51.100.1/32", POLICY_PREFIX_EXACT },
		{ "0.0.0.0/0", POLICY_PREFIX_ORLONGER },
		{ "2001:db8::/32", POLICY_PREFIX_ORLONGER },
		{ "fe80::1/128", POLICY_PREFIX_EXACT },
		{ "::/0", POLICY_PREFIX_ORLONGER },
		{ NULL, 0 },
	};
	struct policy_prefix_list list;
	struct prefix entry, host;
	bool ok = true, due;

	for (size_t a = 0; a < array_size(asked); a++) {
		list = list_of(asked[a].prefix, asked[a].type);
		for (size_t h = 0; h < array_size(hops); h++)
			for (size_t r = 0; r < array_size(routes); r++) {
				ask_about(&hops[h], routes[r]);
				due = false;
				if (hops[h].due && asked[a].prefix) {
					assert(str2prefix(hops[h].due, &host));
					assert(str2prefix(asked[a].prefix, &entry));
					due = host.family == entry.family &&
					      prefix_match(&entry, &host) &&
					      (asked[a].type == POLICY_PREFIX_ORLONGER ||
					       entry.prefixlen == host.prefixlen);
				}
				if (holds(&zebra_policy_next_hop_prefix_list, &list) != due)
					ok = fault("%s of %s, list %s", hops[h].name, routes[r],
						   asked[a].prefix ?: "without content");
			}
		list_end(&list);
	}
	return ok;
}

static bool blackhole(void)
{
	bool ok = true;

	for (size_t h = 0; h < array_size(hops); h++)
		for (size_t r = 0; r < array_size(routes); r++) {
			ask_about(&hops[h], routes[r]);
			if (holds(&zebra_policy_next_hop_blackhole, NULL) !=
			    (hops[h].type == NEXTHOP_TYPE_BLACKHOLE))
				ok = fault("%s of %s", hops[h].name, routes[r]);
		}
	return ok;
}

/* The index and the VRF of the next hop are those of the interface. "any" is a name. */
static bool interfaces(void)
{
	static const char *const asked[] = { "eth1", "eth2", "eth3", "eth4", "any", "ETH1" };
	bool ok = true, due;

	for (size_t h = 0; h < array_size(hops); h++)
		for (ifindex_t ifindex = 0; ifindex < 5; ifindex++)
			for (size_t a = 0; a < array_size(asked); a++)
				for (unsigned int other = 0; other < 2; other++) {
					ask_about(&hops[h], routes[0]);
					nexthop.ifindex = ifindex;
					nexthop.vrf_id = other ? OTHER_VRF : VRF_DEFAULT;
					due = hops[h].type && a < 3 &&
					      ifindex == (ifindex_t)a + 1 && other == (a == 2);
					if (holds(&zebra_policy_next_hop_interface, asked[a]) !=
					    due)
						ok = fault("%s on %d, interface %s, VRF %u",
							   hops[h].name, ifindex, asked[a],
							   nexthop.vrf_id);
				}
	return ok;
}

static bool lengths(void)
{
	bool ok = true, ipv6;
	uint32_t asked;

	for (size_t r = 0; r < array_size(routes); r++)
		for (unsigned int length = 0; length <= IPV6_MAX_BITLEN; length++)
			for (asked = 0; asked <= IPV6_MAX_BITLEN; asked++) {
				ask_about(&hops[0], routes[r]);
				ipv6 = prefix.family == AF_INET6;
				if (!ipv6 && length > IPV4_MAX_BITLEN)
					continue;
				prefix.prefixlen = length;
				if (holds(&zebra_policy_ipv4_prefix_length, &asked) !=
					    (!ipv6 && asked == length) ||
				    holds(&zebra_policy_ipv6_prefix_length, &asked) !=
					    (ipv6 && asked == length))
					ok = fault("%pFX, length %u", &prefix, asked);
			}
	return ok;
}

static bool of_the_route(void)
{
	/* 1 and 257 are the same in eight bits */
	static const uint32_t numbers[] = { 0, 1, 255, 256, 257, 10000, UINT16_MAX, UINT32_MAX };
	bool ok = true;
	uint32_t asked;

	ask_about(&hops[0], routes[0]);
	for (re.type = 0; re.type < ZEBRA_ROUTE_MAX; re.type++)
		for (asked = 0; asked < ZEBRA_ROUTE_MAX; asked++)
			if (holds(&zebra_policy_protocol, &asked) != ((uint32_t)re.type == asked))
				ok = fault("protocol %d, asked %u", re.type, asked);
	for (size_t is = 0; is < array_size(numbers); is++)
		for (size_t a = 0; a < array_size(numbers); a++) {
			re.tag = numbers[is];
			if (holds(&zebra_policy_tag, &numbers[a]) != (is == a))
				ok = fault("tag %u, asked %u", re.tag, numbers[a]);
			if (numbers[is] > UINT16_MAX)
				continue;
			re.instance = numbers[is];
			if (holds(&zebra_policy_protocol_instance, &numbers[a]) != (is == a))
				ok = fault("instance %u, asked %u", re.instance, numbers[a]);
		}
	return ok;
}

static bool source(void)
{
	static const char *const sources[] = { "192.0.2.9", "2001:db8::9" };
	struct ipaddr value, *given;
	bool ok = true;

	for (size_t s = 0; s < array_size(sources); s++) {
		memset(&value, 0, sizeof(value));
		assert(!str2ipaddr(sources[s], &value));
		ask_about(&hops[0], routes[0]);
		/* an earlier entry set the other one */
		assert(!str2ipaddr(sources[!s], &object.src));
		zebra_policy_set_source_address.change(&value, &prefix, &object);
		if (!ipaddr_is_same(&object.src, &value))
			ok = fault("%s over %s is %pIA", sources[s], sources[!s], &object.src);
		for (unsigned int accept = 0; accept < 2; accept++) {
			ask_about(&hops[0], routes[0]);
			given = zebra_policy_value_new(sizeof(*given));
			*given = value;
			ok &= asks_policy(&object, &zebra_policy_route_ops,
					  &zebra_policy_set_source_address, given, accept);
			if (accept ? !ipaddr_is_same(&object.src, &value)
				   : !IS_IPADDR_NONE(&object.src))
				ok = fault("%s by a policy that %s: %pIA", sources[s],
					   accept ? "accepts" : "rejects", &object.src);
		}
	}
	return ok;
}

static bool as_checked(void)
{
	static const enum policy_place places[] = { POLICY_PLACE_INSTALL_FILTER,
						    POLICY_PLACE_NEXT_HOP_FILTER,
						    POLICY_PLACE_KERNEL_IMPORT };

	return rows_as_checked(places, array_size(places), zebra_policy_condition_types,
			       zebra_policy_action_types);
}

int main(void)
{
	vrf_init(NULL, NULL, NULL, NULL);
	vrf_get(OTHER_VRF, "other");
	if_set_index(if_get_by_name("eth1", VRF_DEFAULT, VRF_DEFAULT_NAME), 1);
	if_set_index(if_get_by_name("eth2", VRF_DEFAULT, VRF_DEFAULT_NAME), 2);
	if_set_index(if_get_by_name("eth3", OTHER_VRF, "other"), 3);

	check("the address of a next hop, by its own family", addresses());
	check("a prefix list of next hops, by its own family", lists());
	check("a blackhole, of both families", blackhole());
	check("the interface of a next hop, in its VRF", interfaces());
	check("the length of a prefix, by its family", lengths());
	check("protocol, instance and tag of the route", of_the_route());
	check("the source address, and what an asked policy leaves of it", source());
	check("a row for each leaf that the check takes", as_checked());
	return rows_failed;
}
