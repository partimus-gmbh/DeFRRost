// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The three kinds of communities with a list, patterns and their counts, and the
 * length of the AS path.
 *
 * The sets and the patterns themselves are tested in tests/lib. Here it is that
 * each kind reads its own attribute, in the octets and the text it has there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_community_set.h"
#include "policy_value_set.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

enum { COMMUNITY, LARGE, EXTENDED, COMMUNITIES };

static const struct policy_condition_type *const types[COMMUNITIES] = {
	&bgp_policy_community,
	&bgp_policy_large_community,
	&bgp_policy_extended_community,
};
static const char *const names[COMMUNITIES] = { "community", "large", "extended" };

/* The route has the first count of these, member i of a list is value i. */
#define VALUES 4

static void values_put(unsigned int which, unsigned int count)
{
	char text[256] = "";
	size_t len = 0;

	if (!count)
		return;
	for (unsigned int i = 1; i <= count; i++)
		len += snprintfrr(text + len, sizeof(text) - len,
				  which == COMMUNITY ? "64500:%u "
				  : which == LARGE   ? "64500:0:%u "
						     : "rt 64500:%u ",
				  i);
	text[len - 1] = '\0';
	if (which == COMMUNITY)
		bgp_attr_set_community(&route.stored, community_str2com(text));
	else if (which == LARGE)
		bgp_attr_set_lcommunity(&route.stored, lcommunity_str2com(text));
	else
		bgp_attr_set_ecommunity(&route.stored, ecommunity_str2com(text, 0, 1));
}

/* The members are a mask of the values. */
static struct policy_value_set *members(unsigned int which, unsigned int mask)
{
	struct policy_value_builder *builder = which == COMMUNITY ? policy_community_builder_new()
					       : which == LARGE
						       ? policy_large_community_builder_new()
						       : policy_ext_community_builder_new();

	for (unsigned int i = 1; i <= VALUES; i++) {
		if (!(mask & 1U << (i - 1)))
			continue;
		if (which == COMMUNITY)
			policy_community_add(builder, 64500, i);
		else if (which == LARGE)
			policy_large_community_add(builder, 64500, 0, i);
		else
			policy_ext_community_add_as2(builder, POLICY_EXT_ROUTE_TARGET, 64500, i);
	}
	return policy_value_builder_finish(builder);
}

/* Counts alone: every pair of bounds against every number of values. */
static bool counts(void)
{
	struct bgp_policy_community_value value;
	bool due, ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (unsigned int n = 0; n < COMMUNITIES * COMMUNITIES * (VALUES + 1); n++) {
			unsigned int which = n % COMMUNITIES, other = n / COMMUNITIES % COMMUNITIES;
			unsigned int count = n / COMMUNITIES / COMMUNITIES;

			route_new(kind, SAFI_UNICAST);
			values_put(which, count);
			ask_receipt();
			for (unsigned int min = 0; min <= VALUES + 1; min++)
				for (int max = -1; max <= VALUES + 1; max++) {
					value = (struct bgp_policy_community_value){
						.min_count = min,
						.max_count = MAX(max, 0),
						.has_max = max >= 0,
					};
					/* another kind has none */
					due = (which == other ? count : 0) >= min &&
					      (max < 0 ||
					       (which == other ? count : 0) <= (unsigned int)max);
					ok &= holds(types[other], &value) == due ||
					      fault("%s: %u of %s asked as %s, %u to %d",
						    kind_names[kind], count, names[which],
						    names[other], min, max);
				}
			ask_end();
			route_end();
		}
	return ok;
}

/* Every list against every number of values, with and without a maximum. */
static bool lists(void)
{
	struct bgp_policy_community_list list = {};
	struct bgp_policy_community_value value = { .list = &list };
	struct policy_value_set *set;
	bool due, ok = true;

	for (unsigned int n = 0; n < COMMUNITIES * (VALUES + 1) << VALUES; n++) {
		unsigned int mask = n & ((1U << VALUES) - 1), rest = n >> VALUES;
		unsigned int which = rest % COMMUNITIES, count = rest / COMMUNITIES;
		unsigned int has = (1U << count) - 1;

		set = members(which, mask);
		list.values = set;
		route_new(KIND_IPV4, SAFI_UNICAST);
		values_put(which, count);
		ask_receipt();
		for (value.match = 0; value.match <= POLICY_COMMUNITY_EXACTLY_THESE; value.match++)
			for (value.max_count = 0; value.max_count <= VALUES; value.max_count++) {
				value.has_max = value.max_count > 0;
				due = value.match == POLICY_COMMUNITY_ANY_MEMBER ? has & mask
				      : value.match == POLICY_COMMUNITY_ALL_MEMBERS
					      ? mask && (has & mask) == mask
					      : mask && has == mask;
				if (value.has_max && count > value.max_count)
					due = false;
				ok &= holds(types[which], &value) == due ||
				      fault("%s: %u values, members %#x, word %u, at most %u",
					    names[which], count, mask, value.match,
					    value.max_count);
			}
		/* a name without a content yet */
		list.values = NULL;
		value.match = POLICY_COMMUNITY_ANY_MEMBER;
		value.has_max = false;
		ok &= !holds(types[which], &value) || fault("a list without a content matches");
		ask_end();
		route_end();
		policy_value_set_free(set);
	}
	return ok;
}

static bool patterns(void)
{
	static const struct {
		unsigned int which;
		const char *pattern[2];
		/* for a route with 0, 1, 2 values: a mask */
		unsigned int any;
		unsigned int all;
	} rows[] = {
		{ COMMUNITY, { "^64500:1$", "^64500:2$" }, 0x6, 0x4 },
		{ COMMUNITY, { "^64500:", ":1$" }, 0x6, 0x6 },
		{ COMMUNITY, { "64500:1 64500:2", "^no" }, 0x0, 0x0 },
		{ LARGE, { "^64500:0:1$", "^64500:0:2$" }, 0x6, 0x4 },
		{ EXTENDED, { "^RT:64500:1$", "^RT:64500:2$" }, 0x6, 0x4 },
		{ EXTENDED, { "^SoO:", ":2$" }, 0x4, 0x0 },
	};
	struct bgp_policy_community_list list = {};
	struct bgp_policy_community_value value = { .list = &list };
	struct policy_pattern_set *set;
	size_t bad;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++)
		for (unsigned int count = 0; count <= 2; count++) {
			set = policy_pattern_set_new(rows[i].pattern, 2, &bad);
			assert(set);
			list.patterns = set;
			route_new(KIND_PREFIX_IPV4, SAFI_EVPN);
			values_put(rows[i].which, count);
			ask_receipt();
			value.match = POLICY_COMMUNITY_ANY_MEMBER;
			ok &= holds(types[rows[i].which], &value) ==
				      !!(rows[i].any & 1U << count) ||
			      fault("%s and %s, any, %u values", rows[i].pattern[0],
				    rows[i].pattern[1], count);
			value.match = POLICY_COMMUNITY_ALL_PATTERNS;
			ok &= holds(types[rows[i].which], &value) ==
				      !!(rows[i].all & 1U << count) ||
			      fault("%s and %s, all, %u values", rows[i].pattern[0],
				    rows[i].pattern[1], count);
			ask_end();
			route_end();
			policy_pattern_set_free(set);
		}
	return ok;
}

static bool lengths(void)
{
	static const struct {
		const char *path;
		uint32_t length;
	} paths[] = {
		{ "", 0 },
		{ "65001", 1 },
		{ "65001 65001 65001", 3 },
		{ "65001 {65002,65003}", 2 },
		{ "(65010 65011) 65001 65002", 2 },
		{ "(65010)", 0 },
	};
	bool ok = true;

	for (enum kind kind = 0; kind < KINDS; kind++)
		for (size_t i = 0; i < array_size(paths); i++) {
			uint32_t due = paths[i].length;

			route_new(kind, SAFI_UNICAST);
			aspath_unintern(&route.stored.aspath);
			route.stored.aspath = as_path(paths[i].path, i & 1);
			ask_receipt();
			for (uint32_t asked = 0; asked <= 4; asked++) {
				ok &= holds(&bgp_policy_as_path_min_length, &asked) ==
					      (due >= asked) ||
				      fault("'%s' has %u, at least %u", paths[i].path, due, asked);
				ok &= holds(&bgp_policy_as_path_max_length, &asked) ==
					      (due <= asked) ||
				      fault("'%s' has %u, at most %u", paths[i].path, due, asked);
			}
			ask_end();
			route_end();
		}

	/* a route without the attribute */
	route_new(KIND_IPV4, SAFI_UNICAST);
	aspath_unintern(&route.stored.aspath);
	route.stored.aspath = NULL;
	route.working = route.stored;
	bgp_policy_object_over(&route.obj, route.dest, NULL, &sender, NULL, &route.working);
	for (uint32_t asked = 0; asked <= 1; asked++) {
		ok &= holds(&bgp_policy_as_path_min_length, &asked) == (asked == 0);
		ok &= holds(&bgp_policy_as_path_max_length, &asked);
	}
	route.stored.aspath = aspath_empty_get();
	route_end();
	return ok;
}

int main(void)
{
	setup("test bgp clause counts");
	check("the bounds of a count", counts());
	check("the words beside a list", lists());
	check("the words beside patterns", patterns());
	check("the bounds of the length of an AS path", lengths());
	return finish();
}
