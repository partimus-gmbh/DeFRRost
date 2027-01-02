// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sets of communities, see policy_community_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frregex_real.h"
#include "memory.h"
#include "policy_community_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_PATTERN_SET, "Policy pattern set");

/* The first octet of an extended community (RFC 4360, 5668, 9012). */
#define EXT_TYPE_AS2	0x00
#define EXT_TYPE_IPV4	0x01
#define EXT_TYPE_AS4	0x02
#define EXT_TYPE_OPAQUE 0x03

#define EXT_SUBTYPE_NODE_TARGET 0x09
#define EXT_SUBTYPE_COLOR	0x0b

/* The octets that an open extended community names: type and sub-type. */
#define EXT_OPEN_SIZE 2

static const struct {
	const char *name;
	uint32_t value;
} well_known[] = {
	{ "graceful-shutdown", 0xffff0000 },
	{ "accept-own", 0xffff0001 },
	{ "route-filter-translated-v4", 0xffff0002 },
	{ "route-filter-v4", 0xffff0003 },
	{ "route-filter-translated-v6", 0xffff0004 },
	{ "route-filter-v6", 0xffff0005 },
	{ "llgr-stale", 0xffff0006 },
	{ "no-llgr", 0xffff0007 },
	{ "accept-own-nexthop", 0xffff0008 },
	{ "blackhole", 0xffff029a },
	{ "no-export", 0xffffff01 },
	{ "no-advertise", 0xffffff02 },
	{ "local-as", 0xffffff03 },
	{ "no-peer", 0xffffff04 },
};

struct pattern {
	struct frregex regex;
	char *text;
};

struct policy_pattern_set {
	size_t count;
	struct pattern pattern[];
};

/* Write the lowest octets of number, the highest of them first. */
static void put(uint8_t *octets, uint32_t number, unsigned int count)
{
	while (count--) {
		octets[count] = number;
		number >>= 8;
	}
}

struct policy_value_builder *policy_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_COMMUNITY_SIZE, 0);
}

/* The number in the first count octets. */
static uint32_t get(const uint8_t *octets, unsigned int count)
{
	uint32_t number = 0;

	while (count--)
		number = number << 8 | *octets++;
	return number;
}

struct policy_value_builder *policy_large_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_LARGE_COMMUNITY_SIZE, 0);
}

struct policy_value_builder *policy_ext_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_EXT_COMMUNITY_SIZE, EXT_OPEN_SIZE);
}

void policy_community_add(struct policy_value_builder *builder, uint16_t global_admin,
			  uint16_t local_admin)
{
	uint8_t value[POLICY_COMMUNITY_SIZE];

	put(value, global_admin, 2);
	put(value + 2, local_admin, 2);
	policy_value_builder_add(builder, value);
}

bool policy_community_add_well_known(struct policy_value_builder *builder, const char *name)
{
	unsigned int i;

	for (i = 0; i < array_size(well_known); i++) {
		if (!strmatch(well_known[i].name, name))
			continue;
		policy_community_add(builder, well_known[i].value >> 16, well_known[i].value);
		return true;
	}
	return false;
}

void policy_large_community_add(struct policy_value_builder *builder, uint32_t global_admin,
				uint32_t local_data_1, uint32_t local_data_2)
{
	uint8_t value[POLICY_LARGE_COMMUNITY_SIZE];

	put(value, global_admin, 4);
	put(value + 4, local_data_1, 4);
	put(value + 8, local_data_2, 4);
	policy_value_builder_add(builder, value);
}

void policy_ext_community_add_as2(struct policy_value_builder *builder,
				  enum policy_ext_subtype subtype, uint16_t global_admin,
				  uint32_t local_admin)
{
	uint8_t value[POLICY_EXT_COMMUNITY_SIZE] = { EXT_TYPE_AS2, subtype };

	put(value + 2, global_admin, 2);
	put(value + 4, local_admin, 4);
	policy_value_builder_add(builder, value);
}

/* An administrator of four octets, and two octets of its own. */
static void ext_community_add_long(struct policy_value_builder *builder, uint8_t type,
				   uint8_t subtype, uint32_t global_admin, uint16_t local_admin)
{
	uint8_t value[POLICY_EXT_COMMUNITY_SIZE] = { type, subtype };

	put(value + 2, global_admin, 4);
	put(value + 6, local_admin, 2);
	policy_value_builder_add(builder, value);
}

void policy_ext_community_add_ipv4(struct policy_value_builder *builder,
				   enum policy_ext_subtype subtype, struct in_addr global_admin,
				   uint16_t local_admin)
{
	ext_community_add_long(builder, EXT_TYPE_IPV4, subtype, ntohl(global_admin.s_addr),
			       local_admin);
}

void policy_ext_community_add_as4(struct policy_value_builder *builder,
				  enum policy_ext_subtype subtype, uint32_t global_admin,
				  uint16_t local_admin)
{
	ext_community_add_long(builder, EXT_TYPE_AS4, subtype, global_admin, local_admin);
}

void policy_ext_community_add_node_target(struct policy_value_builder *builder,
					  struct in_addr router_id)
{
	ext_community_add_long(builder, EXT_TYPE_IPV4, EXT_SUBTYPE_NODE_TARGET,
			       ntohl(router_id.s_addr), 0);
}

void policy_ext_community_add_color(struct policy_value_builder *builder, uint32_t color)
{
	uint8_t value[POLICY_EXT_COMMUNITY_SIZE] = { EXT_TYPE_OPAQUE, EXT_SUBTYPE_COLOR };

	put(value + 4, color, 4);
	policy_value_builder_add(builder, value);
}

void policy_ext_community_add_raw(struct policy_value_builder *builder, uint8_t type,
				  uint8_t subtype, const uint8_t *value)
{
	uint8_t octets[POLICY_EXT_COMMUNITY_SIZE] = { type, subtype };

	if (!value) {
		policy_value_builder_add_open(builder, octets);
		return;
	}
	memcpy(octets + EXT_OPEN_SIZE, value, sizeof(octets) - EXT_OPEN_SIZE);
	policy_value_builder_add(builder, octets);
}

void policy_community_say(const void *value, char *buf, size_t len)
{
	const uint32_t number = get(value, POLICY_COMMUNITY_SIZE);

	for (unsigned int i = 0; i < array_size(well_known); i++)
		if (well_known[i].value == number) {
			strlcpy(buf, well_known[i].name, len);
			return;
		}
	snprintfrr(buf, len, "%u:%u", number >> 16, number & 0xffff);
}

void policy_large_community_say(const void *value, char *buf, size_t len)
{
	const uint8_t *octets = value;

	snprintfrr(buf, len, "%u:%u:%u", get(octets, 4), get(octets + 4, 4), get(octets + 8, 4));
}

/* A route target or a route origin in one of its three forms. */
static bool ext_community_say_typed(const uint8_t *octets, char *buf, size_t len)
{
	const char *kind = octets[1] == POLICY_EXT_ROUTE_TARGET ? "route-target" : "route-origin";
	struct in_addr address;

	if (octets[1] != POLICY_EXT_ROUTE_TARGET && octets[1] != POLICY_EXT_ROUTE_ORIGIN)
		return false;
	switch (octets[0]) {
	case EXT_TYPE_AS2:
		snprintfrr(buf, len, "%s as2 %u:%u", kind, get(octets + 2, 2), get(octets + 4, 4));
		return true;
	case EXT_TYPE_AS4:
		snprintfrr(buf, len, "%s as4 %u:%u", kind, get(octets + 2, 4), get(octets + 6, 2));
		return true;
	case EXT_TYPE_IPV4:
		memcpy(&address, octets + 2, sizeof(address));
		snprintfrr(buf, len, "%s ipv4 %pI4:%u", kind, &address, get(octets + 6, 2));
		return true;
	}
	return false;
}

void policy_ext_community_say(const void *value, bool open, char *buf, size_t len)
{
	const uint8_t *octets = value;
	struct in_addr address;

	if (open) {
		snprintfrr(buf, len, "raw 0x%02x 0x%02x", octets[0], octets[1]);
		return;
	}
	if (ext_community_say_typed(octets, buf, len))
		return;
	if (octets[0] == EXT_TYPE_IPV4 && octets[1] == EXT_SUBTYPE_NODE_TARGET &&
	    !get(octets + 6, 2)) {
		memcpy(&address, octets + 2, sizeof(address));
		snprintfrr(buf, len, "node-target %pI4", &address);
	} else if (octets[0] == EXT_TYPE_OPAQUE && octets[1] == EXT_SUBTYPE_COLOR &&
		   !get(octets + 2, 2)) {
		snprintfrr(buf, len, "color %u", get(octets + 4, 4));
	} else {
		snprintfrr(buf, len, "raw 0x%02x 0x%02x 0x%04x%08x", octets[0], octets[1],
			   get(octets + 2, 2), get(octets + 4, 4));
	}
}

struct policy_pattern_set *policy_pattern_set_new(const char *const *patterns, size_t count,
						  size_t *bad)
{
	struct policy_pattern_set *set;

	set = XCALLOC(MTYPE_POLICY_PATTERN_SET, sizeof(*set) + count * sizeof(set->pattern[0]));
	for (; set->count < count; set->count++) {
		if (regcomp(&set->pattern[set->count].regex.real, patterns[set->count],
			    REG_EXTENDED | REG_NOSUB)) {
			*bad = set->count;
			policy_pattern_set_free(set);
			return NULL;
		}
		set->pattern[set->count].text = XSTRDUP(MTYPE_POLICY_PATTERN_SET,
							patterns[set->count]);
	}
	return set;
}

void policy_pattern_set_free(struct policy_pattern_set *set)
{
	if (!set)
		return;
	while (set->count) {
		regfree(&set->pattern[--set->count].regex.real);
		XFREE(MTYPE_POLICY_PATTERN_SET, set->pattern[set->count].text);
	}
	XFREE(MTYPE_POLICY_PATTERN_SET, set);
}

size_t policy_pattern_set_count(const struct policy_pattern_set *set)
{
	return set ? set->count : 0;
}

const char *policy_pattern_set_text(const struct policy_pattern_set *set, size_t index)
{
	return set->pattern[index].text;
}

static bool pattern_match(const struct policy_pattern_set *set, size_t index, const char *text)
{
	return !regexec(&set->pattern[index].regex.real, text, 0, NULL, 0);
}

bool policy_pattern_set_match(const struct policy_pattern_set *set, const char *text)
{
	size_t i;

	for (i = 0; set && i < set->count; i++)
		if (pattern_match(set, i, text))
			return true;
	return false;
}

/* Whether one pattern, or with each every one, matches at least one of the values. */
static bool patterns_match(const struct policy_pattern_set *set, bool each, const uint8_t *values,
			   size_t count, uint8_t size, policy_community_text text)
{
	char buf[256];
	size_t i, j;

	for (i = 0; i < set->count; i++) {
		for (j = 0; j < count; j++) {
			text(values + j * size, buf, sizeof(buf));
			if (pattern_match(set, i, buf))
				break;
		}
		if ((j < count) != each)
			return !each;
	}
	return each && set->count;
}

bool policy_community_condition_true(const struct policy_community_condition *condition,
				     const void *values, size_t count, uint8_t size,
				     policy_community_text text)
{
	enum policy_community_match match = condition->match;

	if (count < condition->min_count || (condition->has_max && count > condition->max_count))
		return false;
	if (condition->patterns)
		return (match == POLICY_COMMUNITY_ANY_MEMBER ||
			match == POLICY_COMMUNITY_ALL_PATTERNS) &&
		       patterns_match(condition->patterns, match == POLICY_COMMUNITY_ALL_PATTERNS,
				      values, count, size, text);
	if (!condition->values)
		return true;
	switch (match) {
	case POLICY_COMMUNITY_ANY_MEMBER:
		return policy_value_set_any(condition->values, values, count);
	case POLICY_COMMUNITY_ALL_MEMBERS:
		return policy_value_set_all(condition->values, values, count);
	case POLICY_COMMUNITY_EXACTLY_THESE:
		return policy_value_set_exactly(condition->values, values, count);
	case POLICY_COMMUNITY_ALL_PATTERNS:
		break;
	}
	return false;
}
