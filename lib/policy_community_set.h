// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The three sets of communities: standard, large and extended ones, each a
 * policy_value_set of the bytes that are sent, and sets of patterns that are
 * compared with one value at a time.
 *
 * What an operator writes with a name for its parts and what he writes as raw
 * octets are one member when the bytes are the same.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_COMMUNITY_SET_H
#define _FRR_POLICY_COMMUNITY_SET_H

#include "policy_value_set.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POLICY_COMMUNITY_SIZE	    4
#define POLICY_LARGE_COMMUNITY_SIZE 12
#define POLICY_EXT_COMMUNITY_SIZE   8

/* The second octet of the extended communities that have an administrator. */
enum policy_ext_subtype {
	POLICY_EXT_ROUTE_TARGET = 0x02,
	POLICY_EXT_ROUTE_ORIGIN = 0x03,
};

extern struct policy_value_builder *policy_community_builder_new(void);
extern struct policy_value_builder *policy_large_community_builder_new(void);
extern struct policy_value_builder *policy_ext_community_builder_new(void);

extern void policy_community_add(struct policy_value_builder *builder, uint16_t global_admin,
				 uint16_t local_admin);
/* By the registered name of frr-policy, false for a name that is none. */
extern bool policy_community_add_well_known(struct policy_value_builder *builder, const char *name);
extern void policy_large_community_add(struct policy_value_builder *builder, uint32_t global_admin,
				       uint32_t local_data_1, uint32_t local_data_2);
extern void policy_ext_community_add_as2(struct policy_value_builder *builder,
					 enum policy_ext_subtype subtype, uint16_t global_admin,
					 uint32_t local_admin);
extern void policy_ext_community_add_ipv4(struct policy_value_builder *builder,
					  enum policy_ext_subtype subtype,
					  struct in_addr global_admin, uint16_t local_admin);
extern void policy_ext_community_add_as4(struct policy_value_builder *builder,
					 enum policy_ext_subtype subtype, uint32_t global_admin,
					 uint16_t local_admin);
extern void policy_ext_community_add_node_target(struct policy_value_builder *builder,
						 struct in_addr router_id);
extern void policy_ext_community_add_color(struct policy_value_builder *builder, uint32_t color);
/* The six octets behind type and subtype, NULL for every value of the two. */
extern void policy_ext_community_add_raw(struct policy_value_builder *builder, uint8_t type,
					 uint8_t subtype, const uint8_t *value);

/* Room for the text of any value. */
#define POLICY_COMMUNITY_TEXT_MAX 64

/*
 * The text of a member as the schema has it: a registered name or its two or
 * three numbers. Of an extended community the kind and the form stand before
 * it, for what is none of them the type and sub-type, of an open member alone.
 */
extern void policy_community_say(const void *value, char *buf, size_t len);
extern void policy_large_community_say(const void *value, char *buf, size_t len);
extern void policy_ext_community_say(const void *value, bool open, char *buf, size_t len);

/* POSIX extended regular expressions, each compared with the text of one value. */
struct policy_pattern_set;

/* NULL when one does not compile, with its index in bad. */
extern struct policy_pattern_set *policy_pattern_set_new(const char *const *patterns, size_t count,
							 size_t *bad);
extern void policy_pattern_set_free(struct policy_pattern_set *set);
/* The patterns as they were given, numbered from 0. */
extern size_t policy_pattern_set_count(const struct policy_pattern_set *set);
extern const char *policy_pattern_set_text(const struct policy_pattern_set *set, size_t index);
/* Whether a pattern matches the text of one value, for a removal by patterns. */
extern bool policy_pattern_set_match(const struct policy_pattern_set *set, const char *text);

enum policy_community_match {
	/* one value is a member, or one pattern matches one value */
	POLICY_COMMUNITY_ANY_MEMBER,
	/* a set of values alone */
	POLICY_COMMUNITY_ALL_MEMBERS,
	POLICY_COMMUNITY_EXACTLY_THESE,
	/* a set of patterns alone: each matches at least one value, one value may serve several */
	POLICY_COMMUNITY_ALL_PATTERNS,
};

/* Write the text of the value, as an operator writes it, to buf. */
typedef void (*policy_community_text)(const void *value, char *buf, size_t len);

/* What an entry of a policy asks about the communities of one kind. */
struct policy_community_condition {
	/* at most one of the two. With both NULL the counts alone are asked */
	const struct policy_value_set *values;
	const struct policy_pattern_set *patterns;
	enum policy_community_match match;
	/* how many values the route has at least, and at most when has_max is set */
	uint16_t min_count;
	uint16_t max_count;
	bool has_max;
};

/*
 * Whether the condition is true for the count values of a route. A route
 * without values matches no set. text is for patterns alone.
 */
extern bool policy_community_condition_true(const struct policy_community_condition *condition,
					    const void *values, size_t count, uint8_t size,
					    policy_community_text text);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_COMMUNITY_SET_H */
