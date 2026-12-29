// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sets of communities, see policy_community_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_community_set.h"

struct policy_value_builder *policy_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_COMMUNITY_SIZE, 0);
}

struct policy_value_builder *policy_large_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_LARGE_COMMUNITY_SIZE, 0);
}

struct policy_value_builder *policy_ext_community_builder_new(void)
{
	return policy_value_builder_new(POLICY_EXT_COMMUNITY_SIZE, 2);
}

void policy_community_add(struct policy_value_builder *builder, uint16_t global_admin,
			  uint16_t local_admin)
{
}

bool policy_community_add_well_known(struct policy_value_builder *builder, const char *name)
{
	return false;
}

void policy_large_community_add(struct policy_value_builder *builder, uint32_t global_admin,
				uint32_t local_data_1, uint32_t local_data_2)
{
}

void policy_ext_community_add_as2(struct policy_value_builder *builder,
				  enum policy_ext_subtype subtype, uint16_t global_admin,
				  uint32_t local_admin)
{
}

void policy_ext_community_add_ipv4(struct policy_value_builder *builder,
				   enum policy_ext_subtype subtype, struct in_addr global_admin,
				   uint16_t local_admin)
{
}

void policy_ext_community_add_as4(struct policy_value_builder *builder,
				  enum policy_ext_subtype subtype, uint32_t global_admin,
				  uint16_t local_admin)
{
}

void policy_ext_community_add_node_target(struct policy_value_builder *builder,
					  struct in_addr router_id)
{
}

void policy_ext_community_add_color(struct policy_value_builder *builder, uint32_t color)
{
}

void policy_ext_community_add_raw(struct policy_value_builder *builder, uint8_t type,
				  uint8_t subtype, const uint8_t *value)
{
}

struct policy_pattern_set *policy_pattern_set_new(const char *const *patterns, size_t count,
						  size_t *bad)
{
	return NULL;
}

void policy_pattern_set_free(struct policy_pattern_set *set)
{
}

bool policy_pattern_set_match(const struct policy_pattern_set *set, const char *text)
{
	return false;
}

bool policy_community_condition_true(const struct policy_community_condition *condition,
				     const void *values, size_t count, uint8_t size,
				     policy_community_text text)
{
	return false;
}
