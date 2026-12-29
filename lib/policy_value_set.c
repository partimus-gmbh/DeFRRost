// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of values of one size, see policy_value_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_value_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_VALUE_SET, "Policy value set");

struct policy_value_builder {
	uint8_t size;
};

struct policy_value_set {
	uint8_t size;
};

struct policy_value_builder *policy_value_builder_new(uint8_t size, uint8_t open_size)
{
	return XCALLOC(MTYPE_POLICY_VALUE_SET, sizeof(struct policy_value_builder));
}

void policy_value_builder_add(struct policy_value_builder *builder, const void *value)
{
}

void policy_value_builder_add_open(struct policy_value_builder *builder, const void *head)
{
}

struct policy_value_set *policy_value_builder_finish(struct policy_value_builder *builder)
{
	policy_value_builder_free(builder);
	return XCALLOC(MTYPE_POLICY_VALUE_SET, sizeof(struct policy_value_set));
}

void policy_value_builder_free(struct policy_value_builder *builder)
{
	XFREE(MTYPE_POLICY_VALUE_SET, builder);
}

void policy_value_set_free(struct policy_value_set *set)
{
	XFREE(MTYPE_POLICY_VALUE_SET, set);
}

uint32_t policy_value_set_count(const struct policy_value_set *set)
{
	return 0;
}

const uint8_t *policy_value_set_member(const struct policy_value_set *set, uint32_t index,
				       bool *open)
{
	return NULL;
}

uint32_t policy_value_set_find(const struct policy_value_set *set, const void *value)
{
	return POLICY_VALUE_NONE;
}

bool policy_value_set_any(const struct policy_value_set *set, const void *values, size_t count)
{
	return false;
}

bool policy_value_set_all(const struct policy_value_set *set, const void *values, size_t count)
{
	return false;
}

bool policy_value_set_exactly(const struct policy_value_set *set, const void *values, size_t count)
{
	return false;
}
