// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of numbers as ranges, see policy_number_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_number_set.h"
#include "printfrr.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_NUMBER_SET, "Policy number set");

struct policy_number_builder {
	/* a darr, as they came */
	struct policy_number_range *ranges;
};

struct policy_number_set {
	/* a darr in the order of the numbers, a number is missing between two of them */
	struct policy_number_range *ranges;
};

struct policy_number_builder *policy_number_builder_new(void)
{
	return XCALLOC(MTYPE_POLICY_NUMBER_SET, sizeof(struct policy_number_builder));
}

void policy_number_builder_free(struct policy_number_builder *builder)
{
	if (!builder)
		return;
	darr_free(builder->ranges);
	XFREE(MTYPE_POLICY_NUMBER_SET, builder);
}

void policy_number_set_free(struct policy_number_set *set)
{
	if (!set)
		return;
	darr_free(set->ranges);
	XFREE(MTYPE_POLICY_NUMBER_SET, set);
}

bool policy_number_builder_add(struct policy_number_builder *builder, uint32_t first, uint32_t last)
{
	return false;
}

bool policy_number_builder_add_well_known_as(struct policy_number_builder *builder,
					     const char *word)
{
	return false;
}

struct policy_number_set *policy_number_builder_finish(struct policy_number_builder *builder)
{
	policy_number_builder_free(builder);
	return NULL;
}

uint32_t policy_number_set_count(const struct policy_number_set *set)
{
	return 0;
}

struct policy_number_range policy_number_set_range(const struct policy_number_set *set,
						   uint32_t index)
{
	return (struct policy_number_range){};
}

bool policy_number_set_has(const struct policy_number_set *set, uint32_t number)
{
	return false;
}

void policy_number_range_say(struct policy_number_range range, char *buf, size_t len)
{
	*buf = '\0';
}
