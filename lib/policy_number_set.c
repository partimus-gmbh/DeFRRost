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
	uint32_t holders;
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

struct policy_number_set *policy_number_set_hold(struct policy_number_set *set)
{
	if (set)
		set->holders++;
	return set;
}

void policy_number_set_release(struct policy_number_set *set)
{
	if (!set || --set->holders)
		return;
	darr_free(set->ranges);
	XFREE(MTYPE_POLICY_NUMBER_SET, set);
}

bool policy_number_builder_add(struct policy_number_builder *builder, uint32_t first, uint32_t last)
{
	if (first > last)
		return false;
	*darr_append(builder->ranges) = (struct policy_number_range){ first, last };
	return true;
}

bool policy_number_builder_add_well_known_as(struct policy_number_builder *builder,
					     const char *word)
{
	static const struct {
		const char *word;
		struct policy_number_range range;
	} known[] = {
		{ "private", { 64512, 65534 } },       { "private", { 4200000000, 4294967294 } },
		{ "documentation", { 64496, 64511 } }, { "documentation", { 65536, 65551 } },
		{ "reserved", { 65535, 65535 } },      { "reserved", { 4294967295, 4294967295 } },
		{ "as-trans", { 23456, 23456 } },
	};
	bool found = false;

	for (size_t i = 0; i < array_size(known); i++) {
		if (!strmatch(known[i].word, word))
			continue;
		*darr_append(builder->ranges) = known[i].range;
		found = true;
	}
	return found;
}

static int range_cmp(const void *a, const void *b)
{
	const struct policy_number_range *one = a, *other = b;

	return numcmp(one->first, other->first);
}

struct policy_number_set *policy_number_builder_finish(struct policy_number_builder *builder)
{
	struct policy_number_set *set = XCALLOC(MTYPE_POLICY_NUMBER_SET, sizeof(*set));
	struct policy_number_range *end = NULL, *next;

	set->holders = 1;
	if (builder->ranges)
		qsort(builder->ranges, darr_len(builder->ranges), sizeof(*builder->ranges),
		      range_cmp);
	darr_foreach_p (builder->ranges, next) {
		/* it begins in the one before it, or right behind it */
		if (end && (next->first <= end->last || next->first - end->last == 1)) {
			end->last = MAX(end->last, next->last);
			continue;
		}
		end = darr_append(set->ranges);
		*end = *next;
	}
	policy_number_builder_free(builder);
	return set;
}

uint32_t policy_number_set_count(const struct policy_number_set *set)
{
	return set ? darr_len(set->ranges) : 0;
}

struct policy_number_range policy_number_set_range(const struct policy_number_set *set,
						   uint32_t index)
{
	assert(index < policy_number_set_count(set));
	return set->ranges[index];
}

bool policy_number_set_has(const struct policy_number_set *set, uint32_t number)
{
	uint32_t from = 0, count = policy_number_set_count(set), half;

	/* the last range that begins at the number or below it */
	for (; count > 1; count -= half) {
		half = count / 2;
		if (set->ranges[from + half].first <= number)
			from += half;
	}
	return count && set->ranges[from].first <= number && number <= set->ranges[from].last;
}

bool policy_number_set_same(const struct policy_number_set *a, const struct policy_number_set *b)
{
	const uint32_t count = policy_number_set_count(a);
	struct policy_number_range one, two;
	uint32_t i;

	if (a == b)
		return true;
	if (count != policy_number_set_count(b))
		return false;
	for (i = 0; i < count; i++) {
		one = policy_number_set_range(a, i);
		two = policy_number_set_range(b, i);
		if (one.first != two.first || one.last != two.last)
			return false;
	}
	return true;
}

void policy_number_range_say(struct policy_number_range range, char *buf, size_t len)
{
	if (range.first == range.last)
		snprintfrr(buf, len, "%u", range.first);
	else
		snprintfrr(buf, len, "%u-%u", range.first, range.last);
}
