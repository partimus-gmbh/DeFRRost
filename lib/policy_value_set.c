// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of values of one size, see policy_value_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_value_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_VALUE_SET, "Policy value set");

struct policy_value_builder {
	uint8_t size;
	uint8_t open_size;
	/* darr of octets, one value behind the other */
	uint8_t *values;
	uint8_t *heads;
};

/* Values or heads behind each other, sorted by their octets, each once. */
struct sorted {
	uint8_t *octets;
	uint32_t count;
	uint8_t size;
};

struct policy_value_set {
	struct sorted values;
	struct sorted heads;
};

/* The compiler turns a comparison of so many octets into one of numbers. */
#define VALUE_CMP(octets)                                                                         \
	static int value_cmp_##octets(const void *a, const void *b)                               \
	{                                                                                         \
		return memcmp(a, b, octets);                                                      \
	}
VALUE_CMP(2)
VALUE_CMP(4)
VALUE_CMP(6)
VALUE_CMP(8)
VALUE_CMP(12)

typedef int (*value_cmp)(const void *a, const void *b);

/* NULL for a size that no value has. */
static value_cmp value_cmp_of(uint8_t size)
{
	switch (size) {
	case 2:
		return value_cmp_2;
	case 4:
		return value_cmp_4;
	case 6:
		return value_cmp_6;
	case 8:
		return value_cmp_8;
	case 12:
		return value_cmp_12;
	}
	return NULL;
}

/* The last of count octets of size that is not behind value, count for none. */
static inline uint32_t last_before_size(const uint8_t *octets, uint32_t count, const void *value,
					size_t size)
{
	uint32_t from = 0, left = count, half;

	if (!count)
		return count;
	for (; left > 1; left -= half) {
		half = left / 2;
		if (memcmp(octets + (from + half) * size, value, size) <= 0)
			from += half;
	}
	return memcmp(octets + from * size, value, size) <= 0 ? from : count;
}

static uint32_t last_before(const uint8_t *octets, uint32_t count, const void *value, uint8_t size)
{
	switch (size) {
	case 2:
		return last_before_size(octets, count, value, 2);
	case 4:
		return last_before_size(octets, count, value, 4);
	case 6:
		return last_before_size(octets, count, value, 6);
	case 8:
		return last_before_size(octets, count, value, 8);
	}
	return last_before_size(octets, count, value, size);
}

static uint32_t sorted_find(const struct sorted *sorted, const void *value)
{
	uint32_t i = last_before(sorted->octets, sorted->count, value, sorted->size);

	if (i == sorted->count ||
	    memcmp(sorted->octets + (size_t)i * sorted->size, value, sorted->size))
		return POLICY_VALUE_NONE;
	return i;
}

/* Take the darr over. */
static struct sorted sorted_of(uint8_t *octets, uint8_t size)
{
	struct sorted sorted = { .size = size };
	uint32_t count = size ? darr_len(octets) / size : 0, i;

	if (count) {
		qsort(octets, count, size, value_cmp_of(size));
		for (i = 0; i < count; i++) {
			if (i && !memcmp(octets + (size_t)(sorted.count - 1) * size,
					 octets + (size_t)i * size, size))
				continue;
			memmove(octets + (size_t)sorted.count++ * size, octets + (size_t)i * size,
				size);
		}
		sorted.octets = XMALLOC(MTYPE_POLICY_VALUE_SET, (size_t)sorted.count * size);
		memcpy(sorted.octets, octets, (size_t)sorted.count * size);
	}
	darr_free(octets);
	return sorted;
}

struct policy_value_builder *policy_value_builder_new(uint8_t size, uint8_t open_size)
{
	struct policy_value_builder *builder;

	if (!value_cmp_of(size) || open_size >= size || (open_size && !value_cmp_of(open_size)))
		return NULL;
	builder = XCALLOC(MTYPE_POLICY_VALUE_SET, sizeof(*builder));
	builder->size = size;
	builder->open_size = open_size;
	return builder;
}

void policy_value_builder_add(struct policy_value_builder *builder, const void *value)
{
	memcpy(darr_append_n(builder->values, builder->size), value, builder->size);
}

void policy_value_builder_add_open(struct policy_value_builder *builder, const void *head)
{
	assert(builder->open_size);
	memcpy(darr_append_n(builder->heads, builder->open_size), head, builder->open_size);
}

struct policy_value_set *policy_value_builder_finish(struct policy_value_builder *builder)
{
	struct policy_value_set *set = XCALLOC(MTYPE_POLICY_VALUE_SET, sizeof(*set));

	set->values = sorted_of(builder->values, builder->size);
	set->heads = sorted_of(builder->heads, builder->open_size);
	XFREE(MTYPE_POLICY_VALUE_SET, builder);
	return set;
}

void policy_value_builder_free(struct policy_value_builder *builder)
{
	if (!builder)
		return;
	darr_free(builder->values);
	darr_free(builder->heads);
	XFREE(MTYPE_POLICY_VALUE_SET, builder);
}

void policy_value_set_free(struct policy_value_set *set)
{
	if (!set)
		return;
	XFREE(MTYPE_POLICY_VALUE_SET, set->values.octets);
	XFREE(MTYPE_POLICY_VALUE_SET, set->heads.octets);
	XFREE(MTYPE_POLICY_VALUE_SET, set);
}

uint32_t policy_value_set_count(const struct policy_value_set *set)
{
	return set ? set->values.count + set->heads.count : 0;
}

const uint8_t *policy_value_set_member(const struct policy_value_set *set, uint32_t index,
				       bool *open)
{
	const struct sorted *sorted = &set->values;

	*open = index >= set->values.count;
	if (*open) {
		index -= set->values.count;
		sorted = &set->heads;
	}
	assert(index < sorted->count);
	return sorted->octets + (size_t)index * sorted->size;
}

uint32_t policy_value_set_find(const struct policy_value_set *set, const void *value)
{
	uint32_t index;

	if (!set)
		return POLICY_VALUE_NONE;
	index = sorted_find(&set->values, value);
	if (index != POLICY_VALUE_NONE || !set->heads.count)
		return index;
	index = sorted_find(&set->heads, value);
	return index == POLICY_VALUE_NONE ? index : set->values.count + index;
}

/* The first of the values that is in the set, without in the first that is not. count for none. */
static size_t first_value(const struct policy_value_set *set, const uint8_t *values, size_t count,
			  bool in)
{
	size_t i;

	for (i = 0; i < count; i++)
		if ((policy_value_set_find(set, values + i * set->values.size) !=
		     POLICY_VALUE_NONE) == in)
			break;
	return i;
}

bool policy_value_set_any(const struct policy_value_set *set, const void *values, size_t count)
{
	return set && first_value(set, values, count, true) < count;
}

/* Every member is among the count values, which are in order. */
static bool members_there(const struct policy_value_set *set, const uint8_t *values, size_t count)
{
	uint8_t size = set->values.size, open_size = set->heads.size;
	uint8_t last[POLICY_VALUE_SIZE_MAX];
	const uint8_t *member;
	uint32_t i, at;

	for (i = 0; i < set->values.count; i++) {
		member = set->values.octets + (size_t)i * size;
		at = last_before(values, count, member, size);
		if (at == count || memcmp(values + (size_t)at * size, member, size))
			return false;
	}
	for (i = 0; i < set->heads.count; i++) {
		member = set->heads.octets + (size_t)i * open_size;
		/* the last value there can be with this head */
		memset(last, 0xff, sizeof(last));
		memcpy(last, member, open_size);
		at = last_before(values, count, last, size);
		if (at == count || memcmp(values + (size_t)at * size, member, open_size))
			return false;
	}
	return true;
}

bool policy_value_set_all(const struct policy_value_set *set, const void *values, size_t count)
{
	const uint8_t *octets = values;
	uint8_t *copy;
	value_cmp cmp;
	size_t i;
	bool all;

	/* a value is one member at most, but for the open ones */
	if (!policy_value_set_count(set) || !count || set->values.count > count)
		return false;
	cmp = value_cmp_of(set->values.size);
	for (i = 1; i < count; i++)
		if (cmp(octets + (i - 1) * set->values.size, octets + i * set->values.size) > 0)
			break;
	if (i == count)
		return members_there(set, octets, count);
	copy = XMALLOC(MTYPE_POLICY_VALUE_SET, count * set->values.size);
	memcpy(copy, octets, count * set->values.size);
	qsort(copy, count, set->values.size, cmp);
	all = members_there(set, copy, count);
	XFREE(MTYPE_POLICY_VALUE_SET, copy);
	return all;
}

bool policy_value_set_exactly(const struct policy_value_set *set, const void *values, size_t count)
{
	return policy_value_set_all(set, values, count) &&
	       first_value(set, values, count, false) == count;
}
