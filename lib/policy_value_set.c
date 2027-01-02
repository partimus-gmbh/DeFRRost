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

/* The order of the members: that of their octets. */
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

/* The octets of a value as numbers, which are in the order of the octets. */
struct number {
	uint64_t high;
	uint32_t low;
};

/*
 * The functions with a size are inlined where the size is a constant, so that a
 * value is loaded and compared as one number or two.
 */
#define INLINED inline __attribute__((always_inline))
/* A rare case, kept out of the way of the usual one: that one needs few registers. */
#define APART __attribute__((noinline))

static INLINED struct number number_of(const uint8_t *octets, uint8_t size)
{
	struct number number = {};
	uint64_t eight;
	uint32_t four;
	uint16_t two;

	switch (size) {
	case 2:
		memcpy(&two, octets, sizeof(two));
		number.high = ntohs(two);
		break;
	case 4:
		memcpy(&four, octets, sizeof(four));
		number.high = ntohl(four);
		break;
	case 6:
		memcpy(&four, octets, sizeof(four));
		memcpy(&two, octets + sizeof(four), sizeof(two));
		number.high = (uint64_t)ntohl(four) << 16 | ntohs(two);
		break;
	case 12:
		memcpy(&four, octets + sizeof(eight), sizeof(four));
		number.low = ntohl(four);
		fallthrough;
	case 8:
		memcpy(&eight, octets, sizeof(eight));
		number.high = be64toh(eight);
		break;
	}
	return number;
}

/* Without a branch: which half of a list a value is in can not be predicted. */
static INLINED bool number_before(struct number a, struct number b)
{
	return (a.high < b.high) | ((a.high == b.high) & (a.low < b.low));
}

/*
 * So many members are asked one after the other, more of them by bisection. With
 * eight values of 4 or 8 octets both take about the same number of instructions
 * on x86-64.
 */
#define FEW_MEMBERS 8

static INLINED uint32_t find_few(const uint8_t *members, uint32_t count, const uint8_t *value,
				 uint8_t size)
{
	uint32_t i;

	for (i = 0; i < count; i++, members += size)
		if (!memcmp(members, value, size))
			return i;
	return POLICY_VALUE_NONE;
}

static INLINED uint32_t find_many(const uint8_t *members, uint32_t count, const uint8_t *value,
				  uint8_t size)
{
	struct number number = number_of(value, size);
	uint32_t from = 0, half;

	for (; count > 1; count -= half) {
		half = count / 2;
		from = number_before(number,
				     number_of(members + (size_t)(from + half) * size, size))
			       ? from
			       : from + half;
	}
	return memcmp(members + (size_t)from * size, value, size) ? POLICY_VALUE_NONE : from;
}

static INLINED uint32_t sorted_find_size(const struct sorted *sorted, const uint8_t *value,
					 uint8_t size)
{
	return sorted->count <= FEW_MEMBERS
		       ? find_few(sorted->octets, sorted->count, value, size)
		       : find_many(sorted->octets, sorted->count, value, size);
}

static uint32_t sorted_find(const struct sorted *sorted, const uint8_t *value)
{
	switch (sorted->size) {
	case 2:
		return sorted_find_size(sorted, value, 2);
	case 4:
		return sorted_find_size(sorted, value, 4);
	case 6:
		return sorted_find_size(sorted, value, 6);
	case 8:
		return sorted_find_size(sorted, value, 8);
	case 12:
		return sorted_find_size(sorted, value, 12);
	}
	/* a set without open members */
	return POLICY_VALUE_NONE;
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

static INLINED size_t first_value_size(const struct sorted *sorted, const uint8_t *values,
				       size_t count, uint8_t stride, bool in, uint8_t size)
{
	const uint8_t *members = sorted->octets;
	const uint32_t members_count = sorted->count;
	size_t i;

	if (members_count <= FEW_MEMBERS) {
		for (i = 0; i < count; i++, values += stride)
			if ((find_few(members, members_count, values, size) !=
			     POLICY_VALUE_NONE) == in)
				break;
		return i;
	}
	for (i = 0; i < count; i++, values += stride)
		if ((find_many(members, members_count, values, size) != POLICY_VALUE_NONE) == in)
			break;
	return i;
}

/*
 * The first of the values, stride octets apart, that is a member, without in
 * the first that is none. count if there is no such value.
 */
static INLINED size_t first_value(const struct sorted *sorted, const uint8_t *values, size_t count,
				  uint8_t stride, bool in)
{
	switch (sorted->size) {
	case 2:
		return first_value_size(sorted, values, count, stride, in, 2);
	case 4:
		return first_value_size(sorted, values, count, stride, in, 4);
	case 6:
		return first_value_size(sorted, values, count, stride, in, 6);
	case 8:
		return first_value_size(sorted, values, count, stride, in, 8);
	case 12:
		return first_value_size(sorted, values, count, stride, in, 12);
	}
	/* a set without open members */
	return in ? count : 0;
}

static APART bool any_with_heads(const struct policy_value_set *set, const void *values,
				 size_t count)
{
	return first_value(&set->values, values, count, set->values.size, true) < count ||
	       first_value(&set->heads, values, count, set->values.size, true) < count;
}

bool policy_value_set_any(const struct policy_value_set *set, const void *values, size_t count)
{
	if (!set)
		return false;
	if (set->heads.count)
		return any_with_heads(set, values, count);
	return first_value(&set->values, values, count, set->values.size, true) < count;
}

/*
 * Every member is among the values, stride octets apart. One walk finds them if
 * the values are in order. A member that it does not find can only stand in
 * front of the last one found: *ordered is false then, and the answer is open.
 */
static INLINED bool members_there_size(const struct sorted *members, const uint8_t *values,
				       size_t count, uint8_t stride, bool *ordered, uint8_t size)
{
	const uint8_t *member = members->octets, *end = values + count * stride;
	const uint8_t *value, *last = values;
	uint32_t left = members->count;

	if (!left)
		return true;
	for (value = values; value < end; value += stride) {
		if (memcmp(value, member, size))
			continue;
		if (!--left)
			return true;
		member += size;
		last = value;
	}
	for (value = values; value < last; value += stride)
		if (!memcmp(value, member, size))
			break;
	*ordered = value == last;
	return false;
}

static INLINED bool members_there(const struct sorted *members, const uint8_t *values,
				  size_t count, uint8_t stride, bool *ordered)
{
	switch (members->size) {
	case 2:
		return members_there_size(members, values, count, stride, ordered, 2);
	case 4:
		return members_there_size(members, values, count, stride, ordered, 4);
	case 6:
		return members_there_size(members, values, count, stride, ordered, 6);
	case 8:
		return members_there_size(members, values, count, stride, ordered, 8);
	case 12:
		return members_there_size(members, values, count, stride, ordered, 12);
	}
	/* a set without open members */
	return true;
}

static APART bool heads_there(const struct policy_value_set *set, const uint8_t *values,
			      size_t count, bool *ordered)
{
	return members_there(&set->heads, values, count, set->values.size, ordered);
}

/* The answer for values in any order. */
static APART bool all_of_unordered(const struct policy_value_set *set, const uint8_t *values,
				   size_t count)
{
	uint8_t size = set->values.size;
	uint8_t *copy = XMALLOC(MTYPE_POLICY_VALUE_SET, count * size);
	bool all, ordered = true;

	memcpy(copy, values, count * size);
	qsort(copy, count, size, value_cmp_of(size));
	all = members_there(&set->values, copy, count, size, &ordered) &&
	      (!set->heads.count || heads_there(set, copy, count, &ordered));
	XFREE(MTYPE_POLICY_VALUE_SET, copy);
	return all;
}

bool policy_value_set_all(const struct policy_value_set *set, const void *values, size_t count)
{
	bool ordered = true;

	/* a value is one member at most of each form */
	if (!policy_value_set_count(set) || set->values.count > count || set->heads.count > count)
		return false;
	if (members_there(&set->values, values, count, set->values.size, &ordered) &&
	    (!set->heads.count || heads_there(set, values, count, &ordered)))
		return true;
	return !ordered && all_of_unordered(set, values, count);
}

static APART bool values_there_with_heads(const struct policy_value_set *set,
					  const uint8_t *values, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (policy_value_set_find(set, values + i * set->values.size) == POLICY_VALUE_NONE)
			return false;
	return true;
}

bool policy_value_set_exactly(const struct policy_value_set *set, const void *values, size_t count)
{
	if (!set || !count)
		return false;
	if (set->heads.count)
		return values_there_with_heads(set, values, count) &&
		       policy_value_set_all(set, values, count);
	if (set->values.count > count)
		return false;
	/* the members in order, each once */
	if (set->values.count == count &&
	    !memcmp(set->values.octets, values, count * set->values.size))
		return true;
	return first_value(&set->values, values, count, set->values.size, false) == count &&
	       policy_value_set_all(set, values, count);
}
