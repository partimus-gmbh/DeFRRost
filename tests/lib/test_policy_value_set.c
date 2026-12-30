// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of values (lib/policy_value_set.c) against a plain list that is walked
 * from its front to its end: every set over a few values and heads with every
 * short row of values, in any order and with one twice, then sets by chance of
 * each size, lists and rows of 0 to 80 values, MAC addresses, and large ones.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_value_set.h"

static bool failed;
static unsigned int wrong;

static void result(const char *what)
{
	printf("%s: %s\n", what, wrong ? "failed!" : "OK");
	if (wrong)
		printf("  %u times\n", wrong);
	failed = failed || wrong;
	wrong = 0;
}

static void expect(bool ok, const char *what)
{
	if (ok)
		return;
	if (!wrong++)
		printf("  %s\n", what);
}

static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

/* A member of the plain list: all octets, or the first ones. */
struct plain {
	uint8_t octets[POLICY_VALUE_SIZE_MAX];
	uint8_t size;
};

static bool plain_is(const struct plain *member, const uint8_t *value)
{
	unsigned int i;

	for (i = 0; i < member->size; i++)
		if (member->octets[i] != value[i])
			return false;
	return true;
}

static bool plain_has(const struct plain *list, const uint8_t *value)
{
	const struct plain *member;

	darr_foreach_p (list, member)
		if (plain_is(member, value))
			return true;
	return false;
}

/* The questions, as they are said. */
static bool plain_any(const struct plain *list, const uint8_t *values, size_t count, uint8_t size)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (plain_has(list, values + i * size))
			return true;
	return false;
}

static bool plain_all(const struct plain *list, const uint8_t *values, size_t count, uint8_t size)
{
	const struct plain *member;
	size_t i;

	darr_foreach_p (list, member) {
		for (i = 0; i < count; i++)
			if (plain_is(member, values + i * size))
				break;
		if (i == count)
			return false;
	}
	return darr_len(list) && count;
}

static bool plain_exactly(const struct plain *list, const uint8_t *values, size_t count,
			  uint8_t size)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (!plain_has(list, values + i * size))
			return false;
	return plain_all(list, values, count, size);
}

static struct policy_value_set *set_of(const struct plain *list, uint8_t size, uint8_t open_size)
{
	struct policy_value_builder *builder = policy_value_builder_new(size, open_size);
	const struct plain *member;

	darr_foreach_p (list, member) {
		if (member->size == size)
			policy_value_builder_add(builder, member->octets);
		else
			policy_value_builder_add_open(builder, member->octets);
	}
	return policy_value_builder_finish(builder);
}

/* The member that is found is one of the value: itself before an open one. */
static void check_find(const struct policy_value_set *set, const struct plain *list,
		       const uint8_t *value, uint8_t size, uint8_t open_size)
{
	uint32_t index = policy_value_set_find(set, value);
	const struct plain *member;
	const uint8_t *found;
	bool open, whole = false;

	expect((index != POLICY_VALUE_NONE) == plain_has(list, value), "whether a value is in");
	if (index == POLICY_VALUE_NONE)
		return;
	darr_foreach_p (list, member)
		whole = whole || (member->size == size && plain_is(member, value));
	found = policy_value_set_member(set, index, &open);
	expect(open == !whole && !memcmp(found, value, open ? open_size : size),
	       "the member that a value is");
}

static void check_questions(const struct policy_value_set *set, const struct plain *list,
			    const uint8_t *values, size_t count, uint8_t size)
{
	expect(policy_value_set_any(set, values, count) == plain_any(list, values, count, size),
	       "any member");
	expect(policy_value_set_all(set, values, count) == plain_all(list, values, count, size),
	       "all members");
	expect(policy_value_set_exactly(set, values, count) ==
		       plain_exactly(list, values, count, size),
	       "exactly these");
}

static void append(struct plain **list, const uint8_t *octets, uint8_t size)
{
	struct plain *member = darr_append(*list);

	memset(member, 0, sizeof(*member));
	memcpy(member->octets, octets, size);
	member->size = size;
}

/* Every set of these members, and every row of up to four values. */
static void check_every_small_set(void)
{
	static const uint8_t value[5][8] = {
		{ 0, 2, 0, 0, 0, 0, 0, 0 }, { 0, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		{ 0, 3, 0, 0, 0, 0, 0, 0 }, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		{ 0, 3, 0, 0, 0, 0, 0, 1 },
	};
	/* the last one is that of no value */
	static const uint8_t head[4][2] = { { 0, 2 }, { 0, 3 }, { 0xff, 0xff }, { 0, 4 } };
	unsigned int members, rows, row, rest, i, count;
	struct policy_value_set *set;
	struct plain *list;
	uint8_t values[4 * 8];

	for (members = 0; members < 1 << 8; members++) {
		list = NULL;
		/* from the last to the first, and the first one twice */
		for (i = 8; i-- > 0;)
			if (members & (1 << i))
				append(&list, i < 4 ? value[i] : head[i - 4], i < 4 ? 8 : 2);
		if (members & 1)
			append(&list, value[0], 8);
		set = set_of(list, 8, 2);
		expect(policy_value_set_count(set) == darr_len(list) - (members & 1),
		       "a value that is written twice is one member");
		for (i = 0; i < 5; i++)
			check_find(set, list, value[i], 8, 2);
		for (count = 0, rows = 1; count <= 4; count++, rows *= 5)
			for (row = 0; row < rows; row++) {
				for (i = 0, rest = row; i < count; i++, rest /= 5)
					memcpy(values + (size_t)i * 8, value[rest % 5], 8);
				check_questions(set, list, values, count, 8);
			}
		policy_value_set_free(set);
		darr_free(list);
	}
}

/* Octets out of few, so that values are the same, begin alike or stand side by side. */
static void random_value(uint8_t *value, uint8_t size, unsigned int octets)
{
	unsigned int i;

	for (i = 0; i < size; i++)
		value[i] = i % 3 == 1 ? 0 : random_below(octets) * (random_below(4) ? 1 : 0x7f);
}

static void check_random(uint8_t size, uint8_t open_size)
{
	uint8_t values[40 * POLICY_VALUE_SIZE_MAX], value[POLICY_VALUE_SIZE_MAX];
	unsigned int round, i, count, octets;
	struct policy_value_set *set;
	struct plain *list;

	for (round = 0; round < 3000; round++) {
		list = NULL;
		octets = 1 + random_below(3);
		for (i = random_below(round % 10 ? 8 : 100); i; i--) {
			random_value(value, size, octets);
			append(&list, value, open_size && !random_below(4) ? open_size : size);
		}
		set = set_of(list, size, open_size);
		for (i = 0; i < 20; i++) {
			random_value(value, size, octets);
			check_find(set, list, value, size, open_size);
		}
		for (i = 1; i < policy_value_set_count(set); i++) {
			const uint8_t *one, *two;
			bool one_open, two_open;

			one = policy_value_set_member(set, i - 1, &one_open);
			two = policy_value_set_member(set, i, &two_open);
			expect(one_open == two_open
				       ? memcmp(one, two, one_open ? open_size : size) < 0
				       : two_open,
			       "the order of the members");
		}
		/* values by chance, and the members themselves with some more */
		for (i = 0; i < 10; i++) {
			for (count = 0; count < 40 && random_below(12); count++) {
				random_value(values + (size_t)count * size, size, octets);
				if (count < darr_len(list) && i % 2)
					memcpy(values + (size_t)count * size, list[count].octets,
					       list[count].size);
			}
			check_questions(set, list, values, count, size);
		}
		policy_value_set_free(set);
		darr_free(list);
	}
}

#define SIZES 81

/* A value that is beside the other one: one octet is one more or one less. */
static void value_beside(uint8_t *value, const uint8_t *other, uint8_t size)
{
	memcpy(value, other, size);
	value[random_below(size)] += random_below(2) ? 1 : -1;
}

static uint8_t order_size;
static int order_cmp(const void *a, const void *b)
{
	return memcmp(a, b, order_size);
}

/*
 * A route whose values are beside the members, or anywhere. Of these, hits are
 * members at any place, one of them also twice.
 */
static void random_route(uint8_t *values, size_t count, const struct plain *list, uint8_t size,
			 unsigned int hits)
{
	uint32_t members = darr_len(list);
	const struct plain *member;
	size_t i, k;

	for (i = 0; i < count; i++) {
		for (k = 0; k < size; k++)
			values[i * size + k] = random_below(256);
		if (members && random_below(4))
			value_beside(values + i * size, list[random_below(members)].octets, size);
	}
	for (; count && members && hits; hits--) {
		member = &list[random_below(members)];
		memcpy(values + random_below(count) * size, member->octets, member->size);
	}
}

/* Lists and routes of each size from none to 80, with the first and the last value there is. */
static void check_every_size(uint8_t size, uint8_t open_size)
{
	uint8_t values[SIZES * POLICY_VALUE_SIZE_MAX], value[POLICY_VALUE_SIZE_MAX];
	struct policy_value_set *set;
	unsigned int members, i, k;
	struct plain *list;
	size_t count;

	order_size = size;
	for (members = 0; members < SIZES; members++) {
		list = NULL;
		for (i = 0; i < members; i++) {
			for (k = 0; k < size; k++)
				value[k] = random_below(256);
			if (i && !random_below(3))
				value_beside(value, list[random_below(i)].octets, size);
			if (i < 2 && members % 4 == 3)
				memset(value, i ? 0xff : 0, size);
			if (i > 2 && !random_below(16))
				memcpy(value, list[i - 1].octets, size);
			append(&list, value, open_size && !random_below(4) ? open_size : size);
		}
		set = set_of(list, size, open_size);
		darr_foreach_i (list, i) {
			memcpy(value, list[i].octets, size);
			check_find(set, list, value, size, open_size);
			value_beside(value, list[i].octets, size);
			check_find(set, list, value, size, open_size);
		}
		for (count = 0; count < SIZES; count++) {
			random_route(values, count, list, size, count % 3);
			if (count > 1 && members % 2)
				memset(values + random_below(count) * size,
				       random_below(2) ? 0xff : 0, size);
			check_questions(set, list, values, count, size);
			qsort(values, count, size, order_cmp);
			check_questions(set, list, values, count, size);
			/* every member with others, then nothing but members */
			for (i = 0; i < count && i < members; i++)
				memcpy(values + (size_t)i * size, list[i].octets, size);
			check_questions(set, list, values, count, size);
			for (; members && i < count; i++)
				memcpy(values + (size_t)i * size,
				       list[random_below(members)].octets, size);
			check_questions(set, list, values, count, size);
			qsort(values, count, size, order_cmp);
			check_questions(set, list, values, count, size);
		}
		policy_value_set_free(set);
		darr_free(list);
	}
}

#define LARGE 100000

/* The values are odd numbers, so that the even ones stand between them. */
static void check_large(uint8_t size)
{
	struct policy_value_builder *builder = policy_value_builder_new(size, 0);
	uint8_t *values = XCALLOC(MTYPE_TMP, (size_t)LARGE * size), value[POLICY_VALUE_SIZE_MAX];
	struct policy_value_set *set;
	uint32_t i, number, order;

	for (i = 0; i < LARGE; i++) {
		/* each number once, and not in order */
		order = (uint64_t)i * 39916801 % LARGE;
		number = htonl(order * 2 + 1);
		memset(value, 0, sizeof(value));
		memcpy(value + size - sizeof(number), &number, sizeof(number));
		policy_value_builder_add(builder, value);
		memcpy(values + (size_t)i * size, value, size);
	}
	set = policy_value_builder_finish(builder);
	expect(policy_value_set_count(set) == LARGE, "the count of a large set");
	for (i = 0; i <= 2 * LARGE; i++) {
		number = htonl(i);
		memset(value, 0, sizeof(value));
		memcpy(value + size - sizeof(number), &number, sizeof(number));
		expect(policy_value_set_find(set, value) == (i % 2 ? i / 2 : POLICY_VALUE_NONE),
		       "a value of a large set");
	}
	expect(policy_value_set_exactly(set, values, LARGE), "all values of a large set");
	expect(!policy_value_set_all(set, values, LARGE - 1), "all values but one");
	values[size - 1] ^= 1;
	expect(!policy_value_set_all(set, values, LARGE), "one other value");
	expect(policy_value_set_any(set, values, 2) && !policy_value_set_any(set, values, 1),
	       "the second value");
	policy_value_set_free(set);
	XFREE(MTYPE_TMP, values);
}

static void check_empty(void)
{
	struct policy_value_builder *builder = policy_value_builder_new(4, 0);
	static const uint8_t value[4];
	struct policy_value_set *set = policy_value_builder_finish(builder);

	expect(!policy_value_set_count(set) && !policy_value_set_count(NULL), "no members");
	expect(policy_value_set_find(set, value) == POLICY_VALUE_NONE &&
		       policy_value_set_find(NULL, value) == POLICY_VALUE_NONE,
	       "a value in no set");
	check_questions(set, NULL, value, 1, 4);
	check_questions(NULL, NULL, value, 1, 4);
	check_questions(set, NULL, NULL, 0, 4);
	policy_value_set_free(set);
	policy_value_set_free(NULL);
	policy_value_builder_free(policy_value_builder_new(8, 2));
	policy_value_builder_free(NULL);
}

/* A builder of a size that is none of the known ones is not made, so no set fails at its end. */
static void check_sizes(void)
{
	static const uint8_t known[] = { 2, 4, 6, 8, 12 };
	struct policy_value_builder *builder;
	unsigned int size, open_size, i;
	bool size_known, open_known;

	for (size = 0; size < 256; size++)
		for (open_size = 0; open_size < 16; open_size++) {
			size_known = false;
			open_known = !open_size;
			for (i = 0; i < array_size(known); i++) {
				size_known = size_known || known[i] == size;
				open_known = open_known || known[i] == open_size;
			}
			builder = policy_value_builder_new(size, open_size);
			expect((builder != NULL) == (size_known && open_known && open_size < size),
			       "a size is taken that has no comparison, or a known one is not");
			policy_value_builder_free(builder);
		}
}

static void check_mac(void)
{
	struct policy_value_builder *builder = policy_mac_builder_new();
	struct policy_value_set *set;
	struct ethaddr mac = {};
	unsigned int i;

	/* one address of each octet, all but the sixth */
	for (i = 0; i < ETH_ALEN - 1; i++) {
		memset(&mac, 0, sizeof(mac));
		mac.octet[i] = 0x80;
		policy_value_builder_add(builder, mac.octet);
	}
	set = policy_value_builder_finish(builder);
	for (i = 0; i < 48; i++) {
		memset(&mac, 0, sizeof(mac));
		mac.octet[i / 8] = 0x80 >> (i % 8);
		expect(policy_mac_set_has(set, &mac) == (i % 8 == 0 && i < 40),
		       "all 48 bits are compared");
	}
	expect(!policy_mac_set_has(NULL, &mac), "no list");
	policy_value_set_free(set);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check_every_small_set();
	result("every set of a few values and heads, every row of up to four values");
	check_random(4, 0);
	check_random(6, 0);
	check_random(8, 2);
	check_random(12, 0);
	result("sets by chance, of each size");
	check_every_size(2, 0);
	check_every_size(4, 0);
	check_every_size(6, 0);
	check_every_size(8, 0);
	check_every_size(8, 2);
	check_every_size(12, 0);
	result("lists and routes of 0 to 80 values, of each kind");
	check_large(4);
	check_large(12);
	result("sets of 100000 values");
	check_empty();
	result("a set without members answers no");
	check_mac();
	result("a set of MAC addresses compares the whole address");
	check_sizes();
	result("a builder is made for a size that values have, for no other");
	return failed;
}
