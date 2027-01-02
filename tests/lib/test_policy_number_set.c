// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of numbers (lib/policy_number_set.c) against a row of marks, one for each
 * number: every three ranges at both ends of the numbers, in any order, then many
 * ranges by chance, and the numbers that the registries set apart.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_number_set.h"

/* so many numbers, at the lower end and at the upper one */
#define NUMBERS 7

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

/* The set has the numbers that are marked, counted from base, and its ranges are their rows. */
static void check_marks(const struct policy_number_set *set, const bool *marks, uint32_t count,
			uint32_t base)
{
	const uint32_t ranges = policy_number_set_count(set);
	struct policy_number_range range;
	uint32_t row = 0, i, last;

	for (i = 0; i < count; i++)
		expect(policy_number_set_has(set, base + i) == marks[i], "whether a number is in");
	for (i = 0; i < count; i = last + 1) {
		last = i;
		if (!marks[i])
			continue;
		while (last + 1 < count && marks[last + 1])
			last++;
		if (row >= ranges) {
			expect(false, "a row of numbers has no range");
			return;
		}
		range = policy_number_set_range(set, row++);
		expect(range.first == base + i && range.last == base + last, "the ends of a range");
	}
	expect(row == ranges, "how many ranges there are");
}

static void check_small(const unsigned int pairs[3], uint32_t base)
{
	struct policy_number_builder *builder = policy_number_builder_new();
	struct policy_number_set *set;
	bool marks[NUMBERS] = {};
	uint32_t first, last, i;
	unsigned int n;

	for (n = 0; n < 3; n++) {
		/* the last one stands for no range */
		if (pairs[n] == NUMBERS * NUMBERS)
			continue;
		first = pairs[n] / NUMBERS;
		last = pairs[n] % NUMBERS;
		expect(policy_number_builder_add(builder, base + first, base + last) ==
			       (first <= last),
		       "whether a range is taken");
		for (i = first; i <= last; i++)
			marks[i] = true;
	}
	set = policy_number_builder_finish(builder);
	check_marks(set, marks, NUMBERS, base);
	expect(!policy_number_set_has(set, base ? 0 : UINT32_MAX), "a number at the other end");
	policy_number_set_release(set);
}

static void every_three(void)
{
	const unsigned int most = NUMBERS * NUMBERS;
	unsigned int pairs[3];

	for (pairs[0] = 0; pairs[0] <= most; pairs[0]++)
		for (pairs[1] = 0; pairs[1] <= most; pairs[1]++)
			for (pairs[2] = 0; pairs[2] <= most; pairs[2]++) {
				check_small(pairs, 0);
				check_small(pairs, UINT32_MAX - NUMBERS + 1);
			}
	result("every three ranges, at both ends of the numbers");
}

static void by_chance(void)
{
	enum { COUNT = 5000, BASE = 64000 };
	struct policy_number_builder *builder;
	struct policy_number_set *set;
	uint32_t first, last, ranges, i;
	static bool marks[COUNT];
	unsigned int round;

	for (round = 0; round < 200; round++) {
		memset(marks, 0, sizeof(marks));
		builder = policy_number_builder_new();
		for (ranges = random_below(400); ranges; ranges--) {
			first = random_below(COUNT);
			last = first + random_below(12);
			last = MIN(last, COUNT - 1U);
			(void)policy_number_builder_add(builder, BASE + first, BASE + last);
			for (i = first; i <= last; i++)
				marks[i] = true;
		}
		set = policy_number_builder_finish(builder);
		check_marks(set, marks, COUNT, BASE);
		policy_number_set_release(set);
	}
	result("up to 400 ranges by chance");
}

/* The numbers at each end, and those beside them. */
static void well_known(void)
{
	static const struct {
		const char *word;
		uint32_t first, last;
	} rows[] = {
		{ "private", 64512, 65534 },	   { "private", 4200000000, 4294967294 },
		{ "documentation", 64496, 64511 }, { "documentation", 65536, 65551 },
		{ "reserved", 65535, 65535 },	   { "reserved", 4294967295, 4294967295 },
		{ "as-trans", 23456, 23456 },
	};
	static const char *const words[] = { "private", "documentation", "reserved", "as-trans" };
	static const uint32_t ends[] = {
		0,     1,     23455, 23456, 23457, 64495,      64496,	   64511,      64512,
		65534, 65535, 65536, 65551, 65552, 4199999999, 4200000000, 4294967294, 4294967295,
	};
	struct policy_number_builder *builder;
	struct policy_number_set *set;
	size_t word, end, row;
	uint32_t count;
	bool in;

	for (word = 0; word < array_size(words); word++) {
		builder = policy_number_builder_new();
		expect(policy_number_builder_add_well_known_as(builder, words[word]), words[word]);
		set = policy_number_builder_finish(builder);
		for (end = 0; end < array_size(ends); end++) {
			in = false;
			for (row = 0; row < array_size(rows); row++)
				in = in ||
				     (strmatch(rows[row].word, words[word]) &&
				      rows[row].first <= ends[end] && ends[end] <= rows[row].last);
			expect(policy_number_set_has(set, ends[end]) == in, words[word]);
		}
		count = 0;
		for (row = 0; row < array_size(rows); row++)
			count += strmatch(rows[row].word, words[word]);
		expect(policy_number_set_count(set) == count, "how many ranges a word has");
		policy_number_set_release(set);
	}

	builder = policy_number_builder_new();
	expect(!policy_number_builder_add_well_known_as(builder, "public"), "another word");
	set = policy_number_builder_finish(builder);
	expect(!policy_number_set_count(set), "another word adds nothing");
	policy_number_set_release(set);
	result("the numbers that the registries set apart");
}

static void nothing(void)
{
	struct policy_number_set *set = policy_number_builder_finish(policy_number_builder_new());

	expect(!policy_number_set_count(NULL) && !policy_number_set_has(NULL, 0), "no set");
	expect(!policy_number_set_count(set) && !policy_number_set_has(set, 0), "an empty set");
	policy_number_set_release(set);
	policy_number_set_release(NULL);
	policy_number_builder_free(NULL);
	policy_number_builder_free(policy_number_builder_new());
	result("a set without members");
}

/* The list gets another set while somebody still reads the one before. */
static void held(void)
{
	struct policy_number_list list = {};
	struct policy_number_set *kept, *again;
	struct policy_number_builder *builder = policy_number_builder_new();

	policy_number_builder_add(builder, 64512, 64520);
	list.set = policy_number_builder_finish(builder);
	kept = policy_number_set_hold(list.set);
	again = policy_number_set_hold(kept);
	expect(kept == list.set && again == kept, "a holder reads the set of the list");

	policy_number_set_release(list.set);
	list.set = NULL;
	expect(policy_number_set_has(kept, 64515), "a held set outlives its list");
	policy_number_set_release(kept);
	expect(policy_number_set_count(again) == 1, "a set stays until its last holder");
	policy_number_set_release(again);
	expect(!policy_number_set_hold(NULL), "nobody holds no set");
	result("a set that is held by several");
}

static struct policy_number_set *set_of(const struct policy_number_range *ranges, size_t count)
{
	struct policy_number_builder *builder = policy_number_builder_new();

	for (size_t i = 0; i < count; i++)
		policy_number_builder_add(builder, ranges[i].first, ranges[i].last);
	return policy_number_builder_finish(builder);
}

static void same(void)
{
	static const struct policy_number_range one[] = { { 10, 12 }, { 20, 20 } };
	static const struct policy_number_range parts[] = { { 20, 20 }, { 12, 12 }, { 10, 11 } };
	static const struct policy_number_range longer[] = { { 10, 12 }, { 20, 21 } };
	static const struct policy_number_range earlier[] = { { 9, 12 }, { 20, 20 } };
	struct policy_number_set *set = set_of(one, array_size(one));
	struct policy_number_set *again = set_of(parts, array_size(parts));
	struct policy_number_set *less = set_of(one, 1), *none = set_of(NULL, 0);
	struct policy_number_set *last = set_of(longer, array_size(longer));
	struct policy_number_set *first = set_of(earlier, array_size(earlier));

	expect(policy_number_set_same(set, set) && policy_number_set_same(set, again),
	       "the same numbers, built another way");
	expect(!policy_number_set_same(set, less) && !policy_number_set_same(less, set),
	       "a range more");
	expect(!policy_number_set_same(set, last) && !policy_number_set_same(set, first),
	       "another end of a range");
	expect(policy_number_set_same(none, NULL) && policy_number_set_same(NULL, none) &&
		       !policy_number_set_same(NULL, set),
	       "no set and a set without members");
	policy_number_set_release(set);
	policy_number_set_release(again);
	policy_number_set_release(less);
	policy_number_set_release(none);
	policy_number_set_release(last);
	policy_number_set_release(first);
	result("two sets with the same numbers");
}

static void text(void)
{
	static const struct {
		struct policy_number_range range;
		const char *text;
	} rows[] = {
		{ { 0, 0 }, "0" },
		{ { 64512, 65534 }, "64512-65534" },
		{ { 4294967294, 4294967295 }, "4294967294-4294967295" },
	};
	char buf[POLICY_NUMBER_RANGE_TEXT_MAX];

	for (size_t i = 0; i < array_size(rows); i++) {
		policy_number_range_say(rows[i].range, buf, sizeof(buf));
		expect(strmatch(buf, rows[i].text), rows[i].text);
	}
	result("a range as it is read");
}

int main(int argc, char **argv)
{
	every_three();
	by_chance();
	well_known();
	nothing();
	held();
	same();
	text();
	return failed;
}
