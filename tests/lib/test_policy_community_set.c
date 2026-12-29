// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sets of communities (lib/policy_community_set.c): the octets of every
 * form that an operator writes, the four words that say how the members of a
 * set count, and the counts, each against a plain search.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_community_set.h"
#include "printfrr.h"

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

/* The set has the count values alone, which are in order, and no open member. */
static void expect_values(struct policy_value_builder *builder, const uint8_t *values,
			  uint32_t count, uint8_t size, const char *what)
{
	struct policy_value_set *set = policy_value_builder_finish(builder);
	bool same = policy_value_set_count(set) == count, open;
	uint32_t i;

	for (i = 0; same && i < count; i++)
		same = !memcmp(policy_value_set_member(set, i, &open), values + i * size, size) &&
		       !open;
	expect(same, what);
	policy_value_set_free(set);
}

static void check_standard(void)
{
	static const uint8_t numbers[][4] = {
		{ 0, 0, 0, 0 },
		{ 0xfb, 0xf4, 0x00, 0x64 },
		{ 0xff, 0xff, 0xff, 0xff },
	};
	static const struct {
		const char *name;
		uint8_t value[4];
	} names[] = {
		/* the registry "BGP Well-known Communities" of the IANA */
		{ "graceful-shutdown", { 0xff, 0xff, 0x00, 0x00 } },
		{ "accept-own", { 0xff, 0xff, 0x00, 0x01 } },
		{ "route-filter-translated-v4", { 0xff, 0xff, 0x00, 0x02 } },
		{ "route-filter-v4", { 0xff, 0xff, 0x00, 0x03 } },
		{ "route-filter-translated-v6", { 0xff, 0xff, 0x00, 0x04 } },
		{ "route-filter-v6", { 0xff, 0xff, 0x00, 0x05 } },
		{ "llgr-stale", { 0xff, 0xff, 0x00, 0x06 } },
		{ "no-llgr", { 0xff, 0xff, 0x00, 0x07 } },
		{ "accept-own-nexthop", { 0xff, 0xff, 0x00, 0x08 } },
		{ "blackhole", { 0xff, 0xff, 0x02, 0x9a } },
		{ "no-export", { 0xff, 0xff, 0xff, 0x01 } },
		{ "no-advertise", { 0xff, 0xff, 0xff, 0x02 } },
		{ "local-as", { 0xff, 0xff, 0xff, 0x03 } },
		{ "no-peer", { 0xff, 0xff, 0xff, 0x04 } },
	};
	struct policy_value_builder *builder = policy_community_builder_new();
	unsigned int i;

	policy_community_add(builder, 0xffff, 0xffff);
	policy_community_add(builder, 64500, 100);
	policy_community_add(builder, 0, 0);
	policy_community_add(builder, 64500, 100);
	expect_values(builder, numbers[0], 3, 4, "numbers");

	/* a name and the number that it stands for are one member */
	for (i = 0; i < array_size(names); i++) {
		builder = policy_community_builder_new();
		expect(policy_community_add_well_known(builder, names[i].name), names[i].name);
		policy_community_add(builder, 0xffff, names[i].value[2] << 8 | names[i].value[3]);
		expect_values(builder, names[i].value, 1, 4, names[i].name);
	}
	builder = policy_community_builder_new();
	expect(!policy_community_add_well_known(builder, "no-exporT") &&
		       !policy_community_add_well_known(builder, "") &&
		       !policy_community_add_well_known(builder, "local-as2"),
	       "a name that is none");
	expect_values(builder, NULL, 0, 4, "nothing is added");
}

static void check_large(void)
{
	static const uint8_t values[][12] = {
		{ 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
		{ 0x01, 0x02, 0x03, 0x04, 0x11, 0x12, 0x13, 0x14, 0x21, 0x22, 0x23, 0x24 },
		{ 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff },
	};
	struct policy_value_builder *builder = policy_large_community_builder_new();

	policy_large_community_add(builder, 0x01020304, 0x11121314, 0x21222324);
	policy_large_community_add(builder, UINT32_MAX, 0, UINT32_MAX);
	policy_large_community_add(builder, 0, 1, 0);
	policy_large_community_add(builder, 0, 1, 0);
	expect_values(builder, values[0], 3, 12, "large communities");
}

/* Each typed form, and the raw one with the octets that the RFC gives it. */
static void check_extended(void)
{
	static const uint8_t values[][8] = {
		/* RFC 4360, 5668: two octets of AS, IPv4, four octets of AS */
		{ 0x00, 0x02, 0xfb, 0xf4, 0x01, 0x02, 0x03, 0x04 },
		{ 0x00, 0x03, 0xfb, 0xf4, 0xff, 0xff, 0xff, 0xff },
		{ 0x01, 0x02, 0xc0, 0x00, 0x02, 0x01, 0x01, 0x02 },
		{ 0x01, 0x03, 0xc0, 0x00, 0x02, 0x01, 0xff, 0xff },
		/* the node target, with two octets that are reserved */
		{ 0x01, 0x09, 0xc0, 0x00, 0x02, 0x07, 0x00, 0x00 },
		{ 0x02, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02 },
		{ 0x02, 0x03, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00 },
		/* RFC 9012: no flags */
		{ 0x03, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64 },
		{ 0x03, 0x0b, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff },
	};
	struct in_addr one = { .s_addr = htonl(0xc0000201) },
		       seven = { .s_addr = htonl(0xc0000207) };
	struct policy_value_builder *builder;
	struct policy_value_set *set;
	uint8_t value[8] = { 0x00, 0x02 };
	unsigned int raw, i;
	bool open;

	for (raw = 0; raw < 2; raw++) {
		builder = policy_ext_community_builder_new();
		policy_ext_community_add_color(builder, UINT32_MAX);
		policy_ext_community_add_color(builder, 100);
		policy_ext_community_add_as4(builder, POLICY_EXT_ROUTE_ORIGIN, UINT32_MAX, 0);
		policy_ext_community_add_as4(builder, POLICY_EXT_ROUTE_TARGET, 65536, 0x0102);
		policy_ext_community_add_node_target(builder, seven);
		policy_ext_community_add_ipv4(builder, POLICY_EXT_ROUTE_ORIGIN, one, 0xffff);
		policy_ext_community_add_ipv4(builder, POLICY_EXT_ROUTE_TARGET, one, 0x0102);
		policy_ext_community_add_as2(builder, POLICY_EXT_ROUTE_ORIGIN, 64500, UINT32_MAX);
		policy_ext_community_add_as2(builder, POLICY_EXT_ROUTE_TARGET, 64500, 0x01020304);
		for (i = 0; raw && i < array_size(values); i++)
			policy_ext_community_add_raw(builder, values[i][0], values[i][1],
						     values[i] + 2);
		expect_values(builder, values[0], array_size(values), 8,
			      raw ? "raw octets beside the typed forms" : "the typed forms");
	}

	/* without a value: every one of the type and sub-type, and of no other */
	builder = policy_ext_community_builder_new();
	policy_ext_community_add_raw(builder, 0x00, 0x02, NULL);
	policy_ext_community_add_raw(builder, 0x00, 0x02, NULL);
	policy_ext_community_add_as2(builder, POLICY_EXT_ROUTE_TARGET, 64500, 1);
	set = policy_value_builder_finish(builder);
	expect(policy_value_set_count(set) == 2, "an open member beside one of its values");
	for (i = 0; i < 0x10000; i++) {
		value[0] = i >> 8;
		value[1] = i;
		value[7] = i * 31;
		expect((policy_value_set_find(set, value) != POLICY_VALUE_NONE) == (i == 0x0002),
		       "the types that an open member takes");
	}
	if (policy_value_set_count(set) == 2)
		expect(policy_value_set_member(set, 1, &open)[1] == 2 && open, "the open member");
	policy_value_set_free(set);
}

/* A community as an operator writes it. */
static void text_of(const void *value, char *buf, size_t len)
{
	const uint8_t *octets = value;

	snprintfrr(buf, len, "%u:%u", octets[0] << 8 | octets[1], octets[2] << 8 | octets[3]);
}

static const char *const words[] = { "any-member", "all-members", "exactly-these", "all-patterns" };

struct table_row {
	const uint16_t *local;
	size_t count;
	/* in the order of enum policy_community_match */
	bool with_list[4];
	bool with_patterns[4];
};

/* The list has 64500:1 and 64500:2, the patterns are ^64500:1 and 0$. */
static void check_words(void)
{
	static const uint16_t three[] = { 1, 2, 9 }, ten[] = { 10 }, both[] = { 2, 1 },
			      one[] = { 1 }, split[] = { 1, 1, 20 }, none[] = { 9 };
	static const struct table_row rows[] = {
		{ three, 3, { true, true, false, false }, { true, false, false, false } },
		{ ten, 1, { false, false, false, false }, { true, false, false, true } },
		{ both, 2, { true, true, true, false }, { true, false, false, false } },
		{ one, 1, { true, false, false, false }, { true, false, false, false } },
		{ split, 3, { true, false, false, false }, { true, false, false, true } },
		{ none, 1, { false, false, false, false }, { false, false, false, false } },
		{ NULL, 0, { false, false, false, false }, { false, false, false, false } },
	};
	static const char *const patterns[] = { "^64500:1", "0$" };
	struct policy_value_builder *builder = policy_community_builder_new();
	struct policy_community_condition condition = {};
	struct policy_pattern_set *pattern_set;
	struct policy_value_set *set;
	const struct table_row *row;
	uint8_t values[4 * 4];
	unsigned int i, match;
	size_t bad = 99;

	policy_community_add(builder, 64500, 2);
	policy_community_add(builder, 64500, 1);
	set = policy_value_builder_finish(builder);
	pattern_set = policy_pattern_set_new(patterns, array_size(patterns), &bad);
	expect(pattern_set && bad == 99, "the patterns compile");
	for (row = rows; row < rows + array_size(rows); row++) {
		for (i = 0; i < row->count; i++) {
			values[i * 4] = 64500 >> 8;
			values[i * 4 + 1] = 64500 & 0xff;
			values[i * 4 + 2] = row->local[i] >> 8;
			values[i * 4 + 3] = row->local[i];
		}
		for (match = 0; match < 4; match++) {
			condition.match = match;
			condition.values = set;
			condition.patterns = NULL;
			expect(policy_community_condition_true(&condition, values, row->count, 4,
							       NULL) == row->with_list[match],
			       words[match]);
			condition.values = NULL;
			condition.patterns = pattern_set;
			expect(policy_community_condition_true(&condition, values, row->count, 4,
							       text_of) ==
				       row->with_patterns[match],
			       words[match]);
		}
	}
	policy_value_set_free(set);
	policy_pattern_set_free(pattern_set);
}

/* Every pair of patterns out of these with every row of up to three values. */
static void check_patterns(void)
{
	static const char *const some[] = { "^1:", ":1$", "^(1|2):2$", "5", "." };
	static const uint8_t value[][4] = {
		{ 0, 1, 0, 1 }, { 0, 1, 0, 2 }, { 0, 2, 0, 2 }, { 0, 3, 0, 3 }
	};
	/* whether pattern i matches value j */
	static const bool matches[5][4] = {
		{ true, true, false, false }, { true, false, false, false },
		{ false, true, true, false }, { false, false, false, false },
		{ true, true, true, true },
	};
	struct policy_community_condition condition = {};
	unsigned int one, two, row, rows, rest, count, i, picked;
	struct policy_pattern_set *set;
	const char *pair[2];
	uint8_t values[3 * 4];
	bool first, second;
	size_t bad;

	for (one = 0; one < array_size(some); one++)
		for (two = 0; two < array_size(some); two++) {
			pair[0] = some[one];
			pair[1] = some[two];
			set = policy_pattern_set_new(pair, 2, &bad);
			condition.patterns = set;
			for (count = 0, rows = 1; count <= 3; count++, rows *= 4)
				for (row = 0; row < rows; row++) {
					first = second = false;
					for (i = 0, rest = row; i < count; i++, rest /= 4) {
						picked = rest % 4;
						memcpy(values + (size_t)i * 4, value[picked], 4);
						first = first || matches[one][picked];
						second = second || matches[two][picked];
					}
					condition.match = POLICY_COMMUNITY_ANY_MEMBER;
					expect(policy_community_condition_true(&condition, values,
									       count, 4, text_of) ==
						       (first || second),
					       "one pattern matches one value");
					condition.match = POLICY_COMMUNITY_ALL_PATTERNS;
					expect(policy_community_condition_true(&condition, values,
									       count, 4, text_of) ==
						       (first && second),
					       "each pattern matches a value");
				}
			for (i = 0; i < 4; i++) {
				char text[32];

				text_of(value[i], text, sizeof(text));
				expect(policy_pattern_set_match(set, text) ==
					       (matches[one][i] || matches[two][i]),
				       "the text of one value");
			}
			policy_pattern_set_free(set);
		}
}

static void check_bad_patterns(void)
{
	static const char *const bad_second[] = { "^1:", "(1", ":1$" };
	struct policy_community_condition condition = { .match = POLICY_COMMUNITY_ALL_PATTERNS };
	static const uint8_t value[4];
	struct policy_pattern_set *set;
	size_t bad = 99;

	expect(!policy_pattern_set_new(bad_second, 3, &bad) && bad == 1, "which one is bad");
	bad = 99;
	set = policy_pattern_set_new(NULL, 0, &bad);
	expect(set && bad == 99, "no pattern compiles");
	condition.patterns = set;
	expect(!policy_community_condition_true(&condition, value, 1, 4, text_of),
	       "no pattern matches nothing");
	condition.match = POLICY_COMMUNITY_ANY_MEMBER;
	expect(!policy_community_condition_true(&condition, value, 1, 4, text_of),
	       "no pattern matches nothing");
	expect(!policy_pattern_set_match(set, "1:1") && !policy_pattern_set_match(NULL, "1:1"),
	       "no pattern matches a text");
	policy_pattern_set_free(set);
	policy_pattern_set_free(NULL);
}

/* Counts alone and beside a set, for routes with no value up to more than the field can say. */
static void check_counts(void)
{
	static const uint16_t bounds[] = { 0, 1, 2, 3, 65534, 65535 };
	static const size_t counts[] = { 0, 1, 2, 3, 4, 65534, 65535, 65536, 70000 };
	uint8_t *values = XCALLOC(MTYPE_TMP, 70000 * 4);
	struct policy_value_builder *builder = policy_community_builder_new();
	struct policy_community_condition condition = {};
	struct policy_value_set *set;
	unsigned int min, max, i, named;
	bool within;

	policy_community_add(builder, 0, 0);
	set = policy_value_builder_finish(builder);
	for (named = 0; named < 2; named++)
		for (min = 0; min < array_size(bounds); min++)
			/* the last one is no bound */
			for (max = 0; max <= array_size(bounds); max++)
				for (i = 0; i < array_size(counts); i++) {
					condition.values = named ? set : NULL;
					condition.min_count = bounds[min];
					condition.has_max = max < array_size(bounds);
					condition.max_count = condition.has_max ? bounds[max] : 0;
					within = counts[i] >= bounds[min] &&
						 (!condition.has_max || counts[i] <= bounds[max]);
					expect(policy_community_condition_true(&condition, values,
									       counts[i], 4, NULL) ==
						       (within && (!named || counts[i])),
					       "the count of the values");
				}
	policy_value_set_free(set);
	XFREE(MTYPE_TMP, values);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check_standard();
	result("standard communities by number and by name");
	check_large();
	result("large communities");
	check_extended();
	result("extended communities, typed, raw and without a value");
	check_words();
	result("the four words beside a list and beside patterns");
	check_patterns();
	result("pairs of patterns with every short row of values");
	check_bad_patterns();
	result("a pattern that does not compile is named");
	check_counts();
	result("the counts of the values, alone and beside a list");
	return failed;
}
