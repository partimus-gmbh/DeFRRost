// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which entries of a policy statement can be left out for a prefix
 * (lib/policy_index.c), against a search through every list, and the walk of a
 * statement with an index (lib/policy_statement.c) against the same entries asked
 * one after the other.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_index.h"
#include "policy_prefix_set.h"
#include "policy_statement.h"

static bool failed;
static unsigned int wrong;

/* One line for the framework, and the count of what was wrong so far starts anew. */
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

/* The same numbers in every run, others for another first argument. */
static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

/* Nested prefixes, a neighbor, and the other family. */
static const char *const names[] = {
	"0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.3.0/24", "::/0",
};
#define NAMES array_size(names)
/* The routes, some below, between and beside them. */
static const char *const route_names[] = {
	"0.0.0.0/0",   "10.0.0.0/8",  "10.0.0.0/12", "10.1.0.0/16", "10.1.2.0/24",   "10.1.2.0/25",
	"10.1.3.4/32", "10.1.4.0/24", "11.0.0.0/8",  "::/0",	    "2001:db8::/32",
};
#define ROUTES array_size(route_names)
static struct prefix routes[ROUTES + 1];

/* The set of the prefixes whose bits are set, each with a type by chance: the type leaves none out. */
static struct policy_prefix_set *set_of(unsigned int bits)
{
	static const enum policy_prefix_type types[] = { POLICY_PREFIX_EXACT,
							 POLICY_PREFIX_ORLONGER,
							 POLICY_PREFIX_LONGER };
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix;
	unsigned int i;

	for (i = 0; i < NAMES; i++) {
		if (!(bits & (1U << i)))
			continue;
		(void)str2prefix(names[i], &prefix);
		(void)policy_prefix_builder_add(builder, &prefix, types[random_below(3)], 0, 0);
		/* the same prefix twice in one list */
		if (!random_below(4))
			(void)policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE, 1,
							32);
	}
	return policy_prefix_builder_finish(builder, NULL);
}

/* Whether the set has a prefix that covers the one of the route. */
static bool plain_covers(const struct policy_prefix_set *set, const struct prefix *route)
{
	struct policy_prefix_entry entry;
	uint32_t i;

	for (i = 0; i < policy_prefix_set_count(set); i++) {
		policy_prefix_set_entry(set, i, &entry);
		if (entry.prefix.family == route->family && prefix_match(&entry.prefix, route))
			return true;
	}
	return false;
}

static bool plain_asked(const struct policy_index_entry *entry, const struct prefix *route)
{
	if (!entry->listed || (route->family != AF_INET && route->family != AF_INET6))
		return true;
	return entry->set && plain_covers(entry->set, route);
}

/* exactly: no entry more than has to be asked. */
static void check_index(const struct policy_index_entry *entries, uint32_t count, bool exactly)
{
	struct policy_index *index = policy_index_new(entries, count);
	struct policy_candidates candidates;
	uint32_t i, next;
	unsigned int r;

	for (r = 0; r < array_size(routes); r++) {
		policy_candidates_start(&candidates, index, &routes[r]);
		next = policy_candidates_next(&candidates, 0);
		for (i = 0; i < count; i++) {
			if (next != i) {
				expect(!plain_asked(&entries[i], &routes[r]),
				       "an entry that can match is left out");
				continue;
			}
			expect(!exactly || plain_asked(&entries[i], &routes[r]),
			       "an entry that can not match is not left out");
			next = policy_candidates_next(&candidates, i + 1);
		}
		expect(next >= count, "an entry behind the last one, or one that comes back");
	}
	policy_index_free(index);
}

/* Without a list, with a list that is not there, and with each of the sets. */
#define WAYS (2 + (1U << NAMES))

static void check_three(void)
{
	static struct policy_index_entry ways[WAYS];
	struct policy_index_entry entries[3];
	unsigned int a, b, c;

	for (a = 0; a < WAYS; a++) {
		ways[a].listed = a > 0;
		ways[a].set = a > 1 ? set_of(a - 2) : NULL;
	}
	/* every pair, with every fourth way behind, and every way in front of some pairs */
	for (a = 0; a < WAYS; a++)
		for (b = 0; b < WAYS; b++)
			for (c = (a + b) % 4; c < WAYS; c += 4) {
				entries[0] = ways[a];
				entries[1] = ways[b];
				entries[2] = ways[c];
				check_index(entries, 3, true);
			}
	check_index(entries, 0, true);
	for (a = 0; a < WAYS; a++)
		policy_prefix_set_free((struct policy_prefix_set *)ways[a].set);
}

#define ENTRIES 60
/* Of the entries, some share one. */
#define LISTS 40
static struct policy_prefix_list lists[LISTS];

static struct prefix prefix_random(void)
{
	struct prefix prefix = { .family = random_below(4) ? AF_INET : AF_INET6 };
	unsigned int i;

	prefix.prefixlen = random_below(prefix.family == AF_INET ? 33 : 49);
	/* few values of an octet, so prefixes nest */
	for (i = 0; i < 6; i++)
		prefix.u.val[i] = random_below(2) ? 10 : 10 + random_below(4) * 64;
	apply_mask(&prefix);
	return prefix;
}

static struct policy_prefix_set *set_random(unsigned int count)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix;

	while (count--) {
		prefix = prefix_random();
		(void)policy_prefix_builder_add(builder, &prefix,
						random_below(2) ? POLICY_PREFIX_EXACT
								: POLICY_PREFIX_ORLONGER,
						0, 0);
	}
	return policy_prefix_builder_finish(builder, NULL);
}

/* What the walk asks: the numbers of the entries, 1 for each, in their order. */
static unsigned int asked[ENTRIES], asked_count;

struct value {
	struct policy_prefix_list *list;
	unsigned int entry;
};

static bool note_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct value *noted = value;

	if (asked_count < ENTRIES)
		asked[asked_count] = noted->entry;
	asked_count++;
	return true;
}

static const struct policy_condition_type condition_note = { .name = "note", .holds = note_holds };

struct plain {
	struct value value[ENTRIES];
	enum policy_type type[ENTRIES];
};

static void plain_random(struct plain *plain)
{
	unsigned int i;

	for (i = 0; i < ENTRIES; i++) {
		plain->value[i].entry = i;
		plain->value[i].list = random_below(10) ? &lists[random_below(LISTS)] : NULL;
		/* an entry for all is mostly passed, else few come behind it */
		plain->type[i] = !plain->value[i].list && random_below(8) ? POLICY_NEXT_ENTRY
				 : random_below(4)			  ? POLICY_NEXT_ENTRY
									  : POLICY_ACCEPT;
	}
}

static struct policy_body *build(struct plain *plain)
{
	struct policy_builder *builder = policy_builder_new();
	unsigned int i;

	for (i = 0; i < ENTRIES; i++) {
		policy_builder_entry(builder, "entry", plain->type[i]);
		/* noted in front of the list, so an entry that is asked is noted */
		policy_builder_condition(builder, &condition_note, &plain->value[i]);
		if (plain->value[i].list)
			policy_builder_prefix_list(builder, &policy_condition_prefix_list,
						   plain->value[i].list);
	}
	return policy_builder_finish(builder);
}

/* exactly: the walk asks no entry whose list can not match. */
static void check_walk(struct policy_statement *statement, const struct plain *plain,
		       const struct prefix *prefix, bool exactly)
{
	struct policy_route route = { .prefix = prefix };
	const struct policy_prefix_list *list;
	struct policy_result result;
	unsigned int i, k = 0;
	bool accept;

	asked_count = 0;
	accept = policy_apply(&statement, 1, &route, &result);
	for (i = 0; i < ENTRIES; i++) {
		list = plain->value[i].list;
		if (k < asked_count && asked[k] == i)
			k++;
		else
			expect(list && !(list->set && plain_covers(list->set, prefix)),
			       "an entry that can match is not asked");
		if (exactly && k && asked[k - 1] == i)
			expect(!list || (list->set && plain_covers(list->set, prefix)),
			       "an entry that can not match is asked");
		if (plain->type[i] == POLICY_ACCEPT &&
		    (!list ||
		     policy_prefix_set_decider(list->set, prefix, false) != POLICY_PREFIX_NONE))
			break;
	}
	expect(k == asked_count, "an entry is asked twice, out of order or behind the decider");
	expect(accept == (i < ENTRIES), "another verdict");
	expect(!accept || (result.decider == POLICY_DECIDER_ENTRY && result.entry == i),
	       "another entry decides");
}

static void check_large(void)
{
	struct policy_statement *statement;
	struct policy_index_entry entries[ENTRIES];
	struct policy_prefix_set *old;
	struct plain plain;
	struct prefix prefix;
	unsigned int round, change, i;

	for (round = 0; round < 150; round++) {
		for (i = 0; i < LISTS; i++)
			lists[i].set = random_below(10) ? set_random(random_below(20)) : NULL;
		plain_random(&plain);
		statement = policy_statement_new("large");
		policy_statement_exchange(statement, build(&plain));
		for (change = 0; change < 4; change++) {
			for (i = 0; i < ENTRIES; i++) {
				entries[i].listed = plain.value[i].list != NULL;
				entries[i].set = entries[i].listed ? plain.value[i].list->set
								   : NULL;
			}
			check_index(entries, ENTRIES, true);
			for (i = 0; i < 40; i++) {
				prefix = prefix_random();
				check_walk(statement, &plain, &prefix, true);
			}
			/* a list changes, comes or goes, the old set is freed behind it */
			i = random_below(LISTS);
			old = lists[i].set;
			lists[i].set = random_below(4) ? set_random(random_below(20)) : NULL;
			policy_statement_lists_changed(statement);
			policy_prefix_set_free(old);
		}
		policy_statement_free(statement);
		for (i = 0; i < LISTS; i++)
			policy_prefix_set_free(lists[i].set);
	}
	memset(lists, 0, sizeof(lists));
}

/* That many prefixes of 24 bits from 10.0.0.0 on, so most routes are not in the set. */
static struct policy_prefix_set *set_long(unsigned int count)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix = { .family = AF_INET, .prefixlen = 24 };
	unsigned int i;

	for (i = 0; i < count; i++) {
		prefix.u.prefix4.s_addr = htonl(0x0a000000 + (i << 8));
		(void)policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_ORLONGER, 0, 0);
	}
	return policy_prefix_builder_finish(builder, NULL);
}

static void check_long(void)
{
	struct policy_index_entry entries[4] = {
		{ .listed = true }, {}, { .listed = true }, { .listed = true }
	};
	struct policy_prefix_set *few = set_random(5), *many = set_long(20000);
	struct policy_candidates candidates;
	struct policy_index *index;
	struct prefix none;

	entries[0].set = few;
	entries[2].set = many;
	check_index(entries, 4, false);

	/* neither the short list nor the one that is not there: the long one is asked all the same */
	(void)str2prefix("223.0.0.0/8", &none);
	index = policy_index_new(entries, 4);
	policy_candidates_start(&candidates, index, &none);
	if (!plain_covers(few, &none))
		expect(policy_candidates_next(&candidates, 0) == 1, "a short list is asked");
	expect(policy_candidates_next(&candidates, 2) == 2, "a long list is in the index");
	expect(policy_candidates_next(&candidates, 3) == POLICY_INDEX_NONE,
	       "a list that is not there is asked");
	policy_index_free(index);
	policy_prefix_set_free(few);
	policy_prefix_set_free(many);
}

/* Many entries with a long list: to ask each of them for every route is dear, none is asked in vain. */
static void check_many_long(void)
{
	struct policy_index_entry entries[7] = {};
	unsigned int i;

	for (i = 0; i < array_size(entries); i++) {
		entries[i].listed = i != 3;
		if (entries[i].listed)
			entries[i].set = i ? set_long(1500) : set_random(5);
	}
	check_index(entries, array_size(entries), true);
	for (i = 0; i < array_size(entries); i++)
		policy_prefix_set_free((struct policy_prefix_set *)entries[i].set);
}

static void check_once(void)
{
	struct policy_statement *statement = policy_statement_new("once");
	struct plain plain = {};
	unsigned int i, r;

	/* every entry goes on, each list has the prefix of one route and those above it */
	for (i = 0; i < LISTS; i++)
		lists[i].set = set_of(i < NAMES ? 1U << i : random_below(1U << NAMES));
	for (i = 0; i < ENTRIES; i++) {
		plain.value[i] = (struct value){ i % 7 ? &lists[i % LISTS] : NULL, i };
		plain.type[i] = POLICY_NEXT_ENTRY;
	}
	policy_statement_exchange(statement, build(&plain));
	for (r = 0; r < ROUTES; r++)
		check_walk(statement, &plain, &routes[r], true);

	/* a route of another family has no prefix to leave an entry out by */
	asked_count = 0;
	(void)policy_apply(&statement, 1, &(struct policy_route){ .prefix = &routes[ROUTES] },
			   NULL);
	expect(asked_count == ENTRIES, "an entry is left out for a route without a prefix");
	policy_statement_free(statement);
	for (i = 0; i < LISTS; i++)
		policy_prefix_set_free(lists[i].set);
}

int main(int argc, char **argv)
{
	unsigned int i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1)
		random_state += strtoull(argv[1], NULL, 10) * 2654435761U;
	for (i = 0; i < ROUTES; i++)
		(void)str2prefix(route_names[i], &routes[i]);
	routes[ROUTES] = (struct prefix){ .family = AF_EVPN, .prefixlen = 224 };

	check_three();
	result("what is left out of every statement of three entries");
	check_large();
	result("large statements by chance, before and after a list changes");
	check_long();
	result("a list too long for the index is asked in place");
	check_many_long();
	result("many long lists are all in the index");
	check_once();
	result("the walk asks no entry that is left out, and the others once, in their order");
	return failed;
}
