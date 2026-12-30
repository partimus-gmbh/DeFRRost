// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Chains of one to four policy statements by chance, with nested calls, against an
 * evaluator that takes the statements word by word as the schema describes them:
 * the conditions (family, prefix list, communities, their count, a metric, a tag,
 * a called policy), the changes and their order, every end. The evaluator knows
 * no builder, no index and no working copy: it passes routes by value.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_community_set.h"
#include "policy_prefix_set.h"
#include "policy_statement.h"
#include "policy_value_set.h"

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

#define FAMILIES    3
#define COMMUNITIES 6

/* What a policy reads and writes. A community is a bit, in place of a value. */
struct object {
	uint32_t metric;
	uint32_t tag;
	unsigned int communities;
};

struct route {
	unsigned int family;
	struct prefix prefix;
	struct object object;
};

static int copies_open;

static void *object_copy(const void *object)
{
	struct object *copy = malloc(sizeof(*copy));

	*copy = *(const struct object *)object;
	copies_open++;
	return copy;
}

static void object_drop(void *copy)
{
	free(copy);
	copies_open--;
}

static void object_take(void *object, void *copy)
{
	*(struct object *)object = *(struct object *)copy;
	object_drop(copy);
}

static const struct policy_route_ops object_ops = { .copy = object_copy,
						    .take = object_take,
						    .drop = object_drop };

/* An entry, or a default action, as it is written. */
struct plain_community {
	/* the members, 0: no list */
	unsigned int list;
	enum policy_community_match match;
	/* none below 0 */
	int min_count;
	int max_count;
};

struct plain_change {
	bool metric_set;
	uint32_t metric;
	uint32_t metric_add;
	/* 0: as it is */
	uint32_t metric_maximum;
	bool tag_set;
	uint32_t tag;
	unsigned int community_remove;
	unsigned int community_add;
};

struct plain_prefix {
	const char *prefix;
	enum policy_prefix_type type;
	uint8_t min_length;
	uint8_t max_length;
};

struct plain_entry {
	/* no bit: for all */
	unsigned int families;
	/* the place in lists and 1 */
	unsigned int prefix_list;
	bool metric_asked;
	uint32_t metric;
	bool tag_asked;
	uint32_t tag;
	bool community_asked;
	struct plain_community community;
	/* the place of the statement and 1 */
	unsigned int policy;
	enum policy_type type;
	struct plain_change change;
};

#define ENTRIES 4
struct plain {
	unsigned int count;
	struct plain_entry entry[ENTRIES];
	bool has_fallback;
	enum policy_type fallback;
	struct plain_change fallback_change;
};

/* The prefix lists that an entry can name. */
#define LIST_PREFIXES 3
static const struct plain_prefix lists[][LIST_PREFIXES] = {
	{ { "10.0.0.0/8", POLICY_PREFIX_ORLONGER }, { "fc00::/7", POLICY_PREFIX_ORLONGER } },
	{ { "10.1.0.0/16", POLICY_PREFIX_EXACT }, { "10.1.0.0/16", POLICY_PREFIX_RANGE, 24, 28 } },
	{ { "10.1.0.0/16", POLICY_PREFIX_LONGER }, { "0.0.0.0/0", POLICY_PREFIX_EXACT } },
	{ { "10.1.2.0/24", POLICY_PREFIX_THROUGH, 0, 26 }, { "fc00:1::/32", POLICY_PREFIX_EXACT } },
	{ { "::/0", POLICY_PREFIX_ORLONGER } },
	{},
};
#define LISTS array_size(lists)
static struct policy_prefix_list prefix_lists[LISTS];

static const char *const route_prefixes[] = {
	"0.0.0.0/0",	 "10.0.0.0/8",	  "10.1.0.0/16",   "10.1.2.0/24",
	"10.1.2.128/25", "10.1.2.128/27", "192.0.2.0/24",  "::/0",
	"fc00:1::/32",	 "fc00:1:2::/48", "2001:db8::/32",
};

/* The conditions and changes of the engine. */
static bool metric_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return ((const struct object *)object)->metric ==
	       ((const struct plain_entry *)value)->metric;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return ((const struct object *)object)->tag == ((const struct plain_entry *)value)->tag;
}

struct community_value {
	struct policy_community_condition condition;
	struct policy_value_set *set;
};

static void community_put(struct policy_value_builder *builder, unsigned int bit)
{
	policy_community_add(builder, 64500, bit);
}

static struct policy_value_set *community_set(unsigned int members)
{
	struct policy_value_builder *builder = policy_community_builder_new();
	unsigned int bit;

	for (bit = 0; bit < COMMUNITIES; bit++)
		if (members & (1U << bit))
			community_put(builder, bit);
	return policy_value_builder_finish(builder);
}

static bool community_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct community_value *asked = value;
	unsigned int communities = ((const struct object *)object)->communities;
	struct policy_value_set *of_route = community_set(communities);
	uint8_t values[COMMUNITIES][POLICY_COMMUNITY_SIZE];
	unsigned int count = policy_value_set_count(of_route), i;
	bool open, holds;

	for (i = 0; i < count; i++)
		memcpy(values[i], policy_value_set_member(of_route, i, &open), sizeof(values[i]));
	holds = policy_community_condition_true(&asked->condition, values, count,
						POLICY_COMMUNITY_SIZE, NULL);
	policy_value_set_free(of_route);
	return holds;
}

static void community_free(void *value)
{
	struct community_value *asked = value;

	policy_value_set_free(asked->set);
	free(asked);
}

static const struct policy_condition_type condition_metric = { .name = "metric",
							       .holds = metric_holds };
static const struct policy_condition_type condition_tag = { .name = "tag", .holds = tag_holds };
static const struct policy_condition_type condition_community = { .name = "community",
								  .holds = community_holds,
								  .value_free = community_free };

static void metric_set_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct object *)object)->metric = ((const struct plain_change *)value)->metric;
}

static void metric_add_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct object *)object)->metric += ((const struct plain_change *)value)->metric_add;
}

static void metric_maximum_change(const void *value, const struct prefix *prefix, void *object)
{
	struct object *changed = object;

	changed->metric = MIN(changed->metric,
			      ((const struct plain_change *)value)->metric_maximum);
}

static void tag_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct object *)object)->tag = ((const struct plain_change *)value)->tag;
}

static void community_remove_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct object *)object)->communities &=
		~((const struct plain_change *)value)->community_remove;
}

static void community_add_change(const void *value, const struct prefix *prefix, void *object)
{
	((struct object *)object)->communities |=
		((const struct plain_change *)value)->community_add;
}

/* The two of the community have one rank, their names stand in their order. */
static const struct policy_action_type changes[] = {
	{ .name = "metric set", .rank = 1, .change = metric_set_change },
	{ .name = "metric add", .rank = 2, .change = metric_add_change },
	{ .name = "metric maximum", .rank = 3, .change = metric_maximum_change },
	{ .name = "tag", .rank = 1, .change = tag_change },
	{ .name = "community 1 remove", .rank = 1, .change = community_remove_change },
	{ .name = "community 2 add", .rank = 1, .change = community_add_change },
};

/* The changes in an order by chance: the order of the lines does not count. */
static void build_change(struct policy_builder *builder, const struct plain_change *change)
{
	const bool wanted[array_size(changes)] = {
		change->metric_set, change->metric_add > 0,	  change->metric_maximum > 0,
		change->tag_set,    change->community_remove > 0, change->community_add > 0,
	};
	unsigned int i, at, start = random_below(array_size(changes));

	for (i = 0; i < array_size(changes); i++) {
		/* 5 has no factor in common with 6 */
		at = (start + 5 * i) % array_size(changes);
		if (wanted[at])
			(void)policy_builder_action(builder, &changes[at], (void *)change);
	}
}

static struct community_value *community_value_new(const struct plain_community *plain)
{
	struct community_value *value = calloc(1, sizeof(*value));

	if (plain->list) {
		value->set = community_set(plain->list);
		value->condition.values = value->set;
	}
	value->condition.match = plain->match;
	value->condition.min_count = MAX(plain->min_count, 0);
	value->condition.has_max = plain->max_count >= 0;
	value->condition.max_count = MAX(plain->max_count, 0);
	return value;
}

static struct policy_body *build(const struct plain *plain,
				 struct policy_statement *const *statements)
{
	struct policy_builder *builder = policy_builder_new();
	const struct plain_entry *entry;

	for (entry = plain->entry; entry < plain->entry + plain->count; entry++) {
		policy_builder_entry(builder, "entry", entry->type);
		if (entry->policy)
			policy_builder_call(builder, statements[entry->policy - 1]);
		if (entry->families)
			policy_builder_families(builder, entry->families);
		if (entry->tag_asked)
			policy_builder_condition(builder, &condition_tag, (void *)entry);
		if (entry->community_asked)
			policy_builder_condition(builder, &condition_community,
						 community_value_new(&entry->community));
		if (entry->prefix_list)
			policy_builder_prefix_list(builder, &policy_condition_prefix_list,
						   &prefix_lists[entry->prefix_list - 1]);
		if (entry->metric_asked)
			policy_builder_condition(builder, &condition_metric, (void *)entry);
		if (entry->type != POLICY_REJECT)
			build_change(builder, &entry->change);
	}
	if (plain->has_fallback) {
		(void)policy_builder_default(builder, plain->fallback);
		if (plain->fallback != POLICY_REJECT)
			build_change(builder, &plain->fallback_change);
	}
	return policy_builder_finish(builder);
}

/* The evaluator. */
static bool plain_prefix_list(const struct plain_prefix *list, const struct prefix *prefix)
{
	const struct plain_prefix *entry;
	struct prefix covers;
	unsigned int length = prefix->prefixlen;

	for (entry = list; entry < list + LIST_PREFIXES && entry->prefix; entry++) {
		(void)str2prefix(entry->prefix, &covers);
		if (covers.family != prefix->family || !prefix_match(&covers, prefix))
			continue;
		if (entry->type == POLICY_PREFIX_ORLONGER ||
		    (entry->type == POLICY_PREFIX_EXACT && length == covers.prefixlen) ||
		    (entry->type == POLICY_PREFIX_LONGER && length > covers.prefixlen) ||
		    (entry->type == POLICY_PREFIX_THROUGH && length <= entry->max_length) ||
		    (entry->type == POLICY_PREFIX_RANGE && length >= entry->min_length &&
		     length <= entry->max_length))
			return true;
	}
	return false;
}

static bool plain_community_holds(const struct plain_community *asked, unsigned int communities)
{
	int count = __builtin_popcount(communities);

	if (asked->min_count >= 0 && count < asked->min_count)
		return false;
	if (asked->max_count >= 0 && count > asked->max_count)
		return false;
	if (!asked->list)
		return true;
	if (asked->match == POLICY_COMMUNITY_ANY_MEMBER)
		return communities & asked->list;
	if (asked->match == POLICY_COMMUNITY_ALL_MEMBERS)
		return (communities & asked->list) == asked->list;
	return communities == asked->list;
}

static struct object plain_changed(struct object object, const struct plain_change *change)
{
	if (change->metric_set)
		object.metric = change->metric;
	object.metric += change->metric_add;
	if (change->metric_maximum && object.metric > change->metric_maximum)
		object.metric = change->metric_maximum;
	if (change->tag_set)
		object.tag = change->tag;
	object.communities &= ~change->community_remove;
	object.communities |= change->community_add;
	return object;
}

/* A verdict, and the route that it leaves. */
struct plain_result {
	struct policy_result result;
	struct object object;
};

/*
 * read: what the conditions see where it is another object than the one that
 * is changed, else NULL.
 */
static struct plain_result plain_walk(const struct plain *plain, const unsigned int *chain,
				      unsigned int count, const struct route *route,
				      const struct object *read, struct object object,
				      unsigned int calls)
{
	struct plain_result end = { .object = object };
	const struct plain_entry *entry;
	const struct plain *asked;
	const struct object *seen;
	struct plain_result called;
	unsigned int s, e;

	for (s = 0; s < count; s++) {
		asked = &plain[chain[s]];
		for (e = 0; e < asked->count; e++) {
			entry = &asked->entry[e];
			seen = read ? read : &end.object;
			if (entry->families && !(entry->families & (1U << route->family)))
				continue;
			if (entry->prefix_list &&
			    !plain_prefix_list(lists[entry->prefix_list - 1], &route->prefix))
				continue;
			if (entry->metric_asked && seen->metric != entry->metric)
				continue;
			if (entry->tag_asked && seen->tag != entry->tag)
				continue;
			if (entry->community_asked &&
			    !plain_community_holds(&entry->community, seen->communities))
				continue;
			if (entry->policy) {
				unsigned int one = entry->policy - 1;

				if (calls == 10)
					continue;
				called = plain_walk(plain, &one, 1, route, read, end.object,
						    calls + 1);
				if (!called.result.accept)
					continue;
				end.object = called.object;
			}
			if (entry->type != POLICY_REJECT)
				end.object = plain_changed(end.object, &entry->change);
			if (entry->type == POLICY_NEXT_ENTRY)
				continue;
			if (entry->type == POLICY_NEXT_POLICY)
				break;
			end.result = (struct policy_result){ entry->type == POLICY_ACCEPT,
							     POLICY_DECIDER_ENTRY, s, e };
			return end;
		}
		if (e < asked->count || !asked->has_fallback)
			continue;
		if (asked->fallback != POLICY_REJECT)
			end.object = plain_changed(end.object, &asked->fallback_change);
		if (asked->fallback == POLICY_NEXT_POLICY)
			continue;
		end.result = (struct policy_result){ asked->fallback == POLICY_ACCEPT,
						     POLICY_DECIDER_DEFAULT, s, 0 };
		return end;
	}
	return end;
}

#define STATEMENTS 6
static struct plain plain[STATEMENTS];
static struct policy_statement *statements[STATEMENTS];

static bool maybe(unsigned int one_of)
{
	return !random_below(one_of);
}

static struct plain_change change_random(void)
{
	struct plain_change change = {};

	change.metric_set = maybe(4);
	change.metric = random_below(3);
	change.metric_add = maybe(4) ? random_below(3) : 0;
	change.metric_maximum = maybe(6) ? 1 + random_below(2) : 0;
	change.tag_set = maybe(4);
	change.tag = random_below(3);
	change.community_remove = maybe(4) ? random_below(1U << COMMUNITIES) : 0;
	change.community_add = maybe(4) ? 1U << random_below(COMMUNITIES) : 0;
	return change;
}

/* A statement calls those behind it, so there is no circle. */
static void plain_random(unsigned int at)
{
	static const enum policy_type types[] = { POLICY_ACCEPT, POLICY_REJECT, POLICY_NEXT_POLICY,
						  POLICY_NEXT_ENTRY };
	struct plain *made = &plain[at];
	struct plain_entry *entry;

	memset(made, 0, sizeof(*made));
	made->count = random_below(ENTRIES + 1);
	for (entry = made->entry; entry < made->entry + made->count; entry++) {
		entry->families = maybe(3) ? 1 + random_below((1U << FAMILIES) - 1) : 0;
		entry->prefix_list = maybe(2) ? 1 + random_below(LISTS) : 0;
		entry->metric_asked = maybe(5);
		entry->metric = random_below(3);
		entry->tag_asked = maybe(5);
		entry->tag = random_below(3);
		entry->community_asked = maybe(4);
		entry->community = (struct plain_community){
			.list = maybe(3) ? 0 : 1 + random_below((1U << COMMUNITIES) - 1),
			.match = random_below(3),
			.min_count = maybe(3) ? (int)random_below(3) : -1,
			.max_count = maybe(3) ? (int)random_below(4) : -1,
		};
		if (at + 1 < STATEMENTS && maybe(3))
			entry->policy = 1 + at + 1 + random_below(STATEMENTS - at - 1);
		entry->type = types[random_below(4)];
		entry->change = change_random();
	}
	made->has_fallback = maybe(2);
	made->fallback = types[random_below(3)];
	made->fallback_change = change_random();
}

static void check_route(const unsigned int *places, unsigned int count, const struct route *asked,
			const struct object *read)
{
	struct policy_statement *chain[STATEMENTS];
	struct object set = asked->object;
	struct policy_route route = {
		.family = asked->family,
		.prefix = &asked->prefix,
		.match = read ? read : &set,
		.set = &set,
		.ops = &object_ops,
	};
	struct plain_result want = plain_walk(plain, places, count, asked, read, asked->object, 0);
	struct policy_result got;
	unsigned int i;
	bool accept;

	for (i = 0; i < count; i++)
		chain[i] = statements[places[i]];
	accept = policy_apply(chain, count, &route, &got);
	expect(accept == want.result.accept && got.accept == accept, "another verdict");
	expect(!policy_decider_cmp(&got, &want.result), "another decider");
	expect(!memcmp(&set, &want.object, sizeof(set)), "another route");
	expect(!copies_open, "a working copy is left");
}

static void statements_make(void)
{
	unsigned int i;

	for (i = 0; i < STATEMENTS; i++)
		statements[i] = policy_statement_new("statement");
}

static void statements_build(void)
{
	unsigned int i;

	for (i = 0; i < STATEMENTS; i++)
		policy_body_free(
			policy_statement_exchange(statements[i], build(&plain[i], statements)));
	policy_statements_answer(statements, STATEMENTS);
}

static void statements_free(void)
{
	unsigned int i;

	for (i = 0; i < STATEMENTS; i++)
		policy_statement_free(statements[i]);
	memset(plain, 0, sizeof(plain));
}

static struct route route_random(void)
{
	struct route route = { .family = random_below(FAMILIES) };

	(void)str2prefix(route_prefixes[random_below(array_size(route_prefixes))], &route.prefix);
	route.object = (struct object){ random_below(3), random_below(3),
					random_below(1U << COMMUNITIES) };
	return route;
}

static void check_random(void)
{
	unsigned int round, i, k, count, places[4];
	struct route route, other;

	statements_make();
	for (round = 0; round < 15000; round++) {
		for (i = 0; i < STATEMENTS; i++)
			plain_random(i);
		statements_build();
		for (i = 0; i < 12; i++) {
			/* each name once */
			count = 1 + random_below(4);
			places[0] = random_below(STATEMENTS - count + 1);
			for (k = 1; k < count; k++)
				places[k] = places[k - 1] + 1;
			route = route_random();
			other = route_random();
			check_route(places, count, &route, NULL);
			check_route(places, count, &route, &other.object);
		}
	}
	statements_free();
}

/* 64500:100 and 64500:80 of the example. */
#define TAGGED 0x1
#define BACKUP 0x2
/* A metric in place of the local preference and of what is prepended. */
static void check_example(void)
{
	static const struct {
		const char *prefix;
		unsigned int communities;
		bool accept;
		uint32_t metric;
	} cases[] = {
		{ "203.0.113.0/24", 0, true, 200 }, { "203.0.113.0/24", BACKUP, false, 0 },
		{ "0.0.0.0/0", 0, true, 50 },	    { "192.0.2.0/24", 0, false, 0 },
		{ "10.1.0.0/16", 0, false, 0 },
	};
	static const struct plain_prefix nets[] = { { "203.0.113.0/24", POLICY_PREFIX_EXACT } };
	static const struct plain_prefix bogons[] = { { "10.0.0.0/8", POLICY_PREFIX_ORLONGER } };
	static const struct plain_prefix defaults[] = { { "0.0.0.0/0", POLICY_PREFIX_EXACT } };
	static const struct plain_prefix *const of[] = { bogons, nets, defaults };
	struct policy_prefix_list used[3] = {};
	enum { DROP_BOGONS, CUSTOMER_IN, LAST_RESORT, IS_CUSTOMER };
	const struct plain_change to_200 = { .metric_set = true, .metric = 200 };
	const struct plain_change to_50 = { .metric_set = true, .metric = 50 };
	const struct plain_change tag = { .community_add = TAGGED };
	const struct plain_community backup = { BACKUP, POLICY_COMMUNITY_ANY_MEMBER, -1, -1 };
	struct policy_prefix_builder *prefixes;
	struct policy_builder *builder;
	struct policy_result result;
	struct policy_route route = { .ops = &object_ops };
	struct prefix prefix;
	struct object object;
	unsigned int i;
	bool accept;

	for (i = 0; i < array_size(of); i++) {
		(void)str2prefix(of[i]->prefix, &prefix);
		prefixes = policy_prefix_builder_new();
		(void)policy_prefix_builder_add(prefixes, &prefix, of[i]->type, 0, 0);
		used[i].set = policy_prefix_builder_finish(prefixes, NULL);
	}
	statements_make();

	builder = policy_builder_new();
	policy_builder_entry(builder, "bogons", POLICY_REJECT);
	policy_builder_prefix_list(builder, &policy_condition_prefix_list, &used[0]);
	policy_statement_exchange(statements[DROP_BOGONS], policy_builder_finish(builder));

	builder = policy_builder_new();
	policy_builder_entry(builder, "nets", POLICY_ACCEPT);
	policy_builder_prefix_list(builder, &policy_condition_prefix_list, &used[1]);
	build_change(builder, &to_200);
	(void)policy_builder_default(builder, POLICY_REJECT);
	policy_statement_exchange(statements[IS_CUSTOMER], policy_builder_finish(builder));

	builder = policy_builder_new();
	policy_builder_entry(builder, "tag", POLICY_NEXT_ENTRY);
	build_change(builder, &tag);
	policy_builder_entry(builder, "backup", POLICY_NEXT_POLICY);
	policy_builder_condition(builder, &condition_community, community_value_new(&backup));
	policy_builder_entry(builder, "customer", POLICY_ACCEPT);
	policy_builder_call(builder, statements[IS_CUSTOMER]);
	(void)policy_builder_default(builder, POLICY_NEXT_POLICY);
	policy_statement_exchange(statements[CUSTOMER_IN], policy_builder_finish(builder));

	builder = policy_builder_new();
	policy_builder_entry(builder, "default-route", POLICY_ACCEPT);
	policy_builder_prefix_list(builder, &policy_condition_prefix_list, &used[2]);
	build_change(builder, &to_50);
	policy_statement_exchange(statements[LAST_RESORT], policy_builder_finish(builder));
	policy_statements_answer(statements, STATEMENTS);

	for (i = 0; i < array_size(cases); i++) {
		object = (struct object){ .communities = cases[i].communities };
		(void)str2prefix(cases[i].prefix, &prefix);
		route.prefix = &prefix;
		route.match = route.set = &object;
		accept = policy_apply(statements, 3, &route, &result);
		expect(accept == cases[i].accept, "another verdict");
		expect(!accept ||
			       (object.metric == cases[i].metric && object.communities == TAGGED),
		       "another route");
		expect(accept || (result.decider == POLICY_DECIDER_NONE) == (i != 4),
		       "a reject at the end of the chain has a place");
	}
	statements_free();
	for (i = 0; i < array_size(of); i++)
		policy_prefix_set_free(used[i].set);
}

/* The first one of count statements in a row, each calls the next, the last one accepts. */
static bool row_accepts(unsigned int count)
{
	struct policy_statement *row[POLICY_DEPTH_MAX + 3] = {};
	const struct plain_change more = { .metric_add = 1 };
	struct object object = {};
	struct prefix prefix = { .family = AF_INET };
	struct policy_route route = {
		.prefix = &prefix, .match = &object, .set = &object, .ops = &object_ops
	};
	struct policy_builder *builder;
	unsigned int i;
	bool accept;

	for (i = 0; i < count; i++)
		row[i] = policy_statement_new("row");
	for (i = 0; i < count; i++) {
		builder = policy_builder_new();
		policy_builder_entry(builder, "on", POLICY_ACCEPT);
		if (i + 1 < count)
			policy_builder_call(builder, row[i + 1]);
		build_change(builder, &more);
		policy_statement_exchange(row[i], policy_builder_finish(builder));
	}
	policy_statements_answer(row, count);
	accept = policy_apply(row, 1, &route, NULL);
	expect(object.metric == (accept ? count : 0), "another number of changes");
	expect(!copies_open, "a working copy is left");
	for (i = 0; i < count; i++)
		policy_statement_free(row[i]);
	return accept;
}

static void check_circle(void)
{
	struct policy_statement *own = policy_statement_new("own");
	struct policy_builder *builder = policy_builder_new();
	const struct plain_change more = { .metric_add = 1 };
	struct object object = {};
	struct prefix prefix = { .family = AF_INET };
	struct policy_route route = {
		.prefix = &prefix, .match = &object, .set = &object, .ops = &object_ops
	};
	struct policy_result result;

	policy_builder_entry(builder, "again", POLICY_ACCEPT);
	policy_builder_call(builder, own);
	build_change(builder, &more);
	policy_builder_entry(builder, "behind", POLICY_REJECT);
	policy_statement_exchange(own, policy_builder_finish(builder));
	policy_statements_answer(&own, 1);
	expect(!policy_apply(&own, 1, &route, &result) && result.decider == POLICY_DECIDER_ENTRY &&
		       result.entry == 1,
	       "a call in a circle is true");
	expect(!object.metric && !copies_open, "a call in a circle leaves something");
	policy_statement_free(own);
}

static void check_missing(void)
{
	struct policy_statement *chain[2] = { policy_statement_new("missing"),
					      policy_statement_new("all") };
	struct policy_statement *caller = policy_statement_new("caller");
	struct policy_statement *all[3] = { chain[0], chain[1], caller };
	struct policy_builder *builder = policy_builder_new();
	struct object object = {};
	struct prefix prefix = { .family = AF_INET };
	struct policy_route route = {
		.prefix = &prefix, .match = &object, .set = &object, .ops = &object_ops
	};
	struct policy_result result;

	policy_builder_entry(builder, "all", POLICY_ACCEPT);
	policy_statement_exchange(chain[1], policy_builder_finish(builder));
	builder = policy_builder_new();
	policy_builder_entry(builder, "call", POLICY_ACCEPT);
	policy_builder_call(builder, chain[0]);
	policy_builder_entry(builder, "broken", POLICY_ACCEPT);
	policy_builder_broken(builder);
	policy_builder_entry(builder, "behind", POLICY_NEXT_ENTRY);
	(void)policy_builder_default(builder, POLICY_ACCEPT);
	policy_builder_broken(builder);
	policy_statement_exchange(caller, policy_builder_finish(builder));
	policy_statements_answer(all, 3);

	expect(!policy_apply(chain, 2, &route, &result) && result.decider == POLICY_DECIDER_NONE,
	       "the chain goes on behind a statement without content");
	expect(policy_apply(&chain[1], 1, &route, &result) &&
		       result.decider == POLICY_DECIDER_ENTRY,
	       "a statement with one entry for all does not accept");
	expect(!policy_apply(&caller, 1, &route, &result) && result.decider == POLICY_DECIDER_NONE,
	       "a call without content, a broken entry or a broken default action decides");
	expect(!policy_apply(NULL, 0, &route, &result) && result.decider == POLICY_DECIDER_NONE,
	       "a chain without statements accepts");
	policy_statement_free(chain[0]);
	policy_statement_free(chain[1]);
	policy_statement_free(caller);
}

/* An entry with next-policy, or a default action with it, was the last of what the chain asked. */
static void check_missing_behind(void)
{
	const struct policy_result end = { .decider = POLICY_DECIDER_NONE };
	struct object object = {};
	struct prefix prefix = { .family = AF_INET };
	struct policy_route route = {
		.prefix = &prefix, .match = &object, .set = &object, .ops = &object_ops
	};
	struct policy_statement *chain[2];
	struct policy_builder *builder;
	struct policy_result got;
	unsigned int by_default;

	for (by_default = 0; by_default < 2; by_default++) {
		chain[0] = policy_statement_new("on");
		chain[1] = policy_statement_new("missing");
		builder = policy_builder_new();
		policy_builder_entry(builder, "first", POLICY_NEXT_ENTRY);
		if (by_default)
			(void)policy_builder_default(builder, POLICY_NEXT_POLICY);
		else
			policy_builder_entry(builder, "on", POLICY_NEXT_POLICY);
		policy_statement_exchange(chain[0], policy_builder_finish(builder));
		policy_statements_answer(chain, 2);

		expect(!policy_apply(chain, 2, &route, &got) && !got.accept,
		       "a statement without content accepts");
		expect(got.decider == POLICY_DECIDER_NONE,
		       by_default ? "the default action in front of it is the decider"
				  : "the entry in front of it is the decider");
		expect(!policy_decider_cmp(&got, &end), "it is not ordered as the end of a chain");
		policy_statement_free(chain[0]);
		policy_statement_free(chain[1]);
		result(by_default
			       ? "no content behind a default action with next-policy: no decider"
			       : "no content behind an entry with next-policy: no decider");
	}
}

int main(int argc, char **argv)
{
	struct policy_prefix_builder *builder;
	struct prefix prefix;
	unsigned int i, k;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1)
		random_state += strtoull(argv[1], NULL, 10) * 2654435761U;

	/* the last list has a set without entries */
	for (i = 0; i < LISTS; i++) {
		builder = policy_prefix_builder_new();
		for (k = 0; k < LIST_PREFIXES && lists[i][k].prefix; k++) {
			(void)str2prefix(lists[i][k].prefix, &prefix);
			(void)policy_prefix_builder_add(builder, &prefix, lists[i][k].type,
							lists[i][k].min_length,
							lists[i][k].max_length);
		}
		prefix_lists[i].set = policy_prefix_builder_finish(builder, NULL);
	}

	check_random();
	result("chains by chance against the words of the schema");
	check_example();
	result("the chain of the manual");
	expect(row_accepts(POLICY_DEPTH_MAX + 1), "ten calls are too many");
	expect(!row_accepts(POLICY_DEPTH_MAX + 2), "eleven calls are not too many");
	expect(row_accepts(1), "a statement that calls none");
	result("ten calls behind each other, and one more");
	check_circle();
	result("a statement that calls itself ends");
	check_missing();
	result("a statement without content rejects");
	check_missing_behind();

	for (i = 0; i < LISTS; i++)
		policy_prefix_set_free(prefix_lists[i].set);
	return failed;
}
