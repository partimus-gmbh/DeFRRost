// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of prefixes of both families, see policy_prefix_set.h.
 *
 * The prefixes of a family stand in the order of their address, then of their
 * length. So the last one that does not begin behind an address is inside of
 * every prefix that covers the address: from it the way up over the nearest
 * covering prefix (parent) passes all of them, the longest first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_prefix_set.h"
#include "stream.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_PREFIX_SET, "Policy prefix set");

#define NODE_NONE UINT32_MAX
#define FAMILIES  2

/* An address as a number, an IPv4 one in the upper 32 bits. */
struct key {
	uint64_t high;
	uint64_t low;
};

/* An entry as it was added. */
struct added {
	struct key key;
	uint32_t number;
	/* how many of its family came before it */
	uint32_t order;
	uint8_t length;
	uint8_t shortest;
	uint8_t longest;
	uint8_t type;
	bool permit;
};

struct policy_prefix_builder {
	/* darr */
	struct added *added[FAMILIES];
	bool numbered;
};

struct rule {
	uint8_t shortest;
	uint8_t longest;
	uint8_t type;
	bool permit;
};

/* The entries of one family. A node is a prefix, its rules are the entries that name it. */
struct table {
	uint32_t nodes;
	uint32_t rules;

	/* of a node, the address in one of the two */
	uint32_t *address4;
	struct key *address6;
	uint8_t *length;
	uint32_t *parent;
	/* the first rule of a node, and one more for the end of the last one */
	uint32_t *first;

	/* of a rule */
	struct rule *rule;
	uint32_t *number;
	uint64_t *hits;
};

struct policy_prefix_set {
	/* IPv4, IPv6 */
	struct table table[FAMILIES];
	/* an ordered list: the rules have a number */
	bool numbered;
};

static const uint8_t host_length[FAMILIES] = { IPV4_MAX_BITLEN, IPV6_MAX_BITLEN };

/* The index of the table for the family of the prefix, FAMILIES for none. */
static unsigned int prefix_table(const struct prefix *prefix)
{
	unsigned int family = prefix->family == AF_INET	   ? 0
			      : prefix->family == AF_INET6 ? 1
							   : FAMILIES;

	return family < FAMILIES && prefix->prefixlen <= host_length[family] ? family : FAMILIES;
}

static struct key prefix_key(const struct prefix *prefix)
{
	struct key key = {};

	if (prefix->family == AF_INET) {
		key.high = (uint64_t)ntohl(prefix->u.prefix4.s_addr) << 32;
		return key;
	}
	memcpy(&key.high, &prefix->u.prefix6.s6_addr[0], sizeof(key.high));
	memcpy(&key.low, &prefix->u.prefix6.s6_addr[8], sizeof(key.low));
	key.high = be64toh(key.high);
	key.low = be64toh(key.low);
	return key;
}

static struct key key_masked(struct key key, uint8_t length)
{
	if (length < 64) {
		key.high &= length ? UINT64_MAX << (64 - length) : 0;
		key.low = 0;
	} else if (length < 128)
		key.low &= length > 64 ? UINT64_MAX << (128 - length) : 0;
	return key;
}

static int key_cmp(struct key a, struct key b)
{
	if (a.high != b.high)
		return numcmp(a.high, b.high);
	return numcmp(a.low, b.low);
}

static struct key node_key(const struct table *table, uint32_t node)
{
	struct key key = {};

	if (table->address6)
		return table->address6[node];
	key.high = (uint64_t)table->address4[node] << 32;
	return key;
}

static bool node_covers(const struct table *table, uint32_t node, struct key key, uint8_t length)
{
	return table->length[node] <= length &&
	       !key_cmp(key_masked(key, table->length[node]), node_key(table, node));
}

/* The way up from node to the first prefix that covers key/length. */
static uint32_t node_covering(const struct table *table, uint32_t node, struct key key,
			      uint8_t length)
{
	while (node != NODE_NONE && !node_covers(table, node, key, length))
		node = table->parent[node];
	return node;
}

/* The last node that does not begin behind key. */
static uint32_t node_before(const struct table *table, struct key key)
{
	uint32_t from = 0, count = table->nodes, half;
	uint32_t address = key.high >> 32;

	if (!count)
		return NODE_NONE;
	/* the nodes in front of from are not behind key, those from its count on are */
	if (table->address4)
		for (; count > 1; count -= half) {
			half = count / 2;
			from += table->address4[from + half] <= address ? half : 0;
		}
	else
		for (; count > 1; count -= half) {
			half = count / 2;
			from += key_cmp(table->address6[from + half], key) <= 0 ? half : 0;
		}
	return key_cmp(node_key(table, from), key) <= 0 ? from : NODE_NONE;
}

static uint32_t table_decider(const struct table *table, bool numbered, struct key key,
			      uint8_t length, bool address)
{
	uint32_t node = node_covering(table, node_before(table, key), key, length);
	uint32_t best = POLICY_PREFIX_NONE, i;

	/* the rules of a node are in the order in which they decide */
	for (; node != NODE_NONE; node = table->parent[node]) {
		for (i = table->first[node]; i < table->first[node + 1]; i++)
			if (address || (length >= table->rule[i].shortest &&
					length <= table->rule[i].longest))
				break;
		if (i == table->first[node + 1])
			continue;
		if (!numbered)
			return i;
		if (best == POLICY_PREFIX_NONE || table->number[i] < table->number[best])
			best = i;
	}
	return best;
}

uint32_t policy_prefix_set_decider(const struct policy_prefix_set *set,
				   const struct prefix *prefix, bool address)
{
	unsigned int family = prefix_table(prefix);
	uint32_t index;

	if (!set || family == FAMILIES)
		return POLICY_PREFIX_NONE;
	index = table_decider(&set->table[family], set->numbered, prefix_key(prefix),
			      prefix->prefixlen, address);
	if (index != POLICY_PREFIX_NONE && family)
		index += set->table[0].rules;
	return index;
}

/* The table of the entry, whose index becomes that of a rule. */
static const struct table *entry_table(const struct policy_prefix_set *set, uint32_t *index)
{
	if (*index < set->table[0].rules)
		return &set->table[0];
	*index -= set->table[0].rules;
	assert(*index < set->table[1].rules);
	return &set->table[1];
}

bool policy_prefix_set_match(struct policy_prefix_set *set, const struct prefix *prefix,
			     bool address)
{
	uint32_t index = policy_prefix_set_decider(set, prefix, address);
	const struct table *table;

	/* nothing names what an ordered list without entries is there to deny */
	if (index == POLICY_PREFIX_NONE)
		return set && set->numbered && !policy_prefix_set_count(set);
	table = entry_table(set, &index);
	table->hits[index]++;
	return table->rule[index].permit;
}

uint32_t policy_prefix_set_count_afi(const struct policy_prefix_set *set, afi_t afi)
{
	if (!set)
		return 0;
	return afi == AFI_IP ? set->table[0].rules : afi == AFI_IP6 ? set->table[1].rules : 0;
}

uint32_t policy_prefix_set_count(const struct policy_prefix_set *set)
{
	return policy_prefix_set_count_afi(set, AFI_IP) + policy_prefix_set_count_afi(set, AFI_IP6);
}

static void node_prefix(const struct table *table, uint32_t node, struct prefix *prefix)
{
	struct key key = node_key(table, node);

	memset(prefix, 0, sizeof(*prefix));
	prefix->family = table->address6 ? AF_INET6 : AF_INET;
	prefix->prefixlen = table->length[node];
	if (!table->address6) {
		prefix->u.prefix4.s_addr = htonl(key.high >> 32);
		return;
	}
	key.high = htobe64(key.high);
	key.low = htobe64(key.low);
	memcpy(&prefix->u.prefix6.s6_addr[0], &key.high, sizeof(key.high));
	memcpy(&prefix->u.prefix6.s6_addr[8], &key.low, sizeof(key.low));
}

void policy_prefix_set_entry(const struct policy_prefix_set *set, uint32_t index,
			     struct policy_prefix_entry *entry)
{
	const struct table *table = entry_table(set, &index);
	uint32_t from = 0, count = table->nodes, half;

	/* the last node whose first rule is not behind the index */
	for (; count > 1; count -= half) {
		half = count / 2;
		if (table->first[from + half] <= index)
			from += half;
	}
	node_prefix(table, from, &entry->prefix);
	entry->type = table->rule[index].type;
	entry->shortest = table->rule[index].shortest;
	entry->longest = table->rule[index].longest;
	/* of a set the longest prefix decides, and it has the lowest number */
	entry->number = set->numbered ? table->number[index]
				      : 1u + host_length[table == &set->table[1]] -
						entry->prefix.prefixlen;
	entry->permit = table->rule[index].permit;
	entry->hits = table->hits[index];
}

void policy_prefix_set_clear(struct policy_prefix_set *set, uint32_t index)
{
	const struct table *table = entry_table(set, &index);

	table->hits[index] = 0;
}

struct policy_prefix_builder *policy_prefix_builder_new(void)
{
	return XCALLOC(MTYPE_POLICY_PREFIX_SET, sizeof(struct policy_prefix_builder));
}

struct policy_prefix_builder *policy_prefix_builder_new_ordered(void)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();

	builder->numbered = true;
	return builder;
}

void policy_prefix_builder_free(struct policy_prefix_builder *builder)
{
	unsigned int family;

	if (!builder)
		return;
	for (family = 0; family < FAMILIES; family++)
		darr_free(builder->added[family]);
	XFREE(MTYPE_POLICY_PREFIX_SET, builder);
}

static bool builder_append(struct policy_prefix_builder *builder, const struct prefix *prefix,
			   struct added added, unsigned int shortest, unsigned int longest)
{
	unsigned int family = prefix_table(prefix);

	if (family == FAMILIES || shortest < prefix->prefixlen || shortest > longest ||
	    longest > host_length[family])
		return false;
	added.key = key_masked(prefix_key(prefix), prefix->prefixlen);
	added.order = darr_len(builder->added[family]);
	added.length = prefix->prefixlen;
	added.shortest = shortest;
	added.longest = longest;
	*darr_append(builder->added[family]) = added;
	return true;
}

bool policy_prefix_builder_add(struct policy_prefix_builder *builder, const struct prefix *prefix,
			       enum policy_prefix_type type, uint8_t min_length, uint8_t max_length)
{
	unsigned int host = prefix->family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	struct added added = { .type = type, .permit = true };
	unsigned int length = prefix->prefixlen;

	assert(!builder->numbered);
	switch (type) {
	case POLICY_PREFIX_EXACT:
		return builder_append(builder, prefix, added, length, length);
	case POLICY_PREFIX_ORLONGER:
		return builder_append(builder, prefix, added, length, host);
	case POLICY_PREFIX_LONGER:
		return builder_append(builder, prefix, added, length + 1, host);
	case POLICY_PREFIX_THROUGH:
		return builder_append(builder, prefix, added, length, max_length);
	case POLICY_PREFIX_RANGE:
		return builder_append(builder, prefix, added, min_length, max_length);
	}
	return false;
}

bool policy_prefix_builder_add_numbered(struct policy_prefix_builder *builder, uint32_t number,
					bool permit, const struct prefix *prefix, uint8_t ge,
					uint8_t le)
{
	unsigned int host = prefix->family == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	struct added added = { .number = number, .permit = permit };
	unsigned int longest = le ? le : ge ? host : prefix->prefixlen;

	assert(builder->numbered);
	return builder_append(builder, prefix, added, MAX(ge, prefix->prefixlen), longest);
}

static int added_cmp_number(const void *a, const void *b)
{
	const struct added *one = a, *two = b;

	if (one->number != two->number)
		return numcmp(one->number, two->number);
	return numcmp(one->order, two->order);
}

/* The order of the nodes, 0 for two entries of one node. */
static int added_cmp_node(const struct added *one, const struct added *two)
{
	int cmp = key_cmp(one->key, two->key);

	return cmp ? cmp : numcmp(one->length, two->length);
}

/* The order of the rules, 0 for two that are the same. */
static int added_cmp(const void *a, const void *b)
{
	const struct added *one = a, *two = b;
	int cmp = added_cmp_node(one, two);

	if (!cmp)
		cmp = numcmp(one->number, two->number);
	if (!cmp)
		cmp = numcmp(one->type, two->type);
	if (!cmp)
		cmp = numcmp(one->shortest, two->shortest);
	if (!cmp)
		cmp = numcmp(one->longest, two->longest);
	return cmp;
}

/* Leave the last one of each number. */
static uint32_t added_number_once(struct added *added, uint32_t count)
{
	uint32_t i, kept = 0;

	qsort(added, count, sizeof(*added), added_cmp_number);
	for (i = 0; i < count; i++)
		if (i + 1 == count || added[i].number != added[i + 1].number)
			added[kept++] = added[i];
	return kept;
}

/* Put them in order, each once. */
static uint32_t added_sort(struct added *added, uint32_t count)
{
	uint32_t i, kept = 0;

	for (i = 1; i < count && added_cmp(&added[i - 1], &added[i]) < 0; i++)
		;
	if (i >= count)
		return count;
	qsort(added, count, sizeof(*added), added_cmp);
	for (i = 0; i < count; i++)
		if (!kept || added_cmp(&added[kept - 1], &added[i]))
			added[kept++] = added[i];
	return kept;
}

/* The entries of a family, count of them and in order. */
static void table_build(struct table *table, bool numbered, bool ipv6, const struct added *added,
			uint32_t count)
{
	uint32_t i, node = 0;

	for (i = 0; i < count; i++)
		if (!i || added_cmp_node(&added[i - 1], &added[i]))
			table->nodes++;
	table->rules = count;
	if (ipv6)
		table->address6 = XCALLOC(MTYPE_POLICY_PREFIX_SET,
					  table->nodes * sizeof(*table->address6));
	else
		table->address4 = XCALLOC(MTYPE_POLICY_PREFIX_SET,
					  table->nodes * sizeof(*table->address4));
	table->length = XCALLOC(MTYPE_POLICY_PREFIX_SET, table->nodes * sizeof(*table->length));
	table->parent = XCALLOC(MTYPE_POLICY_PREFIX_SET, table->nodes * sizeof(*table->parent));
	table->first = XCALLOC(MTYPE_POLICY_PREFIX_SET,
			       ((size_t)table->nodes + 1) * sizeof(*table->first));
	table->rule = XCALLOC(MTYPE_POLICY_PREFIX_SET, count * sizeof(*table->rule));
	table->hits = XCALLOC(MTYPE_POLICY_PREFIX_SET, count * sizeof(*table->hits));
	if (numbered)
		table->number = XCALLOC(MTYPE_POLICY_PREFIX_SET, count * sizeof(*table->number));

	for (i = 0; i < count; i++) {
		table->rule[i].shortest = added[i].shortest;
		table->rule[i].longest = added[i].longest;
		table->rule[i].type = added[i].type;
		table->rule[i].permit = added[i].permit;
		if (numbered)
			table->number[i] = added[i].number;
		if (i && !added_cmp_node(&added[i - 1], &added[i]))
			continue;
		if (ipv6)
			table->address6[node] = added[i].key;
		else
			table->address4[node] = added[i].key.high >> 32;
		table->length[node] = added[i].length;
		table->first[node] = i;
		/* the one before is the last that begins at or before this one */
		table->parent[node] = node_covering(table, node ? node - 1 : NODE_NONE,
						    added[i].key, added[i].length);
		node++;
	}
	table->first[node] = count;
}

/*
 * The rule at the node `before` of old that rule i at the node of the table
 * is: of the same type and bounds, else the one of its type, where both nodes
 * have just one and its bounds changed. NODE_NONE for a new one.
 */
static uint32_t rule_before(const struct table *table, uint32_t node, uint32_t i,
			    const struct table *old, uint32_t before)
{
	const struct rule *rule = &table->rule[i], *other;
	uint32_t found = NODE_NONE, same = 0, j;

	for (j = old->first[before]; j < old->first[before + 1]; j++) {
		other = &old->rule[j];
		if (other->type != rule->type)
			continue;
		if (other->shortest == rule->shortest && other->longest == rule->longest)
			return j;
		found = j;
		same++;
	}
	for (j = table->first[node]; j < table->first[node + 1]; j++)
		same += table->rule[j].type == rule->type;
	return same == 2 ? found : NODE_NONE;
}

/* Take the hits of old over for the entries that both have. */
static void table_hits(struct table *table, const struct table *old)
{
	uint32_t node = 0, before = 0, i, j;
	int cmp;

	while (node < table->nodes && before < old->nodes) {
		cmp = key_cmp(node_key(table, node), node_key(old, before));
		if (!cmp)
			cmp = numcmp(table->length[node], old->length[before]);
		if (cmp > 0) {
			before++;
			continue;
		}
		if (cmp < 0) {
			node++;
			continue;
		}
		for (i = table->first[node]; i < table->first[node + 1]; i++) {
			j = rule_before(table, node, i, old, before);
			if (j != NODE_NONE)
				table->hits[i] = old->hits[j];
		}
		node++;
		before++;
	}
}

struct policy_prefix_set *policy_prefix_builder_finish(struct policy_prefix_builder *builder,
						       const struct policy_prefix_set *old)
{
	struct policy_prefix_set *set = XCALLOC(MTYPE_POLICY_PREFIX_SET, sizeof(*set));
	unsigned int family;
	uint32_t count;

	set->numbered = builder->numbered;
	for (family = 0; family < FAMILIES; family++) {
		count = darr_len(builder->added[family]);
		if (!count)
			continue;
		if (set->numbered)
			count = added_number_once(builder->added[family], count);
		count = added_sort(builder->added[family], count);
		table_build(&set->table[family], set->numbered, family == 1,
			    builder->added[family], count);
		if (old && !set->numbered && !old->numbered)
			table_hits(&set->table[family], &old->table[family]);
	}
	policy_prefix_builder_free(builder);
	return set;
}

void policy_prefix_set_free(struct policy_prefix_set *set)
{
	struct table *table;
	unsigned int family;

	if (!set)
		return;
	for (family = 0; family < FAMILIES; family++) {
		table = &set->table[family];
		XFREE(MTYPE_POLICY_PREFIX_SET, table->address4);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->address6);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->length);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->parent);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->first);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->rule);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->number);
		XFREE(MTYPE_POLICY_PREFIX_SET, table->hits);
	}
	XFREE(MTYPE_POLICY_PREFIX_SET, set);
}

/* The entry goes out: no entry of its prefix in front of it takes the same lengths. */
static bool orf_goes_out(const struct table *table, uint32_t node, uint32_t rule)
{
	uint32_t i;

	for (i = table->first[node]; i < rule; i++)
		if (table->rule[i].shortest == table->rule[rule].shortest &&
		    table->rule[i].longest == table->rule[rule].longest)
			return false;
	return true;
}

/* An entry on the wire: flag, number, ge, le, the length of the prefix and its octets. */
static size_t orf_size(uint8_t length)
{
	return 1 + 4 + 1 + 1 + 1 + PSIZE(length);
}

static void orf_put(struct stream *s, uint8_t flag, uint32_t position, uint8_t ge, uint8_t le,
		    const struct prefix *prefix)
{
	stream_putc(s, flag);
	stream_putl(s, position);
	stream_putc(s, ge);
	stream_putc(s, le);
	stream_put_prefix(s, prefix);
}

bool policy_prefix_set_orf(const struct policy_prefix_set *set, afi_t afi, struct stream *s,
			   uint8_t init_flag, uint8_t permit_flag, uint8_t deny_flag)
{
	const struct table *table;
	struct prefix prefix = {};
	uint32_t node, i, position = 0;
	const struct rule *rule;
	size_t size = 0;
	uint8_t length;

	assert(!set || !set->numbered);
	if (afi != AFI_IP && afi != AFI_IP6)
		return false;
	if (!policy_prefix_set_count_afi(set, afi)) {
		if (STREAM_WRITEABLE(s) < orf_size(0))
			return false;
		prefix.family = afi2family(afi);
		orf_put(s, init_flag | deny_flag, 1, 0, host_length[afi == AFI_IP6], &prefix);
		return true;
	}
	table = &set->table[afi == AFI_IP6];
	for (node = 0; node < table->nodes; node++)
		for (i = table->first[node]; i < table->first[node + 1]; i++)
			if (orf_goes_out(table, node, i))
				size += orf_size(table->length[node]);
	if (STREAM_WRITEABLE(s) < size)
		return false;
	for (node = 0; node < table->nodes; node++) {
		node_prefix(table, node, &prefix);
		length = table->length[node];
		for (i = table->first[node]; i < table->first[node + 1]; i++) {
			if (!orf_goes_out(table, node, i))
				continue;
			rule = &table->rule[i];
			/* a bound is longer than the prefix, 0 is none, and without one the length is exact */
			orf_put(s, init_flag | permit_flag, ++position,
				rule->shortest == length ? 0 : rule->shortest,
				rule->longest == length ? 0 : rule->longest, &prefix);
		}
	}
	return true;
}
