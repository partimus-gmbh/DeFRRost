// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of prefixes and an ordered list of prefixes (lib/policy_prefix_set.c)
 * against a plain list that is walked from its front to its end: every prefix
 * length with every type and every bound, sets of nested and neighboring
 * prefixes, and large ones. The ordered list also against a prefix-list.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "plist.h"
#include "plist_int.h"
#include "policy_prefix_set.h"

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

/* The same numbers in every run. */
static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

/* An entry of the plain list, in the words of the operator. */
struct plain {
	struct prefix prefix;
	enum policy_prefix_type type;
	uint8_t min_length;
	uint8_t max_length;
	/* of an ordered list */
	uint32_t number;
	bool permit;
	uint8_t ge;
	uint8_t le;
};

static unsigned int host_length(const struct prefix *prefix)
{
	return prefix->family == AF_INET ? 32 : 128;
}

static bool bit(const struct prefix *prefix, unsigned int i)
{
	return prefix->u.val[i / 8] & (0x80 >> (i % 8));
}

static bool plain_covers(const struct prefix *entry, const struct prefix *prefix)
{
	unsigned int i;

	if (entry->family != prefix->family || entry->prefixlen > prefix->prefixlen)
		return false;
	for (i = 0; i < entry->prefixlen; i++)
		if (bit(entry, i) != bit(prefix, i))
			return false;
	return true;
}

static bool plain_takes(const struct plain *entry, const struct prefix *prefix, bool address)
{
	unsigned int length = prefix->prefixlen;

	if (!plain_covers(&entry->prefix, prefix))
		return false;
	if (address)
		return true;
	switch (entry->type) {
	case POLICY_PREFIX_EXACT:
		return length == entry->prefix.prefixlen;
	case POLICY_PREFIX_ORLONGER:
		return true;
	case POLICY_PREFIX_LONGER:
		return length > entry->prefix.prefixlen;
	case POLICY_PREFIX_THROUGH:
		return length <= entry->max_length;
	case POLICY_PREFIX_RANGE:
		return length >= entry->min_length && length <= entry->max_length;
	}
	return false;
}

/* The entry with the longest prefix, and of these the first type. */
static const struct plain *plain_decider(const struct plain *list, const struct prefix *prefix,
					 bool address)
{
	const struct plain *entry, *best = NULL;

	darr_foreach_p (list, entry)
		if (plain_takes(entry, prefix, address) &&
		    (!best || entry->prefix.prefixlen > best->prefix.prefixlen ||
		     (entry->prefix.prefixlen == best->prefix.prefixlen &&
		      entry->type < best->type)))
			best = entry;
	return best;
}

static struct policy_prefix_set *set_of(const struct plain *list,
					const struct policy_prefix_set *old)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	const struct plain *entry;

	darr_foreach_p (list, entry)
		expect(policy_prefix_builder_add(builder, &entry->prefix, entry->type,
						 entry->min_length, entry->max_length),
		       "an entry is refused");
	return policy_prefix_builder_finish(builder, old);
}

/* Ask the set and the list. */
static bool same_answer(const struct policy_prefix_set *set, const struct plain *list,
			const struct prefix *prefix, bool address)
{
	const struct plain *want = plain_decider(list, prefix, address);
	uint32_t index = policy_prefix_set_decider(set, prefix, address);
	struct policy_prefix_entry entry;

	if (!want || index == POLICY_PREFIX_NONE)
		return !want && index == POLICY_PREFIX_NONE;
	policy_prefix_set_entry(set, index, &entry);
	return prefix_same(&entry.prefix, &want->prefix) && entry.type == want->type &&
	       entry.permit &&
	       entry.number == host_length(&want->prefix) - want->prefix.prefixlen + 1u;
}

static void prefix_of(struct prefix *prefix, uint8_t family, unsigned int length, uint8_t octet)
{
	memset(prefix, 0, sizeof(*prefix));
	prefix->family = family;
	memset(prefix->u.val, octet, family == AF_INET ? 4 : 16);
	prefix->prefixlen = length;
	apply_mask(prefix);
}

/* The length behind this one, each one of IPv4 and a few of IPv6, always with the last. */
static unsigned int next_length(unsigned int length, unsigned int host)
{
	unsigned int step = host == 32 ? 1 : 25;

	return length == host ? host + 1 : MIN(length + step, host);
}

/* Ask about every length along the only entry of the list, and with its last bit turned. */
static void ask_along(const struct plain *list)
{
	unsigned int length = list->prefix.prefixlen, asked, address;
	struct policy_prefix_set *set = set_of(list, NULL);
	struct prefix prefix;

	for (asked = 0; asked <= host_length(&list->prefix); asked++)
		for (address = 0; address < 2; address++) {
			prefix_of(&prefix, list->prefix.family, asked, 0xa5);
			expect(same_answer(set, list, &prefix, address), "along the entry");
			if (!length)
				continue;
			prefix.u.val[(length - 1) / 8] ^= 0x80 >> ((length - 1) % 8);
			expect(same_answer(set, list, &prefix, address), "beside the entry");
		}
	policy_prefix_set_free(set);
}

/* One entry of every length and type with its bounds. */
static void check_one_entry(uint8_t family)
{
	struct plain *list = NULL, *entry = darr_append(list);
	unsigned int host = family == AF_INET ? 32 : 128;
	unsigned int length, min, max;

	for (length = 0; length <= host; length++) {
		memset(entry, 0, sizeof(*entry));
		prefix_of(&entry->prefix, family, length, 0xa5);
		entry->type = POLICY_PREFIX_EXACT;
		ask_along(list);
		entry->type = POLICY_PREFIX_ORLONGER;
		ask_along(list);
		entry->type = POLICY_PREFIX_LONGER;
		if (length < host)
			ask_along(list);
		for (min = length; min <= host; min = next_length(min, host)) {
			entry->max_length = min;
			entry->type = POLICY_PREFIX_THROUGH;
			ask_along(list);
			entry->min_length = min;
			entry->type = POLICY_PREFIX_RANGE;
			for (max = min; max <= host; max = next_length(max, host)) {
				entry->max_length = max;
				ask_along(list);
			}
		}
	}
	darr_free(list);
}

/* A prefix out of few, so that they nest and stand side by side. bits of it are by chance. */
static void random_prefix(struct prefix *prefix, unsigned int bits)
{
	unsigned int host, i;

	memset(prefix, 0, sizeof(*prefix));
	prefix->family = random_below(2) ? AF_INET : AF_INET6;
	host = host_length(prefix);
	prefix->u.val[0] = 0x20;
	for (i = 0; i < bits; i++)
		if (random_below(2))
			prefix->u.val[i % 3 ? i * 5 % host / 8 : i / 8] ^= 0x80 >> (i * 5 % 8);
	switch (random_below(4)) {
	case 0:
		prefix->prefixlen = host - random_below(3);
		break;
	case 1:
		prefix->prefixlen = random_below(4);
		break;
	default:
		prefix->prefixlen = random_below(host + 1);
	}
}

/* An entry with a prefix of its own, or that of another one. Keys are used once. */
static void random_entry(struct plain **list, unsigned int bits)
{
	struct plain entry = {}, *other;
	unsigned int host;

	random_prefix(&entry.prefix, bits);
	if (darr_len(*list) && !random_below(4))
		entry.prefix = (*list)[random_below(darr_len(*list))].prefix;
	apply_mask(&entry.prefix);
	host = host_length(&entry.prefix);
	entry.type = random_below(POLICY_PREFIX_RANGE + 1);
	if (entry.type == POLICY_PREFIX_LONGER && entry.prefix.prefixlen == host)
		entry.type = POLICY_PREFIX_EXACT;
	entry.min_length = entry.prefix.prefixlen + random_below(host - entry.prefix.prefixlen + 1);
	entry.max_length = entry.min_length + random_below(host - entry.min_length + 1);
	darr_foreach_p (*list, other)
		if (prefix_same(&other->prefix, &entry.prefix) && other->type == entry.type)
			return;
	*darr_append(*list) = entry;
}

/* Prefixes in and around the entries, with host bits and without. */
static void ask_around(const struct policy_prefix_set *set, const struct plain *list,
		       unsigned int times, unsigned int bits)
{
	struct prefix prefix;
	unsigned int host;

	while (times--) {
		random_prefix(&prefix, bits);
		if (darr_len(list) && random_below(4)) {
			prefix = list[random_below(darr_len(list))].prefix;
			host = host_length(&prefix);
			if (random_below(2))
				prefix.prefixlen = random_below(host + 1);
			else if (prefix.prefixlen + 2u <= host)
				prefix.prefixlen += random_below(3);
			prefix.u.val[random_below(host / 8)] ^= random_below(3) ? 0 : 1;
		}
		expect(same_answer(set, list, &prefix, false), "a prefix");
		apply_mask(&prefix);
		expect(same_answer(set, list, &prefix, false), "a prefix without host bits");
		prefix.prefixlen = host_length(&prefix);
		expect(same_answer(set, list, &prefix, true), "an address");
	}
}

static void check_random(void)
{
	struct policy_prefix_set *set, *shuffled;
	struct plain *list, swap;
	unsigned int round, count, i, j, bits;
	struct policy_prefix_entry one, two;

	for (round = 0; round < 4000; round++) {
		list = NULL;
		bits = random_below(24);
		count = random_below(round % 10 ? 12 : 200);
		for (i = 0; i < count; i++)
			random_entry(&list, bits);
		set = set_of(list, NULL);
		ask_around(set, list, 30, bits);
		expect(policy_prefix_set_count(set) == darr_len(list), "the count of the entries");

		/* the order in which they are written says nothing */
		for (i = darr_len(list); i > 1; i--) {
			j = random_below(i);
			swap = list[i - 1];
			list[i - 1] = list[j];
			list[j] = swap;
		}
		shuffled = set_of(list, NULL);
		for (i = 0; i < policy_prefix_set_count(set); i++) {
			policy_prefix_set_entry(set, i, &one);
			policy_prefix_set_entry(shuffled, i, &two);
			expect(prefix_same(&one.prefix, &two.prefix) && one.type == two.type &&
				       one.shortest == two.shortest && one.longest == two.longest,
			       "another order");
		}
		policy_prefix_set_free(shuffled);
		policy_prefix_set_free(set);
		darr_free(list);
	}
}

#define LARGE 100000

/* Entries that no sort and no search likes, count of each family. */
static struct plain *large_list(unsigned int shape, unsigned int count)
{
	struct plain *list = NULL, *entry;
	unsigned int i;

	for (i = 0; i < count; i++) {
		entry = darr_append(list);
		memset(entry, 0, sizeof(*entry));
		entry->type = POLICY_PREFIX_ORLONGER;
		entry->prefix.family = i % 2 ? AF_INET6 : AF_INET;
		switch (shape) {
		case 0:
			/* one behind the other */
			entry->prefix.u.val32[0] = htonl(0x0a000000 + (i << 7));
			entry->prefix.prefixlen = 25;
			break;
		case 1:
			/* from the last to the first */
			entry->prefix.u.val32[0] = htonl(0x0a000000 + ((count - i) << 7));
			entry->prefix.prefixlen = 25;
			break;
		case 2:
			/* all lengths of a prefix, and again beside it */
			entry->prefix.u.val32[0] = htonl(((i / 2 / 16) << 15) | 0x7fff);
			entry->prefix.prefixlen = 17 + i / 2 % 16;
			entry->type = POLICY_PREFIX_EXACT;
			break;
		default:
			entry->prefix.u.val32[0] = htonl(random_below(UINT32_MAX));
			if (entry->prefix.family == AF_INET6)
				entry->prefix.u.val32[2] = htonl(random_below(UINT32_MAX));
			entry->prefix.prefixlen = random_below(host_length(&entry->prefix) - 7) + 8;
		}
		apply_mask(&entry->prefix);
	}
	return list;
}

static void check_large(void)
{
	struct policy_prefix_set *set;
	unsigned int shape, i;
	struct plain *list;
	uint32_t unique;
	struct policy_prefix_entry one, two;

	for (shape = 0; shape < 4; shape++) {
		list = large_list(shape, LARGE);
		set = set_of(list, NULL);
		ask_around(set, list, 60, 20);
		unique = policy_prefix_set_count(set);
		expect(shape == 3 ? unique > LARGE / 2 : unique == LARGE,
		       "the count of a large set");
		expect(policy_prefix_set_count_afi(set, AFI_IP) +
				       policy_prefix_set_count_afi(set, AFI_IP6) ==
			       unique,
		       "the count of the families");
		for (i = 1; i < unique; i++) {
			policy_prefix_set_entry(set, i - 1, &one);
			policy_prefix_set_entry(set, i, &two);
			expect(one.prefix.family == AF_INET || two.prefix.family == AF_INET6,
			       "IPv4 first");
			if (one.prefix.family != two.prefix.family)
				continue;
			if (memcmp(&one.prefix.u, &two.prefix.u, 16) > 0 ||
			    (!memcmp(&one.prefix.u, &two.prefix.u, 16) &&
			     one.prefix.prefixlen >= two.prefix.prefixlen))
				expect(false, "the order of a large set");
		}
		policy_prefix_set_free(set);
		darr_free(list);
	}
}

/* No entries, one family alone, another family, a length that no address has. */
static void check_empty(void)
{
	struct policy_prefix_set *set = set_of(NULL, NULL);
	struct plain *list = NULL, *entry;
	struct prefix prefix;
	unsigned int i;

	expect(!policy_prefix_set_count(set) && !policy_prefix_set_count(NULL), "an empty set");
	for (i = 0; i < 2; i++) {
		prefix_of(&prefix, i ? AF_INET6 : AF_INET, 8, 0x0a);
		expect(!policy_prefix_set_match(set, &prefix, false), "an empty set");
		expect(!policy_prefix_set_match(NULL, &prefix, false), "no set");
	}
	policy_prefix_set_free(set);

	entry = darr_append(list);
	memset(entry, 0, sizeof(*entry));
	entry->prefix.family = AF_INET;
	entry->type = POLICY_PREFIX_ORLONGER;
	set = set_of(list, NULL);
	prefix_of(&prefix, AF_INET, 8, 0x0a);
	expect(policy_prefix_set_match(set, &prefix, false), "every IPv4 prefix");
	prefix_of(&prefix, AF_INET6, 8, 0x0a);
	expect(!policy_prefix_set_match(set, &prefix, false), "the half without entries");
	prefix_of(&prefix, AF_INET, 8, 0x0a);
	prefix.prefixlen = 33;
	expect(policy_prefix_set_decider(set, &prefix, false) == POLICY_PREFIX_NONE &&
		       policy_prefix_set_decider(set, &prefix, true) == POLICY_PREFIX_NONE,
	       "33 bits of IPv4");
	prefix.prefixlen = 8;
	prefix.family = AF_EVPN;
	expect(policy_prefix_set_decider(set, &prefix, false) == POLICY_PREFIX_NONE,
	       "a prefix of EVPN");
	policy_prefix_set_free(set);
	policy_prefix_set_free(NULL);
	darr_free(list);
}

static void check_refused(void)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct policy_prefix_set *set;
	struct policy_prefix_entry entry;
	struct prefix prefix;

	prefix_of(&prefix, AF_INET, 32, 0x0a);
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_LONGER, 0, 0),
	       "longer than a host");
	prefix.prefixlen = 24;
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_THROUGH, 0, 23),
	       "a bound in front of the prefix");
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_THROUGH, 0, 33),
	       "a bound behind a host");
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE, 23, 32),
	       "a range that begins in front of the prefix");
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE, 30, 29),
	       "a range that ends before it begins");
	prefix.prefixlen = 33;
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0),
	       "33 bits of IPv4");
	prefix_of(&prefix, AF_INET6, 128, 0x0a);
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_LONGER, 0, 0),
	       "longer than an IPv6 host");
	prefix.family = AF_EVPN;
	expect(!policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0),
	       "a prefix of EVPN");

	/* host bits do not make another entry, and what is there twice is there once */
	prefix_of(&prefix, AF_INET, 8, 0x0a);
	expect(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 9, 7),
	       "bounds of a type without them");
	memset(prefix.u.val, 0x0a, 4);
	expect(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0), "host bits");
	set = policy_prefix_builder_finish(builder, NULL);
	expect(policy_prefix_set_count(set) == 1, "one entry twice");
	if (policy_prefix_set_count(set)) {
		policy_prefix_set_entry(set, 0, &entry);
		expect(entry.prefix.u.prefix4.s_addr == htonl(0x0a000000), "the host bits go");
	}
	policy_prefix_set_free(set);
	policy_prefix_builder_free(policy_prefix_builder_new());
	policy_prefix_builder_free(NULL);
}

/* The hits of an entry stay with its prefix and type, whatever comes and goes around it. */
static void check_hits(void)
{
	struct policy_prefix_set *set = NULL, *next;
	struct policy_prefix_entry entry;
	unsigned int round, i, j, hits;
	struct plain *list = NULL, *from;
	struct policy_prefix_entry *kept;
	struct prefix prefix;
	bool found;

	for (round = 0; round < 300; round++) {
		kept = NULL;
		for (i = 0; i < policy_prefix_set_count(set); i++) {
			policy_prefix_set_entry(set, i, &entry);
			*darr_append(kept) = entry;
		}
		if (darr_len(list) && random_below(2))
			darr_remove(list, random_below(darr_len(list)));
		for (i = random_below(4); i; i--)
			random_entry(&list, 8);
		/* another bound is the same entry */
		if (darr_len(list)) {
			from = &list[random_below(darr_len(list))];
			from->max_length = host_length(&from->prefix);
		}
		next = set_of(list, set);
		policy_prefix_set_free(set);
		set = next;
		for (i = 0; i < policy_prefix_set_count(set); i++) {
			policy_prefix_set_entry(set, i, &entry);
			found = false;
			for (j = 0; j < darr_len(kept); j++)
				if (prefix_same(&kept[j].prefix, &entry.prefix) &&
				    kept[j].type == entry.type) {
					expect(kept[j].hits == entry.hits, "the hits stay");
					found = true;
				}
			expect(found || !entry.hits, "a new entry has none");
		}
		darr_free(kept);
		for (hits = 0; hits < 20; hits++) {
			random_prefix(&prefix, 8);
			i = policy_prefix_set_decider(set, &prefix, false);
			if (i == POLICY_PREFIX_NONE) {
				expect(!policy_prefix_set_match(set, &prefix, false), "no hit");
				continue;
			}
			policy_prefix_set_entry(set, i, &entry);
			entry.hits++;
			expect(policy_prefix_set_match(set, &prefix, false), "a hit");
			j = entry.hits;
			policy_prefix_set_entry(set, i, &entry);
			expect(entry.hits == j, "a hit counts once");
		}
	}
	policy_prefix_set_free(set);
	darr_free(list);
}

/* The first number that matches decides. */
static const struct plain *numbered_decider(const struct plain *list, const struct prefix *prefix,
					    bool address)
{
	const struct plain *entry, *best = NULL;
	unsigned int length = prefix->prefixlen;

	darr_foreach_p (list, entry) {
		if (!plain_covers(&entry->prefix, prefix))
			continue;
		if (!address && !entry->ge && !entry->le && length != entry->prefix.prefixlen)
			continue;
		if (!address &&
		    ((entry->le && length > entry->le) || (entry->ge && length < entry->ge)))
			continue;
		if (!best || entry->number < best->number)
			best = entry;
	}
	return best;
}

/* An entry with a number, by turns from the front and from the end. */
static void random_numbered(struct plain *entry, unsigned int i)
{
	unsigned int host;

	memset(entry, 0, sizeof(*entry));
	random_prefix(&entry->prefix, 10);
	apply_mask(&entry->prefix);
	host = host_length(&entry->prefix);
	entry->number = 5 * (i % 2 ? 1000 - i : i);
	entry->permit = random_below(3);
	if (random_below(3))
		entry->le = entry->prefix.prefixlen +
			    random_below(host - entry->prefix.prefixlen + 1);
	if (random_below(2))
		entry->ge = random_below((entry->le ? entry->le : host) + 1);
}

/* The same entry in a prefix-list of today. */
static void configure(struct prefix_list *plist, const struct plain *entry)
{
	struct prefix_list_entry *configured = prefix_list_entry_new();

	configured->seq = entry->number;
	configured->type = entry->permit ? PREFIX_PERMIT : PREFIX_DENY;
	configured->prefix = entry->prefix;
	configured->ge = entry->ge;
	configured->le = entry->le;
	policy_object_edit(&plist->obj, NULL, configured);
}

static void ask_numbered(struct policy_prefix_set *set, struct prefix_list *const plists[2],
			 const struct plain *list, const struct prefix *prefix, bool address)
{
	const struct plain *want = numbered_decider(list, prefix, address);
	struct prefix_list *plist = plists[prefix->family == AF_INET6];
	uint32_t index = policy_prefix_set_decider(set, prefix, address);
	const struct prefix_list_entry *which;
	struct policy_prefix_entry entry;
	bool permit = want && want->permit;

	expect((index == POLICY_PREFIX_NONE) == !want, "whether one decides");
	if (want && index != POLICY_PREFIX_NONE) {
		policy_prefix_set_entry(set, index, &entry);
		expect(entry.number == want->number && entry.permit == want->permit &&
			       prefix_same(&entry.prefix, &want->prefix),
		       "the lowest number decides");
	}
	expect(policy_prefix_set_match(set, prefix, address) == permit,
	       "the verb of the one that decides");
	/* a prefix-list without entries takes every prefix */
	if (!plist->count)
		return;
	expect((prefix_list_apply_ext(plist, &which, prefix, address) == PREFIX_PERMIT) == permit,
	       "a prefix-list with the same entries");
	expect(!which == !want && (!want || which->seq == want->number),
	       "the entry of a prefix-list");
}

static void check_numbered(void)
{
	unsigned int space = prefix_list_space_new(), round, i, count;
	struct policy_prefix_builder *builder;
	struct prefix_list *plists[2];
	struct policy_prefix_set *set;
	struct plain *list, *entry;
	struct prefix prefix;

	for (round = 0; round < 3000; round++) {
		list = NULL;
		builder = policy_prefix_builder_new_ordered();
		plists[0] = prefix_list_get(AFI_IP, space, "made");
		plists[1] = prefix_list_get(AFI_IP6, space, "made");
		count = 1 + random_below(round % 10 ? 12 : 255);
		for (i = 0; i < count; i++) {
			entry = darr_append(list);
			random_numbered(entry, i);
			expect(policy_prefix_builder_add_numbered(builder, entry->number,
								  entry->permit, &entry->prefix,
								  entry->ge, entry->le),
			       "an entry with a number is refused");
			configure(plists[entry->prefix.family == AF_INET6], entry);
		}
		set = policy_prefix_builder_finish(builder, NULL);
		expect(policy_prefix_set_count(set) == count, "the count of an ordered list");
		for (i = 0; i < 60; i++) {
			random_prefix(&prefix, 10);
			if (random_below(3)) {
				prefix = list[random_below(count)].prefix;
				prefix.prefixlen = random_below(host_length(&prefix) + 1);
			}
			if (i % 2)
				prefix.prefixlen = host_length(&prefix);
			ask_numbered(set, plists, list, &prefix, i % 2);
		}
		policy_prefix_set_free(set);
		prefix_list_delete(plists[0]);
		prefix_list_delete(plists[1]);
		darr_free(list);
	}
}

static void check_numbered_edges(void)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new_ordered();
	struct policy_prefix_entry entry;
	struct policy_prefix_set *set;
	struct prefix prefix, six;

	prefix_of(&prefix, AF_INET, 24, 0x0a);
	expect(!policy_prefix_builder_add_numbered(builder, 1, true, &prefix, 0, 23) &&
		       !policy_prefix_builder_add_numbered(builder, 1, true, &prefix, 0, 33) &&
		       !policy_prefix_builder_add_numbered(builder, 1, true, &prefix, 33, 0) &&
		       !policy_prefix_builder_add_numbered(builder, 1, true, &prefix, 29, 28),
	       "bounds that no length has");
	/* the later one of a number, for each family */
	prefix_of(&six, AF_INET6, 24, 0x0a);
	expect(policy_prefix_builder_add_numbered(builder, 0, true, &prefix, 0, 32) &&
		       policy_prefix_builder_add_numbered(builder, UINT32_MAX, true, &prefix, 0,
							  32) &&
		       policy_prefix_builder_add_numbered(builder, 0, true, &six, 0, 0) &&
		       policy_prefix_builder_add_numbered(builder, 0, false, &prefix, 32, 0),
	       "entries at the ends of the numbers");
	set = policy_prefix_builder_finish(builder, NULL);
	expect(policy_prefix_set_count_afi(set, AFI_IP) == 2 &&
		       policy_prefix_set_count_afi(set, AFI_IP6) == 1,
	       "a number is there once in a family");
	expect(policy_prefix_set_match(set, &six, false),
	       "the other family has numbers of its own");
	expect(policy_prefix_set_match(set, &prefix, false), "the last number");
	prefix.prefixlen = 32;
	expect(!policy_prefix_set_match(set, &prefix, false), "the later one of a number");
	if (policy_prefix_set_count(set)) {
		policy_prefix_set_entry(set, 0, &entry);
		expect(!entry.number && !entry.permit && entry.shortest == 32 &&
			       entry.longest == 32 && entry.hits == 1,
		       "what the entry says");
	}
	policy_prefix_set_free(set);
}

/* A prefix-list that is there and has no entry takes every prefix, one that is not there none. */
static void check_numbered_empty(void)
{
	struct prefix_list *plist = prefix_list_get(AFI_IP, prefix_list_space_new(), "empty");
	struct policy_prefix_set *set =
		policy_prefix_builder_finish(policy_prefix_builder_new_ordered(), NULL);
	struct policy_prefix_builder *builder = policy_prefix_builder_new_ordered();
	unsigned int address;
	struct prefix four, six;

	(void)str2prefix("10.0.0.1/32", &four);
	(void)str2prefix("2001:db8::1/128", &six);
	for (address = 0; address < 2; address++) {
		expect((prefix_list_apply_ext(plist, NULL, &four, address) == PREFIX_PERMIT) ==
			       policy_prefix_set_match(set, &four, address),
		       "another answer than that of an empty prefix-list");
		expect(policy_prefix_set_match(set, &six, address), "the other family is denied");
		expect(!policy_prefix_set_match(NULL, &four, address), "no list permits");
	}
	expect(policy_prefix_set_decider(set, &four, false) == POLICY_PREFIX_NONE,
	       "an entry of a list without entries decides");
	policy_prefix_set_free(set);

	/* one entry, and neither what it leaves nor the other family passes */
	expect(policy_prefix_builder_add_numbered(builder, 5, true, &four, 0, 0), "an entry");
	set = policy_prefix_builder_finish(builder, NULL);
	four.prefixlen = 31;
	expect(!policy_prefix_set_match(set, &four, false) &&
		       !policy_prefix_set_match(set, &six, false),
	       "a list with an entry permits what it does not name");
	policy_prefix_set_free(set);
	prefix_list_delete(plist);
}

static uint64_t hits_of(const struct policy_prefix_set *set, uint8_t shortest, uint8_t longest)
{
	struct policy_prefix_entry entry;
	uint32_t i;

	for (i = 0; i < policy_prefix_set_count(set); i++) {
		policy_prefix_set_entry(set, i, &entry);
		if (entry.shortest == shortest && entry.longest == longest)
			return entry.hits;
	}
	return UINT64_MAX;
}

static struct policy_prefix_set *ranges(const struct policy_prefix_set *old,
					const uint8_t (*bounds)[2], unsigned int count)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix;
	unsigned int i;

	(void)str2prefix("10.0.0.0/8", &prefix);
	for (i = 0; i < count; i++)
		expect(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE,
						 bounds[i][0], bounds[i][1]),
		       "a range is refused");
	return policy_prefix_builder_finish(builder, old);
}

/* Two ranges of one prefix differ by their bounds alone. */
static void check_hits_of_ranges(void)
{
	static const uint8_t both[][2] = { { 16, 17 }, { 20, 21 } };
	static const uint8_t other[][2] = { { 16, 18 }, { 20, 21 } };
	static const uint8_t one[][2] = { { 20, 22 } };
	struct policy_prefix_set *set = ranges(NULL, both, 2), *next;
	struct prefix prefix;
	unsigned int i;

	(void)str2prefix("10.0.0.0/20", &prefix);
	for (i = 0; i < 3; i++)
		expect(policy_prefix_set_match(set, &prefix, false), "a hit of the second one");
	prefix.prefixlen = 16;
	expect(policy_prefix_set_match(set, &prefix, false), "a hit of the first one");

	next = ranges(set, both, 2);
	expect(hits_of(next, 16, 17) == 1 && hits_of(next, 20, 21) == 3,
	       "the hits go to another range");
	policy_prefix_set_free(set);
	set = next;
	/* the one with new bounds is a new one where two could be meant */
	next = ranges(set, other, 2);
	expect(hits_of(next, 16, 18) == 0 && hits_of(next, 20, 21) == 3,
	       "a new range takes the hits of a range beside it");
	policy_prefix_set_free(set);
	set = next;
	/* two become one with other bounds: neither is it */
	next = ranges(set, one, 1);
	expect(hits_of(next, 20, 22) == 0, "one range takes the hits of one of two");
	policy_prefix_set_free(set);
	policy_prefix_set_free(next);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check_one_entry(AF_INET);
	result("one IPv4 entry of every length, type and bound");
	check_one_entry(AF_INET6);
	result("one IPv6 entry of every length and type");
	check_random();
	result("sets of prefixes that nest, both families in one set");
	check_large();
	result("sets of 100000 entries");
	check_empty();
	result("a set, or a half of it, without entries takes nothing");
	check_refused();
	result("an entry that no length can match is refused");
	check_hits();
	result("the hits of an entry survive a new set");
	check_numbered();
	result("the lowest number of an ordered list decides, as in a prefix-list");
	check_numbered_edges();
	result("the numbers and bounds of an ordered list at their ends");
	check_numbered_empty();
	result("an ordered list without entries takes everything, as a prefix-list does");
	check_hits_of_ranges();
	result("the hits of two ranges of one prefix go by their bounds");
	return failed;
}
