// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of prefixes of both families, and the ordered list of prefixes that a
 * daemon makes for itself.
 *
 * An entry of a set is a prefix and the lengths that count below it. A prefix
 * is in the set or not, there is no order and no verb. The entry with the
 * longest prefix decides, among entries of one prefix the first of
 * enum policy_prefix_type. An entry of an ordered list has a number and a
 * verb, and the lowest number that matches decides.
 *
 * Both are built once and never change afterwards: a change builds a new one,
 * and a reader sees the old or the new one. Only the hits of the entries count
 * up. This file knows no name, no tree and no hook.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_PREFIX_SET_H
#define _FRR_POLICY_PREFIX_SET_H

#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct policy_prefix_set;
struct policy_prefix_builder;

/* Which lengths of a prefix of length L count, F is the length of a host. */
enum policy_prefix_type {
	POLICY_PREFIX_EXACT,	/* L */
	POLICY_PREFIX_ORLONGER, /* L to F */
	POLICY_PREFIX_LONGER,	/* L + 1 to F */
	POLICY_PREFIX_THROUGH,	/* L to max_length */
	POLICY_PREFIX_RANGE,	/* min_length to max_length */
};

/* No entry decided. */
#define POLICY_PREFIX_NONE UINT32_MAX

struct policy_prefix_entry {
	struct prefix prefix;
	/* of a set */
	enum policy_prefix_type type;
	/* the shortest and the longest length that counts */
	uint8_t shortest;
	uint8_t longest;
	/* of an ordered list as it was given, of a set F - L + 1 and true */
	uint32_t number;
	bool permit;
	uint64_t hits;
};

extern struct policy_prefix_builder *policy_prefix_builder_new(void);
/* The builder of an ordered list, whose entries all have a number. */
extern struct policy_prefix_builder *policy_prefix_builder_new_ordered(void);
/*
 * An entry of a set. min_length is read for a range, max_length for a range
 * and through. Host bits of the prefix are cleared. False, and nothing is
 * added, when no length can count or the prefix is of another family.
 */
extern bool policy_prefix_builder_add(struct policy_prefix_builder *builder,
				      const struct prefix *prefix, enum policy_prefix_type type,
				      uint8_t min_length, uint8_t max_length);
/*
 * An entry of an ordered list, with the bounds ge and le where 0 is none, and
 * the length of the prefix alone when both are. It takes the place of one of
 * its family with the same number.
 */
extern bool policy_prefix_builder_add_numbered(struct policy_prefix_builder *builder,
					       uint32_t number, bool permit,
					       const struct prefix *prefix, uint8_t ge, uint8_t le);
/*
 * The set or the ordered list of what was added. It ends the builder. An entry
 * of a set starts with the hits that old (NULL for none) has for it: the same
 * prefix and type, and the same bounds where a prefix has several entries of
 * the type.
 */
extern struct policy_prefix_set *policy_prefix_builder_finish(struct policy_prefix_builder *builder,
							      const struct policy_prefix_set *old);
/* Free a builder that is not finished, NULL is none. */
extern void policy_prefix_builder_free(struct policy_prefix_builder *builder);

extern void policy_prefix_set_free(struct policy_prefix_set *set);

/* The entries, numbered from 0: IPv4 first, by address, length and type. */
extern uint32_t policy_prefix_set_count(const struct policy_prefix_set *set);
extern uint32_t policy_prefix_set_count_afi(const struct policy_prefix_set *set, afi_t afi);
extern void policy_prefix_set_entry(const struct policy_prefix_set *set, uint32_t index,
				    struct policy_prefix_entry *entry);

/*
 * The entry that decides about the prefix, POLICY_PREFIX_NONE for none. With
 * address the prefix is a host, and an entry matches it whatever its lengths
 * are. NULL for a set is one without entries. No hit is counted.
 */
extern uint32_t policy_prefix_set_decider(const struct policy_prefix_set *set,
					  const struct prefix *prefix, bool address);
/*
 * Whether the set or the list takes the prefix. The entry that decides gets a
 * hit. Without one the prefix is not taken, but for an ordered list that has no
 * entry of any family: it takes every prefix, as a prefix-list without entries.
 */
extern bool policy_prefix_set_match(struct policy_prefix_set *set, const struct prefix *prefix,
				    bool address);

/* Count the hits of an entry from 0. */
extern void policy_prefix_set_clear(struct policy_prefix_set *set, uint32_t index);

/*
 * Append the family afi of the set to s in the form of an outbound route
 * filter (RFC 5292), all of it or, when there is no room, nothing and false.
 * The flags are those of prefix_bgp_orf_entry(). The number of an entry is its
 * position from 1. Entries of one prefix that take the same lengths go out
 * once. A family without an entry is sent as one that denies every prefix,
 * because a neighbor without an entry filters nothing.
 */
extern bool policy_prefix_set_orf(const struct policy_prefix_set *set, afi_t afi, struct stream *s,
				  uint8_t init_flag, uint8_t permit_flag, uint8_t deny_flag);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_PREFIX_SET_H */
