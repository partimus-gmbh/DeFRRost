// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of numbers of 32 bits, as ranges: AS numbers.
 *
 * There is no order and no verb. Ranges that overlap or touch are one, so a
 * number is in one range at most, and two sets with the same numbers have the
 * same ranges.
 *
 * A set is built once and never changes afterwards: a change builds a new one.
 * Each holder of a set has a count of it, and the last one that gives it back ends
 * the set.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_NUMBER_SET_H
#define _FRR_POLICY_NUMBER_SET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct policy_number_set;
struct policy_number_builder;

/* Both ends are in it. */
struct policy_number_range {
	uint32_t first;
	uint32_t last;
};

/* The stable thing of a list of numbers: the set it has now, NULL for none. */
struct policy_number_list {
	struct policy_number_set *set;
};

/* "4294967294-4294967295" and the end of the text */
#define POLICY_NUMBER_RANGE_TEXT_MAX 22

extern struct policy_number_builder *policy_number_builder_new(void);
/* False, and nothing is added, for a range whose first number is above its last. */
extern bool policy_number_builder_add(struct policy_number_builder *builder, uint32_t first,
				      uint32_t last);
/*
 * The AS numbers that a registry sets apart, by the word of the schema: private
 * (RFC 6996), documentation (RFC 5398), reserved (RFC 7300), as-trans
 * (RFC 6793). False, and nothing is added, for any other word.
 */
extern bool policy_number_builder_add_well_known_as(struct policy_number_builder *builder,
						    const char *word);
/* The set of what was added, held for the caller. It ends the builder. */
extern struct policy_number_set *policy_number_builder_finish(struct policy_number_builder *builder);
/* Free a builder that is not finished, NULL is none. */
extern void policy_number_builder_free(struct policy_number_builder *builder);

/* One holder more and one less, NULL is none. */
extern struct policy_number_set *policy_number_set_hold(struct policy_number_set *set);
extern void policy_number_set_release(struct policy_number_set *set);

/* The ranges, numbered from 0 in the order of their numbers. NULL is a set without any. */
extern uint32_t policy_number_set_count(const struct policy_number_set *set);
extern struct policy_number_range policy_number_set_range(const struct policy_number_set *set,
							  uint32_t index);
/* Whether the number is in the set. NULL is a set without any. */
extern bool policy_number_set_has(const struct policy_number_set *set, uint32_t number);
/* Whether the two have the same numbers. NULL is a set without any. */
extern bool policy_number_set_same(const struct policy_number_set *a,
				   const struct policy_number_set *b);

/* A range as it is read: one number, or the first and the last with a dash. */
extern void policy_number_range_say(struct policy_number_range range, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_NUMBER_SET_H */
