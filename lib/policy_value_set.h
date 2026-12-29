// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of values of one size: MAC addresses, and the communities of each kind
 * by the bytes that are sent.
 *
 * A member is a value, or in the open form the first bytes of values: every
 * value that begins with them is in the set. A value that is written twice is
 * one member. There is no order and no verb.
 *
 * A set is built once and never changes afterwards: a change builds a new one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_VALUE_SET_H
#define _FRR_POLICY_VALUE_SET_H

#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

struct policy_value_set;
struct policy_value_builder;

/* The largest value, a large community. */
#define POLICY_VALUE_SIZE_MAX 12
/* Not a member. */
#define POLICY_VALUE_NONE UINT32_MAX

/*
 * A set of values of size bytes. An open member has the first open_size bytes,
 * fewer than size, 0 for none. Both are one of 2, 4, 6, 8 and 12, else NULL.
 */
extern struct policy_value_builder *policy_value_builder_new(uint8_t size, uint8_t open_size);
extern void policy_value_builder_add(struct policy_value_builder *builder, const void *value);
extern void policy_value_builder_add_open(struct policy_value_builder *builder, const void *head);
/* The set of what was added, it ends the builder. */
extern struct policy_value_set *policy_value_builder_finish(struct policy_value_builder *builder);
/* Free a builder that is not finished, NULL is none. */
extern void policy_value_builder_free(struct policy_value_builder *builder);

extern void policy_value_set_free(struct policy_value_set *set);

/* The members, numbered from 0: the values in the order of their bytes, then the open ones. */
extern uint32_t policy_value_set_count(const struct policy_value_set *set);
extern const uint8_t *policy_value_set_member(const struct policy_value_set *set, uint32_t index,
					      bool *open);
/*
 * The member that the value is, else the open member that it begins with, else
 * POLICY_VALUE_NONE. NULL for a set is one without members.
 */
extern uint32_t policy_value_set_find(const struct policy_value_set *set, const void *value);

/*
 * Questions to a set about count values that stand behind each other, in any
 * order, one also twice. No value, or no member, is false for each of them.
 * Values in the order of their bytes are asked without a copy.
 */
/* At least one value is in the set. */
extern bool policy_value_set_any(const struct policy_value_set *set, const void *values,
				 size_t count);
/* Every member is there, an open one by any of its values. There may be other values. */
extern bool policy_value_set_all(const struct policy_value_set *set, const void *values,
				 size_t count);
/* Every member is there, and every value is in the set. */
extern bool policy_value_set_exactly(const struct policy_value_set *set, const void *values,
				     size_t count);

/* A set of MAC addresses. */
static inline struct policy_value_builder *policy_mac_builder_new(void)
{
	return policy_value_builder_new(ETH_ALEN, 0);
}

static inline bool policy_mac_set_has(const struct policy_value_set *set, const struct ethaddr *mac)
{
	return policy_value_set_find(set, mac->octet) != POLICY_VALUE_NONE;
}

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_VALUE_SET_H */
