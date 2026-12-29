// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of prefixes of both families, see policy_prefix_set.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_prefix_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_PREFIX_SET, "Policy prefix set");

struct policy_prefix_builder {
	bool numbered;
};

struct policy_prefix_set {
	bool numbered;
};

struct policy_prefix_builder *policy_prefix_builder_new(void)
{
	return XCALLOC(MTYPE_POLICY_PREFIX_SET, sizeof(struct policy_prefix_builder));
}

bool policy_prefix_builder_add(struct policy_prefix_builder *builder, const struct prefix *prefix,
			       enum policy_prefix_type type, uint8_t min_length, uint8_t max_length)
{
	return true;
}

bool policy_prefix_builder_add_numbered(struct policy_prefix_builder *builder, uint32_t number,
					bool permit, const struct prefix *prefix, uint8_t ge,
					uint8_t le)
{
	builder->numbered = true;
	return true;
}

struct policy_prefix_set *policy_prefix_builder_finish(struct policy_prefix_builder *builder,
						       const struct policy_prefix_set *old)
{
	struct policy_prefix_set *set = XCALLOC(MTYPE_POLICY_PREFIX_SET, sizeof(*set));

	set->numbered = builder->numbered;
	policy_prefix_builder_free(builder);
	return set;
}

void policy_prefix_builder_free(struct policy_prefix_builder *builder)
{
	XFREE(MTYPE_POLICY_PREFIX_SET, builder);
}

void policy_prefix_set_free(struct policy_prefix_set *set)
{
	XFREE(MTYPE_POLICY_PREFIX_SET, set);
}

uint32_t policy_prefix_set_count(const struct policy_prefix_set *set)
{
	return 0;
}

uint32_t policy_prefix_set_count_afi(const struct policy_prefix_set *set, afi_t afi)
{
	return 0;
}

void policy_prefix_set_entry(const struct policy_prefix_set *set, uint32_t index,
			     struct policy_prefix_entry *entry)
{
	memset(entry, 0, sizeof(*entry));
}

uint32_t policy_prefix_set_decider(const struct policy_prefix_set *set,
				   const struct prefix *prefix, bool address)
{
	return POLICY_PREFIX_NONE;
}

bool policy_prefix_set_match(struct policy_prefix_set *set, const struct prefix *prefix,
			     bool address)
{
	return false;
}

bool policy_prefix_set_orf(const struct policy_prefix_set *set, afi_t afi, struct stream *s,
			   uint8_t init_flag, uint8_t permit_flag, uint8_t deny_flag)
{
	return false;
}
