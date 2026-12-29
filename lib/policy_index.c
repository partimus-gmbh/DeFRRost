// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_index.h"

struct policy_index *policy_index_new(const struct policy_index_entry *entries, uint32_t count)
{
	return NULL;
}

void policy_index_free(struct policy_index *index)
{
}

void policy_candidates_start(struct policy_candidates *candidates,
			     const struct policy_index *index, const struct prefix *prefix)
{
	candidates->all = true;
	candidates->count = 0;
}

uint32_t policy_candidates_next(struct policy_candidates *candidates, uint32_t entry)
{
	return entry;
}
