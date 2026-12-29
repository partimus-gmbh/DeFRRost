// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_reach.h"

struct policy_reach *policy_reach_new(uint32_t count, const struct policy_call *calls,
				      size_t calls_count)
{
	return NULL;
}

void policy_reach_free(struct policy_reach *reach)
{
}

uint32_t policy_reach_deepest(const struct policy_reach *reach)
{
	return 0;
}
