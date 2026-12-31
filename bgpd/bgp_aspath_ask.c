// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_number_set.h"

#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_aspath_ask.h"

bool aspath_has_at(const struct aspath *aspath, enum aspath_place place,
		   const struct policy_number_set *set)
{
	return false;
}

uint32_t aspath_occurrences(const struct aspath *aspath, enum aspath_counting counting,
			    const struct policy_number_set *set)
{
	return 0;
}

uint32_t aspath_length_without_prepends(const struct aspath *aspath)
{
	return 0;
}
