// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A set of VLAN IDs, a plain value: copied by assignment, empty when zeroed.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VLAN_SET_H
#define _ZEBRA_VLAN_SET_H

#include <stdbool.h>
#include <stdint.h>

#include "vlan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_vlan_set {
	uint64_t words[(VLANID_MAX + 1) / 64];
};

static inline void zebra_vlan_set_add(struct zebra_vlan_set *set, vlanid_t vid)
{
	if (vid <= VLANID_MAX)
		set->words[vid / 64] |= UINT64_C(1) << (vid % 64);
}

static inline bool zebra_vlan_set_has(const struct zebra_vlan_set *set, vlanid_t vid)
{
	return vid <= VLANID_MAX && (set->words[vid / 64] >> (vid % 64) & 1);
}

static inline bool zebra_vlan_set_empty(const struct zebra_vlan_set *set)
{
	for (unsigned int i = 0; i < array_size(set->words); i++)
		if (set->words[i])
			return false;
	return true;
}

static inline void zebra_vlan_set_join(struct zebra_vlan_set *set,
				       const struct zebra_vlan_set *other)
{
	for (unsigned int i = 0; i < array_size(set->words); i++)
		set->words[i] |= other->words[i];
}

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VLAN_SET_H */
