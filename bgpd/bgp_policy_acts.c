// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a changed policy means to each place that names one, see
 * bgp_policy_acts.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_chain.h"
#include "policy_release.h"

#include "bgpd/bgp_policy_acts.h"

const struct bgp_policy_row bgp_policy_table[BGP_PLACE_END] = {
	[BGP_PLACE_IN_MAP] = { "import route-map", BGP_SCOPE_NEIGHBOR, BGP_ACT_REPLAY },
	[BGP_PLACE_IN_PREFIX_LIST] = { "import prefix-list", BGP_SCOPE_NEIGHBOR,
				       BGP_ACT_REPLAY | BGP_ACT_FILTER },
	[BGP_PLACE_IN_ACCESS_LIST] = { "import access-list", BGP_SCOPE_NEIGHBOR, BGP_ACT_REPLAY },
	[BGP_PLACE_IN_AS_PATH_LIST] = { "import AS path list", BGP_SCOPE_NEIGHBOR, BGP_ACT_REPLAY },
	[BGP_PLACE_ALLOW_OWN_AS] = { "allow-own-as", BGP_SCOPE_NEIGHBOR, BGP_ACT_REPLAY },
	[BGP_PLACE_ADVERTISE] = { "advertise-map", BGP_SCOPE_NEIGHBOR, BGP_ACT_CONDITION },
	[BGP_PLACE_CONDITION] = { "condition map", BGP_SCOPE_NEIGHBOR, BGP_ACT_CONDITION },
	[BGP_PLACE_OUT_MAP] = { "export route-map", BGP_SCOPE_GROUP, BGP_ACT_ANNOUNCE },
	[BGP_PLACE_OUT_PREFIX_LIST] = { "export prefix-list", BGP_SCOPE_GROUP, BGP_ACT_ANNOUNCE },
	[BGP_PLACE_OUT_ACCESS_LIST] = { "export access-list", BGP_SCOPE_GROUP, BGP_ACT_ANNOUNCE },
	[BGP_PLACE_OUT_AS_PATH_LIST] = { "export AS path list", BGP_SCOPE_GROUP, BGP_ACT_ANNOUNCE },
	[BGP_PLACE_UNSUPPRESS] = { "unsuppress-map", BGP_SCOPE_GROUP, BGP_ACT_ANNOUNCE },
	[BGP_PLACE_DEFAULT_ORIGINATE] = { "default-originate", BGP_SCOPE_GROUP, BGP_ACT_DEFAULT },
	[BGP_PLACE_NETWORK] = { "network", BGP_SCOPE_INSTANCE, BGP_ACT_NETWORK },
	[BGP_PLACE_AGGREGATE] = { "aggregate", BGP_SCOPE_INSTANCE, BGP_ACT_AGGREGATE },
	[BGP_PLACE_AGGREGATE_SUPPRESS] = { "aggregate suppress-map", BGP_SCOPE_INSTANCE,
					   BGP_ACT_SUPPRESS | BGP_ACT_AGGREGATE },
	[BGP_PLACE_TABLE_MAP] = { "table-map", BGP_SCOPE_INSTANCE, BGP_ACT_TABLE },
	[BGP_PLACE_REDISTRIBUTE] = { "redistribute", BGP_SCOPE_INSTANCE, BGP_ACT_RESEND },
	[BGP_PLACE_TYPE5] = { "type 5 routes", BGP_SCOPE_INSTANCE, BGP_ACT_TYPE5 },
	[BGP_PLACE_VPN_IMPORT] = { "VPN import", BGP_SCOPE_INSTANCE, BGP_ACT_LEAK },
	[BGP_PLACE_VPN_EXPORT] = { "VPN export", BGP_SCOPE_INSTANCE, BGP_ACT_LEAK },
	[BGP_PLACE_DISTANCE] = { "distance", BGP_SCOPE_INSTANCE, BGP_ACT_TABLE },
	[BGP_PLACE_SRV6_UNICAST] = { "unicast SID", BGP_SCOPE_READER, 0 },
	[BGP_PLACE_DEBUG] = { "debug filter", BGP_SCOPE_READER, 0 },
	[BGP_PLACE_BMP] = { "BMP target", BGP_SCOPE_READER, 0 },
};

static unsigned int policy_due(const struct bgp_policy_binding *bindings, size_t count,
			       bool (*in_set)(const struct policy_object *object))
{
	unsigned int due = 0;
	size_t i;

	for (i = 0; i < count; i++)
		if (in_set(bindings[i].object) || policy_chain_any(bindings[i].chain, in_set))
			due |= bgp_policy_table[bindings[i].place].acts;
	return due;
}

unsigned int bgp_policy_due(const struct bgp_policy_binding *bindings, size_t count)
{
	return policy_due(bindings, count, policy_release_touched);
}

unsigned int bgp_policy_due_behind(const struct bgp_policy_binding *bindings, size_t count)
{
	return policy_due(bindings, count, policy_release_kept);
}

enum bgp_in_way bgp_policy_in_way(const struct bgp_in_state *state, unsigned int causes)
{
	bool refill = causes & BGP_IN_CAUSE_REFILL;
	bool filter = state->filter_told && state->refresh;

	if (!causes || !state->negotiated)
		return BGP_IN_WAY_NONE;
	/* nothing of a disabled family is held or taken */
	if (state->disabled && !refill)
		return BGP_IN_WAY_NONE;
	if (filter && (causes & BGP_IN_CAUSE_FILTER))
		return BGP_IN_WAY_FILTER;
	if (state->stored && !refill)
		return BGP_IN_WAY_STORED;
	if (!state->refresh)
		return BGP_IN_WAY_RESET;
	/* the filter goes along with every question but the one that fills the store */
	return filter && !refill ? BGP_IN_WAY_FILTER : BGP_IN_WAY_ASK;
}
