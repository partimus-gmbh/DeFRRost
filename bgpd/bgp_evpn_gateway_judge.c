// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_gateway_judge.h"

bool evpn_gw_route_is_source(enum evpn_gw_mode mode, const uint8_t *from, unsigned int count)
{
	/* one that is disabled is not asked, its routes are marked as if it was not */
	uint8_t may = EVPN_GW_FROM_MACIP | (mode == EVPN_GW_MODE_STRICT ? 0 : EVPN_GW_FROM_PREFIX);
	unsigned int i;

	for (i = 0; i < count; i++)
		if (!CHECK_FLAG(from[i], may))
			return false;
	return count;
}

bool evpn_gw_mark_depends(enum evpn_gw_mode one, enum evpn_gw_mode other)
{
	return (one == EVPN_GW_MODE_STRICT) != (other == EVPN_GW_MODE_STRICT);
}

bool evpn_gw_hides(uint8_t prefix_len, uint8_t host_len, int connected_len)
{
	return prefix_len == host_len || (connected_len >= 0 && prefix_len > connected_len);
}

/* zebra does not know what its route is: a verdict that was by such a route stays while it can */
static enum evpn_gw_verdict judge_unknown(const struct evpn_gw_held *held,
					  enum evpn_gw_answer answer)
{
	if (held->verdict != EVPN_GW_RESOLVED || held->by != answer)
		return EVPN_GW_WAITING;
	if (answer == EVPN_GW_ANSWER_CONNECTED && !held->stands)
		return EVPN_GW_WAITING;
	return EVPN_GW_RESOLVED;
}

enum evpn_gw_verdict evpn_gw_judge(enum evpn_gw_mode mode, const struct evpn_gw_held *held,
				   const struct evpn_gw_evidence *evidence)
{
	if (mode == EVPN_GW_MODE_DISABLED)
		return EVPN_GW_OFF;
	if (evidence->answer == EVPN_GW_ANSWER_NONE || !evidence->usable)
		return EVPN_GW_NO_ROUTE;

	switch (evidence->answer) {
	case EVPN_GW_ANSWER_LOCAL:
		return EVPN_GW_OWN_ADDRESS;
	case EVPN_GW_ANSWER_HOST:
		if (evidence->source == ZAPI_NHT_SOURCE_UNKNOWN)
			return judge_unknown(held, evidence->answer);
		return evidence->source == ZAPI_NHT_SOURCE_YES ? EVPN_GW_RESOLVED
							       : EVPN_GW_NO_SOURCE;
	case EVPN_GW_ANSWER_CONNECTED:
		if (evidence->place == EVPN_GW_PLACE_UNKNOWN)
			return judge_unknown(held, evidence->answer);
		if (evidence->place == EVPN_GW_PLACE_FOREIGN)
			return EVPN_GW_NOT_BOUND;
		return evidence->bound ? EVPN_GW_RESOLVED : EVPN_GW_NO_SOURCE;
	case EVPN_GW_ANSWER_NONE:
	case EVPN_GW_ANSWER_OTHER:
		break;
	}
	return EVPN_GW_NOT_BOUND;
}

bool evpn_gw_path_valid(enum evpn_gw_verdict verdict, bool hides)
{
	return verdict == EVPN_GW_RESOLVED && !hides;
}

enum evpn_gw_tell evpn_gw_step(struct evpn_gw_told *told, enum evpn_gw_verdict verdict,
			       uint32_t change, uint32_t metric, bool hiding)
{
	struct evpn_gw_told now = {};

	if (verdict == EVPN_GW_RESOLVED)
		now = (struct evpn_gw_told){ .resolved = true, .change = change, .metric = metric };
	if (told->resolved != now.resolved || told->change != now.change ||
	    told->metric != now.metric) {
		*told = now;
		return EVPN_GW_TELL_ALL;
	}
	return hiding ? EVPN_GW_TELL_HIDING : EVPN_GW_TELL_NOBODY;
}
