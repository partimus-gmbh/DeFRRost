// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a community spells itself in the text of an attribute, and the rule
 * that an alias name never reads as such a text. mgmtd compiles this file
 * with the rules of the BGP match lists (bgpd/bgp_model_rules.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_community_wellknown.h"

static const struct {
	uint32_t val;
	const char *text;
	const char *json;
} wellknown[] = {
	{ COMMUNITY_GSHUT, "graceful-shutdown", "gracefulShutdown" },
	{ COMMUNITY_ACCEPT_OWN, "accept-own", "acceptown" },
	{ COMMUNITY_ROUTE_FILTER_TRANSLATED_v4, "route-filter-translated-v4",
	  "routeFilterTranslatedV4" },
	{ COMMUNITY_ROUTE_FILTER_v4, "route-filter-v4", "routeFilterV4" },
	{ COMMUNITY_ROUTE_FILTER_TRANSLATED_v6, "route-filter-translated-v6",
	  "routeFilterTranslatedV6" },
	{ COMMUNITY_ROUTE_FILTER_v6, "route-filter-v6", "routeFilterV6" },
	{ COMMUNITY_LLGR_STALE, "llgr-stale", "llgrStale" },
	{ COMMUNITY_NO_LLGR, "no-llgr", "noLlgr" },
	{ COMMUNITY_ACCEPT_OWN_NEXTHOP, "accept-own-nexthop", "acceptownnexthop" },
	{ COMMUNITY_BLACKHOLE, "blackhole", "blackhole" },
	{ COMMUNITY_NO_EXPORT, "no-export", "noExport" },
	{ COMMUNITY_NO_ADVERTISE, "no-advertise", "noAdvertise" },
	{ COMMUNITY_LOCAL_AS, "local-AS", "localAs" },
	{ COMMUNITY_NO_PEER, "no-peer", "noPeer" },
};

const char *community_wellknown_text(uint32_t comval, const char **json_name)
{
	for (size_t i = 0; i < array_size(wellknown); i++)
		if (wellknown[i].val == comval) {
			*json_name = wellknown[i].json;
			return wellknown[i].text;
		}
	return NULL;
}

bool community_alias_name_reads_as_community(const char *name)
{
	bool colon = false;
	const char *p;

	for (size_t i = 0; i < array_size(wellknown); i++)
		if (!strcmp(name, wellknown[i].text))
			return true;

	/* the numbers of a community ("%u:%u") or a large community ("%u:%u:%u") */
	for (p = name; *p; p++) {
		if (*p == ':')
			colon = true;
		else if (!isdigit((unsigned char)*p))
			return false;
	}
	return colon;
}
