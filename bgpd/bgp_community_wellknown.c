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

/*
 * Whether the len characters at text are a number as "%u" prints it: digits,
 * without a leading zero unless the number is 0, at most UINT32_MAX. Its
 * value into *value.
 */
static bool printed_number(const char *text, size_t len, uint32_t *value)
{
	uint64_t sum = 0;

	if (len == 0 || len > 10 || (len > 1 && text[0] == '0'))
		return false;
	for (size_t i = 0; i < len; i++) {
		if (!isdigit((unsigned char)text[i]))
			return false;
		sum = sum * 10 + (uint64_t)(text[i] - '0');
	}
	if (sum > UINT32_MAX)
		return false;
	*value = sum;
	return true;
}

bool community_alias_name_reads_as_community(const char *name)
{
	uint32_t number[3];
	size_t count = 0;
	const char *part = name;
	const char *colon;
	const char *json_name;

	for (size_t i = 0; i < array_size(wellknown); i++)
		if (!strcmp(name, wellknown[i].text))
			return true;

	/* the numbers separated by colons, at most three */
	for (;;) {
		colon = strchr(part, ':');
		if (count == array_size(number) ||
		    !printed_number(part, colon ? (size_t)(colon - part) : strlen(part),
				    &number[count]))
			return false;
		count++;
		if (!colon)
			break;
		part = colon + 1;
	}

	/* a large community, "%u:%u:%u" (set_lcommunity_string()) */
	if (count == 3)
		return true;
	/* a community, "%u:%u" of two 16 bit halves (community_text()) ... */
	if (count != 2 || number[0] > UINT16_MAX || number[1] > UINT16_MAX)
		return false;
	/* ... unless it is well-known: that one spells itself by its keyword */
	return !community_wellknown_text(number[0] << 16 | number[1], &json_name);
}
