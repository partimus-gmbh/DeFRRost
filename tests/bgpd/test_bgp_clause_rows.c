// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows of bgpd against the check: each leaf that a place of bgpd takes is
 * read by one row, and each row has a leaf.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_policy_clauses.h"

#include "tests/lib/policy_rows.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define COUNTED "list regex-list match min-count max-count"
#define EXTENDED                                                                                  \
	"route-target/as2 route-target/ipv4 route-target/as4 "                                    \
	"route-origin/as2 route-origin/ipv4 route-origin/as4 node-target/router-id color raw list"

static const struct row_leaves more[] = {
	{ "from/community", COUNTED },
	{ "from/large-community", COUNTED },
	{ "from/extended-community", COUNTED },
	{ "from/aspa", "direction state" },
	{ "from/evpn/route-distinguisher",
	  "as2/administrator as2/assigned-number ipv4/administrator ipv4/assigned-number as4/administrator as4/assigned-number" },
	{ "action/aggregator", "as-number address" },
	{ "action/next-hop", "ipv4-address ipv6-global ipv6-link-local ipv6-prefer-global" },
	{ "action/community/set", "community well-known list" },
	{ "action/community/add", "community well-known list" },
	{ "action/community/remove", "all community well-known list regex-list" },
	{ "action/large-community/set", "large-community list" },
	{ "action/large-community/add", "large-community list" },
	{ "action/large-community/remove", "all large-community list regex-list" },
	{ "action/extended-community/set", EXTENDED },
	{ "action/extended-community/add", EXTENDED },
	{ "action/extended-community/remove", "all " EXTENDED " regex-list" },
	{ "action/extended-community/link-bandwidth", "type bandwidth non-transitive" },
	{ "action/as-path/exclude", "all as-number list" },
	{ "action/as-path/replace", "any as-number list with" },
	{ "action/as-path/prepend", "as-number last-as sequence repeat" },
	{},
};

int main(void)
{
	enum policy_place places[POLICY_PLACE_END];
	unsigned int count = 0;

	for (enum policy_place place = 0; place < POLICY_PLACE_INSTALL_FILTER; place++)
		places[count++] = place;
	check("a row for each leaf that the check takes",
	      rows_as_checked_with(places, count, bgp_policy_condition_types,
				   bgp_policy_action_types, more));
	return rows_failed;
}
