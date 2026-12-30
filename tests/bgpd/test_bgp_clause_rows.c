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
#include "bgpd/bgp_policy_render.h"

#include "tests/lib/policy_rows.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

int main(void)
{
	enum policy_place places[POLICY_PLACE_END];
	unsigned int count = 0;

	for (enum policy_place place = 0; place < POLICY_PLACE_INSTALL_FILTER; place++)
		places[count++] = place;
	check("a row for each leaf that the check takes",
	      rows_as_checked(places, count, &bgp_policy_daemon));
	return rows_failed;
}
