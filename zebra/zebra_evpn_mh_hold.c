// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a node keeps the hosts of an Ethernet segment off its port, and by what
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_hold.h"

int64_t zevpn_hold_node_step(struct zevpn_hold_node *node,
			     const struct zevpn_hold_node_facts *facts, int64_t now)
{
	return 0;
}

struct zevpn_hold_wish zevpn_hold_step(struct zevpn_hold *hold, const struct zevpn_hold_node *node,
				       const struct zevpn_hold_facts *facts)
{
	return (struct zevpn_hold_wish){ .left = true };
}
