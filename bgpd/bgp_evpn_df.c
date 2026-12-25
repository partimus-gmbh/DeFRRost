// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_df.h"

struct evpn_df_say bgp_evpn_df_attr_say(const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_get_ecommunity(attr);
	const struct evpn_df_say nothing = {};
	struct evpn_df_say say = {};
	unsigned int count = 0;

	for (uint32_t i = 0; ecom && i < ecom->size; i++)
		count += evpn_df_say_decode(ecom->val + i * ecom->unit_size, &say);
	return count == 1 ? say : nothing;
}
