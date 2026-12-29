// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BGP Domain Path between tenants: see bgp_dpath.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath.h"

struct bgp_dpath_from bgp_dpath_from(enum bgp_dpath_way way, const struct bgp_dpath *path)
{
	return (struct bgp_dpath_from){ .origin = BGP_DPATH_NOT_KNOWN };
}

bool bgp_dpath_looped(const struct bgp_dpath *path, const struct bgp_dpath_tenant *tenant)
{
	return false;
}

enum bgp_dpath_door bgp_dpath_leak(const struct bgp_dpath_tenant *source,
				   const struct bgp_dpath_from *from, const struct bgp_dpath *path,
				   struct bgp_dpath_domain *mark)
{
	return BGP_DPATH_AS_IT_IS;
}

enum bgp_dpath_door bgp_dpath_announce(const struct bgp_dpath_tenant *tenant,
				       const struct bgp_dpath_from *from,
				       const struct bgp_dpath *path, bool selected)
{
	return BGP_DPATH_AS_IT_IS;
}

int bgp_dpath_cmp(const struct bgp_dpath_tenant *tenant, const struct bgp_dpath_from *a_from,
		  const struct bgp_dpath *a, const struct bgp_dpath_from *b_from,
		  const struct bgp_dpath *b)
{
	return 0;
}

void bgp_dpath_aggregate_add(struct bgp_dpath_aggregate *aggregate,
			     const struct bgp_dpath_from *from, const struct bgp_dpath *path)
{
	aggregate->begun = true;
}

enum bgp_dpath_refusal bgp_dpath_refuses(const struct bgp_dpath_facts *one,
					 const struct bgp_dpath_facts *other, bool leaks)
{
	return BGP_DPATH_ACCEPTED;
}
