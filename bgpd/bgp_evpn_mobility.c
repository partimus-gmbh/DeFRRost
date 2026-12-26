// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MAC Mobility among the MAC/IP routes of an address.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_mobility.h"

static bool mobility_below(const struct bgp_evpn_mobility_path *a,
			   const struct bgp_evpn_mobility_path *b)
{
	/* a static address does not move: several leaves that have it share it */
	if (a->is_static || b->is_static)
		return !a->is_static;
	return a->number < b->number;
}

/* The number of path says that the address has left it. top: the highest of all MACs. */
static bool mobility_left(const struct bgp_evpn_mobility_path *path,
			  const struct bgp_evpn_mobility_path *top,
			  const struct bgp_evpn_mobility_path *paths, size_t n)
{
	bool bound = false;

	for (size_t i = 0; i < n; i++) {
		if (!paths[i].judged || memcmp(&paths[i].mac, &path->mac, ETH_ALEN))
			continue;
		if (mobility_below(path, &paths[i]))
			return true;
		if (paths[i].immutable)
			bound = true;
	}
	/* the highest of its MAC, against another MAC */
	if (bound || !mobility_below(path, top))
		return false;
	return top->is_static || path->number;
}

static bool mobility_segment_stays(const struct bgp_evpn_mobility_path *path,
				   const struct bgp_evpn_mobility_path *paths, size_t n)
{
	static const esi_t none;

	if (!memcmp(&path->esi, &none, sizeof(none)))
		return false;
	for (size_t i = 0; i < n; i++)
		if (paths[i].judged && !paths[i].outdated &&
		    !memcmp(&paths[i].esi, &path->esi, sizeof(path->esi)))
			return true;
	return false;
}

bool bgp_evpn_mobility_judge(struct bgp_evpn_mobility_path *paths, size_t n)
{
	const struct bgp_evpn_mobility_path *top = NULL;
	bool one_number = true, any = false;

	for (size_t i = 0; i < n; i++) {
		paths[i].outdated = false;
		if (!paths[i].judged)
			continue;
		if (top && (mobility_below(top, &paths[i]) || mobility_below(&paths[i], top)))
			one_number = false;
		if (!top || mobility_below(top, &paths[i]))
			top = &paths[i];
	}
	if (one_number)
		return false;
	for (size_t i = 0; i < n; i++)
		if (paths[i].judged)
			paths[i].outdated = mobility_left(&paths[i], top, paths, n);
	/* one that stays for its segment has another there that does: the order is the same to it */
	for (size_t i = 0; i < n; i++) {
		if (paths[i].outdated && mobility_segment_stays(&paths[i], paths, n))
			paths[i].outdated = false;
		any |= paths[i].outdated;
	}
	return any;
}
