// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Immutable bindings of an address of a bridge domain.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_binding.h"

/* The path by binds the address to its MAC, for all paths of the MAC. */
static void binding_mark(struct bgp_evpn_binding_path *paths, size_t n, size_t by)
{
	paths[by].binds = true;
	for (size_t i = 0; i < n; i++)
		if (!memcmp(&paths[i].mac, &paths[by].mac, ETH_ALEN))
			paths[i].bound = true;
}

bool bgp_evpn_binding_judge(struct bgp_evpn_binding_path *paths, size_t n, bool honor)
{
	unsigned int macs = 0;

	for (size_t i = 0; i < n; i++)
		paths[i].bound = paths[i].binds = false;
	if (!honor)
		return false;
	for (size_t i = 0; i < n; i++) {
		if (paths[i].own || !paths[i].usable || !paths[i].immutable || paths[i].bound)
			continue;
		macs++;
		binding_mark(paths, n, i);
	}
	if (!macs)
		return false;
	for (size_t i = 0; i < n; i++)
		if (paths[i].own && paths[i].usable && !paths[i].bound)
			binding_mark(paths, n, i);
	return macs > 1;
}

enum bgp_evpn_binding_event bgp_evpn_binding_event(bool was, bool is)
{
	if (was == is)
		return BGP_EVPN_BINDING_SAME;
	return is ? BGP_EVPN_BINDING_CONFLICT_BEGINS : BGP_EVPN_BINDING_CONFLICT_OVER;
}

bool bgp_evpn_binding_may_log(struct bgp_evpn_binding_log *log, time_t now, uint32_t *left_out)
{
	if (!log->lines || now - log->since >= BGP_EVPN_BINDING_SECONDS) {
		log->since = now;
		log->lines = 0;
	}
	if (log->lines == BGP_EVPN_BINDING_LINES) {
		log->left_out++;
		return false;
	}
	log->lines++;
	*left_out = log->left_out;
	log->left_out = 0;
	return true;
}
