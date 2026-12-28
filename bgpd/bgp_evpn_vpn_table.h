// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The copies of received IP prefix routes in the VPN table.
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A received IP prefix route that bgp_evpn_vpn_copy.h says yes to has one copy
 * in the VPN table of the default instance, under its RD and prefix. The copy
 * has the peer of the route, but no peer sent it there (bgp_path_sent_by()).
 * This file alone makes, writes, restores and removes it. The copy names its
 * route, and the route its copy, by the link in the copy's extra->evpn->projection
 * on the record of the route (bgp_copy.h), never by an address. Nothing of the
 * route is stored at the copy beside its attribute and its labels: what else
 * the copy says, as the IGP metric, is asked of the route.
 */

#ifndef _FRR_BGP_EVPN_VPN_TABLE_H
#define _FRR_BGP_EVPN_VPN_TABLE_H

#include "bgpd/bgp_evpn_import_pass.h"

struct bgp_path_info;

/*
 * The copy of route becomes what is due now: UPDATE asks whether it is wanted and
 * writes it where it differs, END ends it whatever the route says. Writes nothing
 * and selects nothing where the copy is as due. route is of any type.
 */
extern void evpn_vpn_copy_settle(struct bgp_path_info *route, enum evpn_import_op op);

/*
 * The same for every received route of families (a bit for each afi): something
 * beside the routes can want them in the VPN table now (vpn_leak_interest_grows()).
 */
extern void evpn_vpn_copies_walk(uint32_t families);

/* The copy of route in the VPN table, NULL without one and for one that waits for its reap. */
extern struct bgp_path_info *evpn_vpn_copy_of(const struct bgp_path_info *route);

/* The route of copy, a path with extra->evpn->projection, NULL once that is reaped. */
extern struct bgp_path_info *evpn_vpn_copy_route(const struct bgp_path_info *copy);

/* The reap of route, behind the end of its copy: a copy that waits for its own leaves the record. */
extern void evpn_vpn_copy_route_reap(struct bgp_path_info *route);

/* For the audit (bgp_copy.h). */

/* copy is where the copy of route belongs. */
extern bool evpn_vpn_copy_in_place(const struct bgp_path_info *copy,
				   const struct bgp_path_info *route);

struct evpn_vpn_copy_counts {
	/* routes that should have a copy and have none, or the reverse */
	uint32_t missing;
	uint32_t not_due;
	/* whose copy has another attribute or other labels than a new one would */
	uint32_t differing;
};

/* Every received route is asked again. Nothing is counted while changes are held. */
extern void evpn_vpn_copies_compare(struct evpn_vpn_copy_counts *counts);

#endif /* _FRR_BGP_EVPN_VPN_TABLE_H */
