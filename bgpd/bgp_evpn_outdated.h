// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MAC/IP routes of an address that has moved, in the selection of a tenant.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgp_evpn_mobility.h says which routes of an address are up to date. Here its
 * answer is written into the paths of a destination in front of each selection,
 * and the comparison reads it: BGP_PATH_EVPN_OUTDATED. A path that has the mark
 * loses to each one without it, so it is neither the best path nor a multipath
 * while the newer one is there. When that goes, the next selection takes the
 * mark away again.
 *
 * Each leaf has a route distinguisher of its own, so the routes of an address
 * meet for the first time where a tenant imports them: in its unicast table, in
 * the VPN table the tenant exports to, and in the tables of the tenants that
 * import from there. The MAC and the IP table of a bridge domain compare the
 * numbers themselves and have one best path.
 *
 * Paths that come from no MAC/IP route are not touched, and neither are the
 * routes of a default gateway (draft-ietf-bess-rfc7432bis section 7.13.1).
 */

#ifndef _FRR_BGP_EVPN_OUTDATED_H
#define _FRR_BGP_EVPN_OUTDATED_H

#include <stdbool.h>

#include "zebra.h"

struct bgp;
struct bgp_dest;
struct bgp_path_info;

/*
 * Marks the paths of dest, a destination of a table of safi. bgp_best_selection()
 * alone calls it, before it compares. set is its writer of BGP_PATH_EVPN_OUTDATED,
 * called for each path whose mark changes: such a path is unsorted. The cost is
 * one test for one path, and one walk of the paths where no two of them have
 * different numbers.
 */
extern void bgp_evpn_outdated_mark(struct bgp *bgp, struct bgp_dest *dest, safi_t safi,
				   void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					       bool outdated));

/* The address of pi has left the leaf of its route, as of the last selection. */
extern bool bgp_evpn_outdated(const struct bgp_path_info *pi);

#endif /* _FRR_BGP_EVPN_OUTDATED_H */
