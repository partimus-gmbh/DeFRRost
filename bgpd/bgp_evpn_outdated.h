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
 * The address can be here itself: this node's own host has it in a bridge domain
 * of the tenant. That route is in no table of the tenant, and it is judged with
 * the copies. Where it is newer than all of them each copy has the mark, and the
 * selection takes none: the subnet of the bridge domain leads to the host. A path
 * of the last choice (LLGR_STALE, UPA) is behind the own route too, whatever it is of.
 *
 * Other paths that come from no MAC/IP route are not touched, and neither are the
 * routes of a default gateway (draft-ietf-bess-rfc7432bis section 7.13.1).
 */

#ifndef _FRR_BGP_EVPN_OUTDATED_H
#define _FRR_BGP_EVPN_OUTDATED_H

#include <stdbool.h>

#include "zebra.h"

struct bgp;
struct bgp_dest;
struct bgp_path_info;
struct evpn_bd;
struct prefix_evpn;

/*
 * Marks the paths of dest, a destination of a table of safi. bgp_best_selection()
 * alone calls it, before it compares. set is its writer of BGP_PATH_EVPN_OUTDATED,
 * called for each path whose mark changes: such a path is unsorted. The cost is
 * one walk of the paths, and where one comes from a MAC/IP route a lookup of the
 * address in each bridge domain of the tenant.
 */
extern void bgp_evpn_outdated_mark(struct bgp *bgp, struct bgp_dest *dest, safi_t safi,
				   void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					       bool outdated));

/*
 * The host of evp, a MAC/IP route in a bridge domain of tenant (NULL: linked to
 * none), was selected, came or went. If it is this node's own, or was, the
 * tenant's destination of the address and those of the copies of its paths are
 * judged again, and each where a mark changes by that is selected again. A
 * peer's route that comes or goes brings its copies itself.
 */
extern void bgp_evpn_outdated_host_changed(const struct bgp *tenant, const struct prefix_evpn *evp);

/*
 * vpn is a bridge domain of tenant now, or is none any more: its link has been made
 * or has ended already. Or it gets an RD or loses it, which its hosts are announced
 * with. The same for each host of this node in it.
 */
extern void bgp_evpn_outdated_domain_changed(const struct bgp *tenant, const struct evpn_bd *vpn);

/* The address of pi has left the leaf of its route, as of the last selection. */
extern bool bgp_evpn_outdated(const struct bgp_path_info *pi);

#endif /* _FRR_BGP_EVPN_OUTDATED_H */
