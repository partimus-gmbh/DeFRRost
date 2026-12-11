// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * EVPN IRB peer reports: the peers' paths for a MAC a local IRB set owns.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BGP_EVPN_IRB_H
#define _BGP_EVPN_IRB_H

#include "lib/ipaddr.h"
#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zebra tells bgpd which MACs and addresses its IRB sets hold, whether or
 * not it exports them (ZEBRA_EVPN_IRB_HOLD), and bgpd keeps them per VNI. zebra installs only the
 * best path of a dest and refuses even that one for an IRB MAC, so it
 * would never learn which peers serve an anycast set or claim a unique
 * MAC. For an IRB MAC bgpd therefore sends zebra the complete list of the
 * peers' paths with that MAC, and of the peers' paths for its addresses
 * with another MAC, which bgpd never selects over the local route
 * (ZEBRA_REMOTE_MACIP_PEERS), whenever one of them changes, and an empty
 * list once the MAC is no longer an IRB MAC.
 * The list replaces the previous one, so a repeat is harmless.
 */

struct bgp;
struct bgpevpn;

/*
 * zebra's IRB sets hold mac with ips (a darr bgpd takes over), exported or
 * not (ZEBRA_EVPN_IRB_HOLD, flags ZEBRA_EVPN_IRB_HOLD_*): one part of the
 * list, applied with its last part. Not held drops the MAC.
 */
extern void bgp_evpn_irb_hold(struct bgp *bgp, struct bgpevpn *vpn, const struct ethaddr *mac,
			      struct ipaddr *ips, uint8_t flags);
/* A new zebra: what the old one held stays until the new one's replay is done. */
extern void bgp_evpn_irb_mark_stale(struct bgpevpn *vpn);
extern void bgp_evpn_irb_sweep_stale(struct bgp *bgp, struct bgpevpn *vpn);
/* A peer's path for the MAC came, changed or went away. */
extern void bgp_evpn_irb_peers_changed(struct bgp *bgp, struct bgpevpn *vpn,
				       const struct ethaddr *mac);
/* A peer's path for the address came, changed or went away. */
extern void bgp_evpn_irb_ip_changed(struct bgp *bgp, struct bgpevpn *vpn, const struct ipaddr *ip);
/* The VNI went away in zebra, and its local routes with it. */
extern void bgp_evpn_irb_flush(struct bgpevpn *vpn);

extern void bgp_evpn_irb_init(struct bgpevpn *vpn);
extern void bgp_evpn_irb_fini(struct bgpevpn *vpn);

#ifdef __cplusplus
}
#endif

#endif /* _BGP_EVPN_IRB_H */
