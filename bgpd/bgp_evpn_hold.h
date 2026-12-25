// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the EVPN hold. */

#ifndef _FRR_BGP_EVPN_HOLD_H
#define _FRR_BGP_EVPN_HOLD_H

#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"

/*
 * The EVPN hold: one publication of the EVPN routes per transaction,
 * however many writers touch them. It is taken and released by the outer
 * hold of the transaction only (bgp_commit_hold.h), never on its own.
 *
 * While held, the EVPN publication entry points of bgp_evpn.c record
 * their object and return:
 * - an L2VNI (instance, its generation, VNI, the incarnation of its bridge
 *   domain): the regeneration of its local
 *   routes (update_routes_for_vni()), their advertisement into the global
 *   table under the VNI's RD (the advertising half of
 *   bgp_evpn_handle_rd_change()), the install of its imports
 *   (install_routes_for_vni());
 * - an IP-VRF (instance, its generation): the advertisement of all its
 *   type-5 sources (update_advertise_vrf_routes()), the install of its
 *   imports (install_routes_for_vrf()), a change of its receive setting for
 *   MAC/IP routes (bgp_evpn_vrf_rt2_receive_apply());
 * - the EVPN instance: the origination half of a router-id change
 *   (bgp_evpn_handle_router_id_update() with withdraw false), and a change
 *   of a flood mode, its own or a VNI's (bgp_evpn_flood_control_change():
 *   the walk of all its VNIs that sends zebra each VNI's mode and
 *   originates or withdraws each RT-3, so a commit that changes the mode of
 *   many VNIs walks them once);
 * - a type-5 route (instance, its generation, AFI, IP prefix): every
 *   advertisement of one source (bgp_evpn_advertise_type5_route()), from
 *   whatever producer (the best path export, aggregates, redistribution,
 *   statics, zebra's subnet prefixes, the default route).
 * Withdrawals run at once under the published state (the RD, the route
 * targets and the source the route went out with) and are recorded too:
 * bgp_evpn_withdraw_type5_route() records its prefix, so the release
 * derives the prefix again from its final sources. The one withdrawal of
 * the release is the RT-3 the flood walk takes away: it reads the VNI's
 * RD, and an RD change of the same transaction withdrew the RT-3 under
 * the old RD at once already (bgp_evpn_handle_rd_change()).
 *
 * At the release of the outermost hold, with the final configuration, for
 * the instances that still exist (by address and generation, as the leak
 * hold, bgp_leak_hold.h) and the bridge domains they still hold (looked
 * up by VNI, acted on only where the one found has the incarnation of the
 * record: one that ended inside the hold is skipped, and one made again
 * of its VNI does what it recorded itself, in a record of its own placed
 * at its own first note):
 * 1. the router-id changes of the EVPN instance: the auto RDs and system
 *    IPs derived again, every local route originated again;
 * 2. the flood modes: one walk of the VNIs of the instance, under the final
 *    RDs and modes;
 * 3. per IP-VRF: all its type-5 sources advertised where recorded, then
 *    each recorded prefix derived again from its complete final source set
 *    (bgp_evpn_hold_type5_reconcile()), then its MAC/IP routes moved to its
 *    receive setting, then its imports installed;
 * 4. per L2VNI: its local routes regenerated, advertised under the RD, its
 *    imports installed.
 * IP-VRFs before L2VNIs (P4 of bgp_commit_hold.h): the IRB type-2 routes of an L2VNI
 * read the IP-VRF's attributes. No act returns on the absence of what a
 * later act makes: the RT-3 a flood mode asks for exists before an L2VNI
 * advertises its routes, and the advertisement of an L2VNI's routes does
 * not depend on its RT-3 (bgp_evpn_vni_advertise_global()).
 *
 * A record needs a hold open: without one the note functions answer false
 * and their callers act at once.
 *
 * The hold lives in a file of its own so that every act of the release is
 * a call into another object file: the stand-ins of the unit program
 * (tests/bgpd/test_bgp_commit_hold.c, --wrap) see each of them.
 */

/* The acts recorded for an object, as bits. */
enum bgp_evpn_hold_act {
	/* an L2VNI: update_routes_for_vni() */
	BGP_EVPN_HOLD_VNI_UPDATE = 1 << 0,
	/* an L2VNI: bgp_evpn_vni_advertise_global(), its routes under its RD */
	BGP_EVPN_HOLD_VNI_ADVERTISE = 1 << 1,
	/* the instance: bgp_evpn_flood_control_change() */
	BGP_EVPN_HOLD_FLOOD = 1 << 2,
	/* an L2VNI: bgp_evpn_install_routes() */
	BGP_EVPN_HOLD_VNI_INSTALL = 1 << 3,
	/* an IP-VRF: update_advertise_vrf_routes() */
	BGP_EVPN_HOLD_VRF_ADVERTISE = 1 << 4,
	/* an IP-VRF: bgp_evpn_vrf_install_routes() */
	BGP_EVPN_HOLD_VRF_INSTALL = 1 << 5,
	/* the EVPN instance: bgp_evpn_handle_router_id_update(bgp, false) */
	BGP_EVPN_HOLD_ROUTER_ID = 1 << 6,
	/*
	 * an IP-VRF: bgp_evpn_vrf_rt2_receive_apply(), by the final value.
	 * Stripping, it removes every copy of a MAC/IP route, which the full
	 * install does not: that one refuses imports, and only of the routes it
	 * would look at. Accepting, it imports MAC/IP routes alone, a part of
	 * the full install. So a transaction that recorded both runs both, and
	 * their order does not matter.
	 */
	BGP_EVPN_HOLD_VRF_RT2_RECEIVE = 1 << 7,
};

extern void bgp_evpn_hold_take(void);
extern void bgp_evpn_hold_release(void);
extern bool bgp_evpn_held(void);

struct evpn_bd;

/*
 * Record acts for the object (bgp, vpn) for the release: vpn NULL is the
 * instance itself (its IP-VRF side, the EVPN instance's router id). True:
 * held and recorded, the caller does not act. False: not held, the caller
 * acts at once.
 */
extern bool bgp_evpn_hold_note(struct bgp *bgp, const struct evpn_bd *vpn, unsigned int acts);

/*
 * Record the type-5 route of IP prefix p of bgp_vrf's family afi for the
 * release, which derives it again from its final sources. True: held and
 * recorded; an advertisement does not act, a withdrawal acts all the same
 * (it reads the published state). False: not held.
 */
extern bool bgp_evpn_hold_note_type5(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p);

/*
 * The type-5 routes of IP prefix p of bgp_vrf, family afi, made what the
 * final sources produce: every path of p in the unicast table and in each
 * RD table of the VPN table that bgp_evpn_type5_path_exported() names (the
 * first of each RD table for VPN) exported through
 * bgp_evpn_export_type5_route() (the route-map of the advertise command
 * decides, a denied source is withdrawn), every other path's route
 * withdrawn; and the route without a source path (zebra's subnet prefix,
 * the default route) advertised while one of the two produces it, else
 * withdrawn. A withdrawal takes only the route bgp_vrf published from
 * that source, never one of another VRF under the same RD; one of a route
 * that was not published changes nothing.
 */
extern void bgp_evpn_hold_type5_reconcile(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p);

struct bgp_path_info;

/*
 * Whether pi, a path of the unicast or VPN table of bgp_vrf of family afi,
 * is exported as a type-5 route now. It is the rule the arrivals of a path
 * apply (bgp_route.c: under gateway-ip each path that may go into EVPN as
 * it comes, else the best path run's selected path), and the one the
 * advertise walk (bgp_evpn_advertise_type5_routes()) and the release
 * (bgp_evpn_hold_type5_reconcile()) call: a path that may go into EVPN
 * and is not withdrawn (being removed, or kept by damping as history) is
 * exported under gateway-ip, every one of a prefix with its own AddPath ID
 * (the multipath mode). Else only the selected one, where the family
 * advertises the best path. Defined in bgp_evpn.c.
 */
extern bool bgp_evpn_type5_path_exported(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					 struct bgp_path_info *pi);

#endif /* _FRR_BGP_EVPN_HOLD_H */
