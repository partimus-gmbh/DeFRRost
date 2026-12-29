// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the leak hold. */

#ifndef _FRR_BGP_LEAK_HOLD_H
#define _FRR_BGP_LEAK_HOLD_H

#include "bgpd/bgpd.h"

/*
 * The leak hold: one transition of the leak configuration, however many
 * writers touch it (both modes: a classic command takes it around its
 * setters, the model around the whole apply of a commit).
 *
 * While held, nothing is PUBLISHED: vpn_leak_postchange() records the
 * (instance, family, direction) it concerns and returns; the leak of one
 * route (vpn_leak_from_vrf_update() from bgp_static_update(), the
 * redistribution, the instance paths) records that route's prefix in its
 * (instance, family), and the import of one VPN path
 * (vpn_leak_to_vrf_update()) records its RD and prefix (a one-route
 * edit costs one route at the release, not the family).
 * Withdrawals run at once and are recorded as well
 * (vpn_leak_prechange(), the withdrawal of one route): what was published
 * under the policy before goes with that policy, and a withdrawal never
 * publishes anything.
 *
 * At the release of the outermost hold, with the policies the writers
 * left (the final ones), for the instances that still exist:
 * 0. per family, where the export route-targets that
 *    accept-own reads changed over the whole hold (compared with the take:
 *    a VRF instance has others now, one made in the hold has some, one
 *    that had some ended): the cached accept-own routes received that they
 *    no longer admit are removed with their imports
 *    (vpn_leak_accept_own_recheck()), before anything is imported;
 * 1. every recorded install, to the VPN table first (the default instance
 *    first), then from it: vpn_leak_postchange() once per (instance,
 *    family) of an export, vpn_leak_to_vrf_update_all() once per
 *    (instance, family) of an import; the recorded single routes of an
 *    export that is not installed whole with it, and the recorded VPN
 *    paths into every VRF;
 * 1a. per family, where allow-own-as of a neighbor changed: one walk over the
 *    VPN table that asks the VRFs again for the stored routes of those
 *    neighbors (vpn_leak_allowance_walk()), with the setting, the exports and
 *    the imports of now;
 * 1b. per family, where the interest in VPN routes grew over the
 *    whole hold (an instance imports a route-target now that no instance
 *    imported at the take, and the default instance retained not every
 *    VPN route, then or now): the inbound soft clear of the VPN family of
 *    the default instance's peers (bgp_clear_soft_in()), once. An edit
 *    that leaves the interest as it was asks no peer again, and so resets
 *    none that can neither replay from storage nor refresh;
 *    then, where the interest may have grown (vpn_leak_interest_grows()), one
 *    walk over the received EVPN routes for their copies in the VPN table
 *    (evpn_vpn_copies_walk()), for all that the hold asked for;
 * 1c. the VRF label in zebra of every (instance, family) whose export was
 *    recorded as a whole, reconciled with its final policy
 *    (bgp_vpn_label_zebra_reconcile()). A record of an import or of single
 *    routes leaves it: the exports that stay are announced with it;
 * 2. per family, when the default instance does not retain every VPN
 *    route and an instance's interest in VPN routes may have shrunk
 *    (vpn_leak_interest_shrinks(), also for an instance that ended inside
 *    the hold): one vpn_leak_no_retain() of the VPN table, after the
 *    installs, so the prune sees the final interest of every instance;
 * 3. per family, where the export route-targets changed (as 0.): the inbound replay
 *    (bgp_peer_in_replay()) of the VPN family of every peer of the default
 *    instance with accept-own, because bgp_accept_own() reads those
 *    route-targets at receipt.
 * The release holds the sessions (bgp_session_hold.h) over its acts, so
 * the soft clears of the import installs and the replay of 3 are one
 * inbound replay per peer and family, done after the prune.
 *
 * The caller of the model takes the hold before it writes the first
 * policy and releases it after the last instance was made, its rows and
 * neighbors applied. It writes the final policy of EVERY instance (the
 * import and export lists of VRF-to-VRF leaking and the export and import
 * flags of a surviving instance cleared) BEFORE it ends an instance, so the end
 * of an instance never meets an old dependency. An instance that ends
 * while held needs nothing: the release skips records of instances that
 * are gone. A record names its instance by address and generation (struct
 * bgp), so an instance made later at the address of one that ended is not
 * taken for it: it neither inherits the records nor is installed on their
 * behalf.
 *
 * A hold is scoped: whoever takes it releases it in the same function, on
 * every path out of it. A record needs a hold open: without one,
 * vpn_leak_hold_note(), vpn_leak_hold_note_route() and
 * vpn_leak_hold_note_vpn_route() do nothing, and their callers run the act
 * at once (vpn_leak_held() is false).
 *
 * The hold lives in a file of its own so that every act of the release
 * (vpn_leak_postchange()'s calls, the walk, the prune, the replay) is a
 * call into another object file: the stand-ins of the probe programs
 * (--wrap, tests/bgpd/subdir.am) see them as they see a setter's calls.
 */
extern void vpn_leak_hold_take(void);
extern void vpn_leak_hold_release(void);
extern bool vpn_leak_held(void);
/*
 * Record for the release: install: dir is to be installed (else it was
 * withdrawn); shrinks: the interest of bgp in VPN routes may have shrunk
 * (FROMVPN only). The first record of (bgp, afi) keeps the export
 * route-targets bgp has then, to see their change at the release.
 */
extern void vpn_leak_hold_note(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
			       bool install, bool shrinks);
/*
 * Record for the release that the routes of prefix p of the unicast table
 * of bgp were to be exported (vpn_leak_from_vrf_update()): the release
 * exports every path of p, unless the family is installed whole. The
 * caller has checked that bgp exports at all.
 */
extern void vpn_leak_hold_note_route(struct bgp *bgp, afi_t afi, const struct prefix *p);
/*
 * Record for the release that a VPN path of RD prd and prefix p was to be
 * imported into the VRFs (vpn_leak_to_vrf_update()): the release imports
 * every path of (prd, p) of the VPN table into every instance.
 */
extern void vpn_leak_hold_note_vpn_route(afi_t afi, const struct prefix_rd *prd,
					 const struct prefix *p);
/*
 * allow-own-as of peer has another value or route-map in this family: it gets a
 * new version, and the release asks the VRFs again for its stored routes. Needs a
 * hold. vpn_leak_allowance_changed() is this in a hold of its own.
 */
extern void vpn_leak_hold_note_own_as(struct peer *peer, afi_t afi, safi_t safi);
/*
 * Record for the release that the SNMP statistics of bgp follow its
 * policy of afi (bgp_vpn_snmp_follow()): switched, the import or the
 * export of VPN routes was switched; label, the label or its mode
 * changed. The release has them follow once per instance, after every
 * family has its final policy: an import moved from one family to another
 * inside the hold keeps the statistics. Returns false without a hold (the
 * caller has them follow at once).
 */
extern bool vpn_leak_hold_note_snmp(struct bgp *bgp, afi_t afi, bool switched, bool label);
/*
 * The interest in VPN routes of afi may have shrunk: an import that was
 * active withdraws (vpn_leak_prechange()), an importer's route-targets are
 * computed anew, an importer ends. Without retain-all the routes no
 * instance imports any more are pruned from the VPN table
 * (vpn_leak_no_retain()) once the change is complete: at the release of
 * the hold, or, without a hold, from an event right after the caller.
 */
extern void vpn_leak_interest_shrinks(afi_t afi);
/*
 * The VPN table of afi may have to keep more: an import by route target begins or
 * gets others (vpn_leak_import_begins(), which asks whether the import of bgp
 * runs), the default instance retains all from now on, or it is new. Every writer
 * of these asks, and none compares with what was before: an EVPN route that was
 * looked at in between has no copy, though the interest is the one of before. The
 * walk over the EVPN routes is at the release of the hold, or, without a hold, in
 * one event for all.
 */
extern void vpn_leak_interest_grows(afi_t afi);
extern void vpn_leak_import_begins(struct bgp *bgp, afi_t afi);
/* No change is held, and no walk and no prune of the VPN table is due. */
extern bool vpn_leak_settled(void);

#endif /* _FRR_BGP_LEAK_HOLD_H */
