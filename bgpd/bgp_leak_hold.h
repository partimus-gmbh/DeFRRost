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
 * While held, nothing is PUBLISHED: vpn_leak_postchange() and the leak of
 * one route (vpn_leak_from_vrf_update() from bgp_static_update(), the
 * redistribution, the instance paths; vpn_leak_to_vrf_update() of one VPN
 * path) record the (instance, family, direction) they concern and return.
 * Withdrawals run at once and are recorded as well
 * (vpn_leak_prechange(), the withdrawal of one route): what was published
 * under the policy before goes with that policy, and a withdrawal never
 * publishes anything.
 *
 * At the release of the outermost hold, with the policies the writers
 * left (the final ones), for the instances that still exist:
 * 1. every recorded install, to the VPN table first (the default instance
 *    first), then from it: vpn_leak_postchange() once per (instance,
 *    family, direction);
 * 1b. the VRF label in zebra of every recorded (instance,
 *    family), reconciled with its final policy
 *    (bgp_vpn_label_zebra_reconcile());
 * 2. per family, when the default instance does not retain every VPN
 *    route and an instance's interest in VPN routes may have shrunk (its
 *    import ended or its import route-targets changed): one
 *    vpn_leak_no_retain() of the VPN table, after the installs, so the
 *    prune sees the final interest of every instance;
 * 3. per family, where the export route-targets of a VRF instance
 *    changed: the inbound replay (bgp_peer_in_replay()) of the VPN family
 *    of every peer of the default instance with accept-own, because
 *    bgp_accept_own() reads those route-targets at receipt.
 *
 * The caller of the model takes the hold before it writes the first
 * policy and releases it after the last instance was made, its rows and
 * neighbors applied. It writes the final policy of EVERY instance (the
 * dependency flags of VRF-to-VRF leaking and the export and import flags
 * of a surviving instance cleared) BEFORE it ends an instance, so the end
 * of an instance never meets an old dependency. An instance that ends
 * while held needs nothing: the release skips records of instances that
 * are gone. A record names its instance by address and generation (struct
 * bgp), so an instance made later at the address of one that ended is not
 * taken for it: it neither inherits the records nor is installed on their
 * behalf.
 *
 * A hold is scoped: whoever takes it releases it in the same function, on
 * every path out of it. A record needs a hold open: without one,
 * vpn_leak_hold_note() and vpn_leak_hold_note_walk() do nothing, and their
 * callers run the act at once (vpn_leak_held() is false).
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
 * Record for the release that a VPN path of the family was to be imported
 * into the VRFs (vpn_leak_to_vrf_update()): the release walks the VPN
 * table of afi for every instance.
 */
extern void vpn_leak_hold_note_walk(afi_t afi);

#endif /* _FRR_BGP_LEAK_HOLD_H */
