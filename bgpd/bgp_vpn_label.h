// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The owner of the VPN export label of an (instance, family),
 * for both modes.
 *
 * The label of a vpn_policy has three states, kept apart:
 *
 * - RESERVED with zebra's label manager: a manual label (not auto, not the
 *   mark of a VRF-to-VRF source, at least MPLS_LABEL_UNRESERVED_MIN) is
 *   usable only while its range is held (BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG).
 *   One range per label value: the families of one instance that configure
 *   the same value share it, and the count of its users is the number of
 *   policies that hold the mark with that value (derived, never stored).
 *   The range goes back to zebra after its last user. An instance other
 *   than the holder's that configures the value waits, and gets it when the
 *   holder lets it go (handed over, never released to zebra in between).
 *   A range zebra refuses while it stays connected (another client holds
 *   it, a dynamic block covers it) is asked for again by a timer (also
 *   while the label manager is not connected: the request then answers
 *   false without asking, and the connection asks for every range).
 * - ALLOCATED from the label pool: an automatic label (LABEL_AUTO) is
 *   tovpn_label once the pool's callback gave it, MPLS_LABEL_NONE while the
 *   request is in flight. The fallback label of the per-next-hop mode is
 *   this label as well. The policy owns it in every state of the request,
 *   whatever the allocation mode: its release cancels the request
 *   (bgp_vpn_lp_cancel()).
 * - INSTALLED in zebra: tovpn_zebra_vrf_label_last_sent, the label zebra
 *   maps to the VRF for the family (MPLS_LABEL_NONE: none). zebra drops
 *   what a client installed when the client's sessions go, so it is
 *   MPLS_LABEL_NONE again at their loss. What zebra should hold
 *   is computed (bgp_vpn_label_zebra_wanted()) and sent where it differs:
 *   on every change of eligibility (export, RD, route targets, label, VRF
 *   device), after a reconnection. A label leaves zebra before it leaves its owner:
 *   the release withdraws an installed label first, so a label handed over
 *   or given back to the pool never forwards into its old VRF.
 *
 * The configuration is the mode and the value: LABEL_AUTO, else the value
 * in tovpn_label (MPLS_LABEL_NONE: no label). A change of either releases
 * what the old one held (bgp_vpn_policy_apply() in bgp_vpn_cfg.c).
 */

#ifndef _FRR_BGP_VPN_LABEL_H
#define _FRR_BGP_VPN_LABEL_H

#include "json.h"
#include "mpls.h"
#include "prefix.h"

#include "bgpd/bgpd.h"

/*
 * The label of the policy is reserved now: asked for at zebra's label
 * manager, or shared with the other family of the instance that holds the
 * same value. Nothing to reserve (auto, no label, a reserved value, the
 * VRF-to-VRF mark) counts as reserved. A range not given arms the retry.
 */
extern bool bgp_vpn_label_reserve(struct bgp *bgp, afi_t afi);
/*
 * Everything the label of the policy holds goes: installed (a VRF label in
 * zebra with this value is withdrawn first), allocated (the request of the
 * pool cancelled in every state, tovpn_label MPLS_LABEL_NONE when auto),
 * reserved (the mark dropped; after the last user the range is handed to
 * an instance that waits for the value, else given back to zebra). The
 * configuration (LABEL_AUTO, a manual value) stays.
 */
extern void bgp_vpn_label_release(struct bgp *bgp, afi_t afi);
/*
 * Every manual label that is not reserved is asked for (the label manager
 * connected, the retry timer). Each family that gets its label installs
 * its exports, the default instance's too, under one leak hold.
 */
extern void bgp_vpn_label_reserve_all(void);
/* A refused reservation waits for the retry timer. */
extern bool bgp_vpn_label_retry_armed(void);
/*
 * The sessions to zebra went: the VRF labels zebra held and the
 * reservations are gone with them, and what a family exported with its
 * manual label is withdrawn (another client may reserve the label before
 * bgpd is back). None is recorded as installed until the connection sends
 * them (bgp_vpn_label_zebra_reconcile()). The retry stops: the
 * next connection reserves again (bgp_vpn_label_reserve_all()), and a
 * family that gets its label exports again; a setter meanwhile arms the
 * retry again, and it asks in vain until then.
 */
extern void bgp_vpn_label_zebra_lost(void);

/*
 * The label zebra should map to the VRF of bgp for afi: the label of the
 * exports while the family exports (vpn_leak_to_vpn_active()), the VRF is
 * known and its device is up; else MPLS_LABEL_NONE.
 */
extern mpls_label_t bgp_vpn_label_zebra_wanted(struct bgp *bgp, afi_t afi);
/* zebra is told the wanted label where it differs from the installed one. */
extern void bgp_vpn_label_zebra_reconcile(struct bgp *bgp, afi_t afi);
/*
 * The same for an export that is announced: a wanted label is installed
 * where it is not, and none is taken away. The other exports of the family,
 * which nobody looks at then, keep the label they are announced with.
 */
extern void bgp_vpn_label_zebra_ensure(struct bgp *bgp, afi_t afi);
/*
 * zebra takes back the label this instance installed
 * for the family (tovpn_zebra_vrf_label_last_sent), nothing where it
 * installed none. zebra keys a VRF label by VRF and family only: a view
 * shares VRF_DEFAULT with the default instance and installs nothing
 * (bgp_vpn_label_zebra_wanted()), so its end takes nothing of the default
 * instance's. Every message about a VRF label goes through this owner:
 * the reconcile above, or this withdrawal where the VRF goes.
 */
extern void bgp_vpn_label_zebra_withdraw(struct bgp *bgp, afi_t afi);

/*
 * Why a route of an exporting family is not in the VPN table for want of
 * a label. Per route: a per-next-hop label, or the fallback per-VRF label,
 * or a next hop that does not resolve in the per-next-hop mode.
 */
enum bgp_vpn_label_wait {
	BGP_VPN_LABEL_WAIT_NONE = 0,
	BGP_VPN_LABEL_WAIT_NEXTHOP,
	BGP_VPN_LABEL_WAIT_LABEL,
};

/*
 * Record (or with BGP_VPN_LABEL_WAIT_NONE forget) the wait of the source
 * path, a route of bgp in the family afi. The wait keeps a copy of the
 * path's prefix and compares the path by its address, never reading
 * through it: one source of a prefix does not end the wait of another.
 */
extern void bgp_vpn_label_wait_set(struct bgp *bgp, afi_t afi, const struct bgp_path_info *path,
				   enum bgp_vpn_label_wait why);
/* path, a route of bgp in the family afi, waits. */
extern bool bgp_vpn_label_wait_of(struct bgp *bgp, afi_t afi, const struct bgp_path_info *path);
/* Forget the waits of the family (its exports withdrawn, the instance ends). */
extern void bgp_vpn_label_wait_flush(struct bgp *bgp, afi_t afi);

/*
 * The label state and the export wait of the family, into json (the
 * route-leak show): "labelExport" with labelMode, allocationMode, label,
 * labelReserved, labelInZebra, exportWaitingFor and routesWaiting.
 */
extern void bgp_vpn_label_show_json(struct bgp *bgp, afi_t afi, json_object *json);

#endif /* _FRR_BGP_VPN_LABEL_H */
