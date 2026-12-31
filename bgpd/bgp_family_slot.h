// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which RIB, which slot of a setting and which wire family belong together
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_FAMILY_SLOT_H
#define _FRR_BGP_FAMILY_SLOT_H

#include "lib/zebra.h"

/*
 * Labeled unicast (RFC 8277) is a wire family of its own whose received
 * routes bgpd selects in the unicast RIB, and some settings of it are held
 * beside those of unicast. An index at hand is one of three things, the same
 * for every other family:
 *
 * - the wire family, which a session negotiates and a message names,
 * - the RIB, of what the wire family receives: bgp_rib_safi(),
 * - the slot that a setting of the wire family is held in: bgp_cfg_safi().
 *
 * The way back needs the neighbor. It has unicast or labeled unicast of an
 * address family, never both (peer_activate()), labeled says which:
 *
 * - bgp_rib_family(): the wire family that its paths in a RIB came in,
 * - bgp_slot_family(): the wire family that a setting in a slot is about.
 *
 * bgpd.h has both for a struct peer: bgp_peer_rx_safi(), bgp_peer_slot_safi().
 * bgp_lu_out_owner() (bgp_updgrp_adv.c) says which RIB a receiver of labeled
 * unicast gets a prefix from.
 */

/*
 * With its Adj-RIB-In, its prefix count and its addpath IDs, and so what a
 * soft-in, a clear or a stale walk of the family's routes goes through.
 */
static inline safi_t bgp_rib_safi(safi_t safi)
{
	return safi == SAFI_LABELED_UNICAST ? SAFI_UNICAST : safi;
}

static inline safi_t bgp_rib_family(safi_t rib_safi, bool labeled)
{
	return rib_safi == SAFI_UNICAST && labeled ? SAFI_LABELED_UNICAST : rib_safi;
}

/*
 * The slots of the settings of a family. Labeled unicast reads the slot
 * of unicast for the settings that act in the RIB or that one OPEN and
 * one addpath ID space carry; it has its own slot for the rest (filters,
 * weight, keep-pre-policy-routes, prefix limit, the outbound flags).
 */
enum bgp_cfg_slot {
	/* the wire family's own slot */
	BGP_CFG_OWN,
	/* addpath_type and addpath_best_selected: the OPEN, the update group, the IDs */
	BGP_CFG_ADDPATH_TX,
	/* allow-own-as, site-of-origin, dampening, the instance's prefer-global next hop */
	BGP_CFG_RX_PATH,
	/* the instance's maximum-paths, the backdoor of a network, the distances */
	BGP_CFG_BEST_PATH,
};

/* Of the slot itself it is the slot, so a reader needs not know which one it has. */
static inline safi_t bgp_cfg_safi(enum bgp_cfg_slot slot, safi_t safi)
{
	return slot == BGP_CFG_OWN ? safi : bgp_rib_safi(safi);
}

/*
 * What is in the own slot of unicast is about unicast alone: it does nothing to
 * a neighbor that has labeled unicast.
 */
static inline safi_t bgp_slot_family(enum bgp_cfg_slot slot, safi_t slot_safi, bool labeled)
{
	return slot == BGP_CFG_OWN ? slot_safi : bgp_rib_family(slot_safi, labeled);
}

#endif /* _FRR_BGP_FAMILY_SLOT_H */
