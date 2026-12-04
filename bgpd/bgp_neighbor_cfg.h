// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the neighbor area: the neighbors and the
 * peer-groups of an instance, as checks and setters without a vty. The
 * rules are the ones of the other areas (bgp_cfg.h, bgp_instance_cfg.h).
 *
 * The object a setter takes is the live struct peer of a configured
 * neighbor or of a peer-group (the group's conf), which the caller looked
 * up. A setter is never given a dynamic neighbor (one that a listen range
 * made). A function that makes or removes a neighbor or a group takes the
 * instance and the key: an address as union sockunion by value, the name
 * of an interface or of a group as const char *. The lookups by the text
 * of a command stay in bgp_vty.c (peer_and_group_lookup_vty(),
 * peer_lookup_vty()): they print their own texts.
 *
 * The file has a part that all commands of the area share, and then one
 * section per group of commands.
 */

#ifndef _FRR_BGP_NEIGHBOR_CFG_H
#define _FRR_BGP_NEIGHBOR_CFG_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* The part that all groups share. */

/*
 * Send a capability of peer by dynamic capability: for a peer-group (the
 * group's conf, PEER_STATUS_GROUP) bgp_capability_send() once per member
 * of the group in the order of its list, else once for the peer itself.
 * The conf of a group has no session. A group without its group pointer
 * and a NULL peer send nothing. The callers in bgp_vty.c: the extended
 * next-hop capability (set and removal) and the role of a neighbor.
 */
extern void bgp_neighbor_capability_send(struct peer *peer, afi_t afi, safi_t safi,
					 int capability_code, int action);

/* Flags and BFD of a neighbor. */

/* Transport, timers and identity of a neighbor. */

/* Making, removing and listening. */

/* Graceful restart, shutdown, role, attributes, BGP-LS. */

#endif /* _FRR_BGP_NEIGHBOR_CFG_H */
