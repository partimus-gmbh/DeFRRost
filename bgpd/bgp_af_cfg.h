// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the address families of an instance: the commands
 * of an address-family node that are not about one neighbor (networks,
 * aggregates, table-map, distance, dampening, redistribution,
 * maximum-paths and the like), as checks and setters without a vty. The
 * rules are the ones of the other areas (bgp_cfg.h, bgp_instance_cfg.h).
 * The commands about one neighbor in an address family are in
 * bgp_neighbor_cfg.h.
 *
 * A setter is bgp_af_<leaf>_set() and bgp_af_<leaf>_unset() and takes
 * the live instance and the address family: (struct bgp *bgp, afi_t afi,
 * safi_t safi, ...). The mapping of the node of a session to afi and safi
 * (bgp_node_afi(), bgp_node_safi()) stays in the handlers. The prefix
 * bgp_af_ is the area's because bgp_route.c already has bgp_static_set(),
 * bgp_aggregate_set(), bgp_aggregate_unset(), bgp_distance_set() and
 * bgp_distance_unset() as names of its classic helpers.
 *
 * The file has one section per group of commands.
 */

#ifndef _FRR_BGP_AF_CFG_H
#define _FRR_BGP_AF_CFG_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* Networks, aggregates, table-map, distance, dampening. */


/* Redistribution, maximum-paths, prefer-global, upa. */


#endif /* _FRR_BGP_AF_CFG_H */
