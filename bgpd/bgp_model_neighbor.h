// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the base instance in the model (frr-bgp): the apply of
 * the neighbors and peer-groups a tree holds to the peers bgpd runs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_NEIGHBOR_H
#define _FRR_BGP_MODEL_NEIGHBOR_H

#include "yang.h"

#include "bgpd/bgpd.h"

/*
 * Make the peers of bgp, the base instance, what the tree inst
 * (/frr-bgp:bgp) says of its neighbors, interface neighbors and
 * peer-groups. Each neighbor of either kind is
 * resolved over its layers (bgp_model_inherited()) and compared with what
 * its peer holds; only a difference calls a setter. The session actions
 * of all calls are planned per peer before the first one: only while the
 * sessions are held (bgp_session_hold()), and the release acts. Reads the
 * tree as it is now and nothing of an earlier one.
 */
extern void bgp_model_neighbors_apply(struct bgp *bgp, const struct lyd_node *inst);

#endif /* _FRR_BGP_MODEL_NEIGHBOR_H */
