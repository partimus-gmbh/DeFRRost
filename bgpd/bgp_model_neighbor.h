// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the default instance and of the views in the model
 * (frr-bgp): the apply of the neighbors and peer-groups a tree holds to the
 * peers bgpd runs.
 *
 * The BGP of a tenant (an instance of its VRF, the
 * tree entry /frr-services:services/l3vpn/frr-bgp:bgp) takes the same
 * functions where they say a view: its neighbors, interface neighbors and
 * peer-groups, resolved inside the tenant. Its addresses are its VRF's (no
 * address is shared with another instance), its listener follows its
 * neighbors (bgp_listen_follow(), bgpd/bgp_neighbor_cfg.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_MODEL_NEIGHBOR_H
#define _FRR_BGP_MODEL_NEIGHBOR_H

#include "yang.h"

#include "bgpd/bgpd.h"

/*
 * Make the peers of bgp, the default instance or a view (the instance is a
 * parameter, one code path), what the tree inst (the frr-bgp:bgp node of
 * l3vpn default or the view's entry) says of its neighbors, interface neighbors and
 * peer-groups. Each neighbor of either kind is
 * resolved over its layers (bgp_model_inherited()) and compared with what
 * its peer holds; only a difference calls a setter. The session actions
 * of all calls are planned per peer before the first one: only while the
 * sessions are held (bgp_session_hold()), and the release acts. Reads the
 * tree as it is now and nothing of an earlier one.
 */
extern void bgp_model_neighbors_apply(struct bgp *bgp, const struct lyd_node *inst);

/*
 * The removal part of the apply alone, for every instance before any
 * instance makes a neighbor: bgp (the default instance or a view) loses the
 * configured peers that its tree entry inst (the frr-bgp:bgp node of l3vpn
 * default or a view) names by no key. An address moves between instances of the default VRF
 * in one commit: it is free when the other instance makes it, since bgpd
 * refuses an address neighbor of one of them at an address another holds
 * (BGP_ERR_PEER_ADDRESS_OTHER_INSTANCE). Only while the sessions are held.
 * The ranges of dynamic neighbors and their maximum go into the instance's
 * table first (bgp_listen_range.h), and the listener follows it.
 */
extern void bgp_model_neighbors_depart(struct bgp *bgp, const struct lyd_node *inst);

/*
 * The dynamic neighbor of bgp at su, a connection from a range of the
 * peer-group group (bgp_listen_range.h), made from the running tree: its
 * values resolve over the layers of a member of group that sets nothing
 * itself (none, group, neighbor-defaults), the same owners as a configured
 * neighbor's set them, it is a member of group and has
 * PEER_FLAG_DYNAMIC_NEIGHBOR. A configured neighbor's peer and one of
 * bgpd's peer-groups it never is. NULL where group is disabled, enables no
 * family, the instance is shut down, or the tree has no such instance or
 * group: no peer is made. The caller checks the limit and counts it.
 */
extern struct peer *bgp_model_dynamic_neighbor_make(struct bgp *bgp, const char *group,
						    union sockunion *su);

#include "bgpd/bgp_model.h"

/*
 * Pass R of the apply, before the rows of the instance bgp (the default
 * instance or a view): for every neighbor of its tree entry inst that
 * bgpd runs, the settings in its families that the tree drops are
 * removed, under the sort the neighbor has now, and the families the tree
 * turns off are deactivated (the deactivations of the owner of the
 * families, planned first). Only while held.
 */
extern void bgp_model_neighbors_release(struct bgp *bgp, const struct lyd_node *inst);

/*
 * bgpd/bgp_model_neighbor_af.c: the settings of a neighbor (peer, with
 * its layers; address names it in the log) in its families. _release()
 * plans the session action of every change of the commit, before any call
 * (bgp_session_plan()), then removes what goes (pass R). _apply() sets
 * what comes, after the owners that decide the sort (pass I).
 */
extern void bgp_model_neighbor_af_release(struct peer *peer, const struct bgp_model_layers *layers,
					  const char *address);
extern void bgp_model_neighbor_af_apply(struct peer *peer, const struct bgp_model_layers *layers,
					const char *address);
/* The owner of path, a leaf of a family of a neighbor; false for none. */
extern bool bgp_model_neighbor_af_owner(const char *path, enum bgp_model_owner *owner);
/* How many leaves of the families bgp_model_neighbor_af.c applies. */
extern size_t bgp_model_neighbor_af_count(void);
/*
 * The container of the family afi/safi whose settings bgp_model_neighbor_af.c
 * applies, NULL for any other pair (the walks skip it); *labeled: the
 * labeled unicast whose routes its slot receives, NULL for none. Defined
 * for every pair, never stops bgpd.
 */
extern const char *bgp_model_neighbor_af_family(afi_t afi, safi_t safi, const char **labeled);

#endif /* _FRR_BGP_MODEL_NEIGHBOR_H */
