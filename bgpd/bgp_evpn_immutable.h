// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The immutable flag (I) of received MAC/IP routes in the selection of an
 * address of a bridge domain.
 *
 * bgp_evpn_binding.h says which MACs have an address by an immutable binding.
 * Here its answer is written into the paths of the address before each
 * selection, and the comparison reads it first: BGP_PATH_EVPN_BOUND. The mark
 * is made from the paths alone and from receive-immutable-flag of the bridge
 * domain, by the selection itself: a path that comes, changes or goes, a commit
 * (bgp_evpn_immutable_setting_changed()) and the end of a graceful restart's
 * wait each bring one.
 *
 * zebra is told the mark of the selected path, not the I of its route: the
 * route of another leaf can bind the same MAC. The mark can change while the
 * selected path stays, so the destination remembers what zebra was told
 * (za_immutable), and the selection compares.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_IMMUTABLE_H
#define _FRR_BGP_EVPN_IMMUTABLE_H

#include <stdbool.h>

#include "json.h"
#include "typesafe.h"

#include "bgpd/bgp_evpn_binding.h"

struct bgp;
struct bgp_dest;
struct bgp_path_info;
struct event;
struct evpn_bd;
struct vty;

PREDECL_HASH(bgp_evpn_conflicts);

/*
 * The addresses of a bridge domain that received routes with I bind to more
 * than one MAC, and what the operator was told of them. A selection only notes
 * the address, one event of the bridge domain looks at it when the work in hand
 * is done and judges it anew: a route that is replaced, or a commit that takes
 * the imports out and in again, ends no conflict that is there behind it.
 */
struct bgp_evpn_immutable_bd {
	struct bgp_evpn_conflicts_head conflicts;
	struct event *t_look;
	struct bgp_evpn_binding_log log;
};

/*
 * Marks the paths of dest, a destination of a table of vpn (or of none: NULL).
 * Only a selection calls it, in front of bgp_best_selection(). set is its writer
 * of BGP_PATH_EVPN_BOUND, called for each path whose mark changes: such a path is
 * unsorted. The cost is one walk of the paths where none has I.
 */
extern void bgp_evpn_immutable_mark(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
				    void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
						bool bound));

/* The address of pi is bound to its MAC, as of the last selection. */
extern bool bgp_evpn_immutable_bound(const struct bgp_path_info *pi);

/*
 * The order of two paths whose MACs both have the address, by their MACs. 0
 * for one MAC, and where one of them is not bound.
 */
extern int bgp_evpn_immutable_mac_cmp(const struct bgp_path_info *a, const struct bgp_path_info *b);

/* zebra has pi, the selected path of its destination, with another mark. */
extern bool bgp_evpn_immutable_told_other(const struct bgp_path_info *pi);

/* receive-immutable-flag of vpn is another one now: the addresses with I are selected again. */
extern void bgp_evpn_immutable_setting_changed(struct bgp *bgp, struct evpn_bd *vpn);

/* A bridge domain comes, and ends or gives its routes back: nothing is said of what it had. */
extern void bgp_evpn_immutable_bd_init(struct evpn_bd *vpn);
extern void bgp_evpn_immutable_bd_end(struct evpn_bd *vpn);

/* The conflicts of vpn into json, the object of the bridge domain, or to vty without one. */
extern void bgp_evpn_immutable_show(struct vty *vty, json_object *json, struct evpn_bd *vpn);

#endif /* _FRR_BGP_EVPN_IMMUTABLE_H */
