// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN domain: the declared domain of frr-services and the
 * inventory of the EVPN instances declared in it, read from the tree of
 * every services commit. The L3 instances are made from it
 * (zebra_evpn_l3.h), the L2 instances stand beside it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_DOMAIN_H
#define _ZEBRA_EVPN_DOMAIN_H

#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/*
 * The domain of a commit's tree, once per services transaction: dom is its
 * domain entry (NULL: none, the object is freed), enabled its transport's
 * admin-state. The inventory is built from tree, the plan from the last
 * inventory to it numbers its incarnations and is logged (debug zebra
 * vxlan), nothing else runs it: what an instance does is the plan of its
 * set, L2 or L3.
 */
extern void zevpn_domain_declare(const struct lyd_node *tree, const struct lyd_node *dom,
				 bool enabled);
/*
 * The inventory that is applied (darr, both kinds, in the tree's order) and
 * the transport's admin-state: that of the last commit, empty until bgpd
 * stated the model mode. The only way to it: a declaration that is stored
 * and not applied is not to be taken for one that is.
 */
extern const struct zevpn_inst_entry *zevpn_inventory_applied(bool *transport);
/*
 * The applied entry of kind L2 with vni, NULL if none. Of two with one VNI
 * (a defect, validation refuses it) the first by its key, as the plan of the
 * L2 instances takes it.
 */
extern const struct zevpn_inst_entry *zevpn_l2_entry_applied(vni_t vni);
/* zebra ends: the object goes, nothing is read. */
extern void zevpn_domain_terminate(void);

/*
 * The key the last commit declares for vni among the instances of kind,
 * NULL if none. Of two of one kind with one VNI (a defect, validation
 * refuses it) the L2 answer is the first by its key, the L3 answer the first
 * in the tree.
 */
extern const struct zevpn_inst_key *zevpn_domain_key_of(enum zevpn_inst_kind kind, vni_t vni);

struct vty;
/*
 * show evpn domain [json]: the domain's state, each declared instance's
 * local state (live, or pending with the first reason that holds) and the
 * instances zebra holds that no entry declares or that sit outside the
 * EVPN VRF's table, computed now. It reads the EVPN VRF only after the
 * check of zebra_evpn_off_reason(), its first call, and writes nothing.
 */
extern void zebra_evpn_domain_show(struct vty *vty, bool uj);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_DOMAIN_H */
