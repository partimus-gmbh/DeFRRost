// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN domain: the declared domain of frr-services and the
 * inventory of the EVPN instances declared in it, read from the tree of
 * every services commit, and what zebra holds under it: the VRF that is
 * selected for EVPN and the L2 instances (zebra_evpn_l2.h). The L3
 * instances are made from the inventory too (zebra_evpn_l3.h). It is the one
 * object of the domain: the services read its transport and its settings here.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_DOMAIN_H
#define _ZEBRA_EVPN_DOMAIN_H

#include "zebra/zebra_evpn_inst.h"
#include "zebra/zebra_evpn_place.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;
struct zebra_evpn;
struct zebra_vrf;
struct zsvc_settings;

/*
 * The domain of a commit's tree, once per services transaction: dom is its
 * domain entry (NULL: none, the inventory is empty from then on), enabled
 * its transport's admin-state, settings those of its evpn container (not
 * read without dom). The inventory is built from tree, the plan from the last
 * inventory to it numbers its incarnations and is logged (debug zebra
 * vxlan), nothing else runs it: what an instance does is the plan of its
 * set, L2 or L3.
 */
extern void zevpn_domain_declare(const struct lyd_node *tree, const struct lyd_node *dom,
				 bool enabled, const struct zsvc_settings *settings);
/*
 * The commit's pass is over, or none is due: the object goes if the commit
 * has no domain. It holds no L2 instance and no selection any more.
 */
extern void zevpn_domain_settle(void);

/* The last commit has a domain */
extern bool zevpn_domain_declared(void);
/* and its name, NULL without a domain */
extern const char *zevpn_domain_name(void);
/* and its transport's admin-state is enable */
extern bool zevpn_domain_transport(void);
/* and the Linux VRF of its underlay, NULL without a domain */
extern const char *zevpn_domain_underlay(void);
/*
 * The settings of the domain. What a commit without a domain ends has those of
 * the domain it was in until then (zevpn_domain_settle()), after it NULL.
 */
extern const struct zsvc_settings *zevpn_domain_settings(void);

/*
 * The VRF that is selected for EVPN, NULL while EVPN is off. Nothing stands
 * in for it: without one there is no L2 instance and nothing to read.
 */
extern struct zebra_vrf *zebra_vrf_get_evpn(void);
/* Its id, for the header of a message: the default VRF's while EVPN is off. */
extern vrf_id_t zebra_vrf_get_evpn_id(void);
/*
 * The number of the selection: another one with every EVPN VRF that is
 * selected and with every end of one. What bgpd tells of remote ends
 * belongs to the selection it is told under. All of it that zebra holds
 * goes when that ends, so what is still queued then is dropped by its
 * number (process_subq_evpn()).
 */
extern uint64_t zebra_evpn_selection_number(void);
/* The one writer of the selection, its number and what the adapter answers from. */
extern void zevpn_domain_select(struct zebra_vrf *zvrf);

/*
 * The set of the L2 instances, in the order of their VNIs; empty without a
 * domain. zebra_evpn_add() and zebra_evpn_del() alone change it.
 */
extern struct zebra_evpn *zevpn_domain_l2_find(vni_t vni);
extern struct zebra_evpn *zevpn_domain_l2_first(void);
extern struct zebra_evpn *zevpn_domain_l2_next(struct zebra_evpn *zevpn);
extern unsigned int zevpn_domain_l2_count(void);
extern void zevpn_domain_l2_add(struct zebra_evpn *zevpn);
extern void zevpn_domain_l2_del(struct zebra_evpn *zevpn);

/*
 * The inventory that is applied (darr, both kinds, in the tree's order) and
 * the transport's admin-state: that of the last commit, empty until zebra
 * has started. Who makes something from it has no other way to it: a
 * declaration that is stored and not applied is not to be taken for one
 * that is.
 */
extern const struct zevpn_inst_entry *zevpn_inventory_applied(bool *transport);
/*
 * The inventory of the last commit, empty without a domain. It asks nothing
 * else: also before zebra has started, where it is not applied yet. For who
 * compares with what is declared and makes nothing from it.
 */
extern const struct zevpn_inst_entry *zevpn_inventory_declared(void);
/*
 * The applied entry of kind with vni, NULL if none. Of two with one VNI
 * (a defect, validation refuses it) the first by its key, as the plan of the
 * L2 instances takes it. zevpn_l2_entry_applied(): that of kind L2.
 */
extern const struct zevpn_inst_entry *zevpn_entry_applied(enum zevpn_inst_kind kind, vni_t vni);
extern const struct zevpn_inst_entry *zevpn_l2_entry_applied(vni_t vni);
/*
 * The incarnation of the applied instance of kind that name is of, 0 for
 * none: what bgpd says of it, what for the log, is dropped then. Nobody has to
 * remember that. An instance that bgpd may talk about was announced to it,
 * and with the end or the next announcement bgpd tells everything anew.
 */
extern uint64_t zevpn_msg_applied(enum zapi_evpn_kind kind, const struct zapi_evpn_name *name,
				  const char *what);
/* zebra ends, its VRFs are gone: the object goes, nothing is read. */
extern void zevpn_domain_terminate(void);

/*
 * The entries of kind of the last commit, also before zebra has started: all of them in
 * the order of their VNIs and keys (darr), for who shows each one. And one of them: with
 * a key that one, without the one that owns the VNI (zevpn_entry_find()). A commit frees
 * them.
 */
extern const struct zevpn_inst_entry *const *zevpn_entries_declared(enum zevpn_inst_kind kind);
extern const struct zevpn_inst_entry *zevpn_entry_declared(enum zevpn_inst_kind kind, vni_t vni,
							   const struct zevpn_inst_key *key);

struct zebra_l3vni;
struct zevpn_consumer;
/*
 * How a declared entry stands: the one answer, for every show and for the state leaves.
 * What zebra made for this declaration, not for another one with its VNI, with the word
 * that it holds. All three NULL: there is none, and the word says why. Nothing is written.
 */
struct zevpn_entry_look {
	struct zebra_evpn *l2;
	struct zebra_l3vni *l3;
	const struct zevpn_consumer *consumer;
	enum zevpn_word word;
};
extern struct zevpn_entry_look zevpn_entry_look(const struct zevpn_inst_entry *entry);

struct vty;
/*
 * show evpn domain [json]: the domain's state and each declared instance's
 * local state (live, or pending with the word of zevpn_entry_look()),
 * computed now. It reads the EVPN VRF only after the check of
 * zebra_evpn_off_reason(), its first call, and writes nothing.
 */
extern void zebra_evpn_domain_show(struct vty *vty, bool uj);

/*
 * A test hook: a domain with the underlay VRF underlay, or none, as a
 * commit without an entry stores it, no pass run and nothing freed.
 */
extern void zevpn_domain_declared_set(bool declared, const char *underlay);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_DOMAIN_H */
