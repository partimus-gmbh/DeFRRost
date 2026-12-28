// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * "base" EVPN definitions that are included from a lot of places
 * (and have caused #include issues/loops)
 *
 * This file should very likely only contain struct definitions.
 */
#ifndef _ZEBRA_EVPN_BASE_H
#define _ZEBRA_EVPN_BASE_H

#include <stdint.h>

#include "lib/typesafe.h"

#include "lib/zebra.h" /* vrf_id_t */
#include "lib/vlan.h"  /* vlanid_t */
#include "lib/vxlan.h" /* vni_t */
#include "lib/ipaddr.h"
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_endpoint.h"
#include "zebra/zebra_evpn_inst.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_evpn_rcv.h"

PREDECL_HASH(zebra_neigh_db);
PREDECL_RBTREE_UNIQ(zebra_neigh_wait);
PREDECL_RBTREE_UNIQ(zevpn_l2_set);
PREDECL_DLIST(zevpn_svi_waits);
PREDECL_RBTREE_UNIQ(zebra_evpn_es_words);
PREDECL_RBTREE_UNIQ(zebra_vteps);

struct zevpn_binding;

RB_HEAD(zebra_es_evi_rb_head, zebra_evpn_es_evi);
RB_PROTOTYPE(zebra_es_evi_rb_head, zebra_evpn_es_evi, rb_node, zebra_es_evi_rb_cmp);

RB_HEAD(host_rb_tree_entry, host_rb_entry);
RB_PROTOTYPE(host_rb_tree_entry, host_rb_entry, hl_entry, host_rb_entry_compare);

/*
 * An L2 instance: what zebra holds for the VNI of a bridge domain, its
 * hosts and remote VTEPs among it. The set of them is the EVPN domain's
 * (zebra_evpn_domain.h).
 */
struct zebra_evpn {
	struct zevpn_l2_set_item set_item;

	/* VNI - key */
	vni_t vni;

	/*
	 * Its entry of the inventory, with that one's tenant ("" for none)
	 * and incarnation, and the number of the selection of the EVPN VRF
	 * it was made under. Key, tenant and VNI are its name in each
	 * message to bgpd (zebra_evpn_name()), also in the last one, when
	 * the inventory has its successor.
	 */
	struct zevpn_inst_key key;
	char tenant[ZEVPN_INST_NAMSIZ];
	uint64_t incarnation;
	/* of its going out to bgpd (ZEVPN_READY_FOR_BGP), see zebra_evpn_publication() */
	uint32_t publication;
	uint64_t selection;

	/* ES flags */
	uint32_t flags;
#define ZEVPN_READY_FOR_BGP (1 << 0) /* ready to be sent to BGP */

	/* The devices it is realized on, see zebra_evpn_adapter.h */
	const struct zevpn_binding *binding;
	/* its SVI is outside of the tenant's VRF, and among those whose time runs */
	struct zevpn_svi_wait svi_wait;
	struct zevpn_svi_waits_item svi_wait_item;
	/*
	 * The number of its service: another one each time it begins to serve or
	 * has another place. What the kernel has of the hosts is read anew then,
	 * and until that has ended it can lack a MAC whose host is there. 0: it
	 * has not served.
	 */
	uint32_t service;
	/* the SVI on which a subnet is of it, 0: none (zneigh_place_of()) */
	ifindex_t subnet_on;
	/* the last VNI_ADD */
	struct zevpn_told told;

	/* Flag for advertising the SVI subnet */
	uint8_t advertise_subnet;
	/* The subnets BGP has and their VRF, see zebra_evpn_subnets_sync() */
	struct prefix *subnets; /* darr */
	vrf_id_t subnets_vrf_id;

	/* Remote VTEPs, by address */
	struct zebra_vteps_head vteps;

	/*
	 * The local address and the group of flooded frames that bgpd, PIM
	 * and the Ethernet segments were given. zevpn_ep_look() alone writes it.
	 */
	struct zevpn_ep_pair pair;

	/* BUM flooding mode set by bgpd for this EVPN, or
	 * VXLAN_FLOOD_INHERIT_GLOBAL for the global one (zvrf->vxlan_flood_ctrl)
	 */
	enum vxlan_flood_control flood_ctrl;

	/* tenant VRF, if any */
	vrf_id_t vrf_id;

	/* List of local or remote MAC */
	struct hash *mac_table;

	/* List of local or remote neighbors (MAC+IP) */
	struct zebra_neigh_db_head neigh_table[1];

	/* RB tree of ES-EVIs */
	struct zebra_es_evi_rb_head es_evi_rb_tree;
	/* which nodes say that they forward here, of each segment: zebra_evpn_es_word_set() */
	struct zebra_evpn_es_words_head es_words;

	/* List of local ESs */
	struct list *local_es_evi_list;
	/* the VLAN on whose ports they are, while it serves (zebra_evpn_acc_bd_follow()) */
	struct zebra_evpn_access_bd *access_bd;

	/* Advertisement of the frr-services IRB sets, see zebra_evpn_adv.h */
	struct zebra_evpn_adv adv;

	/* Peer routes and local neighbors refused, see zebra_evpn_rcv.h */
	struct zebra_evpn_rcv rcv;

	/* The addresses that wait for a look, see zebra_evpn_addr_look.h */
	struct zaddr_notes addr_notes;

	/*
	 * Whether the learned hosts' IPv6 routes carry the ARP/ND community,
	 * as they were last sent to bgpd (frr-services
	 * evpn/arp-nd-community/send always), see
	 * zebra_evpn_neigh_arp_nd_reconcile().
	 */
	bool arp_nd_hosts;
};

#endif /* _ZEBRA_EVPN_BASE_H */
