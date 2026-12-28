// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN Neighbor Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 * Copyright (C) 2020 Volta Networks.
 */

#ifndef _ZEBRA_EVPN_NEIGH_H
#define _ZEBRA_EVPN_NEIGH_H

#include "lib/typesafe.h"
#include "lib/zclient.h"

#include "zebra/debug.h"

#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_base.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh_row.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct json_object json_object;
struct l2vni_walk_ctx;

#define IS_ZEBRA_NEIGH_ACTIVE(n) (n->state == ZEBRA_NEIGH_ACTIVE)

#define IS_ZEBRA_NEIGH_INACTIVE(n) (n->state == ZEBRA_NEIGH_INACTIVE)

#define ZEBRA_NEIGH_SET_ACTIVE(n) n->state = ZEBRA_NEIGH_ACTIVE

#define ZEBRA_NEIGH_SET_INACTIVE(n) n->state = ZEBRA_NEIGH_INACTIVE

/*
 * Neighbor hash table.
 *
 * This table contains the neighbors (IP to MAC bindings) pertaining to
 * this VNI. This includes local neighbors learnt on the attached VLAN
 * device that maps to this VNI as well as remote neighbors learnt and
 * installed by BGP.
 * Local neighbors will be known against the VLAN device (SVI); however,
 * it is sufficient for zebra to maintain against the VNI. The correct
 * VNI will be obtained as zebra maintains the mapping (of VLAN to VNI).
 */
struct zebra_neigh {
	struct zebra_neigh_db_item znd_item;

	/* IP address. */
	struct ipaddr ip;

	/* MAC address. */
	struct ethaddr emac;

	/* Back pointer to MAC. Only applicable to hosts in a L2-VNI. */
	struct zebra_mac *mac;

	/* Underlying interface. */
	ifindex_t ifindex;

	struct zebra_evpn *zevpn;

	/*
	 * Of an SVD neighbor: the single VXLAN device it is on, a part of its
	 * key. NULL for any other.
	 */
	struct interface *svd_if;

	/*
	 * Of an L3VNI's next hop: the SVD neighbor of its address on the
	 * L3VNI's device. It is one of its users as long as the next hop is
	 * there, and the L3VNI gives up its next hops before its device.
	 */
	struct zebra_neigh *svd_nh;

	/* Of an L3VNI's next hop whose router MAC the L3VNI does not have: in nh_waiting */
	struct zebra_neigh_wait_item wait_item;

	uint32_t flags;
#define ZEBRA_NEIGH_LOCAL 0x01
#define ZEBRA_NEIGH_REMOTE 0x02
#define ZEBRA_NEIGH_REMOTE_NH 0x04 /* neigh entry for remote vtep */
/* Address of an IRB set configured in frr-services, owned by
 * zebra_evpn_adv; advertised with the static flag.
 */
#define ZEBRA_NEIGH_IRB		0x08
/* the R zebra installs in the kernel and advertises */
#define ZEBRA_NEIGH_ROUTER_FLAG 0x10
/* 0x20 is free: a duplicate is no flag, see dad_duplicate */
#define ZEBRA_NEIGH_SVI_IP 0x40
/*
 * What the words on the address of a local neighbor come to, a copy of the verdict that
 * zebra_evpn_addr_look.c alone writes: a peer of the ES hears the host, or did lately
 */
#define ZEBRA_NEIGH_ES_PEER_ACTIVE 0x80
/* rxed from an ES peer as a proxy advertisement */
#define ZEBRA_NEIGH_ES_PEER_PROXY 0x100
/* We have not been able to independently establish that the host
 * is local connected
 */
#define ZEBRA_NEIGH_LOCAL_INACTIVE 0x200
/* an IRB address this node holds but its set does not export */
#define ZEBRA_NEIGH_IRB_HELD 0x400
#define ZEBRA_NEIGH_ALL_LOCAL_FLAGS                                            \
	(ZEBRA_NEIGH_LOCAL | ZEBRA_NEIGH_LOCAL_INACTIVE)
#define ZEBRA_NEIGH_ALL_PEER_FLAGS                                             \
	(ZEBRA_NEIGH_ES_PEER_PROXY | ZEBRA_NEIGH_ES_PEER_ACTIVE)

	/*
	 * ZEBRA_MACIP_ARP_ND_* of the route of an IRB address
	 * (ZEBRA_NEIGH_IRB), as frr-services decides it for the address's set.
	 * A host's is derived when it is sent, see zebra_evpn_neigh_arp_nd().
	 */
	uint8_t irb_arp_nd;
	/*
	 * ZEBRA_MACIP_ARP_ND_* the peer's route carried: of a remote
	 * neighbor, or of the ES peer's route of a sync neighbor. Its router
	 * flag follows from it, see zebra_evpn_rcv_router().
	 */
	uint8_t rem_arp_nd;

	enum zebra_neigh_state state;

	/* Remote VTEP IP - applicable only for remote neighbors. */
	struct ipaddr r_vtep_ip;

	/*
	 * Mobility sequence numbers associated with this entry. The rem_seq
	 * represents the sequence number from the client (BGP) for the most
	 * recent add or update of this entry while the loc_seq represents
	 * the sequence number informed (or to be informed) by zebra to BGP
	 * for this entry.
	 */
	uint32_t rem_seq;
	uint32_t loc_seq;

	/*
	 * Of a neighbor that is local: the number of the route that had its address before,
	 * and what kind of address the VTEP of that one was. The shows print the number, and
	 * keep the room for the VTEP
	 */
	struct {
		uint32_t seq;
		enum ipaddr_type_t vtep;
	} left;

	/* list of hosts pointing to this remote NH entry */
	struct host_rb_tree_entry host_rb;

	/*
	 * Duplicate ip detection. Its state is none of the flags above:
	 * a sync update from an ES peer builds the flags anew, and neither
	 * that nor any other update of the neighbor ends a freeze.
	 */
	bool dad_duplicate;
	uint32_t dad_count;

	struct event *dad_ip_auto_recovery_timer;

	struct timeval detect_start_time;

	time_t dad_dup_detect_time;

	time_t uptime;

	/*
	 * The words on the address of a local neighbor that is no set's, but for the kept
	 * route, see zebra_evpn_addr_look.h. Who hears one writes it.
	 *
	 * host: what the kernel's row says of a host with the MAC of the entry, and its R
	 */
	enum zaddr_host host;
	bool host_router;
	/* the number of its last word, and of the question to it, see struct zaddr_stay */
	uint64_t spoken;
	uint64_t asked;
	/* the row is an operator's word: it holds at each place, and nobody is asked for it */
	bool host_permanent;
	/* an active peer of the segment said this MAC, and is believed until the timer ends */
	bool held;
	esi_t held_esi;
	/* the ARP/ND community of its route, ZEBRA_MACIP_ARP_ND_*, and the R that it gave */
	uint8_t held_arp_nd;
	bool held_router;
	struct event *hold_timer;

	/*
	 * Who has the address, and what the last look made of the words on it: ask is of that
	 * look alone. A set's entry and a remote one are nobody's guess, they say who and,
	 * a set's, that it is an address of this node for bgpd
	 */
	struct zaddr_verdict now;
	/* and what bgpd has of it */
	struct zaddr_told told;

	/*
	 * the row as the kernel told of it last, all zero if it did not. The kernel says
	 * nothing of a row when the host's port gets or loses a segment
	 */
	struct zneigh_row heard;
};

static inline bool zebra_neigh_cmp(const struct zebra_neigh *n1, const struct zebra_neigh *n2)
{
	return ipaddr_cmp(&n1->ip, &n2->ip) || n1->svd_if != n2->svd_if;
}

static inline uint32_t zebra_neigh_hash(const struct zebra_neigh *n)
{
	return ipaddr_hash(&n->ip);
}


DECLARE_HASH(zebra_neigh_db, struct zebra_neigh, znd_item, zebra_neigh_cmp, zebra_neigh_hash);

/* by router MAC, a router MAC that comes finds those behind it without a look at the others */
static inline int zebra_neigh_wait_cmp(const struct zebra_neigh *a, const struct zebra_neigh *b)
{
	int ret = memcmp(&a->emac, &b->emac, ETH_ALEN);

	return ret ? ret : ipaddr_cmp(&a->ip, &b->ip);
}

DECLARE_RBTREE_UNIQ(zebra_neigh_wait, struct zebra_neigh, wait_item, zebra_neigh_wait_cmp);

/*
 * Context for neighbor hash walk - used by callbacks.
 */
struct neigh_walk_ctx {
	struct zebra_evpn *zevpn; /* VNI hash */

	uint32_t flags;
#define DEL_LOCAL_NEIGH 0x1
#define DEL_REMOTE_NEIGH 0x2
#define DEL_ALL_NEIGH		    (DEL_LOCAL_NEIGH | DEL_REMOTE_NEIGH)
#define SHOW_REMOTE_NEIGH_FROM_VTEP 0x8

	struct ipaddr r_vtep_ip; /* To walk neighbors from specific VTEP */

	struct vty *vty;	  /* Used by VTY handlers */
	uint32_t count;		  /* Used by VTY handlers */
	struct json_object *json; /* Used for JSON Output */
};

/**************************** SYNC neigh handling **************************/
/* The route of another node has the address */
static inline bool zebra_evpn_neigh_is_remote(const struct zebra_neigh *n)
{
	return n->now.who == ZADDR_REMOTE;
}

/* A host here, a peer of its segment or a set of this node has it */
static inline bool zebra_evpn_neigh_is_local(const struct zebra_neigh *n)
{
	return n->now.who != ZADDR_NOBODY && n->now.who != ZADDR_REMOTE;
}

/* It is a host's at this node, or of a peer of its segment, and nobody hears it here */
static inline bool zebra_evpn_neigh_is_silent(const struct zebra_neigh *n)
{
	return zebra_evpn_neigh_is_local(n) && n->now.who != ZADDR_GATEWAY && !n->now.active;
}

/* A peer of its segment has it too */
static inline bool zebra_evpn_neigh_is_static(const struct zebra_neigh *n)
{
	return n->now.peer_active || n->now.peer_proxy;
}

void zebra_evpn_sync_neigh_static_chg(struct zebra_neigh *n, bool old_n_static, bool new_n_static,
				      const char *caller);

int remote_neigh_count(struct zebra_mac *zmac);

int neigh_list_cmp(void *p1, void *p2);
uint32_t num_dup_detected_neighs(struct zebra_evpn *zevpn);
void zebra_evpn_find_neigh_addr_width(const struct zebra_neigh_db_head *table,
				      int *restrict addr_width, int *restrict r_vtep_width);
int remote_neigh_count(struct zebra_mac *zmac);
/*
 * Duplicate address detection froze n (freeze on, n duplicate): a remote
 * one stays out of the kernel until recovery clears it. Warn-only
 * detection (no freeze) installs it.
 */
bool zebra_evpn_neigh_frozen(const struct zebra_neigh *n);

/*
 * Whether the MAC is a peer's static one has changed, or whether a port here has
 * it: the rows of its remote neighbors follow from both, see
 * zebra_evpn_rcv_neigh_bound() and zneigh_wish().
 */
void zebra_evpn_neigh_of_mac_changed(const struct zebra_mac *mac);

/*
 * A remote neighbor that is not frozen is active if its VLAN has an SVI: else
 * the kernel cannot have a row for it. Any other neighbor stays as it is.
 */
void zebra_evpn_neigh_remote_settle(struct zebra_neigh *n, bool has_svi);
/*
 * Forget n's duplicate address detection: the duplicate flag, its moves
 * and its recovery timer. The kernel and BGP keep what they have of n
 * (zebra_evpn_neigh_dad_release() for an entry that stays).
 */
void zebra_evpn_neigh_dad_clear(struct zebra_neigh *n);
/*
 * Duplicate address detection lets n go, by its recovery timer or a
 * clear: n is no duplicate anymore, a remote one the freeze held comes
 * into the kernel, a local one goes to BGP if it is ready for it (its MAC
 * local here, active).
 */
void zebra_evpn_neigh_dad_release(struct zebra_evpn *zevpn, struct zebra_neigh *n);
/*
 * The freeze policy changed (dup-addr-detection freeze), duplicates were
 * frozen before if old_freeze: n, a duplicate still, follows the policy
 * it has now. Released, a remote one comes into the kernel and a local
 * one goes to BGP if it is ready for it. Held now, a remote one leaves
 * the kernel and a local one is withdrawn from BGP. Its recovery timer is
 * the policy's.
 */
void zebra_evpn_neigh_dad_policy(struct zebra_evpn *zevpn, struct zebra_neigh *n, bool old_freeze);
void zebra_evpn_neigh_release_mac(struct zebra_evpn *zevpn, struct zebra_mac *mac);
/*
 * Whether a peer's route with macaddr, seq and arp_nd takes n: a local neighbor
 * with a higher number keeps the address, unless the route binds it immutably
 * to another MAC.
 */
int zebra_evpn_neigh_del(struct zebra_evpn *zevpn, struct zebra_neigh *n);
/*
 * The local neighbor of the peer's route r that has the address: n is made anew for its MAC
 * if it has another one, or NULL
 */
/* The number of a host behind the one that had seq. The last one that there is does not wrap */
static inline uint32_t zebra_evpn_neigh_seq_above(uint32_t seq)
{
	return seq == UINT32_MAX ? seq : seq + 1;
}

struct zebra_neigh *zebra_evpn_neigh_of_peer(struct zebra_evpn *zevpn, struct zebra_neigh *n,
					     const struct zebra_evpn_rcv_route *r);
void zebra_evpn_neigh_del_all(struct zebra_evpn *zevpn, int uninstall, uint32_t flags,
			      struct l2vni_walk_ctx *l2_wctx);
struct zebra_neigh *zebra_evpn_neigh_lookup(struct zebra_evpn *zevpn,
					    const struct ipaddr *ip);

void zebra_evpn_process_neigh_on_remote_mac_add(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac);
void zebra_evpn_process_neigh_on_local_mac_del(struct zebra_evpn *zevpn,
					       struct zebra_mac *zmac);
void zebra_evpn_process_neigh_on_local_mac_change(struct zebra_evpn *zevpn,
						  struct zebra_mac *zmac,
						  bool seq_change,
						  bool es_change);
void zebra_evpn_process_neigh_on_remote_mac_del(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac);
void zebra_evpn_local_neigh_update(struct zebra_evpn *zevpn, struct interface *ifp,
				   const struct ipaddr *ip, const struct ethaddr *macaddr,
				   bool is_router, enum zaddr_host host, enum zaddr_spoke spoke);
void zebra_evpn_clear_dup_neigh_hash(struct zebra_evpn *zevpn, struct zebra_neigh *n);
void zebra_evpn_print_neigh(const struct zebra_neigh *n, void *ctxt, json_object *json);
void zebra_evpn_print_neigh_hash(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n,
				 int addr_width, int r_vtep_width);
void zebra_evpn_print_neigh_hdr(struct vty *vty, int addr_width, int r_vtep_width);
void zebra_evpn_print_neigh_hash_detail(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n);
void zebra_evpn_print_dad_neigh_hash(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n,
				     int addr_width, int r_vtep_width);
void zebra_evpn_print_dad_neigh_hash_detail(struct neigh_walk_ctx *ctx,
					    const struct zebra_neigh *n);
void zebra_evpn_neigh_remote_macip_add(struct zebra_evpn *zevpn, const struct ipaddr *ipaddr,
				       struct zebra_mac *mac, struct ipaddr *vtep_ip,
				       uint8_t flags, uint8_t arp_nd, uint32_t seq);
struct zebra_neigh *zebra_evpn_neigh_irb_set(struct zebra_evpn *zevpn, const struct ipaddr *ip,
					     struct zebra_mac *mac, ifindex_t ifindex,
					     uint32_t flags, uint8_t arp_nd);
extern void zebra_evpn_neigh_arp_nd_reconcile(void);
void zebra_evpn_neigh_remote_uninstall(struct zebra_evpn *zevpn, struct zebra_neigh *n,
				       struct zebra_mac *mac, const struct ipaddr *ipaddr);
/* The kernel has no row of the address any more: no host here has it */
void zebra_evpn_neigh_del_ip(struct zebra_evpn *zevpn, const struct ipaddr *ip);
/* The same for each address that a host had on the device ifindex, 0 for any */
void zebra_evpn_neigh_hosts_end(struct zebra_evpn *zevpn, ifindex_t ifindex);


#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_EVPN_NEIGH_H */
