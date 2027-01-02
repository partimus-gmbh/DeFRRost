// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP Label Pool - Manage label chunk allocations from zebra asynchronously
 *
 * Copyright (C) 2018 LabN Consulting, L.L.C.
 */

#ifndef _FRR_BGP_LABELPOOL_H
#define _FRR_BGP_LABELPOOL_H

#include <zebra.h>

#include "if.h"
#include "mpls.h"

/*
 * Types used in bgp_lp_get for debug tracking; add more as needed
 */
#define LP_TYPE_VRF	0x00000001
#define LP_TYPE_BGP_LU	0x00000002
#define LP_TYPE_NEXTHOP 0x00000003
#define LP_TYPE_BGP_L3VPN_BIND 0x00000004

PREDECL_LIST(lp_fifo);

struct labelpool {
	struct skiplist		*ledger;	/* all requests */
	struct skiplist		*inuse;		/* individual labels */
	struct list		*chunks;	/* granted by zebra */
	struct lp_fifo_head	requests;	/* blocked on zebra */
	struct work_queue	*callback_q;
	uint32_t		pending_count;	/* requested from zebra */
	uint32_t reconnect_count;		/* zebra reconnections */
	uint32_t next_chunksize;		/* request this many labels */
};

struct bgp;

extern void bgp_lp_init(struct event_loop *master, struct labelpool *pool);
extern void bgp_lp_release_pending_lu_locks(void);
extern void bgp_lp_release_instance_lu(struct bgp *bgp);
extern void bgp_lp_finish(void);
/*
 * The requester is labelid: the callback reaches it
 * whatever VRF it is in by then, and it cancels its request before its
 * memory goes (bgp_vpn_lp_cancel() and the others below). No VRF ID: the
 * lookup of one guarded the callback, lost the grant of an instance whose
 * VRF device came back with another ID and never told the requester.
 */
extern void bgp_lp_get(int type, void *labelid,
		       int (*cbfunc)(mpls_label_t label, void *labelid, bool allocated));

/*
 * A label of a chunk the pool holds, taken outside the
 * pool's requests by holder (a manual export label): TAKEN (the slot is
 * marked used), IN_USE (the pool granted it), NOT_OWNED (no chunk of the
 * pool holds it: none while the sessions to zebra are away). bgp_lp_label_give() gives back what
 * holder took (false: holder holds no slot of label).
 */
enum bgp_lp_take {
	BGP_LP_TAKE_NOT_OWNED,
	BGP_LP_TAKE_TAKEN,
	BGP_LP_TAKE_IN_USE,
};
extern enum bgp_lp_take bgp_lp_label_take(mpls_label_t label, void *holder);
extern bool bgp_lp_label_give(mpls_label_t label, void *holder);

struct bgp_dest;
void bgp_lu_lp_release(struct bgp_dest *dest, mpls_label_t label);
struct vpn_policy;
struct bgp_mplsvpn_nh_label_bind_cache;
void bgp_vpn_nh_lp_release(struct bgp_mplsvpn_nh_label_bind_cache *bmnc,
			   mpls_label_t label);
/*
 * The end of a requester: its request, its
 * queued callback and its label leave the pool, in whatever state the
 * request is. The owner calls it before the memory of labelid goes: an
 * instance for each of its vpn_policy (bgp_delete()), a bind cache entry
 * when it is freed.
 */
extern void bgp_vpn_lp_cancel(struct vpn_policy *policy);
extern void bgp_vpn_nh_lp_cancel(struct bgp_mplsvpn_nh_label_bind_cache *bmnc);

/*
 * A chunk the label manager refused (or could not be
 * asked for) is asked for again by a timer while requests wait.
 */
extern bool bgp_lp_chunk_retry_armed(void);

extern void bgp_lp_event_chunk(uint32_t first, uint32_t last);
/*
 * bgpd's two sessions to zebra share fate: down at the loss of both (every
 * label invalidated, every queued grant cancelled, the chunks gone), up
 * when both are back (see bgp_labelpool.c).
 */
extern void bgp_lp_event_zebra_down(void);
extern void bgp_lp_event_zebra_up(void);
extern void bgp_lp_vty_init(void);

struct bgp_label_per_nexthop_cache;
PREDECL_RBTREE_UNIQ(bgp_label_per_nexthop_cache);

extern int
bgp_label_per_nexthop_cache_cmp(const struct bgp_label_per_nexthop_cache *a,
				const struct bgp_label_per_nexthop_cache *b);

struct bgp_label_per_nexthop_cache {

	/* RB-tree entry. */
	struct bgp_label_per_nexthop_cache_item entry;

	/* the nexthop is the key of the list */
	struct prefix nexthop;

	/*
	 * With the nexthop, the interface it is reached through: the key is
	 * the adjacency (one address on two interfaces, a link-local one
	 * say, is two entries). IFINDEX_INTERNAL for a resolution that
	 * names no interface.
	 */
	ifindex_t ifindex;

	/* calculated label */
	mpls_label_t label;

	/*
	 * The label zebra was told for the next hop
	 * (ZEBRA_MPLS_LABELS_ADD), MPLS_INVALID_LABEL while none: what the
	 * removal and a change of the next hop take back or replace. A label
	 * is installed only for a source whose export is on.
	 */
	mpls_label_t zebra_label;

	/* number of path_vrfs */
	unsigned int path_count;

	/* back pointer to bgp instance */
	struct bgp *to_bgp;

	/* copy a nexthop resolution from bgp nexthop tracking
	 * used to extract the interface nexthop
	 */
	struct nexthop *nh;

	/* list of path_vrfs using it */
	LIST_HEAD(path_lists, bgp_path_info) paths;

	time_t last_update;

	/* Back pointer to the cache tree this entry belongs to. */
	struct bgp_label_per_nexthop_cache_head *tree;
};

DECLARE_RBTREE_UNIQ(bgp_label_per_nexthop_cache,
		    struct bgp_label_per_nexthop_cache, entry,
		    bgp_label_per_nexthop_cache_cmp);

void bgp_label_per_nexthop_free(struct bgp_label_per_nexthop_cache *blnc);

struct bgp_label_per_nexthop_cache *
bgp_label_per_nexthop_new(struct bgp_label_per_nexthop_cache_head *tree, struct prefix *nexthop,
			  ifindex_t ifindex);
struct bgp_label_per_nexthop_cache *
bgp_label_per_nexthop_find(struct bgp_label_per_nexthop_cache_head *tree, struct prefix *nexthop,
			   ifindex_t ifindex);
void bgp_label_per_nexthop_init(void);
#endif /* _FRR_BGP_LABELPOOL_H */
