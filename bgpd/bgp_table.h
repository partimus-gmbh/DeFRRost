// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP routing table
 * Copyright (C) 1998, 2001 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_TABLE_H
#define _QUAGGA_BGP_TABLE_H

#include "mpls.h"
#include "table.h"
#include "bgpd/bgp_rd_entry.h"
#include "bgpd/bgp_rib_key.h"
#include "queue.h"
#include "linklist.h"
#include "typesafe.h"
#include "bgpd.h"
#include "bgp_advertise.h"
#include "bgp_attr_srv6.h"

/* Typesafe hash for bgp_path_info lookup */
PREDECL_HASH(bgp_pi_hash);
/* The tables of the RDs of an RD root, by RD */
PREDECL_RBTREE_UNIQ(bgp_rd_children);

/* What a table is in its instance, set when it is made and never again. */
enum bgp_table_role {
	/* the routes of one level: a one-level RIB, a per-VNI or per-ES table, ... */
	BGP_TABLE_PLAIN = 0,
	/* the top of a two-level RIB or of its static networks: a table per RD */
	BGP_TABLE_RD_ROOT,
	/* the table of one RD under an RD root */
	BGP_TABLE_RD_CHILD,
};

struct bgp_table {
	/* table belongs to this instance */
	struct bgp *bgp;

	enum bgp_table_role role;

	/* afi/safi of this table */
	afi_t afi;
	safi_t safi;

	int lock;

	/* The neighbors' paths of all prefixes in this table (bgp_received_path_find()) */
	struct bgp_pi_hash_head pi_hash;

	/* soft_reconfig_table in progress */
	bool soft_reconfig_init;
	struct event *soft_reconfig_thread;

	/* list of peers on which soft_reconfig_table has to run */
	struct list *soft_reconfig_peers;

	struct route_table *route_table;
	/* read and advanced through bgp_table_version() and bgp_table_next_version() only */
	uint64_t version;

	/*
	 * Of the top table of a two-level RIB (VPN, ENCAP, EVPN) or of its
	 * static networks, an RD root: the tables of its RDs in RD order
	 * (bgp_rd_cmp()), each with one lock of the root's. An RD root has no
	 * route table and no destination.
	 */
	struct bgp_rd_children_head rd_children;

	/*
	 * Of the table of one RD: its place in its root's tree and the root,
	 * borrowed, while the table is in it. NULL from the moment the table
	 * is taken out (bgp_rd_table_detach()): a detached table reaches no
	 * root.
	 */
	struct bgp_rd_children_item rd_item;
	struct bgp_table *rd_root;

	/*
	 * Of the table of one RD: the holds on it beyond its root's, each with
	 * a lock of the table (bgp_rd_table_hold()). The table goes from its
	 * root only without a hold.
	 */
	uint32_t rd_holds;

	/*
	 * Of the table of one RD: the RD, from the table's making to its end,
	 * also once it is detached.
	 */
	struct prefix_rd rd;

	/* on the instance's list of emptied RD tables (bgp->emptied_rd_tables) */
	struct bgp_emptied_rd_tables_item emptied_item;
	/*
	 * The table's owner selects a changed destination itself, at once
	 * (EVPN's tables of a VNI and of an ES): a change of a path marks the
	 * destination with BGP_NODE_SELECT_PENDING, the selection clears it.
	 * Every other table queues the destination (bgp_process()).
	 */
	bool owner_selects;
	/*
	 * No destination of the table waits for the end of a graceful restart
	 * (bgp_dest_set_defer_flag()): the walk of that end does not come to
	 * this table. Set for the table of an ES, whose routes are selected as
	 * they come.
	 */
	bool never_defers;
	/*
	 * Of the MAC and the IP table of a bridge domain: the domain, until its
	 * end. NULL for every other table.
	 */
	struct evpn_bd *evpn_bd;
};

DECLARE_LIST(bgp_emptied_rd_tables, struct bgp_table, emptied_item);

enum bgp_path_selection_reason {
	bgp_path_selection_none,
	bgp_path_selection_first,
	bgp_path_selection_evpn_mobility,
	bgp_path_selection_evpn_immutable,
	bgp_path_selection_evpn_sticky_mac,
	bgp_path_selection_evpn_seq,
	bgp_path_selection_evpn_local_path,
	bgp_path_selection_evpn_non_proxy,
	bgp_path_selection_evpn_lower_ip,
	bgp_path_selection_evpn_lower_mac,
	bgp_path_selection_admin_distance,
	bgp_path_selection_weight,
	bgp_path_selection_local_pref,
	bgp_path_selection_dpath,
	bgp_path_selection_accept_own,
	bgp_path_selection_local_route,
	bgp_path_selection_aigp,
	bgp_path_selection_confed_as_path,
	bgp_path_selection_as_path,
	bgp_path_selection_origin,
	bgp_path_selection_med,
	bgp_path_selection_peer,
	bgp_path_selection_confed,
	bgp_path_selection_igp_metric,
	bgp_path_selection_mpls_over_srv6,
	bgp_path_selection_older,
	bgp_path_selection_router_id,
	bgp_path_selection_cluster_length,
	bgp_path_selection_stale,
	bgp_path_selection_local_configured,
	bgp_path_selection_neighbor_ip,
	bgp_path_selection_source,
	bgp_path_selection_default,
};

struct bgp_dest {
	struct route_node *rn;

	void *info;

	struct bgp_adj_out_rb adj_out;

	struct bgp_adj_in *adj_in;

	/*
	 * The selected path, written by the selections (bgp_dest_select())
	 * and by the reap of the path it names: read through
	 * bgp_dest_selected() and bgp_path_is_selected().
	 */
	struct bgp_path_info *selected;

	STAILQ_ENTRY(bgp_dest) pq;

	/* the entry of the queue to zebra, while there is something to tell */
	struct bgp_bp_install_node *za_inode;
	/*
	 * What zebra was last told to install (za_told, false behind a
	 * withdraw): the table, 0 for the one of the VRF, and of the route of
	 * a host's address the MAC. Not for another EVPN route.
	 */
	union {
		uint32_t za_table;
		struct ethaddr za_mac;
	};

	uint64_t version;

	mpls_label_t local_label;

	struct bgp_ls_nlri *ls_nlri;

	struct bgp_attr_srv6_service *srv6_unicast;

	uint16_t flags;
#define BGP_NODE_PROCESS_SCHEDULED	(1 << 0)
#define BGP_NODE_USER_CLEAR             (1 << 1)
#define BGP_NODE_LABEL_CHANGED          (1 << 2)
#define BGP_NODE_REGISTERED_FOR_LABEL   (1 << 3)
#define BGP_NODE_SELECT_DEFER           (1 << 4)
#define BGP_NODE_FIB_INSTALL_PENDING    (1 << 5)
#define BGP_NODE_FIB_INSTALLED          (1 << 6)
#define BGP_NODE_LABEL_REQUESTED        (1 << 7)
#define BGP_NODE_SOFT_RECONFIG (1 << 8)
#define BGP_NODE_PROCESS_CLEAR		(1 << 9)
/* no destination, a mark in the selection queue: bgp_process_mark() */
#define BGP_NODE_MARK			(1 << 10)
#define BGP_NODE_NHT_RESOLVED_NODE	(1 << 12)
#define BGP_NODE_ZEBRA_ANNOUNCE_EARLY	(1 << 13)
#define BGP_NODE_SELECT_PENDING		(1 << 14)

	bool za_told;
	/* and whether the binding of the address to za_mac was immutable */
	bool za_immutable;

	struct bgp_addpath_node_data tx_addpath;

	enum bgp_path_selection_reason reason;

	/* Multipath information */
	struct bgp_path_info_mpath *mpath;
};

DECLARE_LIST(zebra_announce, struct bgp_bp_install_node, zai);

/*
 * The selection of dest waits for the end of a graceful restart, or no
 * longer: the mark BGP_NODE_SELECT_DEFER of dest and the count of its table's
 * instance and family (gr_deferred) change in these two functions only, so
 * the count is the number of marked destinations. The wait of the family ends
 * when it is 0. bgp_dest_free() takes a marked destination out, whichever way
 * its last lock goes.
 */
extern void bgp_dest_defer(struct bgp_dest *dest);
extern void bgp_dest_defer_end(struct bgp_dest *dest);

/*
 * bgp_table_iter_t
 *
 * Structure that holds state for iterating over a bgp table.
 */
typedef struct bgp_table_iter_t_ {
	struct bgp_table *table;
	route_table_iter_t rt_iter;
} bgp_table_iter_t;

/* A plain table, see enum bgp_table_role. */
extern struct bgp_table *bgp_table_init(struct bgp *bgp, afi_t afi, safi_t safi);
/* The top table of a two-level RIB or of its static networks. */
extern struct bgp_table *bgp_rd_root_init(struct bgp *bgp, afi_t afi, safi_t safi);
/*
 * Take the table of an RD out of its root and give back the root's lock:
 * the one end of the attachment (bgp_rd_entry_step() decides it).
 */
extern void bgp_rd_table_detach(struct bgp_table *table);
/* the most emptied RD tables that one event of their release takes */
#define BGP_RD_TABLES_RELEASE_MAX BGP_RD_ENTRY_RELEASE_BUDGET
extern void bgp_rd_tables_release_stop(struct bgp *bgp);
extern void bgp_rd_tables_release_fini(struct bgp *bgp);

/*
 * The table of the RD prd under root, an RD root, NULL if root has none.
 * Borrowed: valid in the event of the lookup, the release of an emptied
 * table runs in an event of its own.
 */
extern struct bgp_table *bgp_rd_table_lookup(struct bgp_table *root, const struct prefix_rd *prd);
/*
 * The table of the RD prd under root, made and put into root if it has
 * none, empty or not. It comes with a hold of the caller: give it back
 * with bgp_rd_table_release(), also when the caller made nothing in it.
 */
extern struct bgp_table *bgp_rd_table_get(struct bgp_table *root, const struct prefix_rd *prd);
/*
 * A hold on the table of an RD in its root, across events: the table
 * stays in its root while held, and stays readable, its RD too, after the
 * end of the instance took it out. bgp_table_lock() on such a table is
 * the same hold.
 *
 * A hold keeps the table, not its instance: the give back and the end of
 * the table read the instance (its state, its Add-Path and BGP-LS data).
 * So a holder gives its hold back while the instance is there: a walker
 * within its call, queued work before the end of the instance cancels it,
 * and a holder that can outlive the instance's end holds the instance too,
 * as a leaked path's parent does (bgp_path_info_leak_parent_set()). The
 * instance counts the holds and refuses to be freed with one left.
 */
extern void bgp_rd_table_hold(struct bgp_table *table);
/* Give back a hold: the table may go, in the release event or at once. */
extern void bgp_rd_table_release(struct bgp_table *table);
/* The tables of the RDs in root, an RD root, emptied ones not yet released included. */
extern unsigned long bgp_rd_tables_count(const struct bgp_table *root);

/*
 * A walk over the destinations of a table: a one-level table, or the RD
 * root of a two-level RIB, in RD order and then in the order of the table
 * of each RD. It holds its current destination with a lock and, under an
 * RD root, the table of its current RD with a hold: the caller borrows
 * both. The successor is found from the held current when the walk moves
 * on: a destination or an RD added after it is visited, one added before
 * it is not, and removing any other leaves it no dangling step. The table
 * of an RD without a route node is stepped over. bgp_rib_iter_done()
 * gives back what it holds, after an early exit too, and may be called
 * again. A walk never spans the end of its instance: across events it
 * keeps what it holds, or saves its key (bgp_rib_iter_save()) and goes on
 * with bgp_rib_resume().
 *
 *	struct bgp_rib_iter it;
 *
 *	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it))
 *		...
 *	bgp_rib_iter_done(&it);
 */
struct bgp_rib_iter {
	struct bgp_table *table;
	struct bgp_table *rd_table;
	struct bgp_dest *dest;
};

extern struct bgp_dest *bgp_rib_first(struct bgp_rib_iter *it, struct bgp_table *table);
extern struct bgp_dest *bgp_rib_next(struct bgp_rib_iter *it);
extern void bgp_rib_iter_done(struct bgp_rib_iter *it);
/* The key of the walk's current destination, unset at the end of the walk. */
extern void bgp_rib_iter_save(const struct bgp_rib_iter *it, struct bgp_rib_key *key);
extern void bgp_rib_key_free(struct bgp_rib_key *key);
extern void bgp_rib_key_copy(struct bgp_rib_key *key, const struct bgp_rib_key *from);
/*
 * Where the walk stands against key, a set key of the same RIB, in the order of the
 * walk: below 0 before it, 0 at it, above 0 behind it.
 */
extern int bgp_rib_iter_cmp(const struct bgp_rib_iter *it, const struct bgp_rib_key *key);
/*
 * Go on with a walk of table from key: at the key's destination if it is
 * still there and mode is BGP_RIB_RESUME_AT, else at the first one after
 * it. NULL for an unset key.
 */
extern struct bgp_dest *bgp_rib_resume(struct bgp_rib_iter *it, struct bgp_table *table,
				       const struct bgp_rib_key *key, enum bgp_rib_resume mode);

/*
 * A walk over the tables of the RDs of an RD root that have a route node,
 * in RD order. It holds its current table, the caller borrows it, with
 * the rules of struct bgp_rib_iter.
 */
struct bgp_rd_iter {
	struct bgp_table *rd_table;
};

extern struct bgp_table *bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root);
extern struct bgp_table *bgp_rd_next(struct bgp_rd_iter *it);
extern void bgp_rd_iter_done(struct bgp_rd_iter *it);

/*
 * For the end of an instance only: every table of an RD in root, empty
 * ones too, given to fn (if not NULL) and then taken out of root. A table
 * still held stays readable to its holders and goes with the last hold.
 */
extern void bgp_rd_tables_teardown(struct bgp_table *root,
				   void (*fn)(struct bgp_table *rd_table, void *arg), void *arg);

/*
 * A RIB of safi has a table per RD under its top table. Read where the
 * tables of an instance are made: a table tells its role itself after.
 */
static inline bool bgp_safi_two_level(safi_t safi)
{
	return safi == SAFI_MPLS_VPN || safi == SAFI_ENCAP || safi == SAFI_EVPN;
}

/* Whether table is the top of a two-level RIB or of its static networks. */
static inline bool bgp_table_rd_root(const struct bgp_table *table)
{
	return table && table->role == BGP_TABLE_RD_ROOT;
}

/* The table of one RD under an RD root. */
static inline bool bgp_table_rd_child(const struct bgp_table *table)
{
	return table && table->role == BGP_TABLE_RD_CHILD;
}

/* The order of the RDs under an RD root: the order of its walks. */
static inline int bgp_rd_cmp(const struct prefix_rd *a, const struct prefix_rd *b)
{
	return memcmp(a->val, b->val, sizeof(a->val));
}

static inline int bgp_rd_children_cmp(const struct bgp_table *a, const struct bgp_table *b)
{
	return bgp_rd_cmp(&a->rd, &b->rd);
}

DECLARE_RBTREE_UNIQ(bgp_rd_children, struct bgp_table, rd_item, bgp_rd_children_cmp);

/*
 * An RD root holds the tables of its RDs, no destination: it is read
 * through the accessors and walks of the RD tables above, never as a table
 * of destinations.
 */
#define bgp_table_dest_guard(table) assert(!bgp_table_rd_root(table))

/*
 * The tables of the routes a receiver of the wire family afi/safi of bgp
 * is sent, each with the SAFI of the RIB it is part of: the RIB of the
 * family (bgp_rib_safi()), of a two-level RIB the table of each RD (none
 * while it holds no RD); of labeled unicast, the RIB of labeled unicast
 * after the unicast one (a receiver gets a prefix of the two from the RIB
 * bgp_lu_out_owner() names). fn runs on each until it returns true, and
 * the walk returns true then.
 */
typedef bool (*bgp_family_table_fn)(struct bgp_table *table, safi_t rib_safi, void *arg);
extern bool bgp_family_tables_walk(struct bgp *bgp, afi_t afi, safi_t safi, bgp_family_table_fn fn,
				   void *arg);
extern void bgp_table_lock(struct bgp_table *rt);
extern void bgp_table_unlock(struct bgp_table *rt);
extern void bgp_table_finish(struct bgp_table **table);
extern struct bgp_dest *bgp_dest_unlock_node(struct bgp_dest *dest);
extern struct bgp_dest *bgp_dest_lock_node(struct bgp_dest *dest);
extern const char *bgp_dest_get_prefix_str(struct bgp_dest *dest);

static inline void _bgp_dest_auto_unlock(struct bgp_dest **dest)
{
	if (*dest)
		bgp_dest_unlock_node(*dest);
}

/*
 * BGP_DEST_AUTOUNLOCK
 *
 * Declaration attribute for a dest reference that is released on every exit
 * from the enclosing scope, so that early returns and gotos cannot leak it:
 *
 *	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = bgp_node_lookup(table, p);
 *
 * It also covers a table walk that is left early, which route_next() does
 * not do for you - it only releases the current dest when it advances:
 *
 *	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
 *
 *	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
 *		if (found)
 *			return x;	// releases the current dest
 *	}
 *					// walk ended, dest is NULL, no-op
 *
 * Three rules come with it.  Always give the variable an initialiser, even
 * if that is just NULL - the cleanup handler runs on every exit from the
 * scope, including one taken before the first assignment.  Do not also call
 * bgp_dest_unlock_node() on the variable - that would unlock it twice.  And
 * do not use it for a reference that has to outlive the scope, i.e. one
 * that is returned to the caller or stored somewhere.
 */
#define BGP_DEST_AUTOUNLOCK __attribute__((cleanup(_bgp_dest_auto_unlock)))

/*
 * bgp_dest_from_rnode
 *
 * Returns the bgp_dest structure corresponding to a route_node.
 */
static inline struct bgp_dest *bgp_dest_from_rnode(struct route_node *rnode)
{
	return (rnode && rnode->info) ? (struct bgp_dest *)rnode->info : NULL;
}

/*
 * bgp_dest_to_rnode
 *
 * Returns the route_node structure corresponding to a bgp_dest.
 */
static inline struct route_node *bgp_dest_to_rnode(const struct bgp_dest *dest)
{
	return dest ? dest->rn : NULL;
}

/*
 * bgp_dest_table
 *
 * Returns the bgp_table that the given dest is in.
 */
static inline struct bgp_table *bgp_dest_table(struct bgp_dest *dest)
{
	return route_table_get_info(bgp_dest_to_rnode(dest)->table);
}

/*
 * bgp_dest_parent_nolock
 *
 * Gets the parent dest of the given node without locking it.
 */
static inline struct bgp_dest *bgp_dest_parent_nolock(struct bgp_dest *dest)
{
	struct route_node *rn = bgp_dest_to_rnode(dest)->parent;

	while (rn && !rn->info)
		rn = rn->parent;

	return bgp_dest_from_rnode(rn);
}

/*
 * bgp_table_top_nolock
 *
 * Gets the top dest in the table without locking it: the walk past the
 * nodes without a destination takes no lock either.
 *
 * @see bgp_table_top
 */
static inline struct bgp_dest *
bgp_table_top_nolock(const struct bgp_table *const table)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_top_nolock(table->route_table);
	while (rn && !rn->info)
		rn = route_next_nolock(rn);
	return rn ? rn->info : NULL;
}

/*
 * bgp_table_top
 */
static inline struct bgp_dest *
bgp_table_top(const struct bgp_table *const table)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_top(table->route_table);

	while (rn && !rn->info)
		rn = route_next(rn);
	return rn ? rn->info : NULL;
}

/*
 * bgp_route_next
 */
static inline struct bgp_dest *bgp_route_next(struct bgp_dest *dest)
{
	struct route_node *rn;

	bgp_table_dest_guard(bgp_dest_table(dest));
	rn = route_next(bgp_dest_to_rnode(dest));

	while (rn && !rn->info)
		rn = route_next(rn);
	return bgp_dest_from_rnode(rn);
}

/*
 * bgp_route_next_until
 */
static inline struct bgp_dest *bgp_route_next_until(struct bgp_dest *dest,
						    struct bgp_dest *limit)
{
	struct route_node *rnode;

	bgp_table_dest_guard(bgp_dest_table(dest));
	rnode = route_next_until(bgp_dest_to_rnode(dest),
			bgp_dest_to_rnode(limit));

	while (rnode && !rnode->info)
		rnode = route_next_until(rnode, bgp_dest_to_rnode(limit));

	return bgp_dest_from_rnode(rnode);
}

/*
 * bgp_node_get
 */
static inline struct bgp_dest *bgp_node_get(struct bgp_table *const table,
					    const struct prefix *p)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_node_get(table->route_table, p);

	if (!rn->info) {
		struct bgp_dest *dest = XCALLOC(MTYPE_BGP_NODE,
						sizeof(struct bgp_dest));

		RB_INIT(bgp_adj_out_rb, &dest->adj_out);
		route_node_set_info(rn, dest);
		dest->rn = rn;
	}
	return rn->info;
}

/*
 * bgp_node_lookup
 */
static inline struct bgp_dest *
bgp_node_lookup(const struct bgp_table *const table, const struct prefix *p)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_node_lookup(table->route_table, p);

	return bgp_dest_from_rnode(rn);
}

/*
 * bgp_node_match
 */
static inline struct bgp_dest *bgp_node_match(const struct bgp_table *table,
					      const struct prefix *p)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_node_match(table->route_table, p);

	return bgp_dest_from_rnode(rn);
}

static inline unsigned long bgp_table_count(const struct bgp_table *const table)
{
	bgp_table_dest_guard(table);
	return route_table_info_count(table->route_table);
}

/*
 * bgp_table_get_next
 */
static inline struct bgp_dest *bgp_table_get_next(const struct bgp_table *table,
						  const struct prefix *p)
{
	struct route_node *rn;

	bgp_table_dest_guard(table);
	rn = route_table_get_next(table->route_table, p);

	while (rn && !rn->info)
		rn = route_next(rn);
	return bgp_dest_from_rnode(rn);
}

/*
 * The table whose counter numbers the changes of table's destinations. A
 * two-level RIB has one counter, in its top table, for the destinations of
 * all its RDs: a subgroup's version is the highest number it has handled
 * in the whole RIB, and the table of an RD goes and is made again with its
 * routes, while the numbers of the RIB must only grow. Every other table,
 * and the table of an RD once it is out of its root, numbers its own
 * destinations.
 */
static inline struct bgp_table *bgp_table_version_owner(struct bgp_table *table)
{
	if (table->rd_root)
		return table->rd_root;
	return table;
}

/* This would benefit from a real atomic operation...
 * until then. */
static inline uint64_t bgp_table_next_version(struct bgp_table *table)
{
	return ++bgp_table_version_owner(table)->version;
}

/* The highest number given to a change of the table's destinations. */
static inline uint64_t bgp_table_version(struct bgp_table *table)
{
	return bgp_table_version_owner(table)->version;
}

/*
 * Walk the destinations at or below the prefix p, in the order of
 * bgp_route_next():
 *
 *	for (dest = bgp_table_subtree_first(table, p); dest;
 *	     dest = bgp_table_subtree_next(dest, p))
 *
 * The root of the subtree, and any node between it and a destination, can
 * be a trie node that holds no destination: the walk goes through them.
 * Each call returns its destination locked and releases the one it was
 * given. A unique-mode table has no subtree: the walk is p itself, if it
 * is in the table.
 */
struct bgp_dest *bgp_table_subtree_first(const struct bgp_table *table, const struct prefix *p);
struct bgp_dest *bgp_table_subtree_next(struct bgp_dest *dest, const struct prefix *p);

static inline struct bgp_aggregate *
bgp_dest_get_bgp_aggregate_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void
bgp_dest_set_bgp_aggregate_info(struct bgp_dest *dest,
				struct bgp_aggregate *aggregate)
{
	dest->info = aggregate;
}

static inline struct bgp_distance *
bgp_dest_get_bgp_distance_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_distance_info(struct bgp_dest *dest,
						  struct bgp_distance *distance)
{
	dest->info = distance;
}

static inline struct bgp_static *
bgp_dest_get_bgp_static_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_static_info(struct bgp_dest *dest,
						struct bgp_static *bgp_static)
{
	dest->info = bgp_static;
}

static inline struct bgp_connected_ref *
bgp_dest_get_bgp_connected_ref_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void
bgp_dest_set_bgp_connected_ref_info(struct bgp_dest *dest,
				    struct bgp_connected_ref *bc)
{
	dest->info = bc;
}

static inline struct bgp_nexthop_cache *
bgp_dest_get_bgp_nexthop_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_nexthop_info(struct bgp_dest *dest,
						 struct bgp_nexthop_cache *bnc)
{
	dest->info = bnc;
}

static inline struct bgp_path_info *
bgp_dest_get_bgp_path_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_path_info(struct bgp_dest *dest,
					      struct bgp_path_info *bi)
{
	dest->info = bi;
}

/* The selected path of dest, NULL where it has none. */
static inline struct bgp_path_info *bgp_dest_selected(const struct bgp_dest *dest)
{
	return dest ? dest->selected : NULL;
}

static inline struct bgp_eoiu_info *bgp_dest_get_bgp_eoiu_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_eoiu_info(struct bgp_dest *dest, struct bgp_eoiu_info *eoiu_info)
{
	dest->info = eoiu_info;
}

static inline struct bgp_table *
bgp_dest_get_bgp_table_info(struct bgp_dest *dest)
{
	return dest ? dest->info : NULL;
}

static inline void bgp_dest_set_bgp_table_info(struct bgp_dest *dest,
					       struct bgp_table *table)
{
	dest->info = table;
}

static inline bool bgp_dest_has_bgp_path_info_data(struct bgp_dest *dest)
{
	return dest ? !!dest->info : false;
}

static inline const struct prefix *bgp_dest_get_prefix(const struct bgp_dest *dest)
{
	return dest ? &dest->rn->p : NULL;
}

/*
 * The RD of the table that holds dest: in a two-level RIB or its static
 * networks the RD of the destination, NULL for a destination of any other
 * table (a one-level RIB, the per-VNI and per-ES tables of EVPN).
 */
static inline const struct prefix_rd *bgp_dest_rd(const struct bgp_dest *dest)
{
	const struct bgp_table *table;

	if (!dest)
		return NULL;
	table = route_table_get_info(dest->rn->table);
	return bgp_table_rd_child(table) ? &table->rd : NULL;
}

static inline unsigned int bgp_dest_get_lock_count(const struct bgp_dest *dest)
{
	return dest ? dest->rn->lock : 0;
}

#ifdef _FRR_ATTRIBUTE_PRINTFRR
#pragma FRR printfrr_ext "%pBD"  (struct bgp_dest *)
#endif

#endif /* _QUAGGA_BGP_TABLE_H */
