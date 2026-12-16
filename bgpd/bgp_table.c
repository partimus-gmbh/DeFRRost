// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP routing table
 * Copyright (C) 1998, 2001 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "prefix.h"
#include "memory.h"
#include "sockunion.h"
#include "queue.h"
#include "filter.h"
#include "command.h"
#include "printfrr.h"
#include "frrevent.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgp_addpath.h"
#include "bgp_trace.h"
#include "bgp_mpath.h"
#include "bgp_ls.h"
#include "bgp_srv6.h"

void bgp_table_lock(struct bgp_table *rt)
{
	rt->lock++;
}

void bgp_table_unlock(struct bgp_table *rt)
{
	assert(rt->lock > 0);
	rt->lock--;

	if (rt->lock != 0) {
		return;
	}

	/* Cleanup pi_hash in bgp_table */
	bgp_pi_hash_fini(&rt->pi_hash);

	route_table_finish(rt->route_table);
	rt->route_table = NULL;

	XFREE(MTYPE_BGP_TABLE, rt);
}

void bgp_table_finish(struct bgp_table **rt)
{
	if (*rt != NULL) {
		bgp_table_unlock(*rt);
		*rt = NULL;
	}
}

/*
 * bgp_dest_lock_node
 */
struct bgp_dest *bgp_dest_lock_node(struct bgp_dest *dest)
{
	frrtrace(1, frr_bgp, bgp_dest_lock, dest);
	struct route_node *rn = route_lock_node(bgp_dest_to_rnode(dest));

	return bgp_dest_from_rnode(rn);
}

/*
 * bgp_dest_get_prefix_str
 */
const char *bgp_dest_get_prefix_str(struct bgp_dest *dest)
{
	const struct prefix *p = NULL;
	static char str[PREFIX_STRLEN] = {0};

	p = bgp_dest_get_prefix(dest);
	if (p)
		return prefix2str(p, str, sizeof(str));

	return NULL;
}

/*
 * bgp_dest_unlock_node
 */
inline struct bgp_dest *bgp_dest_unlock_node(struct bgp_dest *dest)
{
	frrtrace(1, frr_bgp, bgp_dest_unlock, dest);
	bgp_delete_listnode(dest);
	struct route_node *rn = bgp_dest_to_rnode(dest);

	if (rn->lock == 1) {
		struct bgp_table *rt = bgp_dest_table(dest);


		if (rt->bgp) {
			bgp_addpath_free_node_data(&rt->bgp->tx_addpath,
						   &dest->tx_addpath, rt->afi,
						   rt->safi);
		}

		/* Free mpath if exists */
		if (dest->mpath)
			bgp_path_info_mpath_free(&dest->mpath);

		if (dest->ls_nlri) {
			if (rt->bgp && rt->bgp->ls_info)
				bgp_ls_nlri_hash_del(&rt->bgp->ls_info->nlri_hash, dest->ls_nlri);
			bgp_ls_nlri_free(dest->ls_nlri);
		}

		/*
		 * Release any SRv6 unicast prefix-sid descriptor still
		 * attached to this dest before the dest itself is freed.
		 * Normally bgp_cleanup_table() reaps these at instance
		 * teardown, but a dest can also be freed mid-run when its
		 * last path is reaped (e.g. peer flap, route withdrawal),
		 * which bypasses the cleanup walk and leaks the descriptor.
		 */
		if (dest->srv6_unicast)
			bgp_srv6_unicast_unregister_route(dest);

		XFREE(MTYPE_BGP_NODE, dest);
		dest = NULL;
		route_node_set_info(rn, NULL);
	}
	route_unlock_node(rn);

	return dest;
}

static void bgp_rd_table_emptied(struct bgp_table *table);

/*
 * bgp_node_destroy
 */
static void bgp_node_destroy(route_table_delegate_t *delegate,
			     struct route_table *table, struct route_node *node)
{
	struct bgp_dest *dest;
	struct bgp_table *rt;
	dest = bgp_dest_from_rnode(node);
	rt = table->info;
	if (dest) {
		if (rt->bgp) {
			bgp_addpath_free_node_data(&rt->bgp->tx_addpath,
						   &dest->tx_addpath,
						   rt->afi, rt->safi);
		}

		/* Free mpath if exists */
		if (dest->mpath)
			bgp_path_info_mpath_free(&dest->mpath);

		/*
		 * As in bgp_dest_unlock_node_debug(), make sure any
		 * lingering SRv6 unicast descriptor is released before
		 * the dest itself goes away.  This path is hit when a
		 * route_table is force-finished (e.g. via
		 * bgp_table_finish() during instance teardown) while
		 * one or more dests still carry their dest->srv6_unicast
		 * pointer.
		 */
		if (dest->srv6_unicast)
			bgp_srv6_unicast_unregister_route(dest);

		XFREE(MTYPE_BGP_NODE, dest);
		route_node_set_info(node, NULL);
	}

	if (node->p.family == AF_FLOWSPEC)
		prefix_flowspec_ptr_free(&node->p);

	XFREE(MTYPE_ROUTE_NODE, node);

	/*
	 * The table of an RD lost its last node: the table and the RD's node
	 * may go. route_node_delete() counts the node out before it calls
	 * this; route_table_free() runs on a table without a lock. Nothing is
	 * freed here and the route table is not changed: the table only goes
	 * on a list.
	 */
	if (rt && rt->rd_dest && rt->lock > 0 && !route_table_count(table))
		bgp_rd_table_emptied(rt);
}

/*
 * Detach the table that a node of a two-level table holds (the table of an
 * RD) from the node and give back the node's lock that the table held: the
 * one place that ends the attachment, so that the table's pointer to its
 * node ends with it. The table goes with the hold unless someone else
 * holds a lock on it. Returns what bgp_dest_unlock_node() returns for the
 * node.
 */
struct bgp_dest *bgp_dest_table_detach(struct bgp_dest *pdest)
{
	struct bgp_table *table = bgp_dest_get_bgp_table_info(pdest);

	table->rd_dest = NULL;
	bgp_dest_set_bgp_table_info(pdest, NULL);
	bgp_table_finish(&table);
	return bgp_dest_unlock_node(pdest);
}

/*
 * Whether bgp's emptied RD tables are left to the end of the instance: once
 * it is deleted (bgp_delete()) or the process ends, bgp_cleanup_routes()
 * and bgp_free() release the rest.
 */
static bool bgp_rd_tables_end(const struct bgp *bgp)
{
	return bm->terminating || CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

/*
 * Release the emptied tables of RDs of bgp, with their RDs' nodes, the way
 * bgp_cleanup_routes() releases them at the end of the instance. A table
 * goes when it is still attached, still has no node and its RD's node is
 * locked by the table's hold alone. Any other table only loses the list's
 * lock: it filled again, it was detached meanwhile, or someone else holds
 * its RD's node (a BMP sync position, the parent of a leaked path). Such a
 * holder gives its lock back with bgp_rd_dest_unlock_node(), which puts
 * the table on the list again. An event of its own: a walker of an RD's
 * table may empty it and still read the table or the RD's node before it
 * moves on. One event takes at most BGP_RD_TABLES_RELEASE_MAX tables and
 * schedules itself again for the rest, so that a bulk withdrawal does not
 * hold up the events behind it.
 */
static void bgp_rd_tables_release(struct event *event)
{
	struct bgp *bgp = EVENT_ARG(event);
	struct bgp_table *table;
	struct bgp_dest *pdest;
	unsigned int taken;

	for (taken = 0; taken < BGP_RD_TABLES_RELEASE_MAX; taken++) {
		table = bgp_emptied_rd_tables_pop(&bgp->emptied_rd_tables);
		if (!table)
			return;
		pdest = table->rd_dest;
		if (pdest && !route_table_count(table->route_table) &&
		    bgp_dest_get_lock_count(pdest) == 1)
			bgp_dest_table_detach(pdest);
		bgp_table_unlock(table);
	}
	if (bgp_emptied_rd_tables_count(&bgp->emptied_rd_tables))
		event_add_event(bm->master, bgp_rd_tables_release, bgp, 0,
				&bgp->t_emptied_rd_tables);
}

/*
 * The table of an RD lost its last node: it goes on bgp's list (once, with
 * a lock of the list, so that it outlives its place there whatever happens
 * to its RD's node) and the release is scheduled. Not once the instance
 * ends (bgp_rd_tables_end()).
 */
static void bgp_rd_table_emptied(struct bgp_table *table)
{
	struct bgp *bgp = table->bgp;

	if (!bgp || bgp_rd_tables_end(bgp))
		return;
	if (!bgp_emptied_rd_tables_anywhere(table)) {
		bgp_table_lock(table);
		bgp_emptied_rd_tables_add_tail(&bgp->emptied_rd_tables, table);
	}
	event_add_event(bm->master, bgp_rd_tables_release, bgp, 0, &bgp->t_emptied_rd_tables);
}

/*
 * The table of the RD whose node is pdest, if pdest is the node of an RD
 * in the RIB of a two-level family with its table attached; else NULL.
 */
static struct bgp_table *bgp_rd_dest_table(struct bgp_dest *pdest)
{
	struct bgp_table *top = bgp_dest_table(pdest);
	struct bgp_table *table;

	if (!bgp_table_rd_root(top) || !top->bgp || top->afi >= AFI_MAX || top->safi >= SAFI_MAX ||
	    top->bgp->rib[top->afi][top->safi] != top)
		return NULL;
	table = bgp_dest_get_bgp_table_info(pdest);
	return table && table->rd_dest == pdest ? table : NULL;
}

/*
 * Give back a lock on pdest that a holder kept beyond the event it took it
 * in, and, where pdest is the node of an RD whose table has no node, put
 * the table on the list again: the release may have passed it over while
 * the lock was held. The table's own hold keeps pdest through the unlock.
 * For the holders only, not for every unlock of a node. Returns what
 * bgp_dest_unlock_node() returns.
 */
struct bgp_dest *bgp_rd_dest_unlock_node(struct bgp_dest *pdest)
{
	struct bgp_table *table = bgp_rd_dest_table(pdest);

	if (!table)
		return bgp_dest_unlock_node(pdest);
	bgp_dest_unlock_node(pdest);
	if (!route_table_count(table->route_table))
		bgp_rd_table_emptied(table);
	return pdest;
}

/* The event is cancelled and each table on bgp's list loses the list's lock. */
static void bgp_rd_tables_drop(struct bgp *bgp)
{
	struct bgp_table *table;

	event_cancel(&bgp->t_emptied_rd_tables);
	while ((table = bgp_emptied_rd_tables_pop(&bgp->emptied_rd_tables)))
		bgp_table_unlock(table);
}

/*
 * For bgp_delete(): an instance that ends releases no emptied RD table
 * from here on and the list takes none (bgp_rd_table_emptied()),
 * bgp_cleanup_routes() releases them all.
 */
void bgp_rd_tables_release_stop(struct bgp *bgp)
{
	if (bgp_rd_tables_end(bgp))
		bgp_rd_tables_drop(bgp);
}

/* For bgp_free(): no table stays on the list of a freed instance. */
void bgp_rd_tables_release_fini(struct bgp *bgp)
{
	bgp_rd_tables_drop(bgp);
	bgp_emptied_rd_tables_fini(&bgp->emptied_rd_tables);
}

/*
 * Function vector to customize the behavior of the route table
 * library for BGP route tables.
 */
route_table_delegate_t bgp_table_delegate = { .create_node = route_node_create,
					      .destroy_node = bgp_node_destroy };

static struct bgp_table *bgp_table_make(struct bgp *bgp, afi_t afi, safi_t safi,
					enum bgp_table_role role);

struct bgp_table *bgp_table_init(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp_table_make(bgp, afi, safi, BGP_TABLE_PLAIN);
}

struct bgp_table *bgp_rd_root_init(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return bgp_table_make(bgp, afi, safi, BGP_TABLE_RD_ROOT);
}

struct bgp_table *bgp_rd_child_init(const struct bgp_table *root)
{
	return bgp_table_make(root->bgp, root->afi, root->safi, BGP_TABLE_RD_CHILD);
}

static struct bgp_table *bgp_table_make(struct bgp *bgp, afi_t afi, safi_t safi,
					enum bgp_table_role role)
{
	struct bgp_table *rt;

	rt = XCALLOC(MTYPE_BGP_TABLE, sizeof(struct bgp_table));

	rt->route_table = route_table_init_with_delegate(&bgp_table_delegate);

	/*
	 * The routes of EVPN, FlowSpec and BGP-LS are found by their whole key
	 * only, never by a longest match: a table ordered by prefix_cmp(), not
	 * an IP-oriented trie. A FlowSpec key is a pointer to its NLRI, which
	 * a trie cannot take apart into bits.
	 */
	if (safi == SAFI_EVPN || safi == SAFI_FLOWSPEC || safi == SAFI_BGP_LS)
		route_table_set_unique_mode(rt->route_table);

	/*
	 * Set up back pointer to bgp_table.
	 */
	route_table_set_info(rt->route_table, rt);

	/*
	 * pointer to bgp instance allows working back from bgp_path_info to bgp
	 */
	rt->bgp = bgp;
	rt->role = role;

	bgp_table_lock(rt);
	rt->afi = afi;
	rt->safi = safi;
	bgp_pi_hash_init(&rt->pi_hash);

	return rt;
}

/* Delete the route node from the selection deferral route list */
void bgp_delete_listnode(struct bgp_dest *dest)
{
	const struct route_node *rn = NULL;
	struct bgp_table *table = NULL;
	struct bgp *bgp = NULL;
	afi_t afi;
	safi_t safi;

	/* If the route to be deleted is selection pending, update the
	 * route node in gr_info
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
		table = bgp_dest_table(dest);

		if (table) {
			bgp = table->bgp;
			afi = table->afi;
			safi = table->safi;
		} else
			return;

		rn = bgp_dest_to_rnode(dest);

		if (bgp && rn && rn->lock == 1) {
			/* Delete the route from the selection pending list */
			bgp->gr_info[afi][safi].gr_deferred--;
			UNSET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
		}
	}
}

/*
 * The first destination at rn or after it in walk order, if it lies at or
 * below p, else NULL. Takes over the lock of rn.
 */
static struct bgp_dest *bgp_subtree_dest(struct route_node *rn, const struct prefix *p)
{
	while (rn && !rn->info)
		rn = route_next(rn);

	if (rn && !prefix_match(p, &rn->p)) {
		route_unlock_node(rn);
		return NULL;
	}
	return bgp_dest_from_rnode(rn);
}

struct bgp_dest *bgp_table_subtree_first(const struct bgp_table *table, const struct prefix *p)
{
	struct route_node *rn;

	if (route_table_is_unique_mode(table->route_table))
		return bgp_node_lookup(table, p);

	/* descend to the first node at or below p, with or without info */
	rn = table->route_table->top;
	while (rn && rn->p.prefixlen < p->prefixlen) {
		if (!prefix_match(&rn->p, p))
			return NULL;
		rn = rn->link[prefix_bit(&p->u.prefix, rn->p.prefixlen)];
	}
	if (!rn || !prefix_match(p, &rn->p))
		return NULL;

	route_lock_node(rn);
	return bgp_subtree_dest(rn, p);
}

struct bgp_dest *bgp_table_subtree_next(struct bgp_dest *dest, const struct prefix *p)
{
	struct route_node *rn = bgp_dest_to_rnode(dest);

	if (route_table_is_unique_mode(rn->table)) {
		route_unlock_node(rn);
		return NULL;
	}
	return bgp_subtree_dest(route_next(rn), p);
}

printfrr_ext_autoreg_p("BD", printfrr_bd);
static ssize_t printfrr_bd(struct fbuf *buf, struct printfrr_eargs *ea,
			   const void *ptr)
{
	const struct bgp_dest *dest = ptr;
	const struct prefix *p = bgp_dest_get_prefix(dest);
	char cbuf[PREFIX_STRLEN];

	if (!dest)
		return bputs(buf, "(null)");

#if !defined(DEV_BUILD)
	/* need to get the real length even if buffer too small */
	prefix2str(p, cbuf, sizeof(cbuf));
	return bputs(buf, cbuf);
#else
	return bprintfrr(buf, "%s(%p)", prefix2str(p, cbuf, sizeof(cbuf)), dest);
#endif
}

bool bgp_family_tables_walk(struct bgp *bgp, afi_t afi, safi_t safi, bgp_family_table_fn fn,
			    void *arg)
{
	safi_t rib_safi = bgp_rib_safi(safi);
	struct bgp_table *rib = bgp->rib[afi][rib_safi];
	struct bgp_table *table;
	struct bgp_dest *rd_dest;

	if (bgp_table_rd_root(rib)) {
		for (rd_dest = bgp_table_top(rib); rd_dest; rd_dest = bgp_route_next(rd_dest)) {
			table = bgp_dest_get_bgp_table_info(rd_dest);
			if (table && fn(table, rib_safi, arg)) {
				bgp_dest_unlock_node(rd_dest);
				return true;
			}
		}
	} else if (rib && fn(rib, rib_safi, arg))
		return true;

	if (safi == SAFI_LABELED_UNICAST && bgp->rib[afi][SAFI_LABELED_UNICAST])
		return fn(bgp->rib[afi][SAFI_LABELED_UNICAST], SAFI_LABELED_UNICAST, arg);
	return false;
}
