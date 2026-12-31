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
#include "bgpd/bgp_rd_entry.h"
#include "bgp_addpath.h"
#include "bgp_trace.h"
#include "bgp_mpath.h"
#include "bgp_ls.h"
#include "bgp_srv6.h"

/*
 * The count of the table's references. On the table of an RD it is the
 * root's reference while in its root plus the holds the RD's lifetime
 * decision counts: only that decision's accessors and the root take and
 * drop them there.
 */
static void bgp_table_ref(struct bgp_table *rt)
{
	rt->lock++;
}

static void bgp_table_unref(struct bgp_table *rt)
{
	assert(rt->lock > 0);
	rt->lock--;

	if (rt->lock != 0) {
		return;
	}

	/* Cleanup pi_hash in bgp_table */
	bgp_pi_hash_fini(&rt->pi_hash);

	if (rt->role == BGP_TABLE_RD_ROOT) {
		/* the end of the instance took every table of an RD out */
		assert(!bgp_rd_children_count(&rt->rd_children));
		bgp_rd_children_fini(&rt->rd_children);
	} else {
		route_table_finish(rt->route_table);
		rt->route_table = NULL;
	}

	XFREE(MTYPE_BGP_TABLE, rt);
}

/*
 * A reference beyond the owner's. The table of an RD counts it as a hold
 * (bgp_rd_table_hold()), whoever takes it, so that its lifetime decision
 * sees every reference.
 */
void bgp_table_lock(struct bgp_table *rt)
{
	if (bgp_table_rd_child(rt))
		bgp_rd_table_hold(rt);
	else
		bgp_table_ref(rt);
}

void bgp_table_unlock(struct bgp_table *rt)
{
	if (bgp_table_rd_child(rt))
		bgp_rd_table_release(rt);
	else
		bgp_table_unref(rt);
}

/*
 * The owner's reference: a root's, or a plain table's. The table of an RD
 * has no owner but its root: its root's end detaches it, its holders give
 * back their holds.
 */
void bgp_table_finish(struct bgp_table **rt)
{
	if (*rt != NULL) {
		assert(!bgp_table_rd_child(*rt));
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

static void bgp_dest_defer_count(struct bgp_table *table, struct bgp_dest *dest, bool defer)
{
	uint32_t *deferred = &table->bgp->gr_info[table->afi][table->safi].gr_deferred;

	if (!!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER) == defer)
		return;
	if (defer) {
		SET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
		(*deferred)++;
	} else {
		UNSET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
		(*deferred)--;
	}
}

void bgp_dest_defer(struct bgp_dest *dest)
{
	bgp_dest_defer_count(bgp_dest_table(dest), dest, true);
}

void bgp_dest_defer_end(struct bgp_dest *dest)
{
	bgp_dest_defer_count(bgp_dest_table(dest), dest, false);
}

/*
 * The end of dest, whichever way its last lock goes: given back with
 * bgp_dest_unlock_node(), or by a walk's raw step or the end of its table
 * (bgp_node_destroy()). Everything a destination holds besides its paths
 * is given back here, the destination is freed and its node forgets it.
 */
static void bgp_dest_free(struct bgp_table *rt, struct route_node *rn, struct bgp_dest *dest)
{
	if (rt && rt->bgp) {
		bgp_dest_defer_count(rt, dest, false);
		bgp_addpath_free_node_data(&rt->bgp->tx_addpath, &dest->tx_addpath, rt->afi,
					   rt->safi);
	}

	/* Free mpath if exists */
	if (dest->mpath)
		bgp_path_info_mpath_free(&dest->mpath);

	if (dest->ls_nlri) {
		if (rt && rt->bgp && rt->bgp->ls_info)
			bgp_ls_nlri_drop(rt->bgp->ls_info, dest->ls_nlri);
		else
			bgp_ls_nlri_free(dest->ls_nlri);
	}

	/*
	 * Release any SRv6 unicast prefix-sid descriptor still attached to
	 * this dest before the dest itself is freed: a dest can be freed
	 * mid-run when its last path is reaped (e.g. peer flap, route
	 * withdrawal) or when its table is force-finished at the end of an
	 * instance, which bypasses the cleanup walk.
	 */
	if (dest->srv6_unicast)
		bgp_srv6_unicast_unregister_route(dest);

	XFREE(MTYPE_BGP_NODE, dest);
	route_node_set_info(rn, NULL);
}

/*
 * bgp_dest_unlock_node
 */
inline struct bgp_dest *bgp_dest_unlock_node(struct bgp_dest *dest)
{
	frrtrace(1, frr_bgp, bgp_dest_unlock, dest);
	struct route_node *rn = bgp_dest_to_rnode(dest);

	if (rn->lock == 1) {
		bgp_dest_free(bgp_dest_table(dest), rn, dest);
		dest = NULL;
	}
	route_unlock_node(rn);

	return dest;
}

static void bgp_rd_table_node_gone(struct bgp_table *table);
static struct bgp_table *bgp_rd_child_init(const struct bgp_table *root,
					   const struct prefix_rd *prd);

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
	if (dest)
		bgp_dest_free(rt, node, dest);

	if (node->p.family == AF_FLOWSPEC)
		prefix_flowspec_ptr_free(&node->p);

	XFREE(MTYPE_ROUTE_NODE, node);

	/*
	 * A node of the table of an RD went: the table may be listed for the
	 * release. route_node_delete() counts the node out before it calls
	 * this; route_table_free() runs on a table without a lock. Nothing is
	 * freed here and the route table is not changed.
	 */
	if (rt && rt->rd_root && rt->lock > 0)
		bgp_rd_table_node_gone(rt);
}

void bgp_rd_table_detach(struct bgp_table *table)
{
	/* the list owns nothing: a listed table is in its root, it leaves the list first */
	if (bgp_emptied_rd_tables_anywhere(table))
		bgp_emptied_rd_tables_del(&table->bgp->emptied_rd_tables, table);
	bgp_rd_children_del(&table->rd_root->rd_children, table);
	table->rd_root = NULL;
	/* the root's reference */
	bgp_table_unref(table);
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
 * The table of an RD as bgp_rd_entry_step() sees it: in its root while the
 * root's tree holds it, its holds counted in it, nodes are its route nodes.
 */
static struct bgp_rd_entry_state bgp_rd_entry_of(const struct bgp_table *table, uint32_t nodes)
{
	struct bgp_rd_entry_state state = {
		.phase = table->rd_root ? BGP_RD_ENTRY_ATTACHED : BGP_RD_ENTRY_DETACHED,
		.listed = bgp_emptied_rd_tables_anywhere(table),
		.nodes = nodes,
		.holds = table->rd_holds,
	};

	return state;
}

static enum bgp_rd_owner_phase bgp_rd_owner_of(const struct bgp_table *table)
{
	if (!table->bgp || bgp_rd_tables_end(table->bgp))
		return BGP_RD_OWNER_ENDING;
	return BGP_RD_OWNER_LIVE;
}

static void bgp_rd_tables_release(struct event *event);
static void bgp_rd_tables_drop(struct bgp *bgp);

/*
 * Do what bgp_rd_entry_step() decided for table, from state, the entry as
 * the step left it. Its list membership and its phase follow from the
 * actions, its holds are kept in the table. The table itself goes with its
 * last lock: the root's goes with the detach, a hold's with the hold.
 */
static void bgp_rd_entry_act(struct bgp_table *table, const struct bgp_rd_entry_state *state,
			     unsigned int actions)
{
	struct bgp *bgp = table->bgp;

	assert(!(actions & BGP_RD_ENTRY_INVALID));
	/* the instance counts the holds on the tables of its RDs */
	if (bgp && state->holds >= table->rd_holds)
		bgp->rd_table_holds += state->holds - table->rd_holds;
	else if (bgp)
		bgp->rd_table_holds -= table->rd_holds - state->holds;
	table->rd_holds = state->holds;
	if (actions & BGP_RD_ENTRY_UNLIST)
		bgp_emptied_rd_tables_del(&bgp->emptied_rd_tables, table);
	if (actions & BGP_RD_ENTRY_LIST) {
		bgp_emptied_rd_tables_add_tail(&bgp->emptied_rd_tables, table);
		event_add_event(bm->master, bgp_rd_tables_release, bgp, 0,
				&bgp->t_emptied_rd_tables);
	}
	if (actions & BGP_RD_ENTRY_DETACH)
		bgp_rd_table_detach(table);
}

/*
 * The release event of bgp's emptied RD tables. It pops at most
 * BGP_RD_ENTRY_RELEASE_BUDGET of them, the ones that stay counted too, and
 * schedules itself again for the rest, so that a bulk withdrawal does not
 * hold up the events behind it. A popped table goes if it is still in its
 * root with no node and no hold (bgp_rd_entry_step()). One filled again
 * stays, one held is listed again by its last holder's give back
 * (bgp_rd_table_release()). An event of its own: a walker of an RD's
 * table may empty it and still read the table before it moves on.
 */
static void bgp_rd_tables_release(struct event *event)
{
	struct bgp *bgp = EVENT_ARG(event);
	struct bgp_rd_entry_state state;
	struct bgp_table *table;
	unsigned int popped, actions;

	/* the process ends: the end of the instance takes the rest */
	if (bgp_rd_tables_end(bgp)) {
		bgp_rd_tables_drop(bgp);
		return;
	}
	for (popped = 0; bgp_rd_entry_release_may_pop(popped, BGP_RD_ENTRY_RELEASE_BUDGET);
	     popped++) {
		table = bgp_emptied_rd_tables_first(&bgp->emptied_rd_tables);
		if (!table)
			return;
		state = bgp_rd_entry_of(table, route_table_count(table->route_table));
		bgp_emptied_rd_tables_del(&bgp->emptied_rd_tables, table);
		actions = bgp_rd_entry_step(&state, bgp_rd_owner_of(table), BGP_RD_ENTRY_EV_POP);
		bgp_rd_entry_act(table, &state, actions);
	}
	if (bgp_emptied_rd_tables_count(&bgp->emptied_rd_tables))
		event_add_event(bm->master, bgp_rd_tables_release, bgp, 0,
				&bgp->t_emptied_rd_tables);
}

/* A route node of the table of an RD went: the one decision may list it. */
static void bgp_rd_table_node_gone(struct bgp_table *table)
{
	/* the node is counted out already */
	struct bgp_rd_entry_state state =
		bgp_rd_entry_of(table, route_table_count(table->route_table) + 1);
	unsigned int actions = bgp_rd_entry_step(&state, bgp_rd_owner_of(table),
						 BGP_RD_ENTRY_EV_NODE_GONE);

	bgp_rd_entry_act(table, &state, actions);
}

struct bgp_table *bgp_rd_table_lookup(struct bgp_table *root, const struct prefix_rd *prd)
{
	struct bgp_table key = { .rd = *prd };

	assert(bgp_table_rd_root(root));
	return bgp_rd_children_find(&root->rd_children, &key);
}

struct bgp_table *bgp_rd_table_get(struct bgp_table *root, const struct prefix_rd *prd)
{
	struct bgp_rd_entry_state state = {};
	enum bgp_rd_owner_phase owner;
	struct bgp_table *table;
	unsigned int actions;

	table = bgp_rd_table_lookup(root, prd);
	if (table) {
		bgp_rd_table_hold(table);
		return table;
	}

	/* the lock of the making is the root's */
	table = bgp_rd_child_init(root, prd);
	owner = bgp_rd_owner_of(table);
	actions = bgp_rd_entry_step(&state, owner, BGP_RD_ENTRY_EV_MADE);
	actions |= bgp_rd_entry_step(&state, owner, BGP_RD_ENTRY_EV_LINK);
	bgp_rd_children_add(&root->rd_children, table);
	table->rd_root = root;
	/* the maker's hold, with its reference to the table */
	bgp_table_ref(table);
	bgp_rd_entry_act(table, &state, actions);
	return table;
}

void bgp_rd_table_hold(struct bgp_table *table)
{
	struct bgp_rd_entry_state state = bgp_rd_entry_of(table,
							  route_table_count(table->route_table));
	unsigned int actions = bgp_rd_entry_step(&state, bgp_rd_owner_of(table),
						 BGP_RD_ENTRY_EV_HOLD);

	bgp_table_ref(table);
	bgp_rd_entry_act(table, &state, actions);
}

/*
 * The one decision may list the table: the release may have passed it
 * over while it was held. A give back after the end of the instance
 * detached the table lists nothing, the table goes with its last lock.
 */
void bgp_rd_table_release(struct bgp_table *table)
{
	struct bgp_rd_entry_state state = bgp_rd_entry_of(table,
							  route_table_count(table->route_table));
	unsigned int actions = bgp_rd_entry_step(&state, bgp_rd_owner_of(table),
						 BGP_RD_ENTRY_EV_RELEASE);

	bgp_rd_entry_act(table, &state, actions);
	bgp_table_unref(table);
}

unsigned long bgp_rd_tables_count(const struct bgp_table *root)
{
	assert(bgp_table_rd_root(root));
	return bgp_rd_children_count(&root->rd_children);
}

/*
 * The destination after dest in its table, locked, NULL at the end. The
 * caller's lock of dest is given back after the successor is taken, with
 * the last unlock of a destination, so that a destination it ends goes
 * as with any other.
 */
static struct bgp_dest *bgp_dest_step(struct bgp_dest *dest)
{
	struct bgp_dest *next;

	bgp_dest_lock_node(dest);
	next = bgp_route_next(dest);
	bgp_dest_unlock_node(dest);
	return next;
}

/*
 * The first table of an RD at or after table in root (NULL: none) that has
 * a route node, with a hold; NULL at the end of the root.
 */
static struct bgp_table *bgp_rd_table_from(struct bgp_table *root, struct bgp_table *table)
{
	for (; table; table = bgp_rd_children_next(&root->rd_children, table))
		if (route_table_count(table->route_table)) {
			bgp_rd_table_hold(table);
			return table;
		}
	return NULL;
}

/*
 * The next table of an RD after table, which the caller holds, with a hold;
 * NULL at the end of its root or once it is out of its root.
 */
static struct bgp_table *bgp_rd_table_after(struct bgp_table *table)
{
	struct bgp_table *root = table->rd_root;

	if (!root)
		return NULL;
	return bgp_rd_table_from(root, bgp_rd_children_next(&root->rd_children, table));
}

/*
 * The walk goes on at the first destination of rd_table, held by the
 * caller and taken over by the walk, or of the tables of the RDs after it.
 */
static void bgp_rib_enter(struct bgp_rib_iter *it, struct bgp_table *rd_table)
{
	struct bgp_table *next;

	it->dest = NULL;
	while (rd_table) {
		/* locked by the top */
		it->dest = bgp_table_top(rd_table);
		if (it->dest) {
			it->rd_table = rd_table;
			return;
		}
		next = bgp_rd_table_after(rd_table);
		bgp_rd_table_release(rd_table);
		rd_table = next;
	}
}

struct bgp_dest *bgp_rib_first(struct bgp_rib_iter *it, struct bgp_table *table)
{
	memset(it, 0, sizeof(*it));
	it->table = table;
	if (!bgp_table_rd_root(table)) {
		it->dest = bgp_table_top(table);
		return it->dest;
	}
	bgp_rib_enter(it, bgp_rd_table_from(table, bgp_rd_children_first(&table->rd_children)));
	return it->dest;
}

struct bgp_dest *bgp_rib_next(struct bgp_rib_iter *it)
{
	struct bgp_table *left = it->rd_table;

	if (!it->dest)
		return NULL;
	it->dest = bgp_dest_step(it->dest);
	if (it->dest || !left)
		return it->dest;
	/* the end of the table of an RD: on at the next RD, held before left goes */
	it->rd_table = NULL;
	bgp_rib_enter(it, bgp_rd_table_after(left));
	bgp_rd_table_release(left);
	return it->dest;
}

void bgp_rib_iter_done(struct bgp_rib_iter *it)
{
	if (it->dest)
		bgp_dest_unlock_node(it->dest);
	if (it->rd_table)
		bgp_rd_table_release(it->rd_table);
	it->dest = NULL;
	it->rd_table = NULL;
}

void bgp_rib_iter_save(const struct bgp_rib_iter *it, struct bgp_rib_key *key)
{
	bgp_rib_key_free(key);
	memset(key, 0, sizeof(*key));
	if (!it->dest)
		return;
	key->set = true;
	if (it->rd_table)
		key->rd = it->rd_table->rd;
	prefix_copy(&key->p, bgp_dest_get_prefix(it->dest));
}

void bgp_rib_key_free(struct bgp_rib_key *key)
{
	prefix_flowspec_ptr_free(&key->p);
}

void bgp_rib_key_copy(struct bgp_rib_key *key, const struct bgp_rib_key *from)
{
	bgp_rib_key_free(key);
	memset(key, 0, sizeof(*key));
	if (!from->set)
		return;
	key->set = true;
	key->rd = from->rd;
	prefix_copy(&key->p, &from->p);
}

int bgp_rib_iter_cmp(const struct bgp_rib_iter *it, const struct bgp_rib_key *key)
{
	const struct bgp_table *table = it->rd_table ? it->rd_table : it->table;
	int cmp;

	if (it->rd_table) {
		cmp = bgp_rd_cmp(&it->rd_table->rd, &key->rd);
		if (cmp)
			return cmp;
	}
	return route_table_order_cmp(table->route_table, bgp_dest_get_prefix(it->dest), &key->p);
}

/* The first destination of table that a walk going on from p in mode takes, locked. */
static struct bgp_dest *bgp_rib_seek(struct bgp_table *table, const struct prefix *p,
				     enum bgp_rib_resume mode)
{
	struct bgp_dest *dest = bgp_node_lookup(table, p);

	if (dest && bgp_rib_resume_takes(mode, 0))
		return dest;
	if (dest)
		bgp_dest_unlock_node(dest);
	return bgp_table_get_next(table, p);
}

struct bgp_dest *bgp_rib_resume(struct bgp_rib_iter *it, struct bgp_table *table,
				const struct bgp_rib_key *key, enum bgp_rib_resume mode)
{
	struct bgp_table *rd_table;

	memset(it, 0, sizeof(*it));
	it->table = table;
	if (!key->set)
		return NULL;
	if (!bgp_table_rd_root(table)) {
		it->dest = bgp_rib_seek(table, &key->p, mode);
		return it->dest;
	}
	rd_table = bgp_rd_table_lookup(table, &key->rd);
	if (!rd_table) {
		struct bgp_table after = { .rd = key->rd };

		/* the RD went: on at the first RD after it */
		bgp_rib_enter(it, bgp_rd_table_from(table,
						    bgp_rd_children_find_gteq(&table->rd_children,
									      &after)));
		return it->dest;
	}
	bgp_rd_table_hold(rd_table);
	it->dest = bgp_rib_seek(rd_table, &key->p, mode);
	if (it->dest) {
		it->rd_table = rd_table;
		return it->dest;
	}
	bgp_rib_enter(it, bgp_rd_table_after(rd_table));
	bgp_rd_table_release(rd_table);
	return it->dest;
}

struct bgp_table *bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root)
{
	it->rd_table = bgp_rd_table_from(root, bgp_rd_children_first(&root->rd_children));
	return it->rd_table;
}

struct bgp_table *bgp_rd_next(struct bgp_rd_iter *it)
{
	struct bgp_table *left = it->rd_table;

	if (!left)
		return NULL;
	it->rd_table = bgp_rd_table_after(left);
	bgp_rd_table_release(left);
	return it->rd_table;
}

void bgp_rd_iter_done(struct bgp_rd_iter *it)
{
	if (it->rd_table)
		bgp_rd_table_release(it->rd_table);
	it->rd_table = NULL;
}

void bgp_rd_tables_teardown(struct bgp_table *root,
			    void (*fn)(struct bgp_table *rd_table, void *arg), void *arg)
{
	struct bgp_rd_entry_state state;
	struct bgp_table *table;
	unsigned int actions;

	/* each table leaves the root here, one that fn makes too */
	while ((table = bgp_rd_children_first(&root->rd_children))) {
		if (fn)
			fn(table, arg);
		state = bgp_rd_entry_of(table, route_table_count(table->route_table));
		actions = bgp_rd_entry_step(&state, bgp_rd_owner_of(table),
					    BGP_RD_ENTRY_EV_TEARDOWN);
		assert(actions & BGP_RD_ENTRY_DETACH);
		bgp_rd_entry_act(table, &state, actions);
	}
}

/* The event is cancelled and bgp's list emptied: it owns nothing to give back. */
static void bgp_rd_tables_drop(struct bgp *bgp)
{
	struct bgp_rd_entry_state state;
	struct bgp_table *table;
	unsigned int actions;

	event_cancel(&bgp->t_emptied_rd_tables);
	while ((table = bgp_emptied_rd_tables_first(&bgp->emptied_rd_tables))) {
		state = bgp_rd_entry_of(table, route_table_count(table->route_table));
		actions = bgp_rd_entry_step(&state, BGP_RD_OWNER_ENDING, BGP_RD_ENTRY_EV_UNLIST);
		bgp_rd_entry_act(table, &state, actions);
	}
}

/*
 * For bgp_delete(): an instance that ends releases no emptied RD table
 * from here on and the list takes none (bgp_rd_entry_step()),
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

/*
 * The table of the RD prd under root, with one reference that becomes the
 * root's: only bgp_rd_table_get() makes one, so that every table of an RD
 * is made, held and given back through its lifetime decision.
 */
static struct bgp_table *bgp_rd_child_init(const struct bgp_table *root,
					   const struct prefix_rd *prd)
{
	struct bgp_table *table = bgp_table_make(root->bgp, root->afi, root->safi,
						 BGP_TABLE_RD_CHILD);

	table->rd = *prd;
	return table;
}

static struct bgp_table *bgp_table_make(struct bgp *bgp, afi_t afi, safi_t safi,
					enum bgp_table_role role)
{
	struct bgp_table *rt;

	rt = XCALLOC(MTYPE_BGP_TABLE, sizeof(struct bgp_table));

	if (role == BGP_TABLE_RD_ROOT) {
		bgp_rd_children_init(&rt->rd_children);
	} else {
		rt->route_table = route_table_init_with_delegate(&bgp_table_delegate);

		/*
		 * The routes of EVPN, FlowSpec and BGP-LS are found by their
		 * whole key only, never by a longest match: a table ordered by
		 * prefix_cmp(), not an IP-oriented trie. A FlowSpec key is a
		 * pointer to its NLRI, which a trie cannot take apart into
		 * bits.
		 */
		if (safi == SAFI_EVPN || safi == SAFI_FLOWSPEC || safi == SAFI_BGP_LS)
			route_table_set_unique_mode(rt->route_table);

		/*
		 * Set up back pointer to bgp_table.
		 */
		route_table_set_info(rt->route_table, rt);
	}

	/*
	 * pointer to bgp instance allows working back from bgp_path_info to bgp
	 */
	rt->bgp = bgp;
	rt->role = role;

	bgp_table_ref(rt);
	rt->afi = afi;
	rt->safi = safi;
	bgp_pi_hash_init(&rt->pi_hash);

	return rt;
}

/* Delete the route node from the selection deferral route list */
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

	assert(!bgp_table_rd_root(table));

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
	struct bgp_rd_iter rd_it;

	if (bgp_table_rd_root(rib)) {
		for (table = bgp_rd_first(&rd_it, rib); table; table = bgp_rd_next(&rd_it))
			if (fn(table, rib_safi, arg)) {
				bgp_rd_iter_done(&rd_it);
				return true;
			}
	} else if (rib && fn(rib, rib_safi, arg))
		return true;

	if (safi == SAFI_LABELED_UNICAST && bgp->rib[afi][SAFI_LABELED_UNICAST])
		return fn(bgp->rib[afi][SAFI_LABELED_UNICAST], SAFI_LABELED_UNICAST, arg);
	return false;
}
