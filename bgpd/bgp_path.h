// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The writers of a path in a table of bgpd (bgp_path.c).
 * Copyright (C) 1996, 97, 98, 99 Kunihiro Ishiguro
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_PATH_H
#define _FRR_BGP_PATH_H

struct attr;
struct bgp;
struct bgp_dest;
struct bgp_labels;
struct bgp_path_info;

extern void bgp_path_info_add_with_caller(const char *caller, struct bgp_dest *dest,
					  struct bgp_path_info *pi);
#define bgp_path_info_add(A, B) bgp_path_info_add_with_caller(__func__, (A), (B))
extern struct bgp_dest *bgp_path_info_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
extern struct bgp_dest *bgp_path_info_reap_unsorted(struct bgp_dest *dest,
						    struct bgp_path_info *pi);
/*
 * The flags of a path that its events write, through the setters below
 * only: whether the path is usable (and so counted by the aggregates and
 * the prefix count) and what the selection compares, the stale mark of
 * graceful restart, and the notes of the path's owner that neither counts
 * nor selection read. A change of the stale mark does not queue the
 * destination: the deferral of graceful restart reads the mark and decides
 * when the destination is selected (bgp_dest_set_defer_flag()).
 */
#define BGP_PATH_SELECTION_INPUTS                                                                 \
	(BGP_PATH_VALID | BGP_PATH_REMOVED | BGP_PATH_HISTORY | BGP_PATH_DAMPED |                 \
	 BGP_PATH_IGP_CHANGED | BGP_PATH_ATTR_CHANGED | BGP_PATH_UPA | BGP_PATH_UPA_DROP)
#define BGP_PATH_OWNER_NOTES                                                                      \
	(BGP_PATH_ACCEPT_OWN | BGP_PATH_ANNC_NH_SELF | BGP_PATH_MPLSVPN_LABEL_NH |                \
	 BGP_PATH_MPLSVPN_NH_LABEL_BIND | BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED |                     \
	 BGP_PATH_REDIST_UNCONFIRMED | BGP_PATH_RESTART_KEPT | BGP_PATH_OWN_AS_IN_FRONT |         \
	 BGP_PATH_OWN_AS_DENIED | BGP_PATH_OWN_AS_HELD)
#define BGP_PATH_EVENT_FLAGS (BGP_PATH_SELECTION_INPUTS | BGP_PATH_STALE | BGP_PATH_OWNER_NOTES)

/*
 * The flags the selection writes (bgp_best_selection(), bgp_process_main_one(),
 * bgp_mpath.c and the two selections of EVPN), through
 * bgp_path_select_flags_set() and _unset() only: its outputs, the unsorted
 * mark of its sort (its selected path has bgp_dest_select()), and the
 * changes of a path it takes when it announces them
 * (BGP_PATH_ATTR_CHANGED, BGP_PATH_IGP_CHANGED), or raises for an aggregated
 * multipath attribute.
 */
#define BGP_PATH_SELECTION_OUTPUTS                                                                \
	(BGP_PATH_MULTIPATH | BGP_PATH_MULTIPATH_CHG | BGP_PATH_MULTIPATH_NEW |                   \
	 BGP_PATH_LINK_BW_CHG | BGP_PATH_DMED_CHECK | BGP_PATH_DMED_SELECTED |                    \
	 BGP_PATH_UNSORTED | BGP_PATH_EVPN_BOUND | BGP_PATH_EVPN_OUTDATED)
#define BGP_PATH_SELECTION_WRITES                                                                 \
	(BGP_PATH_SELECTION_OUTPUTS | BGP_PATH_ATTR_CHANGED | BGP_PATH_IGP_CHANGED)

/*
 * A path is withdrawn (BGP_PATH_REMOVED, no longer BGP_PATH_VALID) and
 * kept for its history until its selection reaps it, or brought back. As
 * the setters below: the counts follow, the destination is marked.
 */
extern void bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *path);
/* Brought back, and its caller decides next whether it can be used */
extern void bgp_path_info_restore_unusable(struct bgp_dest *dest, struct bgp_path_info *path);
/*
 * Set or unset flag (of BGP_PATH_EVENT_FLAGS) of path, a path of dest:
 * the prefix count and the aggregates of the instance that owns the table
 * follow whether the path is usable, and a change of a flag of
 * BGP_PATH_SELECTION_INPUTS marks dest for selection (bgp_path_dest_mark()).
 */
extern void bgp_path_info_set_flag(struct bgp_dest *dest, struct bgp_path_info *path,
				   uint32_t flag);
extern void bgp_path_info_unset_flag(struct bgp_dest *dest, struct bgp_path_info *path,
				     uint32_t flag);

/*
 * The instance that owns the table of dest: its selection takes dest, its
 * aggregates and its counts follow the paths of dest, whatever instance
 * the peer of a path belongs to.
 */
extern struct bgp *bgp_dest_bgp(struct bgp_dest *dest);

/*
 * Set or unset flags (of BGP_PATH_OWNER_NOTES) of pi, in a table or not:
 * nothing follows, neither counts nor selection read them.
 */
extern void bgp_path_info_note_set(struct bgp_path_info *pi, uint32_t flags);
extern void bgp_path_info_note_unset(struct bgp_path_info *pi, uint32_t flags);

/*
 * new_select (a path of dest, or NULL) is the selected path of dest: the
 * one writer of the selection of the three selections (bgp_process_main_one(),
 * the selections of EVPN's VNI and ES tables). In development builds it
 * asserts bgp_dest_selected_consistent() after the write. An export
 * route-map reads the selection: both exits of bgp_process_main_one() pass
 * the old and the new selected path to the VPN export, in the same event.
 */
extern void bgp_dest_select(struct bgp_dest *dest, struct bgp_path_info *new_select);

/*
 * The selected path of dest names a path of dest: it is in the list of
 * dest and names dest as its own, and no path of the list is a copy for
 * evaluation. Pure, for the checks and the unit programs.
 */
extern bool bgp_dest_selected_consistent(struct bgp_dest *dest);

/* Set or unset flags (of BGP_PATH_SELECTION_WRITES) of pi, for the selection only. */
extern void bgp_path_select_flags_set(struct bgp_path_info *pi, uint32_t flags);
extern void bgp_path_select_flags_unset(struct bgp_path_info *pi, uint32_t flags);

/*
 * pi, a path of dest, is unsorted: at the head of the list of paths of
 * dest, where the sort of the next selection takes it.
 */
extern void bgp_path_info_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi);
/* The same place for pi, sorted: the selection has it as the best one. */
extern void bgp_path_info_to_front(struct bgp_dest *dest, struct bgp_path_info *pi);

/*
 * Give pi, a path in no table, flags of any kind: a path being built
 * before its add, or a path on the stack that a route map or zebra reads.
 * Its add counts it.
 */
extern void bgp_path_info_flags_init(struct bgp_path_info *pi, uint32_t flags);

/*
 * Give dst, a copy for evaluation in no table, the flags of src: whether
 * src is selected becomes BGP_PATH_COPY_OF_SELECTED of dst.
 */
extern void bgp_path_info_flags_copy(struct bgp_path_info *dst, const struct bgp_path_info *src);

/*
 * Mark dest for its selection after a change of pi: queued on the
 * selection of its instance for a RIB, BGP_NODE_SELECT_PENDING for a
 * table whose owner selects at once (struct bgp_table's owner_selects).
 */
extern void bgp_path_dest_mark(struct bgp_dest *dest, struct bgp_path_info *pi);

/*
 * The selection of dest, of a table whose owner selects at once, has run
 * or is deferred by graceful restart, and took every change before its
 * end: its BGP_NODE_SELECT_PENDING is cleared (the reap of its last path
 * clears it as well, nothing is left to select).
 */
extern void bgp_path_dest_selection_taken(struct bgp_dest *dest);

/*
 * The way pi forwards changed in itself, its IGP metric or who else forwards
 * there, and the route stays: pi is sorted again, its destination is marked,
 * also behind an earlier change, and a winner that stays is told again.
 */
extern void bgp_path_info_igp_changed(struct bgp_path_info *pi);

/*
 * The step in front of the selection of dest: the destination of each copy of a
 * path that was touched since the last one (BGP_PATH_UNSORTED) is marked for its
 * selection, since the comparison of the copy reads that path. It follows what
 * marks a path of dest and has no list of its own: a change that marks none, as
 * the begin of the stale mark, reaches no copy either. A copy makes no step for
 * its own copies or its source: a change of a path ends with one selection where
 * each copy is, also where two tenants import from each other.
 */
extern void bgp_path_copies_select(struct bgp_dest *dest);

/* The destinations marked by bgp_path_dest_mark() whose selection has not run. */
extern unsigned int bgp_path_dest_selections_pending(void);

/*
 * In development builds: assert that no destination waits for the
 * selection its owner runs at once, where an event that changes paths of
 * such tables ends.
 */
extern void bgp_path_dest_selections_check(void);

/*
 * An event that marks several destinations of tables whose owners select at
 * once, before it has the first one selected: from the first mark to its last
 * selection the others wait by its will, and the end of an event inside it,
 * an import pass, finds them. The release checks that none is left.
 */
extern void bgp_path_dest_selections_hold(void);
extern void bgp_path_dest_selections_release(void);

/*
 * How bgp_path_attr_set() takes a change of the attribute. The default
 * is the whole of it: the aggregates count the path under its new
 * attribute, it is a change of the route (uptime, BGP_PATH_ATTR_CHANGED)
 * and its destination is marked for selection.
 */
enum bgp_path_attr_set_how {
	BGP_PATH_ATTR_SET_ROUTE = 0,
};

/*
 * Replace the attribute of pi, a path in the table of dest, by attr. Takes
 * the caller's reference of attr (interned) and gives back the path's one
 * of the old attribute. how: a value of enum bgp_path_attr_set_how or a
 * combination of them.
 */
extern void bgp_path_attr_set(struct bgp_dest *dest, struct bgp_path_info *pi, struct attr *attr,
			      unsigned int how);

/*
 * Replace the labels of pi, a path in the table of dest, by labels (NULL
 * or none: no labels), as a change of the route. false and nothing done
 * where pi carries these labels already.
 */
extern bool bgp_path_labels_set(struct bgp_dest *dest, struct bgp_path_info *pi,
				const struct bgp_labels *labels);

/*
 * The path id of pi, a path that bgpd originates in the table of dest, becomes
 * id. The destination is marked for selection where it changes.
 */
extern void bgp_path_rx_id_set(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t id);

/*
 * Give pi, a path in no table, its attribute: a path being built before
 * its add, or a path on the stack that a route map or zebra reads.
 */
extern void bgp_path_info_attr_init(struct bgp_path_info *pi, struct attr *attr);

/* The same for its labels: pi takes a reference of its own. */
extern void bgp_path_info_labels_init(struct bgp_path_info *pi, const struct bgp_labels *labels);

/* Give back the attribute of pi at its end (bgp_path_info_free()). */
extern void bgp_path_info_attr_release(struct bgp_path_info *pi);

/*
 * dst becomes a copy of src that is in no table, with attr as its
 * attribute: the one way to copy a path, for a route map or zebra.
 */
extern void bgp_path_info_copy_for_eval(struct bgp_path_info *dst, const struct bgp_path_info *src,
					struct attr *attr);

#endif /* _FRR_BGP_PATH_H */
