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
extern void bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *path);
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
 * Mark dest for its selection after a change of pi: queued on the
 * selection of its instance for a RIB, BGP_NODE_SELECT_PENDING for a
 * table whose owner selects at once (struct bgp_table's owner_selects).
 */
extern void bgp_path_dest_mark(struct bgp_dest *dest, struct bgp_path_info *pi);

/*
 * How bgp_path_attr_set() takes a change of the attribute. The default
 * is the whole of it: the aggregates count the path under its new
 * attribute, it is a change of the route (uptime, BGP_PATH_ATTR_CHANGED)
 * and its destination is marked for selection.
 */
enum bgp_path_attr_set_how {
	BGP_PATH_ATTR_SET_ROUTE = 0,
	/*
	 * The caller took the path out of the aggregates before it changed
	 * the path's flags and puts it back after them
	 * (bgp_aggregate_decrement(), bgp_aggregate_increment()): the
	 * aggregates' count follows the path's flags, which only the caller
	 * sees in their final state.
	 */
	BGP_PATH_ATTR_SET_AGGREGATE_HELD = 1 << 0,
	/*
	 * Only state of this node carried in the attribute changes, nothing
	 * that is sent or selected on: no change of the route, no selection.
	 */
	BGP_PATH_ATTR_SET_LOCAL = 1 << 1,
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
 * Give pi, a path in no table, its attribute: a path being built before
 * its add, or a path on the stack that a route map or zebra reads.
 */
extern void bgp_path_info_attr_init(struct bgp_path_info *pi, struct attr *attr);

/* Give back the attribute of pi at its end (bgp_path_info_free()). */
extern void bgp_path_info_attr_release(struct bgp_path_info *pi);

/*
 * dst becomes a copy of src that is in no table, with attr as its
 * attribute: the one way to copy a path, for a route map or zebra.
 */
extern void bgp_path_info_copy_for_eval(struct bgp_path_info *dst, const struct bgp_path_info *src,
					struct attr *attr);

#endif /* _FRR_BGP_PATH_H */
