// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * From the tree of /policy (frr-policy) to the contents of its names
 * (policy_config.h).
 *
 * lib knows the lists, the entries of a statement, the type of an entry, its
 * families and the policy that it asks. What else stands below `from` and
 * `action` is a clause, and the daemon has a row for each that it applies: the
 * type for the engine and the function that makes its value from the tree. An
 * entry with a clause that the daemon has no row for never matches in it, and
 * a default action with one counts as not set: such a policy is meant for
 * another daemon.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_RENDER_H
#define _FRR_POLICY_RENDER_H

#include "policy_config.h"
#include "yang.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nb_config_cbs;
struct policy_render;
struct policy_value_builder;

struct policy_render_row {
	/* one of the two. Its name is the path below `from` or `action` */
	const struct policy_condition_type *condition;
	const struct policy_action_type *action;
	/*
	 * Make the value from the node at that path, for the row to free (its
	 * value_free). A leaf-list comes as its first instance. False, and no
	 * value, for what this process cannot run: a word that means nothing in
	 * it, or a module that is not loaded (policy_render_cannot()).
	 */
	bool (*make)(struct policy_render *render, const struct lyd_node *node, void **value);
	/*
	 * For a container: the leaves and lists below it that the function
	 * reads, with a space between them. One that is not among them has no
	 * row, also one that the schema gets later. NULL for a leaf.
	 */
	const char *leaves;
};

struct policy_daemon {
	/* a row without a type ends them */
	const struct policy_render_row *rows;
	/* room for a value, all octets 0, that the rows free */
	void *(*value_new)(size_t size);
	/*
	 * The AS path lists are the daemon's own objects: give the one of the
	 * name the entries of the node, NULL when nothing defines it any more,
	 * and tell the release step. NULL for a daemon without them.
	 */
	void (*as_path_list_set)(const char *name, const struct lyd_node *list);
};

/*
 * What the changes of a commit do to the names. tree is the new configuration,
 * NULL for an empty one. The place for it is the hook of the module that runs
 * before the first callback (apply_ahead), which has to run for a change of
 * the Linux name of a VRF as well. The commit is open (policy_commit_begin()),
 * the old contents end with it.
 */
extern void policy_render_commit(const struct policy_daemon *daemon,
				 const struct nb_config_cbs *changes, const struct lyd_node *tree);

/* The first of the rows that has the leaf at path below `from` or `action`, NULL for none. */
extern const struct policy_render_row *policy_render_row_of(const struct policy_render_row *rows,
							    bool from, const char *path);

/* For the functions of the rows. */

/* Room for a value of the daemon. */
extern void *policy_render_value(struct policy_render *render, size_t size);
/* The object of a name of /policy, held for the content that is made. */
extern struct policy_config *policy_render_name(struct policy_render *render,
						enum policy_kind kind, const char *name);
/* The same for an object of the daemon. The hold is the content's from then on. */
extern void policy_render_held(struct policy_render *render, struct policy_object *obj);

/*
 * Say in the log that the entry never matches, or that the default action
 * counts as not set, because of node: for an operator who meant this daemon.
 */
extern void policy_render_cannot(struct policy_render *render, const struct lyd_node *node,
				 const char *why);

/* No value, for a leaf that says all by being there. */
extern bool policy_make_none(struct policy_render *render, const struct lyd_node *node,
			     void **value);
/* An uint32_t, from any leaf with a number up to 32 bits. False for a word. */
extern bool policy_make_uint32(struct policy_render *render, const struct lyd_node *node,
			       void **value);
/* An uint32_t, the number of the type of a metric of OSPF. */
extern bool policy_make_metric_type(struct policy_render *render, const struct lyd_node *node,
				    void **value);
/* An uint32_t, ZEBRA_ROUTE_BGP and the like. */
extern bool policy_make_protocol(struct policy_render *render, const struct lyd_node *node,
				 void **value);
/* A copy of the text. */
extern bool policy_make_text(struct policy_render *render, const struct lyd_node *node,
			     void **value);
/* A struct ipaddr. */
extern bool policy_make_address(struct policy_render *render, const struct lyd_node *node,
				void **value);
/* The thing of the name in the leaf: a struct policy_prefix_list, a struct policy_value_list. */
extern bool policy_make_prefix_list(struct policy_render *render, const struct lyd_node *node,
				    void **value);
extern bool policy_make_mac_list(struct policy_render *render, const struct lyd_node *node,
				 void **value);
extern bool policy_make_community_alias(struct policy_render *render, const struct lyd_node *node,
					void **value);
extern bool policy_make_large_community_alias(struct policy_render *render,
					      const struct lyd_node *node, void **value);
/* A struct policy_vrf. */
extern bool policy_make_vrf(struct policy_render *render, const struct lyd_node *node,
			    void **value);

/*
 * The communities that stand below node itself, NULL for none. kind says which
 * ones: POLICY_COMMUNITIES, POLICY_LARGE_COMMUNITIES, POLICY_EXT_COMMUNITIES.
 */
extern struct policy_value_set *policy_render_communities(const struct lyd_node *node,
							  enum policy_kind kind);

/*
 * The AS numbers that stand below node itself, one by one, as ranges and by the
 * word of a registry, NULL for none.
 */
extern struct policy_number_set *policy_render_as_numbers(const struct lyd_node *node);

/* The value of the leaf of the name directly below node, NULL for none. */
extern const char *policy_render_leaf(const struct lyd_node *node, const char *name);
/* The node of the name directly below node, NULL for none and for a container without a leaf. */
extern const struct lyd_node *policy_render_child(const struct lyd_node *node, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_RENDER_H */
