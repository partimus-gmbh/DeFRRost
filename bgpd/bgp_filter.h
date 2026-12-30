// SPDX-License-Identifier: GPL-2.0-or-later
/* AS path filter list.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_FILTER_H
#define _QUAGGA_BGP_FILTER_H

#include "policy_object.h"

#include "bgpd/bgp_cfg.h"

struct frregex;

#define ASPATH_SEQ_NUMBER_AUTO -1

enum as_filter_type { AS_FILTER_DENY, AS_FILTER_PERMIT };

/* Element of AS path filter. */
struct as_filter {
	struct as_filter *next;
	struct as_filter *prev;

	enum as_filter_type type;

	struct frregex *reg;
	char *reg_str;

	/* Sequence number. */
	int64_t seq;
};

/* An AS path list: one object for its name (lib/policy_object.h). */
struct as_list {
	struct policy_object obj;
	char *name;

	/* the entries in the order of their sequences, NULL while nothing defines the list */
	struct as_filter *head;
};

extern void bgp_filter_init(void);
extern void bgp_filter_reset(void);

extern enum as_filter_type as_list_apply(struct as_list *aslist, void *object);

/* The list, NULL while nothing defines it. */
extern struct as_list *as_list_lookup(const char *name);
/*
 * Hold the list of the name, for whoever keeps a pointer to it: the list is
 * the same one until as_list_release(), also while nothing defines the name.
 * Then it denies.
 */
extern struct as_list *as_list_hold(const char *name);
/* NULL: nothing. */
extern void as_list_release(struct as_list *aslist);
/* *held becomes the hold of the list of name, NULL or "" for none. */
extern void as_list_bind(struct as_list **held, const char *name);
/* What as_list_lookup() of its name answers for a list that is held, or for NULL. */
static inline struct as_list *as_list_live(struct as_list *aslist)
{
	return aslist && aslist->obj.present ? aslist : NULL;
}

/*
 * Called with the name of a list that was made or changed, and of one that
 * went. In a commit once for each list, when every list and map is there. The
 * route-maps that name the list are told by the list itself.
 */
extern void as_list_add_hook(void (*func)(char *));
extern void as_list_delete_hook(void (*func)(const char *));

/* The AS path lists as the text of the classic commands, and how many lines. */
struct vty;
extern int bgp_as_path_lists_text(struct vty *vty);

/*
 * The configuration of AS path lists without a vty. The texts are the ones
 * the classic commands print, and a refusal changes nothing.
 */
/*
 * What the replacement below refuses of an expression, with its texts and
 * in its order. A check: it changes nothing.
 */
extern enum bgp_cfg_result bgp_as_path_regex_check(const char *regstr, struct bgp_cfg_out *out);

/* One entry of an AS path list, for the replacement of a whole list. */
struct bgp_as_path_entry {
	int64_t seq;
	enum as_filter_type type;
	const char *regstr;
};

/*
 * The list of name becomes entries (count of them, none: the list goes), in
 * one step. Refused, with nothing changed, where an expression is refused as
 * by bgp_as_path_regex_check(). An entry of the same type and expression as
 * one before it is left out.
 */
extern enum bgp_cfg_result bgp_as_path_list_replace(const char *name,
						    const struct bgp_as_path_entry *entries,
						    size_t count, struct bgp_cfg_out *out);

/* Refused where no list has the name. Else the list goes with its entries. */
extern enum bgp_cfg_result bgp_as_path_list_unset(const char *name, struct bgp_cfg_out *out);

#endif /* _QUAGGA_BGP_FILTER_H */
