// SPDX-License-Identifier: GPL-2.0-or-later
/* AS path filter list.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_FILTER_H
#define _QUAGGA_BGP_FILTER_H

#include <typesafe.h>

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

PREDECL_DLIST(as_list_list);
/* AS path filter list. */
struct as_list {
	char *name;

	struct as_list *next;
	struct as_list *prev;

	struct as_filter *head;
	struct as_filter *tail;

	/* Changes in AS path */
	struct as_list_list_head exclude_rule;
};


extern void bgp_filter_init(void);
extern void bgp_filter_reset(void);

extern enum as_filter_type as_list_apply(struct as_list *aslist, void *object);

extern struct as_list *as_list_lookup(const char *);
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
 * one step: the hook of an added or of a removed list runs once, when the
 * list is complete. A list that is there keeps its route-map entries that
 * exclude by it, a new one takes the ones that waited for it. Refused, with
 * nothing changed, where an expression is refused as by
 * bgp_as_path_regex_check(). An entry of the same type and expression as
 * one before it is left out.
 */
extern enum bgp_cfg_result bgp_as_path_list_replace(const char *name,
						    const struct bgp_as_path_entry *entries,
						    size_t count, struct bgp_cfg_out *out);

/*
 * Refused where no list has the name. Else the list goes with its entries,
 * the route-map entries that exclude by it wait for the next list of the
 * name, and the hook of a removed list runs.
 */
extern enum bgp_cfg_result bgp_as_path_list_unset(const char *name, struct bgp_cfg_out *out);

#endif /* _QUAGGA_BGP_FILTER_H */
