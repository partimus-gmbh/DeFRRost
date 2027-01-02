// SPDX-License-Identifier: GPL-2.0-or-later
/* AS path filter list.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_FILTER_H
#define _QUAGGA_BGP_FILTER_H

#include "policy_object.h"

struct frregex;

enum as_filter_type { AS_FILTER_DENY, AS_FILTER_PERMIT };

/* Element of AS path filter. */
struct as_filter {
	struct as_filter *next;

	enum as_filter_type type;

	struct frregex *reg;
	char *reg_str;
	/* of its entry */
	char *name;

	/* Sequence number. */
	int64_t seq;
};

/* An AS path list of /policy: one object for its name (lib/policy_object.h). */
struct as_list {
	struct policy_object obj;
	char *name;

	/* the entries in the order of their sequences, NULL while nothing defines the list */
	struct as_filter *head;
};

extern void bgp_filter_init(void);
extern void bgp_filter_reset(void);

extern enum as_filter_type as_list_apply(struct as_list *aslist, void *object);

/* NULL: nothing. */
extern void as_list_release(struct as_list *aslist);
/* A list that is held, NULL while nothing defines it, or for NULL. */
static inline struct as_list *as_list_live(struct as_list *aslist)
{
	return aslist && aslist->obj.present ? aslist : NULL;
}

/* One entry of an AS path list. */
struct bgp_as_path_entry {
	enum as_filter_type type;
	const char *regstr;
	/* NULL for none */
	const char *name;
};

/*
 * For the commit that renders the policies (policy_render.h): the list has the
 * entries, in their order. A list without entries is there and denies. An
 * expression that does not compile, which the check of the configuration
 * refuses, is left out with a message.
 */
extern void bgp_policy_as_path_list_set(const char *name, const struct bgp_as_path_entry *entries,
					size_t count);
/* Nothing defines the list any more. Nothing, when nothing did. */
extern void bgp_policy_as_path_list_unset(const char *name);
/*
 * Hold the list of the name, for whoever keeps a pointer to it: the list is
 * the same one until as_list_release(), also while nothing defines the name.
 * Then it denies.
 */
extern struct as_list *bgp_policy_as_path_list_hold(const char *name);

#endif /* _QUAGGA_BGP_FILTER_H */
