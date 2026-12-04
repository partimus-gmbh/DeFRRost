// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The frame of a rule test program of an area (test_bgp_instance_cfg_rules,
 * test_bgp_neighbor_cfg_rules) and of the files of its groups. A case
 * begins with its name, compares what it finds with what is due and ends,
 * which prints "<name>: OK" or the lines of what was not as due.
 * rules_failed() is what the program returns: 1 when a case failed.
 */

#ifndef _FRR_TEST_BGP_CFG_RULES_H
#define _FRR_TEST_BGP_CFG_RULES_H

#include "linklist.h"

#include "bgpd/bgp_cfg.h"

extern void rules_begin(const char *name);
extern void rules_due(const char *what, uint64_t got, uint64_t want);
extern void rules_end(void);
/* The one text of out is want, or out is empty when want is NULL. out ends. */
extern void rules_text_due(struct bgp_cfg_out *out, const char *want);
extern int rules_failed(void);

/*
 * What a list looks like, for a check that walks one and may not change
 * it: the list object as a whole (ends, count, flags, the two callbacks),
 * and of every node the node itself, both links and the member. Take it
 * before the check and compare after it, through the pointer taken
 * before the check. Two things the caller has to do: compare the owner's
 * pointer with the saved one FIRST and not call rules_list_due() when the
 * owner has another list (the saved one may be gone), and give lists of
 * at most RULES_LIST_MAX nodes (a longer list never compares equal). A
 * case that finds the list changed prints its result and frees nothing of
 * it: a changed list may hold nodes that are gone.
 */
#define RULES_LIST_MAX 8
struct rules_list_shape {
	/* the list object itself: ends, count, flags and both callbacks */
	struct list list;
	unsigned int nodes;
	bool more;
	struct listnode *node[RULES_LIST_MAX];
	struct listnode *prev[RULES_LIST_MAX];
	struct listnode *next[RULES_LIST_MAX];
	void *data[RULES_LIST_MAX];
};
extern void rules_list_shape_of(const struct list *list, struct rules_list_shape *shape);
extern bool rules_list_due(const char *what, const struct list *list,
			   const struct rules_list_shape *want);

#endif /* _FRR_TEST_BGP_CFG_RULES_H */
