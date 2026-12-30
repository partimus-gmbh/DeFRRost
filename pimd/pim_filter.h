// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The filters of pimd and pim6d: which joins, reports and announcements they take
 * Copyright (C) 2021  David Lamparter for NetDEF, Inc.
 */

#ifndef _PIM_FILTER_H
#define _PIM_FILTER_H

#include "if.h"

struct policy_chain;
struct prefix_sg;

/*
 * What a filter names: held, also while nothing defines it (it matches
 * nothing then), NULL for none. Zeroed it filters nothing.
 */
struct pim_filter_ref {
	/* of one policy */
	struct policy_chain *policy;
	struct access_list *alist;
};

/* The policy of the filter is that of the name, NULL for none. */
extern void pim_filter_policy_bind(struct pim_filter_ref *ref, const char *name);

/* pure ACL check.  shouldn't be made to modify anything if that is
 * implemented at some point in the future.  create a new function for that.
 *
 * sg is required, interface is optional. Without a source its source is the
 * address zero, which a condition on the source is asked like every other one.
 */
extern bool pim_filter_match(const struct pim_filter_ref *ref, const pim_sgaddr *sg,
			     struct interface *interface, struct interface *source_interface);

/* The one place that makes the object of a policy: both addresses have their type. */
extern void pim_sg_to_prefix(const pim_sgaddr *sg, struct prefix_sg *prefix);

extern void pim_filter_ref_fini(struct pim_filter_ref *ref);

#endif /* _PIM_FILTER_H */
