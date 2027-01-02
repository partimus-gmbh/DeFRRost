// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM route-map definitions
 * Copyright (C) 2021  David Lamparter for NetDEF, Inc.
 */

#ifndef _PIM_ROUTEMAP_H
#define _PIM_ROUTEMAP_H

#include "if.h"

struct prefix_sg;
struct route_map;

/*
 * What a filter names: held, also while nothing defines it (it matches
 * nothing then), NULL for none. Zeroed it filters nothing.
 */
struct pim_filter_ref {
	struct route_map *rmap;
	struct access_list *alist;
};

/* pure ACL check.  shouldn't be made to modify anything if that is
 * implemented at some point in the future.  create a new function for that.
 *
 * sg is required, interface is optional
 */
extern bool pim_filter_match(const struct pim_filter_ref *ref, const struct prefix_sg *sg,
			     struct interface *interface, struct interface *source_interface);

extern void pim_sg_to_prefix(const pim_sgaddr *sg, struct prefix_sg *prefix);

extern void pim_filter_ref_fini(struct pim_filter_ref *ref);

#endif /* _PIM_ROUTEMAP_H */
