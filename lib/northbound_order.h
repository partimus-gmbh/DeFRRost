// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What changed in the order of a list or leaf-list the user orders: the
 * steps that make the new order out of the old one, without I/O.
 *
 * It is the fewest steps between two orders, by definition, and not what
 * somebody did to get from one to the other: the orders do not tell that.
 * A B C and B A C differ by one move, of A or of B. Which entries stay is
 * defined, so the same two orders always give the same steps: a longest run
 * of entries whose order did not change, and of several the one whose last
 * entry was first in the old order, then the one before it, and so on. Of
 * two entries that changed places the one that is first now has moved.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_NORTHBOUND_ORDER_H_
#define _FRR_NORTHBOUND_ORDER_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum nb_order_op {
	NB_ORDER_DELETE,
	NB_ORDER_CREATE,
	NB_ORDER_MOVE,
};

/* No entry is before this one. */
#define NB_ORDER_FIRST UINT32_MAX

struct nb_order_step {
	enum nb_order_op op;
	/* the entry has nothing but other appended ones behind it (NB_ORDER_CREATE) */
	bool appended;
	uint32_t entry;
	/* the entry it goes behind, or NB_ORDER_FIRST (not NB_ORDER_DELETE) */
	uint32_t after;
};

/*
 * The entries of the old order are the numbers 0 to num_old - 1 in that
 * order. order has the numbers of the new one, each at most once, a new
 * entry with a number of its own from num_old on.
 *
 * The steps are done one behind the other: first the deleted entries, then
 * the created and moved ones as the new order has them. No entry has two
 * steps, and no shorter list of moves gives the same order. A darr for the
 * caller to free, NULL without a step.
 */
extern struct nb_order_step *nb_order_steps(uint32_t num_old, const uint32_t *order,
					    uint32_t num_order);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_NORTHBOUND_ORDER_H_ */
