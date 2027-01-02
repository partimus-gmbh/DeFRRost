// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What changed in the order of a list or leaf-list the user orders.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "darr.h"
#include "northbound_order.h"

/* What the new order says about an entry of the old one. */
enum order_fate {
	ORDER_GONE,
	ORDER_MOVED,
	ORDER_STAYS,
};

/*
 * The entries that stay: a longest run of old entries whose numbers rise
 * in the new order, of several the one northbound_order.h defines, which is
 * what the lowest number for each length gives. tails[n] is the place in order of the lowest number
 * that ends a run of n + 1 entries, prev[i] the place before i in its run.
 */
static void order_mark_staying(enum order_fate *fate, uint32_t num_old, const uint32_t *order,
			       uint32_t num_order)
{
	uint32_t *tails = NULL, *prev = NULL;
	uint32_t low, high, mid, place;

	darr_append_n(prev, num_order);
	for (uint32_t i = 0; i < num_order; i++) {
		if (order[i] >= num_old)
			continue;
		low = 0;
		high = darr_len(tails);
		while (low < high) {
			mid = low + (high - low) / 2;
			if (order[tails[mid]] < order[i])
				low = mid + 1;
			else
				high = mid;
		}
		prev[i] = low ? tails[low - 1] : NB_ORDER_FIRST;
		if (low == darr_len(tails))
			*darr_append(tails) = i;
		else
			tails[low] = i;
	}
	place = darr_len(tails) ? *darr_last(tails) : NB_ORDER_FIRST;
	for (; place != NB_ORDER_FIRST; place = prev[place])
		fate[order[place]] = ORDER_STAYS;
	darr_free(tails);
	darr_free(prev);
}

struct nb_order_step *nb_order_steps(uint32_t num_old, const uint32_t *order, uint32_t num_order)
{
	struct nb_order_step *steps = NULL, *step;
	enum order_fate *fate = NULL;
	uint32_t appended = num_order;

	darr_append_nz(fate, num_old);
	for (uint32_t i = 0; i < num_order; i++) {
		if (order[i] < num_old)
			fate[order[i]] = ORDER_MOVED;
	}
	order_mark_staying(fate, num_old, order, num_order);
	while (appended && order[appended - 1] >= num_old)
		appended--;

	for (uint32_t i = 0; i < num_old; i++) {
		if (fate[i] != ORDER_GONE)
			continue;
		step = darr_appendz(steps);
		step->op = NB_ORDER_DELETE;
		step->entry = i;
	}
	for (uint32_t i = 0; i < num_order; i++) {
		if (order[i] < num_old && fate[order[i]] == ORDER_STAYS)
			continue;
		step = darr_appendz(steps);
		step->op = order[i] < num_old ? NB_ORDER_MOVE : NB_ORDER_CREATE;
		step->appended = i >= appended;
		step->entry = order[i];
		step->after = i ? order[i - 1] : NB_ORDER_FIRST;
	}
	darr_free(fate);
	return steps;
}
