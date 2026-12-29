// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which policy statement calls which, as numbers: an order from the called to the
 * calling ones, the longest way down from each, a circle.
 *
 * This file knows numbers and calls, no statement, no tree and no name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_REACH_H
#define _FRR_POLICY_REACH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A statement has a condition that asks another one. */
struct policy_call {
	uint32_t caller;
	uint32_t called;
};

struct policy_reach {
	/* the statements, numbered from 0 */
	uint32_t count;
	/*
	 * Each behind all that it calls. A statement that is in a circle, or
	 * calls its way into one, is not among the first `ordered`.
	 */
	uint32_t *order;
	uint32_t ordered;
	/*
	 * Of a statement in the order: the calls on the longest way down, and
	 * the called one that this way goes to, itself where it calls none.
	 */
	uint32_t *depth;
	uint32_t *deepest;
	/* The statements of one circle, each calls the next and the last one the first. */
	uint32_t *circle;
	uint32_t circle_count;
};

/* The same call may come twice. */
extern struct policy_reach *policy_reach_new(uint32_t count, const struct policy_call *calls,
					     size_t calls_count);
extern void policy_reach_free(struct policy_reach *reach);
/* The statement in the order with the longest way down, count for none. */
extern uint32_t policy_reach_deepest(const struct policy_reach *reach);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_REACH_H */
