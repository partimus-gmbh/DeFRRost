// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who needs numbers of next-hop groups and got none, because all were taken or
 * zebra had not said yet which are free: they wait in the order they asked in.
 * When numbers come free the first of them is asked, then the next, until one
 * gets none. So nobody is asked who has numbers, and a number that comes free
 * costs one question more than it serves. Each needs as many as the others, so
 * where the first gets none nobody does.
 *
 * Without I/O: the owner of the numbers (bgp_nhg.c) says when they come free,
 * tests/bgpd/test_bgp_nhg_wait.c runs every short order of events.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_NHG_WAIT_H
#define _FRR_BGP_NHG_WAIT_H

#include "typesafe.h"

PREDECL_DLIST(bgp_nhg_waiters);

struct bgp_nhg_waiter;

struct bgp_nhg_waiter_ops {
	/* take all numbers w needs, or none and return false */
	bool (*draw)(struct bgp_nhg_waiter *w);
	/* w waited and has its numbers now. It can end others, and make new ones. */
	void (*drawn)(struct bgp_nhg_waiter *w);
};

/* In the object that needs the numbers. All 0 but for ops at its begin. */
struct bgp_nhg_waiter {
	const struct bgp_nhg_waiter_ops *ops;
	struct bgp_nhg_waiters_item item;
};

DECLARE_DLIST(bgp_nhg_waiters, struct bgp_nhg_waiter, item);

/* w takes its numbers now, drawn() is not called then, or it waits. True: it has them. */
extern bool bgp_nhg_wait_ask(struct bgp_nhg_waiters_head *waiters, struct bgp_nhg_waiter *w);

/* w ends or needs no numbers any more, whether it waits or not. */
extern void bgp_nhg_wait_leave(struct bgp_nhg_waiters_head *waiters, struct bgp_nhg_waiter *w);

/* Numbers came free, or there are some for the first time. Not from draw() or drawn(). */
extern void bgp_nhg_wait_serve(struct bgp_nhg_waiters_head *waiters);

#endif /* _FRR_BGP_NHG_WAIT_H */
