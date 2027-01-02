// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop Group Support
 * Copyright (C) 2023 NVIDIA Corporation
 * Copyright (C) 2023 6WIND
 */

#ifndef _BGP_NHG_H
#define _BGP_NHG_H

#include "nexthop_group.h"
#include "nhg_numbers.h"

#include "bgpd/bgp_nhg_wait.h"

/*
 * APIs for setting up and allocating L3 nexthop group ids. A number is 0 while
 * zebra has not said yet which ones are free, and when all are taken.
 */
extern uint32_t bgp_nhg_id_alloc(void);
/* The number of a group that zebra was told the end of. Who waits for one is asked soon. */
extern void bgp_nhg_id_free(uint32_t nhg_id);
extern void bgp_nhg_init(void);
void bgp_nhg_finish(void);

/*
 * The numbers of two groups, the one for IPv4 and the one for IPv6 hosts, both
 * or none (false). For the draw() of a waiter.
 */
extern bool bgp_nhg_ids_draw(uint32_t *nhg_id, uint32_t *v6_nhg_id);

/* w takes its numbers, or waits until there are some (bgp_nhg_wait.h). True: it has them. */
extern bool bgp_nhg_ask(struct bgp_nhg_waiter *w);
/* w ends. Before it gives its numbers back. */
extern void bgp_nhg_leave(struct bgp_nhg_waiter *w);

/* zebra said which are free. The first ones of bgpd's life count, see nhg_numbers_told() */
extern void bgp_nhg_window_told(struct nhg_window window);
/* those, none before */
extern struct nhg_window bgp_nhg_window(void);

#endif /* _BGP_NHG_H */
