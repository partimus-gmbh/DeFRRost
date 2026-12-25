// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop Group Support
 * Copyright (C) 2023 NVIDIA Corporation
 * Copyright (C) 2023 6WIND
 */

#ifndef _BGP_NHG_H
#define _BGP_NHG_H

#include "nexthop_group.h"
#include "nhg_numbers.h"

/*
 * APIs for setting up and allocating L3 nexthop group ids. A number is 0 while
 * zebra has not said yet which ones are free, and when all are taken.
 */
extern uint32_t bgp_nhg_id_alloc(void);
extern void bgp_nhg_id_free(uint32_t nhg_id);
extern void bgp_nhg_init(void);
void bgp_nhg_finish(void);

/* zebra said which are free: true for the first ones of bgpd's life, see nhg_numbers_told() */
extern bool bgp_nhg_window_told(struct nhg_window window);
/* those, none before */
extern struct nhg_window bgp_nhg_window(void);

#endif /* _BGP_NHG_H */
