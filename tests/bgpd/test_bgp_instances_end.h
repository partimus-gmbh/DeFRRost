// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The stand-ins of test_bgp_instances_end: each counts and does what the function does. */

#ifndef _FRR_TEST_BGP_INSTANCES_END_H
#define _FRR_TEST_BGP_INSTANCES_END_H

#include "bgpd/bgpd.h"

struct ecommunity;

extern struct listnode *__wrap_listnode_lookup(struct list *list, const void *data);
extern bool __wrap_ecommunity_include_one(struct ecommunity *ecom, uint8_t *ptr);
extern bool __real_ecommunity_include_one(struct ecommunity *ecom, uint8_t *ptr);
extern void __wrap_vpn_leak_hold_take(void);
extern void __real_vpn_leak_hold_take(void);
extern void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi);
extern void __real_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi);
extern void __wrap_vpn_leak_accept_own_recheck(struct bgp *bgp_vpn, afi_t afi);
extern void __real_vpn_leak_accept_own_recheck(struct bgp *bgp_vpn, afi_t afi);

#endif /* _FRR_TEST_BGP_INSTANCES_END_H */
