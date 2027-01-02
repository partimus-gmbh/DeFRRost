// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-ins of tests/bgpd/test_bgp_show_vrfs.c, which the linker puts in place of
 * the functions of their names (--wrap, tests/bgpd/subdir.am).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_SHOW_VRFS_H
#define _TEST_BGP_SHOW_VRFS_H

struct bgp;
struct bgp_nexthop_cache;

extern const struct bgp_nexthop_cache *__real_bgp_nht_question_open(struct bgp *bgp);
extern const struct bgp_nexthop_cache *__wrap_bgp_nht_question_open(struct bgp *bgp);

#endif /* _TEST_BGP_SHOW_VRFS_H */
