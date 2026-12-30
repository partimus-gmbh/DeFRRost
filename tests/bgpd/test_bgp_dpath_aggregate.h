// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The stand-in of test_bgp_dpath_aggregate.c. */

#ifndef _FRR_TEST_BGP_DPATH_AGGREGATE_H
#define _FRR_TEST_BGP_DPATH_AGGREGATE_H

#include "bgpd/bgp_nht.h"

struct bgp_path_info;

extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);

#endif /* _FRR_TEST_BGP_DPATH_AGGREGATE_H */
