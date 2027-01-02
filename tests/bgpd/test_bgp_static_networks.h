// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_static_networks.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): bgp_static_update() makes no route.
 */

#ifndef _TEST_BGP_STATIC_NETWORKS_H
#define _TEST_BGP_STATIC_NETWORKS_H

#include "bgpd/bgpd.h"

void __wrap_bgp_static_update(struct bgp *instance, const struct prefix *p,
			      struct bgp_static *bgp_static, afi_t family, safi_t sub);

#endif /* _TEST_BGP_STATIC_NETWORKS_H */
