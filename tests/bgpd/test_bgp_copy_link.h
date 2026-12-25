// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The stand-in of test_bgp_copy_link.c, linked with --wrap. */

#ifndef _FRR_TEST_BGP_COPY_LINK_H
#define _FRR_TEST_BGP_COPY_LINK_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"

/* nothing: the instances are frames without a process queue */
extern void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_COPY_LINK_H */
