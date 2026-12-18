// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The name each file of test_bgp_cfg_headers gives: the header it has as
 * its only include. The files themselves do not include this.
 */

#ifndef _FRR_TEST_BGP_CFG_HEADERS_H
#define _FRR_TEST_BGP_CFG_HEADERS_H

extern char test_bgp_cfg_headers_cfg[];
extern char test_bgp_cfg_headers_clear[];
extern char test_bgp_cfg_headers_instance_cfg[];
extern char test_bgp_cfg_headers_vpn_cfg[];
extern char test_bgp_cfg_headers_global_cfg[];
extern char test_bgp_cfg_headers_neighbor_cfg[];
extern char test_bgp_cfg_headers_af_cfg[];
extern char test_bgp_cfg_headers_evpn_cfg[];

#endif /* _FRR_TEST_BGP_CFG_HEADERS_H */
