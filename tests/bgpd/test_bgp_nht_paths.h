// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_nht_paths.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): what bgpd sees of zebra.
 * bgp_zebra_num_connects() is 1: a next hop is valid by its answer only.
 * bgp_zebra_send_nexthop_label() keeps the MPLS entries as zebra would,
 * by their label: added, replaced and deleted.
 * bgp_zebra_request_label_range() grants a range.
 * if_get_vrf_loopback() answers for the VRF ids of the program with a
 * device that is up, else it runs as it is.
 */

#ifndef _FRR_TEST_BGP_NHT_PATHS_H
#define _FRR_TEST_BGP_NHT_PATHS_H

#include <zebra.h>

#include "if.h"
#include "mpls.h"
#include "prefix.h"
#include "zclient.h"

extern int __wrap_bgp_zebra_num_connects(void);
extern bool __wrap_bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label, ifindex_t ifindex,
						vrf_id_t vrf_id, enum lsp_types_t ltype,
						struct prefix *p, uint8_t num_labels,
						mpls_label_t out_labels[]);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);

#endif /* _FRR_TEST_BGP_NHT_PATHS_H */
