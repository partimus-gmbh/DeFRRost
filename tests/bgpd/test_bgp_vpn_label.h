// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_vpn_label.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): zebra's label manager, as the program sets it.
 * bgp_zebra_request_label_range() answers false while the label manager
 * is not connected (as the real one, without asking); else it counts the
 * requests of one label and gives every one but the refused value. A
 * request of a chunk of the pool (label_auto) is refused, chunks are given
 * by hand.
 * bgp_zebra_release_label_range() counts the releases of one label (a
 * range of one), not those of a chunk.
 */

#ifndef _FRR_TEST_BGP_VPN_LABEL_H
#define _FRR_TEST_BGP_VPN_LABEL_H

#include <zebra.h>

extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern void __wrap_bgp_zebra_release_label_range(uint32_t start, uint32_t end);

#endif /* _FRR_TEST_BGP_VPN_LABEL_H */
