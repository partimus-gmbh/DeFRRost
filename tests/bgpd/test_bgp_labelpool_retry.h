// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_labelpool_retry.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): zebra's label manager with a dynamic block of a
 * size the program sets. bgp_zebra_request_label_range() answers false
 * while the label manager is not connected (as the real one, without
 * asking); a chunk of the pool (label_auto) is given when it fits into
 * what is left of the block, at once (bgp_lp_event_chunk(), as the real
 * synchronous request does), and counted with its size; a manual range is
 * given. bgp_zebra_release_label_range() does nothing.
 */

#ifndef _FRR_TEST_BGP_LABELPOOL_RETRY_H
#define _FRR_TEST_BGP_LABELPOOL_RETRY_H

#include <zebra.h>

extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern void __wrap_bgp_zebra_release_label_range(uint32_t start, uint32_t end);

#endif /* _FRR_TEST_BGP_LABELPOOL_RETRY_H */
