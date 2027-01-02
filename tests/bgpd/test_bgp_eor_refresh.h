// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The function test_bgp_eor_refresh.c stands in for with ld --wrap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_EOR_REFRESH_H
#define _FRR_TEST_BGP_EOR_REFRESH_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_writes_on(struct peer_connection *connection);

#endif /* _FRR_TEST_BGP_EOR_REFRESH_H */
