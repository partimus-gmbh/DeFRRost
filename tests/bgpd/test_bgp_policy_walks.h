// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The stand-in of test_bgp_policy_walks.c for zebra: it notes the route that is installed. */

#ifndef _FRR_TEST_BGP_POLICY_WALKS_H
#define _FRR_TEST_BGP_POLICY_WALKS_H

#include "zclient.h"

extern enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);

#endif /* _FRR_TEST_BGP_POLICY_WALKS_H */
