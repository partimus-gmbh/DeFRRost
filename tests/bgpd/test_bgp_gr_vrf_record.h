// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The functions test_bgp_gr_vrf_record.c stands in for with ld --wrap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_GR_VRF_RECORD_H
#define _FRR_TEST_BGP_GR_VRF_RECORD_H

#include "command.h"
#include "frrevent.h"
#include "zclient.h"

extern enum zclient_send_status
__wrap_zclient_capabilities_send(uint32_t cmd, struct zclient *zclient, struct zapi_cap *api);
extern bool __wrap_bgp_config_inprocess(void);
extern bool __wrap_mgmt_be_client_config_awaited(bool *connected);
extern __typeof__(cmd_init_config_callbacks) __wrap_cmd_init_config_callbacks;
extern __typeof__(_event_add_timer) __wrap__event_add_timer;
extern __typeof__(_event_add_timer) __real__event_add_timer;

#endif /* _FRR_TEST_BGP_GR_VRF_RECORD_H */
