// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The function test_bgp_gr_words.c stands in for with ld --wrap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_GR_WORDS_H
#define _FRR_TEST_BGP_GR_WORDS_H

#include "zclient.h"

extern enum zclient_send_status
__wrap_zclient_capabilities_send(uint32_t cmd, struct zclient *zclient, struct zapi_cap *api);

#endif /* _FRR_TEST_BGP_GR_WORDS_H */
