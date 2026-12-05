// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the files of test_bgp_af_cfg_rules share: the rules of the
 * address-family area (bgp_af_cfg.h), one file per group
 * (test_bgp_af_cfg_rules_<group>.c). The frame of the cases is
 * test_bgp_cfg_rules.h, which this header includes.
 */

#ifndef _FRR_TEST_BGP_AF_CFG_RULES_H
#define _FRR_TEST_BGP_AF_CFG_RULES_H

#include "tests/bgpd/test_bgp_cfg_rules.h"

extern void af_cfg_rules_cases_networks(void);
extern void af_cfg_rules_cases_redistribute(void);

#endif /* _FRR_TEST_BGP_AF_CFG_RULES_H */
