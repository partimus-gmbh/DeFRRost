// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the files of test_bgp_instance_cfg_rules share
 * (test_bgp_instance_cfg_rules_<group>.c hold the rules of further groups
 * of commands). The frame of the cases (rules_begin(), rules_due(),
 * rules_end(), the texts and the shape of a list) is test_bgp_cfg_rules.h,
 * which this header includes.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CFG_RULES_H
#define _FRR_TEST_BGP_INSTANCE_CFG_RULES_H

#include "linklist.h"

#include "bgpd/bgp_cfg.h"

#include "tests/bgpd/test_bgp_cfg_rules.h"

extern void instance_cfg_rules_cases_identity(void);
extern void instance_cfg_rules_cases_restart_notes(void);
extern void instance_cfg_rules_cases_soft_clear(void);
extern void instance_cfg_rules_cases_graceful(void);
extern void instance_cfg_rules_cases_timers(void);
extern void instance_cfg_rules_cases_process(void);
extern void instance_cfg_rules_cases_lifecycle(void);

#endif /* _FRR_TEST_BGP_INSTANCE_CFG_RULES_H */
