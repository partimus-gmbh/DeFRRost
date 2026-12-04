// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the files of test_bgp_neighbor_cfg_rules share: the rules of the
 * neighbor area, one file per group of commands
 * (test_bgp_neighbor_cfg_rules_<group>.c). The frame of the cases is
 * test_bgp_cfg_rules.h, which this header includes.
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CFG_RULES_H
#define _FRR_TEST_BGP_NEIGHBOR_CFG_RULES_H

#include "tests/bgpd/test_bgp_cfg_rules.h"

extern void neighbor_cfg_rules_cases_flags(void);
extern void neighbor_cfg_rules_cases_transport(void);
extern void neighbor_cfg_rules_cases_lifecycle(void);
extern void neighbor_cfg_rules_cases_graceful(void);
/* the groups of the commands of a neighbor in an address family */
extern void neighbor_cfg_rules_cases_af_flags(void);
extern void neighbor_cfg_rules_cases_af_filters(void);
extern void neighbor_cfg_rules_cases_af_activation(void);

#endif /* _FRR_TEST_BGP_NEIGHBOR_CFG_RULES_H */
