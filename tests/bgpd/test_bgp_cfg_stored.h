// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_cfg_stored.c. The linker option --wrap=NAME
 * sends every call of NAME from another object file to __wrap_NAME.
 */

#ifndef _FRR_TEST_BGP_CFG_STORED_H
#define _FRR_TEST_BGP_CFG_STORED_H

#include "bgpd/bgpd.h"

extern int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp);

#endif /* _FRR_TEST_BGP_CFG_STORED_H */
