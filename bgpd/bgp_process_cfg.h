// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance: the options of
 * the process (`bm`), the commands that are given outside `router bgp` and
 * act on every instance, and the BGP knobs of an interface. No function
 * here knows a vty.
 *
 * A setter does the state change and every side effect of its command, in
 * the order of the classic CLI handler, and returns BGP_CFG_OK unless its
 * comment says otherwise. A setter that walks the instances says in which
 * order and what it does for each. The comment above each group is the
 * command string of its handler in bgp_vty.c.
 */

#ifndef _FRR_BGP_PROCESS_CFG_H
#define _FRR_BGP_PROCESS_CFG_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.h.
 */

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.h.
 */

#endif /* _FRR_BGP_PROCESS_CFG_H */
