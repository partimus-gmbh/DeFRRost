// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance, see
 * bgp_process_cfg.h. The bodies of the setters are the ones of the
 * classic CLI handlers: the same order of side effects, the same result
 * when the value is already set.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_process_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.c.
 */

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.c.
 */
