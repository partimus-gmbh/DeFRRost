// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the address families of an instance, see
 * bgp_af_cfg.h. The bodies of the setters are the ones of the classic CLI
 * handlers: the same order of side effects, the same result when the
 * value is already set.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"

/* Networks, aggregates, table-map, distance, dampening. */


/* Redistribution, maximum-paths, prefer-global, upa. */

