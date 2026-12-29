// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-ins of test_zebra_policy_step.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_ZEBRA_POLICY_STEP_H
#define _FRR_TEST_ZEBRA_POLICY_STEP_H

#include "zebra/rib.h"
#include "zebra/zebra_vrf.h"

extern void __wrap_rib_update_table(struct route_table *table, enum rib_update_event event,
				    int rtype);
extern void __wrap_zebra_evaluate_rnh(struct zebra_vrf *zvrf, afi_t afi, int force,
				      const struct prefix *p, safi_t safi);

#endif /* _FRR_TEST_ZEBRA_POLICY_STEP_H */
