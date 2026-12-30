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
extern int __wrap_rib_add_multipath(afi_t afi, safi_t safi, struct prefix *p,
				    struct prefix_ipv6 *src_p, struct route_entry *re,
				    struct nexthop_group *ng, bool startup, bool deref);
extern void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type,
			      unsigned short instance, uint32_t flags, const struct prefix *p,
			      const struct prefix_ipv6 *src_p, const struct nexthop *nh,
			      uint32_t nhe_id, uint32_t table_id, uint32_t metric,
			      uint8_t distance, bool fromkernel);

#endif /* _FRR_TEST_ZEBRA_POLICY_STEP_H */
