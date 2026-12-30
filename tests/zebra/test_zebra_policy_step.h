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
extern route_map_result_t __wrap_zebra_import_table_route_map_check(int family,
								    const struct route_entry *re,
								    const struct prefix *p,
								    const struct nexthop *nexthop,
								    const char *rmap_name);
/* what zebra/redistribute.c asks about the binding of a table import */
extern bool __wrap_zebra_import_table_route_map_waits(afi_t afi, safi_t safi, uint32_t table);
extern bool __real_zebra_import_table_route_map_waits(afi_t afi, safi_t safi, uint32_t table);
extern const char *__wrap_zebra_get_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);
extern const char *__real_zebra_get_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);
extern void __wrap_zebra_add_import_table_route_map(afi_t afi, safi_t safi, const char *rmap_name,
						    uint32_t table);
extern void __real_zebra_add_import_table_route_map(afi_t afi, safi_t safi, const char *rmap_name,
						    uint32_t table);
extern void __wrap_zebra_del_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);
extern void __real_zebra_del_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);
extern void __wrap_rib_delete(afi_t afi, safi_t safi, vrf_id_t vrf_id, int type,
			      unsigned short instance, uint32_t flags, const struct prefix *p,
			      const struct prefix_ipv6 *src_p, const struct nexthop *nh,
			      uint32_t nhe_id, uint32_t table_id, uint32_t metric,
			      uint8_t distance, bool fromkernel);

#endif /* _FRR_TEST_ZEBRA_POLICY_STEP_H */
