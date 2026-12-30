// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra routemap header
 * Copyright (C) 2015 Cumulus Networks, Inc.
 */

#ifndef __ZEBRA_ROUTEMAP_H__
#define __ZEBRA_ROUTEMAP_H__

#include "lib/routemap.h"

#ifdef __cplusplus
extern "C" {
#endif

extern void zebra_route_map_init(void);
/* The name of the map of a table import, NULL for none. */
extern const char *zebra_get_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);
/* That map changed, and the imported routes did not go through it since. */
extern bool zebra_import_table_route_map_waits(afi_t afi, safi_t safi, uint32_t table);
extern void zebra_add_import_table_route_map(afi_t afi, safi_t safi, const char *rmap_name,
					     uint32_t table);
extern void zebra_del_import_table_route_map(afi_t afi, safi_t safi, uint32_t table);

/*
 * The answers of zebra's route-maps about a next hop of a route. None writes
 * into the next hop or the route. After an accept of zebra_route_map_check()
 * src holds what the map sets, all zero for nothing, after a deny it is as it
 * was.
 */
extern route_map_result_t zebra_import_table_route_map_check(int family,
							     const struct route_entry *re,
							     const struct prefix *p,
							     const struct nexthop *nexthop,
							     const char *rmap_name);
extern route_map_result_t zebra_route_map_check(afi_t family, const struct route_entry *re,
						const struct prefix *p,
						const struct nexthop *nexthop,
						struct zebra_vrf *zvrf, union g_addr *src);
extern route_map_result_t zebra_nht_route_map_check(afi_t afi, int client_proto,
						    const struct prefix *p, struct zebra_vrf *zvrf,
						    const struct route_entry *re,
						    const struct nexthop *nexthop);

extern void zebra_route_map_set_delay_timer(uint32_t value);
extern uint32_t zebra_route_map_get_delay_timer(void);
extern int ip_protocol_rm_add(struct zebra_vrf *zvrf, const char *rmap,
			      int rtype, afi_t afi, safi_t safi);
extern int ip_protocol_rm_del(struct zebra_vrf *zvrf, const char *rmap,
			      int rtype, afi_t afi, safi_t safi);
extern int ip_nht_rm_add(struct zebra_vrf *zvrf, const char *rmap, int rtype,
			 int afi);
extern int ip_nht_rm_del(struct zebra_vrf *zvrf, const char *rmap, int rtype,
			 int afi);

extern void zebra_routemap_vrf_delete(struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

extern void zebra_routemap_finish(void);

extern const struct frr_yang_module_info frr_zebra_route_map_info;
#endif
