// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * STATICd - vrf header
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#ifndef __STATIC_VRF_H__
#define __STATIC_VRF_H__

#include "openbsd-tree.h"

#ifdef __cplusplus
extern "C" {
#endif

struct static_vrf {
	RB_ENTRY(static_vrf) entry;

	char name[VRF_NAMSIZ + 1];
	struct vrf *vrf;

	struct route_table *stable[AFI_MAX][SAFI_MAX];

	/*
	 * Who holds it: the instance of frr-staticd of the VRF, and each
	 * route of its tables (static_route_info).
	 */
	unsigned int refs;
};
RB_HEAD(svrf_name_head, static_vrf);
RB_PROTOTYPE(svrf_name_head, static_vrf, entry, svrf_name_compare)

extern struct svrf_name_head svrfs;

/*
 * The static_vrf of the VRF name with a reference for the caller, created
 * when no one holds it. static_vrf_hold() takes another reference,
 * static_vrf_put() drops one and frees it with its tables at the last.
 */
struct static_vrf *static_vrf_get(const char *name);
void static_vrf_hold(struct static_vrf *svrf);
void static_vrf_put(struct static_vrf *svrf);

struct stable_info {
	struct static_vrf *svrf;
	afi_t afi;
	safi_t safi;
};

#define GET_STABLE_VRF_ID(info) info->svrf->vrf->vrf_id

void static_vrf_init(void);

struct route_table *static_vrf_static_table(afi_t afi, safi_t safi,
					    struct static_vrf *svrf);
extern void static_vrf_terminate(void);

#ifdef __cplusplus
}
#endif

#endif
