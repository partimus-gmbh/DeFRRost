// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in place of zebra's requests to the dataplane and of
 * its reads of an answer (-Wl,--wrap) in test_zebra_evpn_l2_nhg.c.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _TEST_ZEBRA_EVPN_L2_NHG_H
#define _TEST_ZEBRA_EVPN_L2_NHG_H

#include "zebra/zebra_dplane.h"

extern enum zebra_dplane_result __wrap_dplane_nh_fdb_add(uint32_t nh_id,
							 const struct ipaddr *vtep_ip);
extern enum zebra_dplane_result __wrap_dplane_nhg_fdb_add(uint32_t nhg_id, uint32_t nh_cnt,
							  const struct nh_grp *nh_ids);
extern enum zebra_dplane_result __wrap_dplane_nh_fdb_del(uint32_t id);
extern enum zebra_dplane_result __wrap_dplane_nexthop_delete(struct nhg_hash_entry *nhe);

extern enum dplane_op_e __wrap_dplane_ctx_get_op(const struct zebra_dplane_ctx *ctx);
extern enum zebra_dplane_result __wrap_dplane_ctx_get_status(const struct zebra_dplane_ctx *ctx);
extern uint32_t __wrap_dplane_ctx_get_fdb_nh_id(const struct zebra_dplane_ctx *ctx);
extern const struct ipaddr *__wrap_dplane_ctx_get_fdb_nh_vtep_ip(const struct zebra_dplane_ctx *ctx);
extern uint16_t __wrap_dplane_ctx_get_fdb_nh_grp_count(const struct zebra_dplane_ctx *ctx);

#endif /* _TEST_ZEBRA_EVPN_L2_NHG_H */
