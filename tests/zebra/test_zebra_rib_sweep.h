// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_zebra_rib_sweep.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am): the requests go to the kernel of the model, which
 * keeps what a route's answer goes by.
 */

#ifndef _FRR_TEST_ZEBRA_RIB_SWEEP_H
#define _FRR_TEST_ZEBRA_RIB_SWEEP_H

#include <zebra.h>

#include "zebra/zebra_dplane.h"

extern __typeof__(zebra_dplane_init) __real_zebra_dplane_init;
extern __typeof__(zebra_dplane_init) __wrap_zebra_dplane_init;
extern __typeof__(dplane_nexthop_add) __wrap_dplane_nexthop_add;
extern __typeof__(dplane_nexthop_delete) __wrap_dplane_nexthop_delete;
extern __typeof__(dplane_intf_speed_get) __wrap_dplane_intf_speed_get;
extern __typeof__(dplane_route_add) __wrap_dplane_route_add;
extern __typeof__(dplane_route_update) __wrap_dplane_route_update;
extern __typeof__(dplane_route_delete) __wrap_dplane_route_delete;
extern __typeof__(dplane_ctx_get_seq) __wrap_dplane_ctx_get_seq;
extern __typeof__(dplane_ctx_get_old_seq) __wrap_dplane_ctx_get_old_seq;
extern __typeof__(dplane_ctx_get_old_type) __wrap_dplane_ctx_get_old_type;

#endif /* _FRR_TEST_ZEBRA_RIB_SWEEP_H */
