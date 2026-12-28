// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the linker puts in the place of zebra's own functions (--wrap,
 * tests/zebra/subdir.am): the requests for a route go to the kernel of the
 * model, and what a client is sent is read by the client of the model.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_ZEBRA_REDIST_TOLD_H
#define _FRR_TEST_ZEBRA_REDIST_TOLD_H

#include <zebra.h>

#include "zebra/zebra_dplane.h"
#include "zebra/zserv.h"

extern __typeof__(zebra_dplane_init) __real_zebra_dplane_init;
extern __typeof__(zebra_dplane_init) __wrap_zebra_dplane_init;
extern __typeof__(dplane_nexthop_delete) __wrap_dplane_nexthop_delete;
extern __typeof__(dplane_intf_speed_get) __wrap_dplane_intf_speed_get;
extern __typeof__(dplane_route_add) __wrap_dplane_route_add;
extern __typeof__(dplane_route_update) __wrap_dplane_route_update;
extern __typeof__(dplane_route_delete) __wrap_dplane_route_delete;
extern __typeof__(dplane_ctx_get_seq) __wrap_dplane_ctx_get_seq;
extern __typeof__(dplane_ctx_get_old_seq) __wrap_dplane_ctx_get_old_seq;
extern __typeof__(zserv_send_message) __wrap_zserv_send_message;

#endif /* _FRR_TEST_ZEBRA_REDIST_TOLD_H */
