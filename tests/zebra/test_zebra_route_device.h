// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_zebra_route_device.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am): the requests go to the kernel of the model.
 */

#ifndef _FRR_TEST_ZEBRA_ROUTE_DEVICE_H
#define _FRR_TEST_ZEBRA_ROUTE_DEVICE_H

#include <zebra.h>

#include "lib/if.h"

#include "zebra/zebra_dplane.h"

extern __typeof__(if_lookup_by_index) __real_if_lookup_by_index;
extern __typeof__(if_lookup_by_index) __wrap_if_lookup_by_index;
extern __typeof__(dplane_nexthop_add) __wrap_dplane_nexthop_add;
extern __typeof__(dplane_route_add) __wrap_dplane_route_add;
extern __typeof__(dplane_route_update) __wrap_dplane_route_update;
extern __typeof__(dplane_route_delete) __wrap_dplane_route_delete;

#endif /* _FRR_TEST_ZEBRA_ROUTE_DEVICE_H */
