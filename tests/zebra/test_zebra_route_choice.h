// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_zebra_route_choice.c (--wrap=NAME, the list is in
 * tests/zebra/subdir.am): the requests go to the kernel of the model, which
 * keeps the numbers a route's answer goes by, and the route map of the
 * protocol denies what the case says.
 */

#ifndef _FRR_TEST_ZEBRA_ROUTE_CHOICE_H
#define _FRR_TEST_ZEBRA_ROUTE_CHOICE_H

#include <zebra.h>

#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pw.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zserv.h"

extern __typeof__(zebra_dplane_init) __real_zebra_dplane_init;
extern __typeof__(zebra_dplane_init) __wrap_zebra_dplane_init;
extern __typeof__(zebra_policy_install_ask) __wrap_zebra_policy_install_ask;
extern __typeof__(nexthop_active_update) __real_nexthop_active_update;
extern __typeof__(nexthop_active_update) __wrap_nexthop_active_update;
extern __typeof__(zebra_nhg_way_may_be_back) __real_zebra_nhg_way_may_be_back;
extern __typeof__(zebra_nhg_way_may_be_back) __wrap_zebra_nhg_way_may_be_back;
extern __typeof__(dplane_nexthop_add) __wrap_dplane_nexthop_add;
extern __typeof__(dplane_nexthop_delete) __wrap_dplane_nexthop_delete;
extern __typeof__(dplane_intf_speed_get) __wrap_dplane_intf_speed_get;
extern __typeof__(dplane_route_add) __wrap_dplane_route_add;
extern __typeof__(dplane_route_update) __wrap_dplane_route_update;
extern __typeof__(dplane_route_delete) __wrap_dplane_route_delete;
extern __typeof__(zserv_send_message) __wrap_zserv_send_message;
extern __typeof__(zebra_pw_update) __wrap_zebra_pw_update;
extern __typeof__(zevpn_inventory_applied) __real_zevpn_inventory_applied;
extern __typeof__(zevpn_inventory_applied) __wrap_zevpn_inventory_applied;
extern __typeof__(zebra_evpn_on) __real_zebra_evpn_on;
extern __typeof__(zebra_evpn_on) __wrap_zebra_evpn_on;
extern __typeof__(zevpn_dev_live_incarnation) __real_zevpn_dev_live_incarnation;
extern __typeof__(zevpn_dev_live_incarnation) __wrap_zevpn_dev_live_incarnation;
extern __typeof__(zevpn_dev_record_of) __real_zevpn_dev_record_of;
extern __typeof__(zevpn_dev_record_of) __wrap_zevpn_dev_record_of;
extern __typeof__(zneigh_kick_on) __wrap_zneigh_kick_on;
extern __typeof__(clock_gettime) __real_clock_gettime;
extern __typeof__(clock_gettime) __wrap_clock_gettime;
extern __typeof__(_event_add_timer) __real__event_add_timer;
extern __typeof__(_event_add_timer) __wrap__event_add_timer;
extern __typeof__(_event_add_timer_msec) __real__event_add_timer_msec;
extern __typeof__(_event_add_timer_msec) __wrap__event_add_timer_msec;
extern __typeof__(event_cancel) __real_event_cancel;
extern __typeof__(event_cancel) __wrap_event_cancel;
extern __typeof__(dplane_ctx_get_seq) __wrap_dplane_ctx_get_seq;
extern __typeof__(dplane_ctx_get_old_seq) __wrap_dplane_ctx_get_old_seq;

#endif /* _FRR_TEST_ZEBRA_ROUTE_CHOICE_H */
