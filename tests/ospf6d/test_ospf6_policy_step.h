// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What test_ospf6_policy_step puts in place of functions of ospf6d.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TESTS_TEST_OSPF6_POLICY_STEP_H
#define _FRR_TESTS_TEST_OSPF6_POLICY_STEP_H

#include "vrf.h"

struct ospf6;
struct ospf6_interface;

extern void __wrap_ospf6_schedule_abr_task(struct ospf6 *ospf6);
extern void __wrap_ospf6_interface_advertise_update(struct ospf6_interface *oi);
extern void __wrap_ospf6_zebra_no_redistribute(int type, vrf_id_t vrf_id);
extern void __wrap_ospf6_zebra_redistribute(int type, vrf_id_t vrf_id);

#endif /* _FRR_TESTS_TEST_OSPF6_POLICY_STEP_H */
