// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What test_ospf_policy_lists puts in place of functions of ospfd.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TESTS_TEST_OSPF_POLICY_LISTS_H
#define _FRR_TESTS_TEST_OSPF_POLICY_LISTS_H

struct ospf;
struct ospf_interface;

extern void __real_ospf_intf_neighbor_filter_apply(struct ospf_interface *oi);
extern void __wrap_ospf_intf_neighbor_filter_apply(struct ospf_interface *oi);
extern void __wrap_ospf_schedule_abr_task(struct ospf *ospf);

#endif /* _FRR_TESTS_TEST_OSPF_POLICY_LISTS_H */
