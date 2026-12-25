// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_nht_question.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): the zebra connection of the model bgpd.
 * zclient_send_rnh_id() records each register and unregister with its
 * question, its VRF id and its lifetime id, sends nothing and reports
 * success, or a failure while the case asks for one.
 * bgp_zebra_num_connects() is the number the case set.
 */

#ifndef _FRR_TEST_BGP_NHT_QUESTION_H
#define _FRR_TEST_BGP_NHT_QUESTION_H

#include <zebra.h>

#include "zclient.h"

extern enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
							   const struct prefix *p, safi_t safi,
							   bool connected, bool resolve_via_default,
							   vrf_id_t vrf_id, uint64_t id);
extern int __wrap_bgp_zebra_num_connects(void);

#endif /* _FRR_TEST_BGP_NHT_QUESTION_H */
