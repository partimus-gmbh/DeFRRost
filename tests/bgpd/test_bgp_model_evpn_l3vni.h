// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_model_evpn_l3vni.c that count the lookups of an
 * instance and run their function (--wrap, tests/bgpd/subdir.am). Its
 * connection to zebra has the ones of test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H
#define _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H

#include <stdbool.h>

struct bgp;

extern struct bgp *__real_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *__wrap_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *__real_bgp_get_default(void);
extern struct bgp *__wrap_bgp_get_default(void);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H */
