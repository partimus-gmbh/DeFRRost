// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_model_evpn_bd_tenant.c that count and run their
 * function (--wrap, tests/bgpd/subdir.am): the links of a bridge domain to
 * an IP-VRF made and ended, and the bridge domains a walk of a hash table
 * visits. The connection to zebra has the ones of
 * test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H
#define _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H

#include "hash.h"

struct evpn_bd;

extern void __real_bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn);
extern void __real_bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn);
extern void __real_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);
extern void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H */
