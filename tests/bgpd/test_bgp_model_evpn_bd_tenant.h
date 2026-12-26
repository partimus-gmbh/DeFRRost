// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_model_evpn_bd_tenant.c that count and run their
 * function (--wrap, tests/bgpd/subdir.am): the links of a bridge domain to
 * an IP-VRF made and ended, the bridge domains a walk of a hash table
 * visits, the ones looked up by their VNI, and the searches of an instance by
 * its name. The connection to zebra has the ones of
 * test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H
#define _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H

#include "hash.h"
#include "vxlan.h"

struct bgp;
struct evpn_bd;

extern void __wrap_bgp_mac_announced_ask(void);
extern bool __wrap_bgp_mac_announced_any(void);
extern void __real_bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn);
extern void __real_bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn);
extern void __real_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);
extern struct bgp *__real_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *__wrap_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct evpn_bd *__real_evpn_bd_lookup(struct bgp *bgp, vni_t vni);
extern struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni);
extern void __wrap_hash_iterate(struct hash *hash, void (*func)(struct hash_bucket *, void *),
				void *arg);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_BD_TENANT_H */
