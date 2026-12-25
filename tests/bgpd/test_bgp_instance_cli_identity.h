// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli_identity.c (see test_bgp_instance_cli.h
 * for the frame and for what --wrap does).
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_IDENTITY_H
#define _FRR_TEST_BGP_INSTANCE_CLI_IDENTITY_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_router_id_static_set(struct bgp *bgp, struct in_addr id);
extern void __real_bgp_router_id_static_set(struct bgp *bgp, struct in_addr id);
extern void __wrap_bgp_confederation_id_set(struct bgp *bgp, as_t as, const char *as_str);
extern void __real_bgp_confederation_id_set(struct bgp *bgp, as_t as, const char *as_str);
extern void __wrap_bgp_confederation_peers_add(struct bgp *bgp, as_t as, const char *as_str);
extern void __real_bgp_confederation_peers_add(struct bgp *bgp, as_t as, const char *as_str);
extern void __wrap_bgp_confederation_peers_remove(struct bgp *bgp, as_t as);
extern void __real_bgp_confederation_peers_remove(struct bgp *bgp, as_t as);
extern void __wrap_bgp_maxmed_update(struct bgp *bgp);
extern void __real_bgp_maxmed_update(struct bgp *bgp);
extern void __wrap_bgp_start_routeadv(struct bgp *bgp);
extern void __real_bgp_start_routeadv(struct bgp *bgp);
extern void __wrap_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound);
extern void __real_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_IDENTITY_H */
