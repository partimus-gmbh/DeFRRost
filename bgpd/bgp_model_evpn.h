// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * EVPN of a model bgpd (bgpd --model). The model reaches EVPN state only
 * through this file. The ZAPI side: the predicates the callbacks of
 * bgp_zebra.c drop zebra's messages by before an object is held, the end of
 * a replay of one object, and a hidden command that asks zebra for a
 * replay. The objects (the domain, the L2VNIs, the IP-VRFs) are not built:
 * nothing is declared and a model bgpd holds no EVPN state.
 */

#ifndef _FRR_BGP_MODEL_EVPN_H
#define _FRR_BGP_MODEL_EVPN_H

#include "vrf.h"
#include "vxlan.h"

/*
 * Whether a bridge domain declares vni (model mode). zebra's VNI, MAC/IP,
 * ES-EVI and IRB hold messages of a VNI no bridge domain declares are
 * dropped. False for every VNI: the L2VNI objects are not built.
 */
extern bool bgp_model_evpn_vni_declared(vni_t vni);

/*
 * Whether an IP-VRF is declared for the VRF of vrf_id (model mode, by the
 * VRF's name). zebra's L3VNI messages of another VRF are dropped: the model
 * never makes an instance on zebra's word (no BGP_VRF_AUTO). False for
 * every VRF: the IP-VRF objects are not built.
 */
extern bool bgp_model_evpn_ipvrf_declared(vrf_id_t vrf_id);

/*
 * zebra ended the replay of one object (ZEBRA_EVPN_REPLAY_DONE of scope
 * l2vni or ip-vrf, enum zapi_evpn_replay_scope): the object's replay is no
 * longer pending; nothing is swept, the object held no local state.
 */
extern void bgp_model_evpn_replay_done(uint8_t scope, vni_t vni);

/* The hidden command `test bgp evpn zebra-replay` (ENABLE_NODE). */
extern void bgp_model_evpn_vty_init(void);

#endif /* _FRR_BGP_MODEL_EVPN_H */
