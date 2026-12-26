// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an instance of EVPN stands now: the facts for zevpn_place_decide() out
 * of what zebra has of the interfaces, for both kinds of instance.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_LOOK_H
#define _ZEBRA_EVPN_LOOK_H

#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_place.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The place of now, whatever the instance has, with the interfaces that are there */
extern struct zevpn_stand zevpn_stand_now(const struct zevpn_binding *binding,
					  struct zevpn_devices *devs);
/*
 * The word of an L2 VNI by the facts of now, for one that has no instance: true as it is
 * if zevpn_word_has_instance() says no. Else the instance's look knows it, not this.
 */
extern enum zevpn_word zevpn_l2_word_now(vni_t vni);

/* The VLAN that the instance claims now, or the bridge without filtering, NULL: none */
extern struct zevpn_vlan *zevpn_claim_now(const struct zevpn_binding *binding);

/* Whether the instance can be told with the pair it holds */
extern bool zevpn_pair_serves(const struct zevpn_binding *binding,
			      const struct zevpn_ep_pair *pair);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_LOOK_H */
