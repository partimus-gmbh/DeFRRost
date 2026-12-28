// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The devices of an EVPN instance's binding (zebra_evpn_adapter.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADAPTER_DEV_H
#define _ZEBRA_EVPN_ADAPTER_DEV_H

#include "lib/if.h"
#include "lib/typesafe.h"
#include "lib/vlan.h"

#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_binding.h"
#include "zebra/zebra_evpn_claim.h"
#include "zebra/zebra_evpn_own.h"

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_DLIST(zevpn_bindings);
PREDECL_RBTREE_UNIQ(zevpn_places);
PREDECL_DLIST(zevpn_moved);
PREDECL_DLIST(zevpn_dues);

struct zevpn_binding {
	/* on the adapter's list of every live binding */
	struct zevpn_bindings_item item;

	/* its instance, set at its start */
	enum zevpn_inst_kind kind;
	union {
		struct zebra_evpn *l2;
		struct zebra_l3vni *l3;
	} inst;

	/* the VXLAN device that carries the VNI */
	struct interface *vxlan_if;
	/*
	 * its bridge, the number and the life that had when it was written, as zebra
	 * can have the same interface for the bridge that comes after it
	 * (zevpn_on_bridge()), and the VLAN it maps the VNI to
	 */
	struct interface *bridge_if;
	ifindex_t bridge_ifindex;
	int64_t bridge_incarnation;
	bool filters;
	vlanid_t vid;
	/* that VLAN is its own (zevpn_has_place()) */
	bool has;
	/* the device's stay in the bridge */
	uint32_t stay;
	/* the SVI of that VLAN on that bridge */
	struct interface *svi_if;
	/* L3: the MAC-VLAN on the SVI that gives the router MAC */
	struct interface *mac_vlan_if;
	/* L2: what its pull answered when it last settled */
	struct zevpn_l2_value answered;
	/* L2: the bridge and the VLAN of that, in the order of them unless it is nowhere */
	struct zown_place place;
	vni_t place_vni;
	struct zevpn_places_item place_item;
	/* L2: among those whose routes were not asked since they came there */
	struct zevpn_moved_item moved_item;
	/* the devices that the VRF of its tunnels followed from at the last look */
	struct zevpn_ep_chain chain;
	/* among those of which something that they stand on may have changed, see zevpn_due() */
	struct zevpn_dues_item due_item;
	/* bgpd has asked, it is told in any case */
	bool asked;
	/* the place it claims, NULL: none, and among those that do (zevpn_vlan_claim()) */
	struct zevpn_vlan *claims;
	struct zevpn_claims_item claim_item;

	/* the change mark of its last counted change (zebra_evpn_binding.h) */
	uint64_t mark;
};

/* Whether the binding names the bridge br_if as it is now, NULL for none */
static inline bool zevpn_on_bridge(const struct zevpn_binding *binding,
				   const struct interface *br_if)
{
	return binding->bridge_if == br_if &&
	       (!br_if ||
		(binding->bridge_ifindex == br_if->ifindex &&
		 binding->bridge_incarnation == zevpn_dev_live_incarnation(br_if->ifindex)));
}

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADAPTER_DEV_H */
