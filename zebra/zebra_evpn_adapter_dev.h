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

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_DLIST(zevpn_bindings);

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
	/* its bridge, and the VLAN it maps the VNI to */
	struct interface *bridge_if;
	vlanid_t vid;
	/* the SVI of that VLAN on that bridge */
	struct interface *svi_if;
	/* L3: the MAC-VLAN on the SVI that gives the router MAC */
	struct interface *mac_vlan_if;
	/* L2: what its pull answered when it last settled */
	struct zevpn_l2_value answered;

	/* L2: the EVPN table that holds the instance */
	struct hash *table;

	/* the change mark of its last counted change (zebra_evpn_binding.h) */
	uint64_t mark;
};

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADAPTER_DEV_H */
