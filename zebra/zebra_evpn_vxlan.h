// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

/* Get the VRR interface for SVI if any */
static inline struct interface *
zebra_get_vrr_intf_for_svi(struct interface *ifp)
{
	struct zebra_vrf *zvrf = NULL;
	struct interface *tmp_if = NULL;
	struct zebra_if *zif = NULL;

	zvrf = ifp->vrf->info;
	assert(zvrf);

	FOR_ALL_INTERFACES (zvrf->vrf, tmp_if) {
		zif = tmp_if->info;
		if (!zif)
			continue;

		if (!IS_ZEBRA_IF_MACVLAN(tmp_if))
			continue;

		if (zif->link == ifp)
			return tmp_if;
	}

	return NULL;
}

/*
 * EVPN<=>vxlan_zif association. The clear writes the device only: the
 * destructor released the access bridge domains by the instance before
 * (zebra_evpn_acc_bd_evpn_release()).
 */
static inline void zevpn_vxlan_if_set(struct zebra_evpn *zevpn,
				      struct interface *ifp, bool set)
{
	if (!set) {
		zevpn_set_vxlan(zevpn->binding, NULL);
		return;
	}
	if (zevpn->binding->vxlan_if == ifp)
		return;
	zevpn_set_vxlan(zevpn->binding, ifp);
	zebra_evpn_vxl_evpn_set(ifp ? ifp->info : NULL, zevpn);
}

/* EVPN<=>Bridge interface association */
static inline void zevpn_bridge_if_set(struct zebra_evpn *zevpn,
				       struct interface *ifp, bool set)
{
	if (set) {
		if (zevpn_on_bridge(zevpn->binding, ifp))
			return;
		zevpn_set_bridge(zevpn->binding, ifp);
	} else {
		if (!zevpn->binding->bridge_if)
			return;
		zevpn_set_bridge(zevpn->binding, NULL);
	}
}

/* EVPN<=>Bridge interface association */
static inline void zl3vni_bridge_if_set(struct zebra_l3vni *zl3vni,
					struct interface *ifp, bool set)
{
	if (set) {
		if (zevpn_on_bridge(zl3vni->binding, ifp))
			return;
		zevpn_set_bridge(zl3vni->binding, ifp);
	} else {
		if (!zl3vni->binding->bridge_if)
			return;
		zevpn_set_bridge(zl3vni->binding, NULL);
	}
}
