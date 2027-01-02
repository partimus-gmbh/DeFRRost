// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN interface handling
 *
 * Copyright (C) 2021 Cumulus Networks, Inc.
 * Vivek Venkatraman, Stephen Worley, Sharath Ramamurthy
 */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#include <linux/neighbour.h>

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_binding.h"
#include "zebra/zebra_evpn_inst.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_router.h"

DEFINE_MTYPE_STATIC(ZEBRA, L2_VNI, "L2 VNI");
DEFINE_MTYPE_STATIC(ZEBRA, VNI_CARRIER, "VNI carrier");

static unsigned int zebra_vxlan_vni_hash_keymake(const void *p)
{
	const struct zebra_vxlan_vni *vni;

	vni = (const struct zebra_vxlan_vni *)p;
	return jhash_1word(vni->vni, 0);
}

static bool zebra_vxlan_vni_hash_cmp(const void *p1, const void *p2)
{
	const struct zebra_vxlan_vni *vni1;
	const struct zebra_vxlan_vni *vni2;

	vni1 = (const struct zebra_vxlan_vni *)p1;
	vni2 = (const struct zebra_vxlan_vni *)p2;

	return (vni1->vni == vni2->vni);
}

static int zebra_vxlan_if_vni_walk_callback(struct hash_bucket *bucket,
					    void *ctxt)
{
	int ret;
	struct zebra_vxlan_vni *vni;
	struct zebra_vxlan_if_ctx *ctx;

	vni = (struct zebra_vxlan_vni *)bucket->data;
	ctx = (struct zebra_vxlan_if_ctx *)ctxt;

	if (vni->leaving)
		return HASHWALK_CONTINUE;
	ret = ctx->func(ctx->zif, vni, ctx->arg);
	return ret;
}

static void zebra_vxlan_if_vni_iterate_callback(struct hash_bucket *bucket,
						void *ctxt)
{
	struct zebra_vxlan_vni *vni;
	struct zebra_vxlan_if_ctx *ctx;

	vni = (struct zebra_vxlan_vni *)bucket->data;
	ctx = (struct zebra_vxlan_if_ctx *)ctxt;

	if (!vni->leaving)
		ctx->func(ctx->zif, vni, ctx->arg);
}

/*
 * An instance of vnip's VNI gives the device's reference on the VLAN back or
 * takes it (zevpn_vlan_ref_step()). The device goes on carrying the VNI.
 */
static void vni_vlan_ref_step(struct zebra_if *zif, struct zebra_vxlan_vni *vnip,
			      enum zevpn_vlan_ref_event event)
{
	struct zevpn_vlan_ref_answer answer =
		zevpn_vlan_ref_step(vnip->vlan_given_back, event,
				    zebra_evpn_vl_other_vni_holds(vnip->access_vlan, vnip->vni,
								  zif));

	vnip->vlan_given_back = answer.given_back;
	if (!answer.tell)
		return;
	if (event == ZEVPN_VLAN_REF_GIVE)
		zebra_evpn_vl_vxl_deref(vnip->access_vlan, vnip->vni, zif);
	else
		zebra_evpn_vl_vxl_ref(vnip->access_vlan, vnip->vni, zif);
}

void zebra_vxlan_if_vlan_give(struct zebra_if *zif, struct zebra_vxlan_vni *vnip)
{
	vni_vlan_ref_step(zif, vnip, ZEVPN_VLAN_REF_GIVE);
}

void zebra_vxlan_if_vlan_take(struct zebra_if *zif, struct zebra_vxlan_vni *vnip)
{
	vni_vlan_ref_step(zif, vnip, ZEVPN_VLAN_REF_TAKE);
}

PREDECL_RBTREE_UNIQ(vni_carrier_tree);
PREDECL_RBTREE_UNIQ(vlan_carrier_tree);

/*
 * A device that has the VNI, also one that is leaving it: by the VNI, and by the
 * VLAN that it has there if any (vlan). zebra_vxlan_if_vni_written() and
 * vni_carrier_drop() alone write them.
 */
struct vni_carrier {
	struct vni_carrier_tree_item item;
	struct vlan_carrier_tree_item vlan_item;
	vni_t vni;
	vlanid_t vlan;
	ifindex_t ifindex;
	struct interface *ifp;
};

static int vni_carrier_cmp(const struct vni_carrier *a, const struct vni_carrier *b)
{
	return numcmp(a->vni, b->vni) ?: numcmp(a->ifindex, b->ifindex)
	       ?: numcmp((uintptr_t)a->ifp, (uintptr_t)b->ifp);
}

DECLARE_RBTREE_UNIQ(vni_carrier_tree, struct vni_carrier, item, vni_carrier_cmp);
static struct vni_carrier_tree_head vni_carriers = INIT_RBTREE_UNIQ(vni_carriers);

static int vlan_carrier_cmp(const struct vni_carrier *a, const struct vni_carrier *b)
{
	return numcmp(a->vlan, b->vlan) ?: vni_carrier_cmp(a, b);
}

DECLARE_RBTREE_UNIQ(vlan_carrier_tree, struct vni_carrier, vlan_item, vlan_carrier_cmp);
static struct vlan_carrier_tree_head vlan_carriers = INIT_RBTREE_UNIQ(vlan_carriers);

static struct vni_carrier *vni_carrier_first(vni_t vni)
{
	const struct vni_carrier from = { .vni = vni };
	struct vni_carrier *at = vni_carrier_tree_find_gteq(&vni_carriers, &from);

	return at && at->vni == vni ? at : NULL;
}

static struct vni_carrier *vni_carrier_next(struct vni_carrier *at)
{
	struct vni_carrier *next = vni_carrier_tree_next(&vni_carriers, at);

	return next && next->vni == at->vni ? next : NULL;
}

static struct vni_carrier *vni_carrier_of(const struct interface *ifp, vni_t vni)
{
	struct vni_carrier *at = vni_carrier_first(vni);

	while (at && at->ifp != ifp)
		at = vni_carrier_next(at);
	return at;
}

void zebra_vxlan_if_vni_written(const struct zebra_if *zif, const struct zebra_vxlan_vni *vnip)
{
	struct vni_carrier *carrier = vni_carrier_of(zif->ifp, vnip->vni);

	/* zero is no VNI: the ID of a traditional device made without one */
	if (!vnip->vni)
		return;
	if (!carrier) {
		carrier = XCALLOC(MTYPE_VNI_CARRIER, sizeof(*carrier));
		carrier->vni = vnip->vni;
		carrier->ifindex = zif->ifp->ifindex;
		carrier->ifp = zif->ifp;
		vni_carrier_tree_add(&vni_carriers, carrier);
	} else if (carrier->vlan)
		vlan_carrier_tree_del(&vlan_carriers, carrier);
	carrier->vlan = vnip->access_vlan;
	if (carrier->vlan)
		vlan_carrier_tree_add(&vlan_carriers, carrier);
}

/* What hung on the VNI of the device is through, or the device goes */
static void vni_carrier_drop(const struct interface *ifp, vni_t vni)
{
	struct vni_carrier *at = vni_carrier_of(ifp, vni);

	if (!at)
		return;
	if (at->vlan)
		vlan_carrier_tree_del(&vlan_carriers, at);
	vni_carrier_tree_del(&vni_carriers, at);
	XFREE(MTYPE_VNI_CARRIER, at);
}

void zebra_vxlan_if_own_vni_end(const struct zebra_if *zif)
{
	if (IS_ZEBRA_VXLAN_IF_VNI(zif))
		vni_carrier_drop(zif->ifp, VNI_INFO_FROM_ZEBRA_IF(zif)->vni.vni);
}

/* The entry of the device, NULL if it is leaving */
static struct zebra_vxlan_vni *vni_carried(const struct vni_carrier *at)
{
	const struct zebra_if *zif = at->ifp->info;
	struct zebra_vxlan_vni *vnip;

	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN ||
	    (IS_ZEBRA_VXLAN_IF_SVD(zif) && !VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table))
		return NULL;
	vnip = zebra_vxlan_if_vni_find(zif, at->vni);
	return vnip && !vnip->leaving ? vnip : NULL;
}

void zebra_vxlan_vni_carriers_walk(vni_t vni, const struct interface *except,
				   void (*func)(struct interface *ifp,
						struct zebra_vxlan_vni *vnip, void *arg),
				   void *arg)
{
	struct zebra_vxlan_vni *vnip;

	for (struct vni_carrier *at = vni_carrier_first(vni); at; at = vni_carrier_next(at)) {
		vnip = at->ifp != except ? vni_carried(at) : NULL;
		if (vnip)
			func(at->ifp, vnip, arg);
	}
}

void zebra_vxlan_vlan_carriers_walk(vlanid_t vlan,
				    int (*func)(struct zebra_if *zif, struct zebra_vxlan_vni *vnip,
						void *arg),
				    void *arg)
{
	const struct vni_carrier from = { .vlan = vlan };
	struct zebra_vxlan_vni *vnip;
	struct vni_carrier *at;

	for (at = vlan ? vlan_carrier_tree_find_gteq(&vlan_carriers, &from) : NULL;
	     at && at->vlan == vlan; at = vlan_carrier_tree_next(&vlan_carriers, at)) {
		vnip = vni_carried(at);
		if (vnip)
			func(at->ifp->info, vnip, arg);
	}
}

static void vni_carrier_count(struct interface *ifp, struct zebra_vxlan_vni *vnip, void *arg)
{
	struct zebra_vni_carriers *c = arg;

	if (c->count < array_size(c->ifp)) {
		c->ifp[c->count] = ifp;
		c->vnip[c->count] = vnip;
	}
	c->count++;
}

void zebra_vxlan_vni_carriers(vni_t vni, const struct interface *except,
			      struct zebra_vni_carriers *c)
{
	memset(c, 0, sizeof(*c));
	zebra_vxlan_vni_carriers_walk(vni, except, vni_carrier_count, c);
}

/*
 * Whether ifp may bind the object of a VNI it alone carries: not while its
 * link is in another namespace than the EVPN instance's. It is a carrier
 * all the same (zebra_vxlan_vni_carriers()).
 */
static bool vni_device_eligible(const struct interface *ifp)
{
	return ifp->info && !zevpn_dev_link_is_away(ifp);
}

void zebra_vxlan_carrier_set(struct zevpn_l2_carrier *c, const struct interface *ifp)
{
	bool eligible = vni_device_eligible(ifp);

	c->kind = eligible ? ZEVPN_L2_CARRIER_ONE : ZEVPN_L2_CARRIER_FOREIGN;
	c->device = eligible ? ifp : NULL;
}

static int carriers_all_vni(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	struct zevpn_l2_carrier **carriers = arg, *c;

	/* zero is no VNI */
	if (!vnip || !vnip->vni)
		return 0;
	c = darr_append(*carriers);
	c->vni = vnip->vni;
	zebra_vxlan_carrier_set(c, zif->ifp);
	return 0;
}

static int carriers_all_ns(struct interface *ifp, void *arg)
{
	struct zebra_if *zif = ifp->info;

	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		return ZNS_WALK_CONTINUE;
	if (IS_ZEBRA_VXLAN_IF_SVD(zif) && !VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table)
		return ZNS_WALK_CONTINUE;
	if (!vni_device_eligible(ifp)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Intf %s(%u) link not in same namespace as BGP EVPN core instance",
				   ifp->name, ifp->ifindex);
		frrtrace(2, frr_zebra, intf_in_different_ns, ifp->name, ifp->ifindex);
	}
	frrtrace(2, frr_zebra, building_vni_table, IS_ZEBRA_VXLAN_IF_VNI(zif) ? "vni" : "svd",
		 ifp->name);
	zebra_vxlan_if_vni_iterate(zif, carriers_all_vni, arg);
	return ZNS_WALK_CONTINUE;
}

static int carrier_cmp(const void *a, const void *b)
{
	const struct zevpn_l2_carrier *x = a, *y = b;

	return numcmp(x->vni, y->vni);
}

struct zevpn_l2_carrier *zebra_vxlan_carriers_all(void)
{
	struct zevpn_l2_carrier *carriers = NULL;
	unsigned int i, n = 0;

	zebra_ns_ifp_walk_all(carriers_all_ns, &carriers);
	if (darr_len(carriers) > 1)
		qsort(carriers, darr_len(carriers), sizeof(*carriers), carrier_cmp);
	for (i = 0; i < darr_len(carriers); i++) {
		if (!n || carriers[n - 1].vni != carriers[i].vni) {
			carriers[n++] = carriers[i];
			continue;
		}
		carriers[n - 1].kind = ZEVPN_L2_CARRIER_SEVERAL;
		carriers[n - 1].device = NULL;
	}
	darr_setlen(carriers, n);
	return carriers;
}

struct interface *zebra_vxlan_vni_device(vni_t vni, const struct interface *except)
{
	struct zebra_vni_carriers c;

	zebra_vxlan_vni_carriers(vni, except, &c);
	return c.count == 1 && vni_device_eligible(c.ifp[0]) ? c.ifp[0] : NULL;
}

static void zebra_vxlan_if_add_vni(struct interface *ifp, struct zebra_vxlan_vni *vnip,
				   const struct interface *gone);

/*
 * Several devices carry vni (c): the VNI is ambiguous, an L2 instance of it
 * ends, until one device is left (vni_device_rebind()). An L3VNI has its look.
 */
static void vni_ambiguous(vni_t vni, const struct zebra_vni_carriers *c,
			  const struct interface *gone)
{
	zlog_warn("VNI %u is carried by %s and %s%s: ambiguous, down until one device is left",
		  vni, c->ifp[0]->name, c->ifp[1]->name, c->count > 2 ? " and more" : "");
	if (zl3vni_lookup(vni))
		zevpn_due_vni(vni);
	else
		zevpn_l2_run_vni(vni, gone);
}

/*
 * ifp no longer carries vni (it is deleted, or the VNI is removed from
 * it): if one device is left with vni and the object has none, that
 * device binds it as a device added now does.
 */
static void vni_device_rebind(vni_t vni, const struct interface *ifp)
{
	struct zebra_vni_carriers c;
	struct zebra_evpn *zevpn;
	bool l3 = zl3vni_lookup(vni);

	/* at shutdown every device goes, none takes anything */
	if (zrouter.in_shutdown)
		return;
	zebra_vxlan_vni_carriers(vni, ifp, &c);
	if (c.count != 1)
		return;
	zevpn = l3 ? NULL : zebra_evpn_lookup(vni);
	if (zevpn && zevpn->binding->vxlan_if)
		return;
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u is left to %s alone, %s is gone", vni, c.ifp[0]->name,
			   ifp->name);
	/* the device that is gone may have been the one the VLAN counted */
	zebra_vxlan_if_vlan_take(c.ifp[0]->info, c.vnip[0]);
	if (!l3)
		zebra_vxlan_if_add_vni(c.ifp[0], c.vnip[0], ifp);
}

void zevpn_device_end(struct interface *ifp, vni_t vni, bool freed)
{
	const struct zebra_if *zif = ifp->info;
	vni_t own = 0;

	/* the VNIs of a map are taken out one by one after this, the one of its own is not */
	if (freed && zif->zif_type == ZEBRA_IF_VXLAN && IS_ZEBRA_VXLAN_IF_VNI(zif))
		own = VNI_INFO_FROM_ZEBRA_IF(zif)->vni.vni;
	/* freed: zevpn_interface_ends() was in front, every instance on it has ended */
	if (!freed)
		zevpn_l2_device_end(ifp, vni, true);
	if (own)
		vni_device_rebind(own, ifp);
}

static int zebra_vxlan_if_del_vni(struct interface *ifp,
				  struct zebra_vxlan_vni *vnip)
{
	vni_t vni;
	struct zebra_if *zif;

	zif = ifp->info;
	assert(zif);
	vni = vnip->vni;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Del VNI %u intf %s(%u)", vni, ifp->name, ifp->ifindex);

	/*
	 * Every L2 instance of the VNI bound to ifp ends, in whichever table
	 * it sits, also while EVPN is off: one survives a BGP disconnect
	 * (zebra_evpn_bgp_cfg_clean_up()) or is made by an L3-VNI's removal.
	 */
	zevpn_device_end(ifp, vni, false);

	zevpn_due_vni(vni);
	vni_device_rebind(vni, ifp);
	/* nobody or another VNI speaks for the rows of its VLAN */
	zfdb_br_kick_vlan(zif->brslave_info.br_if, vnip->access_vlan);
	return 0;
}

struct interface *zebra_vxlan_if_bridge(const struct zebra_if *zif)
{
	struct interface *bridge = zif->brslave_info.br_if;

	return bridge && bridge->ifindex == zif->brslave_info.bridge_ifindex ? bridge : NULL;
}

/* The VNI has another VLAN than old_vlan now */
static void vni_vlan_changed(const struct zebra_if *zif, const struct zebra_vxlan_vni *vnip,
			     vlanid_t old_vlan)
{
	/* an L2 instance hands the old VLAN over when it leaves it */
	if (!zebra_evpn_lookup(vnip->vni))
		zfdb_br_kick_vlan(zif->brslave_info.br_if, old_vlan);
	zevpn_due_vni(vnip->vni);
}

static void zebra_vxlan_if_add_vni(struct interface *ifp, struct zebra_vxlan_vni *vnip,
				   const struct interface *gone)
{
	struct zebra_vni_carriers carriers;
	vni_t vni = vnip->vni;

	/* a device with the ID zero carries no VNI */
	if (!vni)
		return;

	/*
	 * A device that is not alone with the VNI binds nothing and takes
	 * down what the other one bound, also while EVPN is off: an L2VNI
	 * kept then (a client's disconnect) is not announced again.
	 */
	zebra_vxlan_vni_carriers(vni, gone, &carriers);
	if (carriers.count > 1) {
		vni_ambiguous(vni, &carriers, gone);
		return;
	}
	if (!zl3vni_lookup(vni))
		zevpn_l2_run_vni(vni, gone);
	if (IS_ZEBRA_DEBUG_VXLAN && zebra_evpn_on() && !zl3vni_lookup(vni) &&
	    !zevpn_l2_entry_applied(vni))
		zlog_debug("L2-VNI %u intf %s(%u) not declared, no EVPN for it", vni, ifp->name,
			   ifp->ifindex);
	if (IS_ZEBRA_DEBUG_VXLAN && !vni_device_eligible(ifp))
		zlog_debug("VNI %u of intf %s(%u): link in another namespace, not bound", vni,
			   ifp->name, ifp->ifindex);
	/* and one that stays */
	zevpn_due_vni(vni);
}

/* What hangs on the VNI of the device ends. For all others it has left before that. */
static void zebra_vxlan_if_vni_entry_del(struct zebra_if *zif, struct zebra_vxlan_vni *vni)
{
	vni->leaving = true;
	zebra_vxlan_if_vlan_give(zif, vni);
	zebra_vxlan_if_del_vni(zif->ifp, vni);
}

/* VNIs of a single device that leave it at once (darr): each goes out of the table when it is through */
static void vnis_leave(struct zebra_if *zif, struct zebra_vxlan_vni **leaving)
{
	struct zebra_vxlan_vni_info *vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	struct zebra_vxlan_vni **vni;

	darr_foreach_p (leaving, vni)
		(*vni)->leaving = true;
	darr_foreach_p (leaving, vni) {
		zebra_vxlan_if_vni_entry_del(zif, *vni);
		hash_release(vni_info->vni_table, *vni);
		vni_carrier_drop(zif->ifp, (*vni)->vni);
		zebra_vxlan_vni_free(*vni);
	}
	darr_free(leaving);
}

static void zebra_vxlan_if_vni_entry_add(struct zebra_if *zif, struct zebra_vxlan_vni *vni)
{
	/* a device that was renamed comes with what it gave back before */
	if (!vni->vlan_given_back)
		zebra_evpn_vl_vxl_ref(vni->access_vlan, vni->vni, zif);
	zebra_vxlan_if_add_vni(zif->ifp, vni, NULL);
}

/* before: the table of the map before, the entry of a VNI that stays is taken out of it */
static void zebra_vxlan_if_add_update_vni(struct zebra_if *zif, struct zebra_vxlan_vni *vni,
					  struct hash *before)
{
	struct zebra_vxlan_vni *old_vni = before ? hash_release(before, vni) : NULL;

	if (!old_vni) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s vxlan %s adding vni(%d, %d)", __func__,
				   zif->ifp->name, vni->vni, vni->access_vlan);

		zebra_vxlan_if_vni_entry_add(zif, vni);
		return;
	}

	/* copy mcast group from old_vni as that's not being changed here */
	vni->mcast_grp = old_vni->mcast_grp;
	/* a VLAN that is told of below is told of the device's own reference */
	vni->vlan_given_back = false;
	/* the map says nothing of the state of a VLAN that stays */
	vni->vlan_blocked = zevpn_vlan_blocked(old_vni->vlan_blocked,
					       old_vni->access_vlan == vni->access_vlan
						       ? ZEVPN_VLAN_TOLD_SAME
						       : ZEVPN_VLAN_TOLD_ANOTHER);

	/*
	 * Every bridge port notification carries the whole VLAN-to-VNI map. A
	 * mapping that did not change, with its access VLAN known, is not a
	 * VLAN change: flagging it would flush and re-advertise the VNI.
	 */
	if (old_vni->access_vlan == vni->access_vlan &&
	    zebra_evpn_vl_vxl_bridge_lookup(vni->access_vlan, zif) == 1) {
		vni->vlan_given_back = old_vni->vlan_given_back;
		zebra_vxlan_vni_free(old_vni);
		return;
	}

	if (old_vni->access_vlan != vni->access_vlan) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s vxlan %s updating vni(%d, %d) -> vni(%d, %d)",
				   __func__, zif->ifp->name, old_vni->vni,
				   old_vni->access_vlan, vni->vni,
				   vni->access_vlan);
	} else if (zebra_evpn_vl_vxl_bridge_lookup(vni->access_vlan, zif) < 0) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s vxlan %s vni %u has error accessing bridge table.",
				   __func__, zif->ifp->name, vni->vni);
		zebra_vxlan_vni_free(old_vni);
		return;
	} else if (IS_ZEBRA_DEBUG_VXLAN) {
		/* the access VLAN's bridge mapping is missing: re-establish it */
		zlog_debug("%s vxlan %s vni (%u, %u) not present in bridge table", __func__,
			   zif->ifp->name, vni->vni, vni->access_vlan);
	}

	zebra_vxlan_if_vlan_give(zif, old_vni);
	zebra_evpn_vl_vxl_ref(vni->access_vlan, vni->vni, zif);
	vni_vlan_changed(zif, vni, old_vni->access_vlan);
	zebra_vxlan_vni_free(old_vni);
}

static int vni_take(struct zebra_if *zif, struct zebra_vxlan_vni *vni, void *arg)
{
	struct zebra_vxlan_vni ***vnis = arg;

	*darr_append(*vnis) = vni;
	return 0;
}

static int vni_ptr_cmp(const void *a, const void *b)
{
	const struct zebra_vxlan_vni *const *x = a, *const *y = b;

	return numcmp((*x)->vni, (*y)->vni);
}

void zebra_vxlan_vni_free(void *arg)
{
	struct zebra_vxlan_vni *vni;

	vni = (struct zebra_vxlan_vni *)arg;

	XFREE(MTYPE_L2_VNI, vni);
}

/* A copy of the whole record, the state of the VLAN too */
void *zebra_vxlan_vni_alloc(void *p)
{
	const struct zebra_vxlan_vni *vnip = p;
	struct zebra_vxlan_vni *vni = XMALLOC(MTYPE_L2_VNI, sizeof(*vni));

	*vni = *vnip;
	return vni;
}

struct hash *zebra_vxlan_vni_table_create(void)
{
	return hash_create(zebra_vxlan_vni_hash_keymake,
			   zebra_vxlan_vni_hash_cmp, "Zebra Vxlan VNI Table");
}

void zebra_vxlan_vni_table_destroy(struct hash *vni_table)
{
	hash_clean_and_free(&vni_table, zebra_vxlan_vni_free);
}

int zebra_vxlan_if_vni_table_destroy(struct zebra_if *zif)
{
	struct zebra_vxlan_vni **leaving = NULL;
	struct zebra_vxlan_vni_info *vni_info;

	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	if (vni_info->vni_table) {
		zebra_vxlan_if_vni_iterate(zif, vni_take, &leaving);
		vnis_leave(zif, leaving);
		zebra_vxlan_vni_table_destroy(vni_info->vni_table);
		vni_info->vni_table = NULL;
	}
	return 0;
}

int zebra_vxlan_if_vni_table_create(struct zebra_if *zif)
{
	struct zebra_vxlan_vni_info *vni_info;

	if (!IS_ZEBRA_VXLAN_IF_SVD(zif))
		return 0;

	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	vni_info->vni_table = zebra_vxlan_vni_table_create();

	return 0;
}

/*
 * The VLAN of a VNI's entries in the FDB of the VXLAN device's bridge: the
 * VNI's access VLAN on a VLAN-aware bridge, 0 on a bridge that is not,
 * whatever PVID the port has, as such a bridge looks its entries up.
 */
vlanid_t zebra_vxlan_if_fdb_vid(const struct zebra_if *zif, const struct zebra_vxlan_vni *vni)
{
	const struct interface *br_ifp = zif ? zif->brslave_info.br_if : NULL;
	const struct zebra_if *br_zif = br_ifp ? br_ifp->info : NULL;

	if (!vni || !br_zif || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return 0;
	return vni->access_vlan;
}

bool zebra_vxlan_if_vlan_unmapped(const struct zebra_if *zif, vni_t vni)
{
	const struct interface *br_ifp = zif ? zif->brslave_info.br_if : NULL;
	const struct zebra_if *br_zif = br_ifp ? br_ifp->info : NULL;
	const struct zebra_vxlan_vni *vnip;

	if (!br_zif || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return false;
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	return vnip && !vnip->access_vlan;
}

struct zebra_vxlan_vni *zebra_vxlan_if_vni_find(const struct zebra_if *zif,
						vni_t vni)
{
	struct zebra_vxlan_vni *vnip = NULL;
	const struct zebra_vxlan_vni_info *vni_info;
	struct zebra_vxlan_vni vni_tmp;

	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
		vnip = (struct zebra_vxlan_vni *)&vni_info->vni;
		assert(vnip);
		if (vni && (vnip->vni != vni))
			vnip = NULL;

		return vnip;
	}

	/* For SVD, the VNI value is a required parameter. */
	assert(vni);

	memset(&vni_tmp, 0, sizeof(vni_tmp));
	vni_tmp.vni = vni;
	vnip = (struct zebra_vxlan_vni *)hash_lookup(vni_info->vni_table,
						     (void *)&vni_tmp);

	/* TODO: For debugging. Remove later */
	if (vnip)
		assert(vnip->vni == vni);

	return vnip;
}

static int zif_vlanid_vni_walker(struct zebra_if *zif,
				 struct zebra_vxlan_vni *vnip, void *arg)
{
	struct zebra_vxlan_if_vlan_ctx *ctx;

	ctx = (struct zebra_vxlan_if_vlan_ctx *)arg;

	if (vnip->access_vlan == ctx->vid) {
		ctx->vni = vnip;
		return HASHWALK_ABORT;
	}

	return HASHWALK_CONTINUE;
}

struct zebra_vxlan_vni *zebra_vxlan_if_vlanid_vni_find(struct zebra_if *zif,
						       vlanid_t vid)
{
	struct zebra_vxlan_if_vlan_ctx ctx = {};

	if (!IS_ZEBRA_VXLAN_IF_SVD(zif))
		return NULL;

	ctx.vid = vid;

	zebra_vxlan_if_vni_walk(zif, zif_vlanid_vni_walker, &ctx);

	return ctx.vni;
}

void zebra_vxlan_if_vni_iterate(struct zebra_if *zif,
				int (*func)(struct zebra_if *zif,
					    struct zebra_vxlan_vni *, void *),
				void *arg)
{
	struct zebra_vxlan_vni_info *vni_info;
	struct zebra_vxlan_vni *vni = NULL;
	struct zebra_vxlan_if_ctx ctx;

	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
		vni = zebra_vxlan_if_vni_find(zif, 0);
		if (!vni->leaving)
			func(zif, vni, arg);
		return;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.zif = zif;
	ctx.func = func;
	ctx.arg = arg;
	hash_iterate(vni_info->vni_table, zebra_vxlan_if_vni_iterate_callback,
		     &ctx);
}

void zebra_vxlan_if_vni_walk(struct zebra_if *zif,
			     int (*func)(struct zebra_if *zif,
					 struct zebra_vxlan_vni *, void *),
			     void *arg)
{
	struct zebra_vxlan_vni_info *vni_info;
	struct zebra_vxlan_vni *vni = NULL;
	struct zebra_vxlan_if_ctx ctx;

	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
		vni = zebra_vxlan_if_vni_find(zif, 0);
		if (!vni->leaving)
			func(zif, vni, arg);
		return;
	}

	memset(&ctx, 0, sizeof(ctx));
	ctx.zif = zif;
	ctx.func = func;
	ctx.arg = arg;
	hash_walk(vni_info->vni_table, zebra_vxlan_if_vni_walk_callback, &ctx);
}

struct vni_table_change {
	struct hash *before;
	struct hash *now;
	/* of before and not of now (darr) */
	struct zebra_vxlan_vni **leaving;
};

static void vni_stays_or_leaves(struct hash_bucket *bucket, void *arg)
{
	struct vni_table_change *change = arg;
	struct zebra_vxlan_vni *vni = bucket->data;

	if (hash_lookup(change->now, vni))
		return;
	hash_release(change->before, vni);
	vni->leaving = true;
	(void)hash_get(change->now, vni, hash_alloc_intern);
	*darr_append(change->leaving) = vni;
}

/*
 * SVD VLAN-VNI mapping update: vni_table is the device's table from here on, and
 * at each moment the only one. It has the VNIs that are not in the map too, as
 * leaving ones, until they are through. So whoever asks for a VLAN while one VNI
 * has its turn gets what the whole map says.
 */
int zebra_vxlan_if_vni_table_add_update(struct interface *ifp, struct hash *vni_table)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni_info *vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
	struct vni_table_change change = { .before = vni_info->vni_table, .now = vni_table };
	struct zebra_vxlan_vni **vnis = NULL, **vni;
	const struct zebra_vxlan_vni *was;

	if (change.before)
		hash_iterate(change.before, vni_stays_or_leaves, &change);
	vni_info->vni_table = vni_table;

	/* the lowest first: of several that come to a VLAN without a VNI it names that one */
	zebra_vxlan_if_vni_iterate(zif, vni_take, &vnis);
	if (darr_len(vnis) > 1)
		qsort(vnis, darr_len(vnis), sizeof(*vnis), vni_ptr_cmp);
	darr_foreach_p (vnis, vni) {
		was = change.before ? hash_lookup(change.before, *vni) : NULL;
		if (!was || was->access_vlan != (*vni)->access_vlan)
			zebra_vxlan_if_vni_written(zif, *vni);
	}
	darr_foreach_p (vnis, vni)
		zebra_vxlan_if_add_update_vni(zif, *vni, change.before);
	darr_free(vnis);
	vnis_leave(zif, change.leaving);
	zebra_vxlan_vni_table_destroy(change.before);

	return 0;
}

void zebra_vxlan_if_vni_mcast_group_set(struct interface *ifp, vni_t vni_id,
					const struct in_addr *mcast_group, bool there)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni *vni;

	if (!IS_ZEBRA_VXLAN_IF_SVD(zif))
		return;
	vni = zebra_vxlan_if_vni_find(zif, vni_id);
	/* the end of a group that has a successor by now */
	if (!vni || (!there && vni->mcast_grp.s_addr != mcast_group->s_addr))
		return;
	vni->mcast_grp.s_addr = there ? mcast_group->s_addr : INADDR_ANY;
	zevpn_due_vni(vni_id);
}

void zebra_vxlan_if_up(struct interface *ifp)
{
	/*
	 * The kernel drops the rows that are not static when the device goes
	 * down. This runs at every message of a device that is up: one that was
	 * not down has its rows, and after a graceful start the tables know less
	 * of them than the kernel until bgpd has sent its routes.
	 */
	if (zevpn_dev_take_down(ifp->ifindex))
		zfdb_dev_kick_device(ifp);
}

/*
 * Handle VxLAN interface delete. Locate and remove entry in hash table
 * and update BGP, if required.
 */
int zebra_vxlan_if_del(struct interface *ifp)
{
	struct zebra_if *zif;
	struct zebra_vxlan_vni_info *vni_info;

	zif = ifp->info;
	assert(zif);
	vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);

	if (IS_ZEBRA_VXLAN_IF_VNI(zif))
		zebra_vxlan_if_vni_entry_del(zif, &vni_info->vni);
	else
		zebra_vxlan_if_vni_table_destroy(zif);

	/*
	 * The device carries no VNI after it: its kind goes with its VNIs, so
	 * no single VXLAN device is left without its table and no traditional
	 * one still claims its VNI, whatever type it has next.
	 */
	zebra_vxlan_if_own_vni_end(zif);
	memset(vni_info, 0, sizeof(*vni_info));
	return 0;
}

void zebra_vxlan_if_vlan_changed(struct interface *ifp, vlanid_t old_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni *vnip = &VNI_INFO_FROM_ZEBRA_IF(zif)->vni;

	/* the new VLAN was told of the device (zebra_l2_vxlanif_update_access_vlan()) */
	vnip->vlan_given_back = false;
	vni_vlan_changed(zif, vnip, old_vlan);
}

/*
 * Handle VxLAN interface add.
 */
int zebra_vxlan_if_add(struct interface *ifp)
{
	int ret;
	struct zebra_if *zif;
	struct zebra_vxlan_vni_info *vni_info;

	zif = ifp->info;
	assert(zif);

	if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
		vni_info = VNI_INFO_FROM_ZEBRA_IF(zif);
		zebra_vxlan_if_vni_written(zif, &vni_info->vni);
		zebra_evpn_vl_vxl_ref(vni_info->vni.access_vlan,
				      vni_info->vni.vni, zif);
		zebra_vxlan_if_add_vni(ifp, &vni_info->vni, NULL);
		return 0;
	}

	ret = zebra_vxlan_if_vni_table_create(zif);
	if (ret < 0)
		return ret;

	return 0;
}
