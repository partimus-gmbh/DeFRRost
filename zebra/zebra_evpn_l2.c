// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of zebra's L2 instances, see zebra_evpn_l2.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "log.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

static void l2_collect(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn ***set = arg;

	*darr_append(*set) = bucket->data;
}

static int l2_vni_cmp(const void *a, const void *b)
{
	const struct zebra_evpn *const *x = a, *const *y = b;

	return numcmp((*x)->vni, (*y)->vni);
}

/* The instances in the order of their VNIs (darr) */
static struct zebra_evpn **l2_set(void)
{
	struct zebra_evpn **set = NULL;

	if (!zrouter.evpn_vrf)
		return NULL;
	hash_iterate(zrouter.evpn_vrf->evpn_table, l2_collect, &set);
	if (darr_len(set) > 1)
		qsort(set, darr_len(set), sizeof(*set), l2_vni_cmp);
	return set;
}

void zevpn_l2_walk(void (*func)(struct zebra_evpn *zevpn, void *arg), void *arg)
{
	struct zebra_evpn **set = l2_set(), **at;

	darr_foreach_p (set, at)
		func(*at, arg);
	darr_free(set);
}

static struct zevpn_l2_elem l2_elem_of(const struct zebra_evpn *zevpn)
{
	return (struct zevpn_l2_elem){
		.key = zevpn->key,
		.vni = zevpn->vni,
		.incarnation = zevpn->incarnation,
		.selection = zevpn->selection,
		.device = zevpn->binding->vxlan_if,
	};
}

static struct zevpn_vrf_ref l2_selection_ref(struct zebra_vrf *zvrf)
{
	return (struct zevpn_vrf_ref){ .object = zvrf, .id = zvrf ? zvrf_id(zvrf) : 0 };
}

/* What every run finds, but for the entries, the carriers and the selection asked for */
static struct zevpn_l2_world l2_world(enum zevpn_l2_run run, struct zebra_vrf *held)
{
	return (struct zevpn_l2_world){
		.run = run,
		.held = l2_selection_ref(held),
		.held_number = zebra_evpn_selection_number(),
		.ending = zebra_router_in_shutdown(),
	};
}

/* The plan of a run over every VNI */
static void l2_plan_all(struct zevpn_l2_world *world, const struct zevpn_l2_carrier *carriers,
			struct zevpn_l2_plan *plan)
{
	struct zebra_evpn **set = l2_set(), **at;
	struct zevpn_l2_elem *elems = NULL;

	darr_foreach_p (set, at)
		*darr_append(elems) = l2_elem_of(*at);
	world->entries = zevpn_inventory_applied(&world->transport);
	world->n_entries = darr_len(world->entries);
	world->carriers = carriers;
	world->n_carriers = darr_len(carriers);
	zevpn_l2_plan(elems, darr_len(elems), world, plan);
	darr_free(elems);
	darr_free(set);
}

void zevpn_l2_withdraw(struct zebra_evpn *zevpn, bool uninstall_hosts, bool uninstall_vteps)
{
	zebra_evpn_svi_bind(zevpn, NULL);
	zebra_evpn_send_del_to_client(zevpn);
	zebra_evpn_neigh_del_all(zevpn, uninstall_hosts, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, uninstall_hosts, 0, DEL_ALL_MAC, NULL);
	zebra_evpn_vtep_del_all(zevpn, uninstall_vteps, NULL);
}

void zebra_evpn_vxlan_del(struct zebra_evpn *zevpn)
{
	zebra_evpn_acc_bd_evpn_release(zevpn);
	zebra_evpn_svi_bind(zevpn, NULL);
	zevpn_set_vid(zevpn->binding, 0);
	zevpn_vxlan_if_set(zevpn, zevpn->binding->vxlan_if, false /* set */);
	zevpn_bridge_if_set(zevpn, zevpn->binding->bridge_if, false /* set */);
	/* the reference to the group of its flooded frames */
	zebra_vxlan_sg_deref(&zevpn->local_vtep_ip, zevpn->mcast_grp);
	zebra_evpn_del(zevpn);
}

/* The one end of an instance */
static void l2_end(struct zebra_evpn *zevpn, bool uninstall)
{
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u of %s/%s ends", zevpn->vni, zevpn->key.domain,
			   zevpn->key.entry);
	zevpn_l2_withdraw(zevpn, uninstall, uninstall);
	zebra_evpn_vxlan_del(zevpn);
}

static void l2_table_end_one(struct hash_bucket *bucket, void *arg)
{
	l2_end(bucket->data, true);
}

void zevpn_l2_table_end(struct hash *table)
{
	hash_iterate(table, l2_table_end_one, NULL);
}

static bool l2_announceable(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return if_is_operative(ifp) && zif->brslave_info.br_if;
}

/* The one start of an instance: on its device, and announced where no read does it */
static void l2_start(const struct zevpn_l2_elem *elem, bool announce)
{
	/* a device of the walk this run made */
	struct interface *ifp = (struct interface *)elem->device;
	struct zebra_if *zif = ifp->info;
	struct zebra_l2info_vxlan *vxl = &zif->l2info.vxl;
	struct zebra_vxlan_vni *vnip = zebra_vxlan_if_vni_find(zif, elem->vni);
	struct interface *br_if = zif->brslave_info.br_if, *vlan_if;
	struct zebra_evpn *zevpn = zebra_evpn_add(elem->vni);

	zevpn->key = elem->key;
	zevpn->incarnation = elem->incarnation;
	zevpn->selection = elem->selection;

	/* the device's address and group */
	zebra_evpn_device_addr_set(zevpn, &vxl->vtep_ip, vnip->mcast_grp);
	zevpn_vxlan_if_set(zevpn, ifp, true /* set */);
	zevpn_bridge_if_set(zevpn, br_if, true /* set */);
	vlan_if = zvni_map_to_svi(vnip->access_vlan, br_if);
	/* the VLAN is the device's, an SVI on it may come later */
	zevpn_set_vid(zevpn->binding, vnip->access_vlan);
	zebra_evpn_svi_bind(zevpn, vlan_if);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L2-VNI %u of %s/%s starts: VRF %s intf %s(%u) VLAN %u local IP %pIA mcast_grp %pI4 master %u",
			   elem->vni, elem->key.domain, elem->key.entry,
			   vlan_if ? vlan_if->vrf->name : VRF_DEFAULT_NAME, ifp->name,
			   ifp->ifindex, vnip->access_vlan, &vxl->vtep_ip, &vnip->mcast_grp,
			   zif->brslave_info.bridge_ifindex);
	frrtrace(4, frr_zebra, zevpn_build_l2vni_hash, elem->vni, ifp->name, ifp->ifindex,
		 &vxl->vtep_ip);
	if (!announce)
		return;
	if (l2_announceable(ifp)) {
		zebra_evpn_send_add_to_client(zevpn);
		zebra_evpn_read_mac_neigh(zevpn, ifp);
	}
	/* the IRB routes of a configuration that came first */
	zebra_evpn_adv_schedule(zevpn, true /* replay */);
}

static void l2_ends(const struct zevpn_l2_plan *plan)
{
	const struct zevpn_l2_elem *elem;

	darr_foreach_p (plan->ends, elem)
		l2_end(zebra_evpn_lookup(elem->vni), true);
}

static void l2_starts(const struct zevpn_l2_plan *plan, bool announce)
{
	const struct zevpn_l2_elem *elem;

	darr_foreach_p (plan->starts, elem)
		l2_start(elem, announce);
}

void zevpn_l2_pass_plan(struct zevpn_l2_plan *plan, struct zebra_vrf *held, struct zebra_vrf *asked)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_PASS, held);
	struct zevpn_l2_carrier *carriers = zebra_vxlan_carriers_all();

	world.asked = l2_selection_ref(asked);
	l2_plan_all(&world, carriers, plan);
	darr_free(carriers);
}

void zevpn_l2_pass_ends(const struct zevpn_l2_plan *plan)
{
	l2_ends(plan);
}

void zevpn_l2_pass_starts(struct zevpn_l2_plan *plan, bool apply)
{
	if (apply)
		l2_starts(plan, true);
	zevpn_l2_plan_free(plan);
}

void zevpn_l2_run_all(const struct zevpn_l2_carrier *carriers)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_ALL, zrouter.evpn_vrf);
	struct zevpn_l2_plan plan;

	l2_plan_all(&world, carriers, &plan);
	l2_ends(&plan);
	l2_starts(&plan, false);
	zevpn_l2_plan_free(&plan);
}

/* What carries vni, gone not counted */
static struct zevpn_l2_carrier l2_carrier_of(vni_t vni, const struct interface *gone)
{
	struct zevpn_l2_carrier carrier = { .vni = vni };
	struct zebra_vni_carriers found;

	zebra_vxlan_vni_carriers(vni, gone, &found);
	if (found.count > 1)
		carrier.kind = ZEVPN_L2_CARRIER_SEVERAL;
	else if (found.count)
		zebra_vxlan_carrier_set(&carrier, found.ifp[0]);
	return carrier;
}

bool zevpn_l2_run_vni(vni_t vni, const struct interface *gone)
{
	struct zevpn_l2_world world = l2_world(ZEVPN_L2_RUN_VNI, zrouter.evpn_vrf);
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	struct zevpn_l2_elem held = {};
	struct zevpn_l2_carrier carrier;
	struct zevpn_l2_plan plan;
	bool acts;

	world.vni = vni;
	zevpn_inventory_applied(&world.transport);
	world.entries = zevpn_l2_entry_applied(vni);
	world.n_entries = world.entries ? 1 : 0;
	/* neither there nor declared: no device makes a difference */
	if (!zevpn && !world.entries)
		return false;
	if (zevpn)
		held = l2_elem_of(zevpn);
	carrier = l2_carrier_of(vni, gone);
	world.carriers = &carrier;
	world.n_carriers = 1;
	zevpn_l2_plan(&held, zevpn ? 1 : 0, &world, &plan);
	acts = darr_len(plan.ends) || darr_len(plan.starts);
	l2_ends(&plan);
	l2_starts(&plan, true);
	zevpn_l2_plan_free(&plan);
	return acts;
}

void zevpn_l2_device_end(const struct interface *ifp, vni_t vni, bool freed)
{
	struct zevpn_end_item *ends = zevpn_device_ends(ifp, vni, freed), *e;

	darr_foreach_p (ends, e)
		l2_end(e->zevpn, e->answer.uninstall);
	darr_free(ends);
}

static void l2_replay_one(struct zebra_evpn *zevpn, void *arg)
{
	struct interface *ifp = zevpn->binding->vxlan_if;
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni *vnip = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	bool announced = zebra_evpn_send_to_client_ok(zevpn);

	/* with what its device has now, not what it had when the instance was made */
	zebra_evpn_device_addr_set(zevpn, &zif->l2info.vxl.vtep_ip, vnip->mcast_grp);
	/* a first add sends the hosts itself, no host goes without an add */
	if (l2_announceable(ifp) && zebra_evpn_send_add_to_client(zevpn) && announced) {
		zebra_evpn_send_mac_list_to_client(zevpn);
		zebra_evpn_send_neigh_to_client(zevpn);
	}
	/* and the IRB routes, which those lists skip */
	zebra_evpn_adv_schedule(zevpn, true /* replay */);
}

void zevpn_l2_replay(void)
{
	zevpn_l2_walk(l2_replay_one, NULL);
}
