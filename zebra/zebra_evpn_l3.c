// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of zebra's L3 instances, see zebra_evpn_l3.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "linklist.h"
#include "log.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

/*
 * An instance of the set. vrf is the object elem.vrf names, safe to follow
 * while the instance is bound: a VRF is disabled before it is freed, and
 * its disable ends the binding.
 */
struct zevpn_l3_item {
	struct zevpn_l3_elem elem;
	struct vrf *vrf;
	struct zebra_l3vni *zl3vni;
};

/* in the order of the keys (darr) */
static struct zevpn_l3_item *zevpn_l3_set;

/* the VRFs whose ids led to another VRF at the last run (darr): objects compared, never read */
static struct zevpn_vrf_ref *zevpn_vrfs_refused;

static struct zevpn_vrf_facts zevpn_vrf_facts_of(const char *name)
{
	struct zevpn_vrf_facts facts = {};
	struct vrf *vrf = vrf_lookup_by_name(name);

	strlcpy(facts.name, name, sizeof(facts.name));
	if (!vrf)
		return facts;
	facts.ref = (struct zevpn_vrf_ref){ .object = vrf, .id = vrf->vrf_id };
	facts.active = vrf_is_enabled(vrf);
	facts.known = vrf->info != NULL;
	facts.found_by_id = vrf_lookup_by_id(vrf->vrf_id) == vrf;
	return facts;
}

struct vrf *zevpn_vrf_usable(const char *name)
{
	struct zevpn_vrf_facts facts = zevpn_vrf_facts_of(name);

	return zevpn_vrf_facts_usable(&facts) ? vrf_lookup_by_name(name) : NULL;
}

static bool zevpn_vrf_ref_in(const struct zevpn_vrf_ref *refs, const struct zevpn_vrf_ref *ref)
{
	const struct zevpn_vrf_ref *r;

	darr_foreach_p (refs, r)
		if (zevpn_vrf_ref_same(r, ref))
			return true;
	return false;
}

/* The VRF of the name joins refused if its id leads to another VRF, new there it is logged. */
static void zevpn_vrf_refused_note(struct zevpn_vrf_ref **refused, const char *name)
{
	struct zevpn_vrf_facts facts = zevpn_vrf_facts_of(name);
	const struct vrf *other;

	if (!facts.active || !facts.known || facts.found_by_id ||
	    zevpn_vrf_ref_in(*refused, &facts.ref))
		return;
	*darr_append(*refused) = facts.ref;
	if (zevpn_vrf_ref_in(zevpn_vrfs_refused, &facts.ref))
		return;
	other = vrf_lookup_by_id(facts.ref.id);
	zlog_warn("EVPN does not use the VRF %s: its id %u leads to %s%s", name, facts.ref.id,
		  !other	   ? "no VRF"
		  : other->name[0] ? "the VRF "
				   : "a VRF without a name",
		  other ? other->name : "");
}

/*
 * The operator is told of each VRF the declaration names, the underlay's
 * too, that is there and not used because its id leads to another VRF: once
 * from the run that finds it so until a run that does not.
 */
static void zevpn_vrfs_refused_log(void)
{
	const char *underlay = zebra_evpn_underlay_name();
	const struct zevpn_inst_entry *inventory, *e;
	struct zevpn_vrf_ref *refused = NULL;
	bool transport;

	if (zebra_router_in_shutdown())
		return;
	if (underlay)
		zevpn_vrf_refused_note(&refused, underlay);
	inventory = zevpn_inventory_applied(&transport);
	darr_foreach_p (inventory, e)
		if (e->linux_vrf[0])
			zevpn_vrf_refused_note(&refused, e->linux_vrf);
	darr_free(zevpn_vrfs_refused);
	zevpn_vrfs_refused = refused;
}

static struct zevpn_l3_item *zevpn_l3_item_of(const struct zevpn_inst_key *key)
{
	struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item)
		if (!zevpn_inst_key_cmp(&item->elem.entry.key, key))
			return item;
	return NULL;
}

bool zebra_evpn_l3vni_admitted(vni_t vni)
{
	const struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item)
		if (item->elem.entry.vni == vni)
			return zevpn_l3_live(&item->elem);
	return false;
}

static struct zevpn_vrf_ref zevpn_selection_ref(struct zebra_vrf *zvrf)
{
	return (struct zevpn_vrf_ref){ .object = zvrf, .id = zvrf ? zvrf_id(zvrf) : 0 };
}

void zevpn_l3_run_plan(struct zevpn_l3_run *run, struct zebra_vrf *held, struct zebra_vrf *asked)
{
	struct zevpn_l3_world world = {
		.held = zevpn_selection_ref(held),
		.asked = zevpn_selection_ref(asked),
	};
	struct zevpn_inst_entry *entries = NULL;
	const struct zevpn_inst_entry *inventory, *e;
	struct zevpn_vrf_facts *vrfs = NULL;
	struct zevpn_l3_elem *set = NULL;
	const struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item)
		*darr_append(set) = item->elem;
	if (zebra_router_in_shutdown()) {
		/*
		 * zebra ends: what the set was given last stays declared and
		 * no VRF is usable, so every instance loses its VRF while the
		 * VRFs are there, and none ends or starts.
		 */
		darr_foreach_p (zevpn_l3_set, item)
			*darr_append(entries) = item->elem.entry;
	} else {
		inventory = zevpn_inventory_applied(&world.transport);
		darr_foreach_p (inventory, e) {
			if (e->key.kind != ZEVPN_INST_L3)
				continue;
			*darr_append(entries) = *e;
			/* two entries with one Linux VRF are refused at the commit */
			*darr_append(vrfs) = zevpn_vrf_facts_of(e->linux_vrf);
		}
	}
	world.entries = entries;
	world.n_entries = darr_len(entries);
	world.vrfs = vrfs;
	world.n_vrfs = darr_len(vrfs);
	zevpn_l3_plan(set, darr_len(set), &world, &run->plan);
	darr_free(set);
	darr_free(entries);
	darr_free(vrfs);
}

static void zevpn_l3_member_add(struct zebra_evpn *zevpn, void *arg)
{
	struct zebra_l3vni *zl3vni = arg;

	if (zevpn->vrf_id == zl3vni->vrf_id && zebra_evpn_l3vni_member(zevpn))
		listnode_add_sort_nodup(zl3vni->l2vnis, zevpn);
}

/* What the instance reaches through its device goes; a gain maps it anew. */
static void zevpn_l3_device_clear(struct zebra_l3vni *zl3vni)
{
	zl3vni_bridge_if_set(zl3vni, NULL, false /* unset */);
	zevpn_set_vid(zl3vni->binding, 0);
	zevpn_set_svi(zl3vni->binding, NULL);
	zevpn_set_macvlan(zl3vni->binding, NULL);
	zevpn_set_vxlan(zl3vni->binding, NULL);
}

static void zevpn_l3_gain(struct zevpn_l3_item *item, const struct zevpn_l3_action *act)
{
	struct zebra_l3vni *zl3vni = item->zl3vni;
	struct vrf *vrf = vrf_lookup_by_id(act->vrf.id);
	struct zebra_vxlan_vni *vnip;
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;

	/* the plan's VRF is usable: its id leads to it */
	assert(vrf && vrf == act->vrf.object && vrf->info);
	zvrf = vrf->info;
	assert(!zvrf->l3vni && zebra_vrf_get_evpn() == act->selection.object);

	/* a device that came while the instance was held may have mapped it */
	zevpn_l3_device_clear(zl3vni);
	item->vrf = vrf;
	item->elem.vrf = act->vrf;
	item->elem.selection = act->selection;
	zl3vni->vrf_id = vrf->vrf_id;
	zvrf->l3vni = zl3vni->vni;

	/* the VXLAN device first: the SVI and the MAC-VLAN are found through it */
	zevpn_set_vxlan(zl3vni->binding, zl3vni_map_to_vxlan_if(zl3vni));
	zl3vni_device_map(zl3vni);
	if (zl3vni->binding->vxlan_if) {
		zif = zl3vni->binding->vxlan_if->info;
		vnip = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
		if (vnip) {
			zevpn_set_vid(zl3vni->binding, vnip->access_vlan);
			/* a port that went down before the VNI was an L3VNI gave it back */
			zebra_vxlan_if_vlan_take(zif, vnip);
		}
		if (zif->brslave_info.br_if)
			zl3vni_bridge_if_set(zl3vni, zif->brslave_info.br_if, true /* set */);
	}

	zevpn_l2_walk(zevpn_l3_member_add, zl3vni);
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_up(zl3vni);
}

static void zevpn_l3_loss(struct zevpn_l3_item *item)
{
	struct zebra_l3vni *zl3vni = item->zl3vni;
	struct zebra_vrf *zvrf = item->vrf->info;
	struct zebra_vni_carriers carriers;

	/* under the id it was announced with; its remote state through what it still has */
	zebra_vxlan_process_l3vni_oper_down(zl3vni);
	zl3vni_remote_flush(zl3vni);
	/* no member finds the list any more, one that is freed would stay in it */
	list_delete_all_node(zl3vni->l2vnis);
	zevpn_l3_device_clear(zl3vni);
	/*
	 * A single VXLAN device's VLAN goes to the next VNI that has it, a
	 * device of one VNI keeps its own. An L2 instance of the VNI is bound
	 * after every loss.
	 */
	zebra_vxlan_vni_carriers(zl3vni->vni, NULL, &carriers);
	if (carriers.count == 1 && IS_ZEBRA_VXLAN_IF_SVD((struct zebra_if *)carriers.ifp[0]->info))
		zebra_vxlan_if_vlan_give(carriers.ifp[0]->info, carriers.vnip[0]);

	zvrf->l3vni = 0;
	zl3vni->vrf_id = VRF_UNKNOWN;
	item->vrf = NULL;
	item->elem.vrf = (struct zevpn_vrf_ref){};
	item->elem.selection = (struct zevpn_vrf_ref){};
}

static void zevpn_l3_make(const struct zevpn_l3_action *act)
{
	struct zevpn_l3_item item = {}, *at;
	unsigned int i;

	item.elem.entry.key = act->key;
	item.elem.entry.vni = act->vni;
	item.zl3vni = zl3vni_add(&act->key, act->vni);
	item.zl3vni->incarnation = act->incarnation;
	for (i = 0; i < darr_len(zevpn_l3_set); i++)
		if (zevpn_inst_key_cmp(&zevpn_l3_set[i].elem.entry.key, &act->key) > 0)
			break;
	at = darr_insert(zevpn_l3_set, i);
	*at = item;
}

static void zevpn_l3_run_kinds(struct zevpn_l3_run *run, bool ends)
{
	static const char *const names[] = {
		[ZEVPN_L3_LOSS] = "loses its VRF",
		[ZEVPN_L3_RETIRE] = "retired",
		[ZEVPN_L3_MAKE] = "made",
		[ZEVPN_L3_GAIN] = "bound to its VRF",
	};
	const struct zevpn_l3_action *act;
	struct zevpn_l3_item *item;

	darr_foreach_p (run->plan.actions, act) {
		if (ends != (act->kind == ZEVPN_L3_LOSS || act->kind == ZEVPN_L3_RETIRE))
			continue;
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u of VRF entry %s: %s", act->vni, act->key.entry,
				   names[act->kind]);
		item = zevpn_l3_item_of(&act->key);
		assert(!item == (act->kind == ZEVPN_L3_MAKE));
		switch (act->kind) {
		case ZEVPN_L3_LOSS:
			zevpn_l3_loss(item);
			break;
		case ZEVPN_L3_RETIRE:
			/* one held without its VRF can have a device all the same */
			zevpn_l3_device_clear(item->zl3vni);
			zl3vni_del(item->zl3vni);
			darr_remove(zevpn_l3_set, item - zevpn_l3_set);
			break;
		case ZEVPN_L3_MAKE:
			zevpn_l3_make(act);
			break;
		case ZEVPN_L3_GAIN:
			zevpn_l3_gain(item, act);
			break;
		}
	}
}

void zevpn_l3_run_ends(struct zevpn_l3_run *run)
{
	zevpn_l3_run_kinds(run, true);
}

void zevpn_l3_run_starts(struct zevpn_l3_run *run)
{
	unsigned int i;

	zevpn_l3_run_kinds(run, false);
	assert(darr_len(zevpn_l3_set) == darr_len(run->plan.after));
	for (i = 0; i < darr_len(zevpn_l3_set); i++)
		zevpn_l3_set[i].elem = run->plan.after[i];
	zevpn_l3_plan_free(&run->plan);
	zevpn_vrfs_refused_log();
}

/* An instance takes what its device has now, its SVI and the MAC-VLAN on it with it. */
static void zevpn_l3_replay_one(struct zebra_l3vni *zl3vni, struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vxlan_vni *vnip = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	const struct zevpn_binding *b = zl3vni->binding;

	frrtrace(4, frr_zebra, zevpn_build_vni_hash, zl3vni->vni, ifp->name, ifp->ifindex, 1);
	zevpn_set_vxlan(b, ifp);
	zevpn_set_vid(b, vnip->access_vlan);
	zl3vni_bridge_if_set(zl3vni, zif->brslave_info.br_if, true /* set */);
	zl3vni_device_map(zl3vni);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u: device %s, SVI %s, MAC-VLAN %s", zl3vni->vni, ifp->name,
			   b->svi_if ? b->svi_if->name : "none",
			   b->mac_vlan_if ? b->mac_vlan_if->name : "none");
	frrtrace(3, frr_zebra, zevpn_build_l3vni_hash, zl3vni->vni,
		 b->svi_if ? b->svi_if->name : "NIL",
		 b->mac_vlan_if ? b->mac_vlan_if->name : "NIL");
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_up(zl3vni);
}

void zevpn_l3_replay(const struct zevpn_l2_carrier *carriers)
{
	const struct zevpn_l2_carrier *c;
	struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item) {
		c = zevpn_l2_carrier_find(carriers, darr_len(carriers), item->elem.entry.vni);
		if (c && c->kind == ZEVPN_L2_CARRIER_ONE)
			zevpn_l3_replay_one(item->zl3vni, (struct interface *)c->device);
		else if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u has no device of its own that zebra may use, not bound",
				   item->elem.entry.vni);
	}
}

void zevpn_l3_terminate(void)
{
	struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item)
		zl3vni_del(item->zl3vni);
	darr_free(zevpn_l3_set);
	darr_free(zevpn_vrfs_refused);
}
