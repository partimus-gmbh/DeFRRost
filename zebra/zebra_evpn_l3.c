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
#include "memory.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_l3_bind.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_L3_ROUND, "L3VNI looks of one event");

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

/* ---- the look ---- */

/* From here on a round reads the interfaces once */
#define ROUND_FEW 8

/* A VLAN device and the bridge it is on */
struct vlan_dev {
	ifindex_t bridge;
	struct zevpn_l3_vlan_if dev;
};

struct zevpn_l3_round {
	/* of all instances: the devices with a VNI, by VNI, and what can be an SVI or on one */
	bool all;
	struct zevpn_l2_carrier *carriers;
	/* by bridge and VLAN (darr), and by the device they are on (darr) */
	struct vlan_dev *vlan_devs;
	struct zevpn_l3_macvlan_if *macvlan_devs;
	/* what the facts of the instance in hand point to (darr) */
	struct zevpn_l3_vlan_if *vlan_ifs;
	struct zevpn_l3_macvlan_if *macvlan_ifs;
};

static struct zevpn_l3_if if_id(const struct interface *ifp)
{
	if (!ifp || ifp->ifindex <= 0)
		return (struct zevpn_l3_if){};
	return (struct zevpn_l3_if){
		.ifindex = ifp->ifindex,
		.incarnation = zevpn_dev_live_incarnation(ifp->ifindex),
	};
}

static struct zevpn_l3_vlan_if vlan_if_of(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return (struct zevpn_l3_vlan_if){
		.id = if_id(ifp),
		.vlan = zif->l2info.vl.vid,
		.up = if_is_operative(ifp),
		.vrf = ifp->vrf,
	};
}

static struct zevpn_l3_macvlan_if macvlan_if_of(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return (struct zevpn_l3_macvlan_if){
		.ifindex = ifp->ifindex,
		.lower = zif->link->ifindex,
		.up = if_is_operative(ifp),
		.vrf = ifp->vrf,
	};
}

static int round_take(struct interface *ifp, void *arg)
{
	struct zevpn_l3_round *round = arg;
	const struct zebra_if *zif = ifp->info;

	if (!zif || !zif->link)
		return ZNS_WALK_CONTINUE;
	if (zif->zif_type == ZEBRA_IF_VLAN)
		*darr_append(round->vlan_devs) = (struct vlan_dev){
			.bridge = zif->link->ifindex,
			.dev = vlan_if_of(ifp),
		};
	else if (zif->zif_type == ZEBRA_IF_MACVLAN)
		*darr_append(round->macvlan_devs) = macvlan_if_of(ifp);
	return ZNS_WALK_CONTINUE;
}

static int vlan_dev_cmp(const void *a, const void *b)
{
	const struct vlan_dev *x = a, *y = b;

	return numcmp(x->bridge, y->bridge) ?: numcmp(x->dev.vlan, y->dev.vlan);
}

static int macvlan_dev_cmp(const void *a, const void *b)
{
	const struct zevpn_l3_macvlan_if *x = a, *y = b;

	return numcmp(x->lower, y->lower);
}

/* The first of the sorted n that is not in front of key */
static unsigned int first_of(const void *sorted, unsigned int n, size_t size, const void *key,
			     int (*cmp)(const void *a, const void *b))
{
	unsigned int from = 0, to = n;

	while (from < to) {
		unsigned int mid = from + (to - from) / 2;

		if (cmp((const char *)sorted + mid * size, key) < 0)
			from = mid + 1;
		else
			to = mid;
	}
	return from;
}

struct zevpn_l3_round *zevpn_l3_round_begin(unsigned int looks)
{
	struct zevpn_l3_round *round = XCALLOC(MTYPE_ZEVPN_L3_ROUND, sizeof(*round));

	if (looks <= ROUND_FEW)
		return round;
	round->all = true;
	round->carriers = zebra_vxlan_carriers_all();
	zebra_ns_ifp_walk_all(round_take, round);
	if (darr_len(round->vlan_devs))
		qsort(round->vlan_devs, darr_len(round->vlan_devs), sizeof(*round->vlan_devs),
		      vlan_dev_cmp);
	if (darr_len(round->macvlan_devs))
		qsort(round->macvlan_devs, darr_len(round->macvlan_devs),
		      sizeof(*round->macvlan_devs), macvlan_dev_cmp);
	return round;
}

void zevpn_l3_round_end(struct zevpn_l3_round **round)
{
	darr_free((*round)->carriers);
	darr_free((*round)->vlan_devs);
	darr_free((*round)->macvlan_devs);
	darr_free((*round)->vlan_ifs);
	darr_free((*round)->macvlan_ifs);
	XFREE(MTYPE_ZEVPN_L3_ROUND, *round);
}

/* The one device that has the VNI, NULL if there is none or if it is not alone */
static struct interface *carrier_find(const struct zevpn_l3_round *round, vni_t vni,
				      unsigned int *count)
{
	const struct zevpn_l2_carrier *carrier;
	struct zebra_vni_carriers found;

	if (round->all) {
		carrier = zevpn_l2_carrier_find(round->carriers, darr_len(round->carriers), vni);
		*count = !carrier || carrier->kind == ZEVPN_L2_CARRIER_NONE ? 0
			 : carrier->kind == ZEVPN_L2_CARRIER_SEVERAL	    ? 2
									    : 1;
		if (*count != 1)
			return NULL;
		if (carrier->device)
			return (struct interface *)carrier->device;
	}
	/* a device whose link was away when it was made is not named there */
	zebra_vxlan_vni_carriers(vni, NULL, &found);
	*count = found.count;
	return found.count == 1 ? found.ifp[0] : NULL;
}

/* As the last message of the device has it: its tunnels start in another namespace */
static bool link_is_away(const struct interface *vxlan)
{
	const struct zevpn_dev_record *record = zevpn_dev_record_of(vxlan->ifindex);

	return record && record->link_state == ZEVPN_LINK_OTHER_NS;
}

struct svi_search {
	struct zevpn_l3_round *round;
	const struct interface *bridge;
	vlanid_t vlan;
};

/* The same for one bridge and VLAN: its VLAN devices, and the MAC-VLANs on them or on it */
static int svi_take(struct interface *ifp, void *arg)
{
	const struct svi_search *search = arg;
	const struct zebra_if *zif = ifp->info, *on;

	if (!zif || !zif->link)
		return ZNS_WALK_CONTINUE;
	if (zif->zif_type == ZEBRA_IF_VLAN) {
		if (zif->link == search->bridge && zif->l2info.vl.vid == search->vlan)
			*darr_append(search->round->vlan_ifs) = vlan_if_of(ifp);
		return ZNS_WALK_CONTINUE;
	}
	if (zif->zif_type != ZEBRA_IF_MACVLAN)
		return ZNS_WALK_CONTINUE;
	on = zif->link->info;
	if (zif->link == search->bridge ||
	    (on && on->zif_type == ZEBRA_IF_VLAN && on->link == search->bridge &&
	     on->l2info.vl.vid == search->vlan))
		*darr_append(search->round->macvlan_ifs) = macvlan_if_of(ifp);
	return ZNS_WALK_CONTINUE;
}

static void macvlans_on(struct zevpn_l3_round *round, ifindex_t lower)
{
	const struct zevpn_l3_macvlan_if key = { .lower = lower };
	unsigned int n = darr_len(round->macvlan_devs);

	for (unsigned int i = first_of(round->macvlan_devs, n, sizeof(key), &key, macvlan_dev_cmp);
	     i < n && round->macvlan_devs[i].lower == lower; i++)
		*darr_append(round->macvlan_ifs) = round->macvlan_devs[i];
}

/* What can be the SVI of the VLAN on the bridge, and the MAC-VLANs on that */
static void svis_find(struct zevpn_l3_round *round, struct interface *bridge, vlanid_t vlan)
{
	struct svi_search search = { .round = round, .bridge = bridge, .vlan = vlan };
	const struct vlan_dev key = { .bridge = bridge->ifindex, .dev.vlan = vlan };
	unsigned int n = darr_len(round->vlan_devs);

	if (!round->all) {
		zebra_ns_ifp_walk_all(svi_take, &search);
		return;
	}
	macvlans_on(round, bridge->ifindex);
	for (unsigned int i = first_of(round->vlan_devs, n, sizeof(key), &key, vlan_dev_cmp);
	     i < n && !vlan_dev_cmp(&round->vlan_devs[i], &key); i++) {
		*darr_append(round->vlan_ifs) = round->vlan_devs[i].dev;
		macvlans_on(round, round->vlan_devs[i].dev.id.ifindex);
	}
}

/*
 * What zebra has of the instance's VNI now, and of the interfaces it can stand
 * on, for zevpn_l3_decide(). It holds until the next one of the round. This is
 * the one place that accepts a device for an L3 instance: a reason why it is not
 * fit is a fact here and a word there.
 */
static struct zevpn_l3_facts zevpn_l3_facts(const struct zebra_l3vni *zl3vni,
					    struct zevpn_l3_round *round)
{
	struct zevpn_l3_facts f = {
		.evpn = is_evpn_enabled(),
		.transport = zevpn_domain_transport(),
		/* the bound VRF is the one its id leads to */
		.tenant = zl3vni->vrf_id == VRF_UNKNOWN ? NULL : vrf_lookup_by_id(zl3vni->vrf_id),
	};
	const struct zebra_vxlan_vni *vnip;
	struct interface *vxlan, *bridge;
	const struct zebra_if *zif;

	darr_reset(round->vlan_ifs);
	darr_reset(round->macvlan_ifs);
	if (!f.tenant)
		return f;
	vxlan = carrier_find(round, zl3vni->vni, &f.carriers);
	if (!vxlan)
		return f;

	zif = vxlan->info;
	vnip = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	f.vxlan.id = if_id(vxlan);
	f.vxlan.up = if_is_operative(vxlan);
	f.vxlan.link_other_ns = link_is_away(vxlan);
	f.vxlan.single = IS_ZEBRA_VXLAN_IF_SVD(zif);
	f.vxlan.vlan = vnip->access_vlan;
	f.vxlan.blocked = vnip->vlan_blocked;
	bridge = zebra_vxlan_if_bridge(zif);
	if (!bridge)
		return f;

	f.bridge.id = if_id(bridge);
	f.bridge.filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)bridge->info);
	f.bridge.up = if_is_operative(bridge);
	f.bridge.vrf = bridge->vrf;
	svis_find(round, bridge, f.vxlan.vlan);
	f.vlan_ifs = round->vlan_ifs;
	f.n_vlan_ifs = darr_len(round->vlan_ifs);
	f.macvlan_ifs = round->macvlan_ifs;
	f.n_macvlan_ifs = darr_len(round->macvlan_ifs);
	return f;
}

static struct interface *if_of(struct zevpn_l3_if id)
{
	return id.ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), id.ifindex) : NULL;
}

static struct zevpn_l3_stand stand_now(const struct zebra_l3vni *zl3vni,
				       struct zevpn_l3_round *round, struct zevpn_l3_devices *devs)
{
	const struct zevpn_l3_facts facts = zevpn_l3_facts(zl3vni, round);
	struct zevpn_l3_stand now = { .place = zevpn_l3_decide(&facts) };
	const struct zevpn_l3_place *place = &now.place;

	*devs = (struct zevpn_l3_devices){
		.vxlan = if_of(place->vxlan),
		.bridge = if_of(place->bridge),
		.vlan = place->vlan,
		.svi = if_of(place->svi),
		.macvlan = if_of((struct zevpn_l3_if){ .ifindex = place->macvlan }),
	};
	if (devs->vxlan) {
		now.single = facts.vxlan.single;
		memcpy(&now.vxlan_mac, devs->vxlan->hw_addr, ETH_ALEN);
	}
	if (devs->svi) {
		now.svi_vrf = devs->svi->vrf;
		memcpy(&now.svi_mac, devs->svi->hw_addr, ETH_ALEN);
	}
	return now;
}

/* The rows of the instance's router MACs at the place it has are looked at again */
static void rows_kick(const struct zevpn_binding *b)
{
	const struct zebra_if *zif = b->bridge_if ? b->bridge_if->info : NULL;

	if (zif)
		zfdb_br_kick_vlan_rows(b->bridge_if,
				       IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif) ? b->vid : 0);
	if (b->vxlan_if)
		zfdb_dev_kick_instance(b, b->vxlan_if);
}

static void hops_kick(const struct zevpn_binding *b)
{
	if (b->svi_if)
		zneigh_svi_changed(b->svi_if);
}

static void stand_log(const struct zebra_l3vni *zl3vni)
{
	const struct zevpn_binding *b = zl3vni->binding;
	const char *word = zevpn_l3_word_name(zl3vni->held.place.word);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u: device %s, bridge %s, VLAN %u, SVI %s, MAC-VLAN %s, %s",
			   zl3vni->vni, b->vxlan_if ? b->vxlan_if->name : "none",
			   b->bridge_if ? b->bridge_if->name : "none", b->vid,
			   b->svi_if ? b->svi_if->name : "none",
			   b->mac_vlan_if ? b->mac_vlan_if->name : "none", word ? word : "up");
	frrtrace(3, frr_zebra, zevpn_build_l3vni_hash, zl3vni->vni,
		 b->svi_if ? b->svi_if->name : "NIL",
		 b->mac_vlan_if ? b->mac_vlan_if->name : "NIL");
}

void zevpn_l3_look(struct zebra_l3vni *zl3vni, bool asked, struct zevpn_l3_round *round)
{
	struct zevpn_l3_round *own = round ? NULL : zevpn_l3_round_begin(1);
	const struct zevpn_binding *b = zl3vni->binding;
	const struct zevpn_l3_stand held = zl3vni->held;
	const struct interface *before = b->vxlan_if;
	struct zevpn_l3_devices devs;
	struct zevpn_l3_stand now = stand_now(zl3vni, round ? round : own, &devs);
	struct zevpn_l3_moves moves = zevpn_l3_moves(&held, &now);
	enum zevpn_l3_word *word = &zl3vni->held.place.word;

	/* first the end: what follows takes things away that bgpd counts on */
	if (now.place.word != ZEVPN_L3_UP)
		zl3vni_withdraw(zl3vni);

	/* the place, each step in front of the next one */
	if (moves.release)
		zl3vni_svd_release(zl3vni);
	if (moves.macs)
		rows_kick(b);
	if (moves.hops)
		hops_kick(b);
	zl3vni->held = now;
	if (moves.write) {
		zevpn_l3_bind(b, &devs, before != devs.vxlan || moves.leftovers);
		stand_log(zl3vni);
	}
	zl3vni_svi_vrf_check(zl3vni);
	if (moves.macs)
		rows_kick(b);
	/* rows of an earlier zebra on what became the instance's */
	if (moves.leftovers || (moves.macs && b->vid != held.place.vlan && b->vid))
		zfdb_look_ask();

	/* being up needs the pair of the endpoint, which withdraws if that is another one */
	zevpn_ep_look(b, ZEVPN_EP_BY_CALLER);
	if (*word == ZEVPN_L3_UP && !zl3vni->pair.held) {
		*word = ZEVPN_L3_BRIDGE_UNSETTLED;
		zl3vni_withdraw(zl3vni);
	}
	moves = zevpn_l3_moves(&held, &zl3vni->held);
	if (moves.hops)
		hops_kick(b);
	if (moves.hold || moves.neighbors)
		zl3vni_svd_hold(zl3vni, moves.neighbors);
	zl3vni_tell(zl3vni, asked);
	if (moves.offer && (devs.vxlan || before))
		zebra_nhg_svd_changed(devs.vxlan ? devs.vxlan : before);
	if (own)
		zevpn_l3_round_end(&own);
}

void zevpn_l3_let_go(struct zebra_l3vni *zl3vni, const struct interface *ifp)
{
	const struct zevpn_binding *b = zl3vni->binding;
	struct zevpn_l3_stand *held = &zl3vni->held;
	struct zevpn_l3_place *place = &held->place;
	struct zevpn_l3_devices left = {};
	bool up = place->word == ZEVPN_L3_UP;

	if (b->vxlan_if != ifp && b->bridge_if != ifp && b->svi_if != ifp) {
		/* the MAC-VLAN alone, no row is on it */
		left = (struct zevpn_l3_devices){ .vxlan = b->vxlan_if,
						  .bridge = b->bridge_if,
						  .vlan = b->vid,
						  .svi = b->svi_if };
		place->macvlan = 0;
		zevpn_l3_bind(b, &left, false);
		return;
	}

	rows_kick(b);
	hops_kick(b);
	if (up && held->single)
		zebra_nhg_svd_changed(b->vxlan_if);
	if (b->vxlan_if == ifp) {
		zl3vni_svd_release(zl3vni);
		*held = (struct zevpn_l3_stand){ .place.word = ZEVPN_L3_NO_VXLAN_DEVICE };
	} else {
		/* the device stays, and with it the pair: what bgpd was told can hold again */
		left.vxlan = b->vxlan_if;
		*held = (struct zevpn_l3_stand){
			.place = { .vxlan = place->vxlan, .word = ZEVPN_L3_NO_BRIDGE },
			.single = held->single,
			.vxlan_mac = held->vxlan_mac,
		};
	}
	zevpn_l3_bind(b, &left, false);
}

/* ---- the set ---- */

static void zevpn_l3_gain(struct zevpn_l3_item *item, const struct zevpn_l3_action *act)
{
	struct zebra_l3vni *zl3vni = item->zl3vni;
	struct vrf *vrf = vrf_lookup_by_id(act->vrf.id);
	struct interface *vxlan = zebra_vxlan_vni_device(zl3vni->vni, NULL);
	struct zebra_vrf *zvrf;

	/* the plan's VRF is usable: its id leads to it */
	assert(vrf && vrf == act->vrf.object && vrf->info);
	zvrf = vrf->info;
	assert(!zvrf->l3vni && zebra_vrf_get_evpn() == act->selection.object);

	item->vrf = vrf;
	item->elem.vrf = act->vrf;
	item->elem.selection = act->selection;
	zl3vni->vrf_id = vrf->vrf_id;
	zvrf->l3vni = zl3vni->vni;

	/* a port that went down before the VNI was an L3VNI gave its VLAN back */
	if (vxlan)
		zebra_vxlan_if_vlan_take(vxlan->info,
					 zebra_vxlan_if_vni_find(vxlan->info, zl3vni->vni));
	zevpn_l2_walk(zevpn_l3_member_add, zl3vni);
}

static void zevpn_l3_loss(struct zevpn_l3_item *item)
{
	struct zebra_l3vni *zl3vni = item->zl3vni;
	struct zebra_vrf *zvrf = item->vrf->info;
	struct zebra_vni_carriers carriers;

	/* bgpd hears of the end before anything goes that it counts on */
	zl3vni_withdraw(zl3vni);
	/* its remote state goes through what it still has */
	zl3vni_remote_flush(zl3vni);
	/* no member finds the list any more, one that is freed would stay in it */
	list_delete_all_node(zl3vni->l2vnis);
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
	/* every loss is told in front of every gain: bgpd takes an L3VNI for one VRF alone */
	zevpn_l3_look(zl3vni, false, NULL);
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
	/* what a gain has bound, and what follows from the selection and the transport */
	zevpn_due_all(false);
	zevpn_look_due();
}

void zevpn_l3_replay(void)
{
	zevpn_due_all(true);
	zevpn_look_due();
}

void zevpn_l3_terminate(void)
{
	struct zevpn_l3_item *item;

	darr_foreach_p (zevpn_l3_set, item)
		zl3vni_del(item->zl3vni);
	darr_free(zevpn_l3_set);
	darr_free(zevpn_vrfs_refused);
}
