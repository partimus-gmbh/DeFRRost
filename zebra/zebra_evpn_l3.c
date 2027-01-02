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

/*
 * The places in the set in the order of the Linux VRFs their entries name
 * (darr), which no two entries share. Behind each run over the whole set.
 */
static unsigned int *zevpn_l3_by_vrf;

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

/* Whether zebra has the VRF and its id leads to another one, or to none */
static bool zevpn_vrf_facts_refused(const struct zevpn_vrf_facts *facts)
{
	return facts->active && facts->known && !facts->found_by_id;
}

static void zevpn_vrf_refused_say(const struct zevpn_vrf_facts *facts)
{
	const struct vrf *other = vrf_lookup_by_id(facts->ref.id);

	zlog_warn("EVPN does not use the VRF %s: its id %u leads to %s%s", facts->name,
		  facts->ref.id,
		  !other	   ? "no VRF"
		  : other->name[0] ? "the VRF "
				   : "a VRF without a name",
		  other ? other->name : "");
}

/* The VRF of the name joins refused if its id leads to another VRF, new there it is logged. */
static void zevpn_vrf_refused_note(struct zevpn_vrf_ref **refused, const char *name)
{
	struct zevpn_vrf_facts facts = zevpn_vrf_facts_of(name);

	if (!zevpn_vrf_facts_refused(&facts) || zevpn_vrf_ref_in(*refused, &facts.ref))
		return;
	*darr_append(*refused) = facts.ref;
	if (!zevpn_vrf_ref_in(zevpn_vrfs_refused, &facts.ref))
		zevpn_vrf_refused_say(&facts);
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

/* How many items of the set are in front of the key */
static unsigned int zevpn_l3_place_of(const struct zevpn_inst_key *key)
{
	unsigned int lo = 0, hi = darr_len(zevpn_l3_set), mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (zevpn_inst_key_cmp(&zevpn_l3_set[mid].elem.entry.key, key) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static struct zevpn_l3_item *zevpn_l3_item_of(const struct zevpn_inst_key *key)
{
	unsigned int i = zevpn_l3_place_of(key);

	if (i == darr_len(zevpn_l3_set) || zevpn_inst_key_cmp(&zevpn_l3_set[i].elem.entry.key, key))
		return NULL;
	return &zevpn_l3_set[i];
}

static int l3_by_vrf_cmp(const void *a, const void *b)
{
	const struct zevpn_l3_item *x = &zevpn_l3_set[*(const unsigned int *)a];
	const struct zevpn_l3_item *y = &zevpn_l3_set[*(const unsigned int *)b];

	return strcmp(x->elem.entry.linux_vrf, y->elem.entry.linux_vrf);
}

static int l3_vrf_name_cmp(const void *name, const void *place)
{
	return strcmp(name, zevpn_l3_set[*(const unsigned int *)place].elem.entry.linux_vrf);
}

static void zevpn_l3_by_vrf_build(void)
{
	unsigned int i;

	darr_free(zevpn_l3_by_vrf);
	for (i = 0; i < darr_len(zevpn_l3_set); i++)
		*darr_append(zevpn_l3_by_vrf) = i;
	if (i > 1)
		qsort(zevpn_l3_by_vrf, i, sizeof(*zevpn_l3_by_vrf), l3_by_vrf_cmp);
}

/* The item whose entry names the Linux VRF, NULL for none */
static const struct zevpn_l3_item *zevpn_l3_item_naming(const char *vrf)
{
	const unsigned int *place = NULL;

	if (darr_len(zevpn_l3_by_vrf))
		place = bsearch(vrf, zevpn_l3_by_vrf, darr_len(zevpn_l3_by_vrf),
				sizeof(*zevpn_l3_by_vrf), l3_vrf_name_cmp);
	return place ? &zevpn_l3_set[*place] : NULL;
}

/* The item bound to the VRF, NULL for none */
static const struct zevpn_l3_item *zevpn_l3_item_in(const struct vrf *vrf)
{
	const struct zebra_vrf *zvrf = vrf->info;
	const struct zebra_l3vni *zl3vni = zvrf && zvrf->l3vni ? zl3vni_lookup(zvrf->l3vni) : NULL;

	return zl3vni ? zevpn_l3_item_of(&zl3vni->key) : NULL;
}

/* Whether the declaration names the Linux VRF: for the underlay or in an entry, of either kind */
static bool zevpn_vrf_declared(const char *name)
{
	const char *underlay = zebra_evpn_underlay_name();
	const struct zevpn_inst_entry *inventory, *e;
	bool transport;

	if (underlay && strmatch(underlay, name))
		return true;
	inventory = zevpn_inventory_applied(&transport);
	darr_foreach_p (inventory, e)
		if (strmatch(e->linux_vrf, name))
			return true;
	return false;
}

/* The same as zevpn_vrfs_refused_log() for the one VRF that an event was about */
static void zevpn_vrf_refused_log(const struct vrf *vrf)
{
	struct zevpn_vrf_facts facts = zevpn_vrf_facts_of(vrf->name);
	bool refused = zevpn_vrf_facts_refused(&facts) && zevpn_vrf_declared(vrf->name);
	unsigned int i;

	if (refused && zevpn_vrf_ref_in(zevpn_vrfs_refused, &facts.ref))
		return;
	for (i = darr_len(zevpn_vrfs_refused); i--;)
		if (zevpn_vrfs_refused[i].object == vrf)
			darr_remove(zevpn_vrfs_refused, i);
	if (!refused)
		return;
	*darr_append(zevpn_vrfs_refused) = facts.ref;
	zevpn_vrf_refused_say(&facts);
}

bool zebra_evpn_l3vni_admitted(vni_t vni)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);
	const struct zevpn_l3_item *item = zl3vni ? zevpn_l3_item_of(&zl3vni->key) : NULL;

	return item && zevpn_l3_live(&item->elem);
}

static struct zevpn_vrf_ref zevpn_selection_ref(struct zebra_vrf *zvrf)
{
	return (struct zevpn_vrf_ref){ .object = zvrf, .id = zvrf ? zvrf_id(zvrf) : 0 };
}

/*
 * The elements that a change of the VRF can be about: the instance that has it
 * and the one whose entry names it, in the order of the keys.
 */
static struct zevpn_l3_elem *zevpn_l3_elems_of(const struct vrf *vrf)
{
	const struct zevpn_l3_item *in = zevpn_l3_item_in(vrf);
	const struct zevpn_l3_item *naming = zevpn_l3_item_naming(vrf->name);
	const struct zevpn_l3_item *first = in && naming ? MIN(in, naming) : in ?: naming;
	const struct zevpn_l3_item *second = in && naming ? MAX(in, naming) : NULL;
	struct zevpn_l3_elem *elems = NULL;

	if (first)
		*darr_append(elems) = first->elem;
	if (second && second != first)
		*darr_append(elems) = second->elem;
	return elems;
}

void zevpn_l3_run_plan(struct zevpn_l3_run *run, struct zebra_vrf *held, struct zebra_vrf *asked,
		       const struct vrf *vrf)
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
	const struct zevpn_l3_elem *elem;

	run->vrf = vrf;
	if (vrf)
		set = zevpn_l3_elems_of(vrf);
	else
		darr_foreach_p (zevpn_l3_set, item)
			*darr_append(set) = item->elem;
	if (zebra_router_in_shutdown()) {
		/*
		 * zebra ends: what the set was given last stays declared and
		 * no VRF is usable, so every instance loses its VRF while the
		 * VRFs are there, and none ends or starts.
		 */
		darr_foreach_p (set, elem)
			*darr_append(entries) = elem->entry;
	} else {
		inventory = zevpn_inventory_applied(&world.transport);
		if (vrf) {
			/* each run over the whole set leaves the entries of the inventory in it */
			darr_foreach_p (set, elem)
				*darr_append(entries) = elem->entry;
		} else {
			darr_foreach_p (inventory, e)
				if (e->key.kind == ZEVPN_INST_L3)
					*darr_append(entries) = *e;
		}
		/* two entries with one Linux VRF are refused at the commit */
		darr_foreach_p (entries, e)
			*darr_append(vrfs) = zevpn_vrf_facts_of(e->linux_vrf);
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

static int vrf_id_cmp(const void *a, const void *b)
{
	return numcmp(*(const vrf_id_t *)a, *(const vrf_id_t *)b);
}

/* The instance joins its tenant's L3VNI if that is bound anew. arg: those VRFs, in order (darr) */
static void zevpn_l3_member_join(struct zebra_evpn *zevpn, void *arg)
{
	const vrf_id_t *gained = arg;

	if (bsearch(&zevpn->vrf_id, gained, darr_len(gained), sizeof(*gained), vrf_id_cmp) &&
	    zebra_evpn_l3vni_member(zevpn))
		listnode_add_sort_nodup(zl3vni_from_vrf(zevpn->vrf_id)->l2vnis, zevpn);
}

/* ---- the look ---- */

/* What can be the SVI of an instance, and the MAC-VLANs on that: its facts point to it (darr) */
struct l3_svis {
	const struct interface *bridge;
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

static int macvlan_take(struct interface *ifp, void *arg)
{
	struct l3_svis *svis = arg;

	if (IS_ZEBRA_IF_MACVLAN(ifp) && ((const struct zebra_if *)ifp->info)->link)
		*darr_append(svis->macvlan_ifs) = macvlan_if_of(ifp);
	return ZNS_WALK_CONTINUE;
}

static int vlan_take(struct interface *ifp, void *arg)
{
	struct l3_svis *svis = arg;

	if (!IS_ZEBRA_IF_VLAN(ifp) || ((const struct zebra_if *)ifp->info)->link != svis->bridge)
		return ZNS_WALK_CONTINUE;
	*darr_append(svis->vlan_ifs) = vlan_if_of(ifp);
	zebra_l2_uppers_walk(ifp->ifindex, 0, macvlan_take, svis);
	return ZNS_WALK_CONTINUE;
}

/*
 * What zebra has of the instance's VNI now, and of the interfaces it can stand
 * on, for zevpn_l3_decide(). It holds as long as svis. This is the one place
 * that accepts a device for an L3 instance: a reason why it is not fit is a fact
 * here and a word there.
 */
static struct zevpn_l3_facts zevpn_l3_facts(const struct zebra_l3vni *zl3vni, struct l3_svis *svis)
{
	struct zevpn_l3_facts f = {
		.evpn = is_evpn_enabled(),
		.transport = zevpn_domain_transport(),
		/* the bound VRF is the one its id leads to */
		.tenant = zl3vni->vrf_id == VRF_UNKNOWN ? NULL : vrf_lookup_by_id(zl3vni->vrf_id),
	};
	struct zebra_vni_carriers carriers;
	const struct zebra_vxlan_vni *vnip;
	struct interface *vxlan, *bridge;
	const struct zebra_if *zif;

	if (!f.tenant)
		return f;
	zebra_vxlan_vni_carriers(zl3vni->vni, NULL, &carriers);
	f.carriers = carriers.count;
	if (carriers.count != 1)
		return f;

	vxlan = carriers.ifp[0];
	vnip = carriers.vnip[0];
	zif = vxlan->info;
	f.vxlan.id = if_id(vxlan);
	f.vxlan.up = if_is_operative(vxlan);
	f.vxlan.link_other_ns = zevpn_dev_link_is_away(vxlan);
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
	svis->bridge = bridge;
	zebra_l2_uppers_walk(bridge->ifindex, f.vxlan.vlan, vlan_take, svis);
	zebra_l2_uppers_walk(bridge->ifindex, 0, macvlan_take, svis);
	f.vlan_ifs = svis->vlan_ifs;
	f.n_vlan_ifs = darr_len(svis->vlan_ifs);
	f.macvlan_ifs = svis->macvlan_ifs;
	f.n_macvlan_ifs = darr_len(svis->macvlan_ifs);
	return f;
}

static struct interface *if_of(struct zevpn_l3_if id)
{
	return id.ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), id.ifindex) : NULL;
}

static struct zevpn_l3_stand stand_now(const struct zebra_l3vni *zl3vni,
				       struct zevpn_l3_devices *devs)
{
	struct l3_svis svis = {};
	const struct zevpn_l3_facts facts = zevpn_l3_facts(zl3vni, &svis);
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
	darr_free(svis.vlan_ifs);
	darr_free(svis.macvlan_ifs);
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

void zevpn_l3_look(struct zebra_l3vni *zl3vni, bool asked)
{
	const struct zevpn_binding *b = zl3vni->binding;
	const struct zevpn_l3_stand held = zl3vni->held;
	const struct interface *before = b->vxlan_if;
	struct zevpn_l3_devices devs;
	struct zevpn_l3_stand now = stand_now(zl3vni, &devs);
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
	zevpn_l3_look(zl3vni, false);
}

static void zevpn_l3_make(const struct zevpn_l3_action *act)
{
	struct zevpn_l3_item item = {}, *at;

	item.elem.entry.key = act->key;
	item.elem.entry.vni = act->vni;
	item.zl3vni = zl3vni_add(&act->key, act->vni);
	item.zl3vni->incarnation = act->incarnation;
	at = darr_insert(zevpn_l3_set, zevpn_l3_place_of(&act->key));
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
	vrf_id_t *gained = NULL;
	unsigned int i, kept = 0;
	bool retired = false;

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
			/* it leaves the set below, with all that retire */
			item->zl3vni = NULL;
			retired = true;
			break;
		case ZEVPN_L3_MAKE:
			zevpn_l3_make(act);
			break;
		case ZEVPN_L3_GAIN:
			zevpn_l3_gain(item, act);
			*darr_append(gained) = item->zl3vni->vrf_id;
			break;
		}
	}
	if (retired) {
		for (i = 0; i < darr_len(zevpn_l3_set); i++)
			if (zevpn_l3_set[i].zl3vni)
				zevpn_l3_set[kept++] = zevpn_l3_set[i];
		darr_setlen(zevpn_l3_set, kept);
	}
	if (!gained)
		return;
	qsort(gained, darr_len(gained), sizeof(*gained), vrf_id_cmp);
	zevpn_l2_walk(zevpn_l3_member_join, gained);
	darr_free(gained);
}

void zevpn_l3_run_ends(struct zevpn_l3_run *run)
{
	zevpn_l3_run_kinds(run, true);
}

void zevpn_l3_run_starts(struct zevpn_l3_run *run)
{
	const struct zevpn_l3_elem *elem;
	struct zevpn_l3_item *item;

	zevpn_l3_run_kinds(run, false);
	assert(run->vrf || darr_len(zevpn_l3_set) == darr_len(run->plan.after));
	darr_foreach_p (run->plan.after, elem) {
		item = zevpn_l3_item_of(&elem->entry.key);
		item->elem = *elem;
		if (run->vrf)
			zevpn_due(item->zl3vni->binding);
	}
	zevpn_l3_plan_free(&run->plan);
	if (run->vrf) {
		zevpn_vrf_refused_log(run->vrf);
	} else {
		zevpn_l3_by_vrf_build();
		zevpn_vrfs_refused_log();
		/* what a gain has bound, and what follows from the selection and the transport */
		zevpn_due_all(false);
	}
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
	darr_free(zevpn_l3_by_vrf);
	darr_free(zevpn_vrfs_refused);
}
