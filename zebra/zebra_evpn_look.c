// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an instance of EVPN stands now, see zebra_evpn_look.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/if.h"
#include "lib/vrf.h"

#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

/* What can be the SVI of an instance, and the MAC-VLANs on that: its facts point to it (darr) */
struct svis {
	const struct interface *bridge;
	struct zevpn_place_vlan *vlan_ifs;
	struct zevpn_place_macvlan *macvlan_ifs;
};

static struct zevpn_if_id if_id(const struct interface *ifp)
{
	if (!ifp || ifp->ifindex <= 0)
		return (struct zevpn_if_id){};
	return (struct zevpn_if_id){
		.ifindex = ifp->ifindex,
		.incarnation = zevpn_dev_live_incarnation(ifp->ifindex),
	};
}

/* The VRF of the bridge or a VLAN device, whose number can lead to another one */
static bool vrf_found(const struct interface *ifp)
{
	return vrf_lookup_by_id(ifp->vrf->vrf_id) == ifp->vrf;
}

static struct zevpn_place_vlan vlan_if_of(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return (struct zevpn_place_vlan){
		.id = if_id(ifp),
		.vlan = zif->l2info.vl.vid,
		.up = if_is_operative(ifp),
		.vrf = ifp->vrf,
		.vrf_found = vrf_found(ifp),
	};
}

static struct zevpn_place_macvlan macvlan_if_of(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return (struct zevpn_place_macvlan){
		.ifindex = ifp->ifindex,
		.lower = zif->link->ifindex,
		.up = if_is_operative(ifp),
		.vrf = ifp->vrf,
	};
}

static int macvlan_take(struct interface *ifp, void *arg)
{
	struct svis *svis = arg;

	if (IS_ZEBRA_IF_MACVLAN(ifp) && ((const struct zebra_if *)ifp->info)->link)
		*darr_append(svis->macvlan_ifs) = macvlan_if_of(ifp);
	return ZNS_WALK_CONTINUE;
}

static int vlan_take(struct interface *ifp, void *arg)
{
	struct svis *svis = arg;

	if (!IS_ZEBRA_IF_VLAN(ifp) || ((const struct zebra_if *)ifp->info)->link != svis->bridge)
		return ZNS_WALK_CONTINUE;
	*darr_append(svis->vlan_ifs) = vlan_if_of(ifp);
	zebra_l2_uppers_walk(ifp->ifindex, 0, macvlan_take, svis);
	return ZNS_WALK_CONTINUE;
}

/* zevpn_place_facts.tenant */
static const struct vrf *tenant_of(const struct zevpn_binding *b)
{
	const struct zevpn_inst_entry *e;

	if (b->kind == ZEVPN_INST_L3)
		/* the bound VRF is the one its id leads to */
		return b->inst.l3->vrf_id == VRF_UNKNOWN ? NULL
							 : vrf_lookup_by_id(b->inst.l3->vrf_id);
	e = zevpn_l2_entry_applied(b->inst.l2->vni);
	return e && e->linux_vrf[0] ? vrf_lookup_by_name(e->linux_vrf) : NULL;
}

/* zevpn_place_facts.tenant_runs */
static bool tenant_l2_runs(vni_t vni)
{
	const struct zevpn_inst_entry *e = zevpn_l2_entry_applied(vni);

	return e && e->linux_vrf[0] && zevpn_vrf_usable(e->linux_vrf);
}

static vni_t vni_of(const struct zevpn_binding *b)
{
	return b->kind == ZEVPN_INST_L2 ? b->inst.l2->vni : b->inst.l3->vni;
}

/* The endpoint that the configuration gives the instance now, source none: it has none */
static struct zevpn_inst_endpoint endpoint_now(enum zevpn_inst_kind kind, vni_t vni)
{
	const struct zevpn_inst_entry *e = zevpn_entry_applied(kind, vni);

	return e ? e->endpoint : (struct zevpn_inst_endpoint){};
}

/*
 * All but what can be its SVI, of a VNI that has an instance or not. The VNI has several
 * carriers, or none, or one, which gives the rest: its bridge is given back.
 */
static struct interface *facts_of_device(enum zevpn_inst_kind kind, vni_t vni,
					 const struct vrf *tenant, struct zevpn_place_facts *f)
{
	struct zebra_vni_carriers carriers;
	const struct zevpn_dev_record *record;
	const struct zebra_vxlan_vni *vnip;
	struct interface *vxlan, *bridge;
	const struct zebra_if *zif;

	*f = (struct zevpn_place_facts){
		.kind = kind,
		.evpn = is_evpn_enabled(),
		.transport = zevpn_domain_transport(),
		.tenant = tenant,
		.tenant_runs = kind == ZEVPN_INST_L2 && tenant_l2_runs(vni),
		.default_vrf = vrf_lookup_by_id(VRF_DEFAULT),
		.endpoint = endpoint_now(kind, vni),
	};
	if (kind == ZEVPN_INST_L3 && !f->tenant)
		return NULL;
	zebra_vxlan_vni_carriers(vni, NULL, &carriers);
	f->carriers = carriers.count;
	if (carriers.count != 1)
		return NULL;

	vxlan = carriers.ifp[0];
	vnip = carriers.vnip[0];
	zif = vxlan->info;
	f->vxlan.id = if_id(vxlan);
	f->vxlan.up = if_is_operative(vxlan);
	f->vxlan.link_other_ns = zevpn_dev_link_is_away(vxlan);
	f->vxlan.single = IS_ZEBRA_VXLAN_IF_SVD(zif);
	f->vxlan.vlan = vnip->access_vlan;
	record = zevpn_dev_record_of(vxlan->ifindex);
	if (record) {
		f->vxlan.source_fact = record->facts.source_fact;
		f->vxlan.source = record->facts.source;
		f->vxlan.udp_port_fact = record->facts.udp_port_fact;
		f->vxlan.udp_port = record->facts.udp_port;
	}
	bridge = zebra_vxlan_if_bridge(zif);
	/* a bridge that is about to be none has no place for anybody */
	if (!bridge || !zevpn_vlan_at(bridge, 0))
		return NULL;

	f->vxlan.stay = zif->brslave_info.entered;
	f->bridge.id = if_id(bridge);
	f->bridge.filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)bridge->info);
	/* the kernel asks for no state while the bridge does not filter */
	f->vxlan.blocked = f->bridge.filters &&
			   zevpn_port_blocked(vxlan->ifindex, vnip->access_vlan);
	f->bridge.up = if_is_operative(bridge);
	f->bridge.vrf = bridge->vrf;
	f->bridge.vrf_found = vrf_found(bridge);
	return bridge;
}

struct zevpn_vlan *zevpn_claim_now(const struct zevpn_binding *b)
{
	struct zevpn_place_facts f;
	struct interface *bridge = facts_of_device(b->kind, vni_of(b), tenant_of(b), &f);

	/* which SVI it has, if any, makes no difference */
	if (!bridge || !zevpn_place_claims(zevpn_place_decide(&f).word))
		return NULL;
	if (!f.bridge.filters)
		return zevpn_vlan_at(bridge, 0);
	return &zebra_evpn_acc_vl_get(f.vxlan.vlan, bridge)->place;
}

bool zevpn_pair_serves(const struct zevpn_binding *b, const struct zevpn_ep_pair *pair)
{
	const struct zevpn_inst_endpoint endpoint = endpoint_now(b->kind, vni_of(b));

	return pair->held && zevpn_endpoint_has_source(&endpoint, &pair->source);
}

enum zevpn_word zevpn_l2_word_now(vni_t vni)
{
	struct zevpn_place_facts f;

	/* neither the tenant nor the SVI is in a word that has no instance */
	facts_of_device(ZEVPN_INST_L2, vni, NULL, &f);
	return zevpn_place_decide(&f).word;
}

static struct zevpn_place_facts facts_now(const struct zevpn_binding *b, struct svis *svis)
{
	struct zevpn_place_facts f;
	struct interface *bridge = facts_of_device(b->kind, vni_of(b), tenant_of(b), &f);

	if (!bridge)
		return f;
	f.vlan_taken = zevpn_vlan_taken(b);
	svis->bridge = bridge;
	zebra_l2_uppers_walk(bridge->ifindex, f.vxlan.vlan, vlan_take, svis);
	zebra_l2_uppers_walk(bridge->ifindex, 0, macvlan_take, svis);
	f.vlan_ifs = svis->vlan_ifs;
	f.n_vlan_ifs = darr_len(svis->vlan_ifs);
	f.macvlan_ifs = svis->macvlan_ifs;
	f.n_macvlan_ifs = darr_len(svis->macvlan_ifs);
	return f;
}

static struct interface *if_of(struct zevpn_if_id id)
{
	return id.ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), id.ifindex) : NULL;
}

struct zevpn_stand zevpn_stand_now(const struct zevpn_binding *b, struct zevpn_devices *devs)
{
	struct svis svis = {};
	const struct zevpn_place_facts facts = facts_now(b, &svis);
	struct zevpn_stand now = { .place = zevpn_place_decide(&facts) };
	const struct zevpn_place *place = &now.place;

	*devs = (struct zevpn_devices){
		.vxlan = if_of(place->vxlan),
		.bridge = if_of(place->bridge),
		.filters = place->filters,
		.vlan = place->vlan,
		.has = place->has,
		.stay = place->stay,
		.svi = if_of(place->svi),
		.macvlan = if_of((struct zevpn_if_id){ .ifindex = place->macvlan }),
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
