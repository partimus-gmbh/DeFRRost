// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an L3 instance stands and what bgpd is told of it, see
 * zebra_evpn_l3_bind.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_l3_bind.h"

static const char *const names[ZEVPN_L3_WORDS] = {
	[ZEVPN_L3_EVPN_DISABLED] = "evpn-disabled",
	[ZEVPN_L3_TRANSPORT_DISABLED] = "transport-disabled",
	[ZEVPN_L3_NO_VRF] = "no-vrf",
	[ZEVPN_L3_AMBIGUOUS] = "ambiguous",
	[ZEVPN_L3_NO_VXLAN_DEVICE] = "no-vxlan-device",
	[ZEVPN_L3_LINK_OTHER_NAMESPACE] = "link-other-namespace",
	[ZEVPN_L3_VXLAN_DEVICE_DOWN] = "vxlan-device-down",
	[ZEVPN_L3_NO_BRIDGE] = "no-bridge",
	[ZEVPN_L3_VLAN_BLOCKED] = "vlan-blocked",
	[ZEVPN_L3_NO_VLAN] = "no-vlan",
	[ZEVPN_L3_NO_SVI] = "no-svi",
	[ZEVPN_L3_SVI_DOWN] = "svi-down",
	[ZEVPN_L3_VRF_MISMATCH] = "vrf-mismatch",
	[ZEVPN_L3_BRIDGE_UNSETTLED] = "bridge-unsettled",
};

const char *zevpn_l3_word_name(enum zevpn_l3_word word)
{
	return names[word];
}

/* An interface that can be the SVI, and how it stands there */
struct svi {
	struct zevpn_l3_if id;
	bool up;
	const struct vrf *vrf;
};

/* Of several SVIs one that serves the tenant, else one that is up, else any */
static int svi_rank(const struct svi *svi, const struct vrf *tenant)
{
	if (!svi->up)
		return 2;
	return svi->vrf == tenant ? 0 : 1;
}

/* The VLAN device of the VLAN on a bridge that filters, the lowest index of its rank */
static struct svi svi_of_vlan(const struct zevpn_l3_facts *f)
{
	struct svi best = {};

	for (unsigned int i = 0; f->vxlan.vlan && i < f->n_vlan_ifs; i++) {
		const struct zevpn_l3_vlan_if *v = &f->vlan_ifs[i];
		const struct svi svi = { .id = v->id, .up = v->up, .vrf = v->vrf };
		int differs;

		if (v->vlan != f->vxlan.vlan)
			continue;
		differs = svi_rank(&svi, f->tenant) - svi_rank(&best, f->tenant);
		if (!best.id.ifindex || differs < 0 ||
		    (!differs && svi.id.ifindex < best.id.ifindex))
			best = svi;
	}
	return best;
}

/* The MAC-VLAN whose MAC is the anycast one: on the SVI, in its VRF, up */
static ifindex_t macvlan_on(const struct zevpn_l3_facts *f, const struct svi *svi)
{
	ifindex_t lowest = 0;

	for (unsigned int i = 0; svi->id.ifindex && i < f->n_macvlan_ifs; i++) {
		const struct zevpn_l3_macvlan_if *m = &f->macvlan_ifs[i];

		if (m->up && m->lower == svi->id.ifindex && m->vrf == svi->vrf &&
		    (!lowest || m->ifindex < lowest))
			lowest = m->ifindex;
	}
	return lowest;
}

static enum zevpn_l3_word word_of(const struct zevpn_l3_facts *f, const struct svi *svi)
{
	if (!f->evpn)
		return ZEVPN_L3_EVPN_DISABLED;
	if (!f->tenant)
		return f->transport ? ZEVPN_L3_NO_VRF : ZEVPN_L3_TRANSPORT_DISABLED;
	if (f->carriers != 1)
		return f->carriers ? ZEVPN_L3_AMBIGUOUS : ZEVPN_L3_NO_VXLAN_DEVICE;
	if (f->vxlan.link_other_ns)
		return ZEVPN_L3_LINK_OTHER_NAMESPACE;
	if (!f->vxlan.up)
		return ZEVPN_L3_VXLAN_DEVICE_DOWN;
	if (!f->bridge.id.ifindex)
		return ZEVPN_L3_NO_BRIDGE;
	if (f->vxlan.blocked)
		return ZEVPN_L3_VLAN_BLOCKED;
	/* a single device takes the VNI from the VLAN, which only a bridge that filters gives */
	if (f->bridge.filters ? !f->vxlan.vlan : f->vxlan.single)
		return ZEVPN_L3_NO_VLAN;
	if (!svi->id.ifindex)
		return ZEVPN_L3_NO_SVI;
	if (!svi->up)
		return ZEVPN_L3_SVI_DOWN;
	if (svi->vrf != f->tenant)
		return ZEVPN_L3_VRF_MISMATCH;
	return ZEVPN_L3_UP;
}

struct zevpn_l3_place zevpn_l3_decide(const struct zevpn_l3_facts *f)
{
	struct zevpn_l3_place place = {};
	struct svi svi = {};

	/* only one device that EVPN may use gives the rest */
	if (f->tenant && f->carriers == 1 && !f->vxlan.link_other_ns) {
		place.vxlan = f->vxlan.id;
		place.vlan = f->vxlan.vlan;
		place.bridge = f->bridge.id;
	}
	if (place.bridge.ifindex && f->bridge.filters)
		svi = svi_of_vlan(f);
	else if (place.bridge.ifindex)
		svi = (struct svi){ .id = f->bridge.id, .up = f->bridge.up, .vrf = f->bridge.vrf };
	place.svi = svi.id;
	place.macvlan = macvlan_on(f, &svi);
	place.word = word_of(f, &svi);
	return place;
}

static bool same_content(const struct zevpn_l3_content *a, const struct zevpn_l3_content *b)
{
	return a->vrf_id == b->vrf_id && a->svi == b->svi &&
	       !memcmp(&a->svi_mac, &b->svi_mac, ETH_ALEN) &&
	       !memcmp(&a->anycast_mac, &b->anycast_mac, ETH_ALEN) &&
	       a->is_anycast == b->is_anycast && ipaddr_is_same(&a->source, &b->source);
}

enum zevpn_l3_tell zevpn_l3_tell(const struct zevpn_l3_told *told, uint32_t session,
				 const struct zevpn_l3_content *now, bool up, bool requested)
{
	bool there = told->there && told->session == session;

	if (there && (!up || told->content.vrf_id != now->vrf_id))
		return ZEVPN_L3_TELL_DEL;
	if (up && (requested || !there || !same_content(&told->content, now)))
		return ZEVPN_L3_TELL_ADD;
	return ZEVPN_L3_TELL_NOTHING;
}

static bool same_if(struct zevpn_l3_if a, struct zevpn_l3_if b)
{
	return a.ifindex == b.ifindex && a.incarnation == b.incarnation;
}

struct zevpn_l3_moves zevpn_l3_moves(const struct zevpn_l3_stand *held,
				     const struct zevpn_l3_stand *now)
{
	const struct zevpn_l3_place *h = &held->place, *n = &now->place;
	bool device = !same_if(h->vxlan, n->vxlan);
	bool svi = !same_if(h->svi, n->svi);
	bool was = h->word == ZEVPN_L3_UP, is = n->word == ZEVPN_L3_UP;
	struct zevpn_l3_moves m = {};

	m.release = device && held->single && h->vxlan.ifindex;
	m.macs = device || !same_if(h->bridge, n->bridge) || h->vlan != n->vlan;
	m.write = m.macs || svi || h->macvlan != n->macvlan || h->word != n->word;
	m.hops = svi || held->svi_vrf != now->svi_vrf ||
		 memcmp(&held->svi_mac, &now->svi_mac, ETH_ALEN) || (is && !was);
	m.leftovers = device && n->vxlan.ifindex;
	m.hold = is && now->single && (!was || device);
	m.neighbors = m.hold ||
		      (is && now->single && memcmp(&held->vxlan_mac, &now->vxlan_mac, ETH_ALEN));
	m.offer = (was && held->single) != (is && now->single) || (is && now->single && device);
	return m;
}
