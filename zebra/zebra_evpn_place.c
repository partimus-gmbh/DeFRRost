// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an instance of EVPN stands and what bgpd is told of it, see
 * zebra_evpn_place.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_place.h"

static const char *const names[ZEVPN_PLACE_WORDS] = {
	[ZEVPN_PLACE_EVPN_DISABLED] = "evpn-disabled",
	[ZEVPN_PLACE_TRANSPORT_DISABLED] = "transport-disabled",
	[ZEVPN_PLACE_NO_VRF] = "no-vrf",
	[ZEVPN_PLACE_AMBIGUOUS] = "ambiguous",
	[ZEVPN_PLACE_NO_VXLAN_DEVICE] = "no-vxlan-device",
	[ZEVPN_PLACE_LINK_OTHER_NAMESPACE] = "link-other-namespace",
	[ZEVPN_PLACE_ENDPOINT_ADDRESS] = "endpoint-address",
	[ZEVPN_PLACE_ENDPOINT_PORT] = "endpoint-port",
	[ZEVPN_PLACE_ENDPOINT_UNREAD] = "endpoint-unread",
	[ZEVPN_PLACE_VXLAN_DEVICE_DOWN] = "vxlan-device-down",
	[ZEVPN_PLACE_NO_BRIDGE] = "no-bridge",
	[ZEVPN_PLACE_VLAN_BLOCKED] = "vlan-blocked",
	[ZEVPN_PLACE_NO_VLAN] = "no-vlan",
	[ZEVPN_PLACE_VLAN_CLAIMED_TWICE] = "vlan-claimed-twice",
	[ZEVPN_PLACE_NO_SVI] = "no-svi",
	[ZEVPN_PLACE_SVI_DOWN] = "svi-down",
	[ZEVPN_PLACE_VRF_MISMATCH] = "vrf-mismatch",
	[ZEVPN_PLACE_BRIDGE_UNSETTLED] = "bridge-unsettled",
	[ZEVPN_PLACE_STARTING] = "starting",
	[ZEVPN_PLACE_NO_INSTANCE] = "no-instance",
};

const char *zevpn_word_name(enum zevpn_word word)
{
	return names[word];
}

bool zevpn_place_refuses(enum zevpn_word word)
{
	return word == ZEVPN_PLACE_LINK_OTHER_NAMESPACE || word == ZEVPN_PLACE_ENDPOINT_ADDRESS ||
	       word == ZEVPN_PLACE_ENDPOINT_PORT || word == ZEVPN_PLACE_ENDPOINT_UNREAD;
}

bool zevpn_place_claims(enum zevpn_word word)
{
	switch (word) {
	case ZEVPN_PLACE_UP:
	case ZEVPN_PLACE_VLAN_CLAIMED_TWICE:
	case ZEVPN_PLACE_NO_SVI:
	case ZEVPN_PLACE_SVI_DOWN:
	case ZEVPN_PLACE_VRF_MISMATCH:
	case ZEVPN_PLACE_BRIDGE_UNSETTLED:
		return true;
	case ZEVPN_PLACE_EVPN_DISABLED:
	case ZEVPN_PLACE_TRANSPORT_DISABLED:
	case ZEVPN_PLACE_NO_VRF:
	case ZEVPN_PLACE_AMBIGUOUS:
	case ZEVPN_PLACE_NO_VXLAN_DEVICE:
	case ZEVPN_PLACE_LINK_OTHER_NAMESPACE:
	case ZEVPN_PLACE_ENDPOINT_ADDRESS:
	case ZEVPN_PLACE_ENDPOINT_PORT:
	case ZEVPN_PLACE_ENDPOINT_UNREAD:
	case ZEVPN_PLACE_VXLAN_DEVICE_DOWN:
	case ZEVPN_PLACE_NO_BRIDGE:
	case ZEVPN_PLACE_VLAN_BLOCKED:
	case ZEVPN_PLACE_NO_VLAN:
	case ZEVPN_PLACE_STARTING:
	case ZEVPN_PLACE_NO_INSTANCE:
	case ZEVPN_PLACE_WORDS:
		break;
	}
	return false;
}

bool zevpn_word_has_instance(enum zevpn_word word)
{
	switch (word) {
	case ZEVPN_PLACE_EVPN_DISABLED:
	case ZEVPN_PLACE_TRANSPORT_DISABLED:
	case ZEVPN_PLACE_NO_VRF:
	case ZEVPN_PLACE_AMBIGUOUS:
	case ZEVPN_PLACE_NO_VXLAN_DEVICE:
	case ZEVPN_PLACE_STARTING:
	case ZEVPN_PLACE_NO_INSTANCE:
	case ZEVPN_PLACE_WORDS:
		return false;
	case ZEVPN_PLACE_UP:
	case ZEVPN_PLACE_LINK_OTHER_NAMESPACE:
	case ZEVPN_PLACE_ENDPOINT_ADDRESS:
	case ZEVPN_PLACE_ENDPOINT_PORT:
	case ZEVPN_PLACE_ENDPOINT_UNREAD:
	case ZEVPN_PLACE_VXLAN_DEVICE_DOWN:
	case ZEVPN_PLACE_NO_BRIDGE:
	case ZEVPN_PLACE_VLAN_BLOCKED:
	case ZEVPN_PLACE_NO_VLAN:
	case ZEVPN_PLACE_VLAN_CLAIMED_TWICE:
	case ZEVPN_PLACE_NO_SVI:
	case ZEVPN_PLACE_SVI_DOWN:
	case ZEVPN_PLACE_VRF_MISMATCH:
	case ZEVPN_PLACE_BRIDGE_UNSETTLED:
		break;
	}
	return true;
}

enum zevpn_word zevpn_absent_word(enum zevpn_inst_kind kind, enum zevpn_word facts, bool started,
				  bool read_ahead)
{
	if (!started)
		return ZEVPN_PLACE_STARTING;
	if (kind != ZEVPN_INST_L2)
		return ZEVPN_PLACE_NO_INSTANCE;
	if (!zevpn_word_has_instance(facts))
		return facts;
	return read_ahead ? ZEVPN_PLACE_STARTING : ZEVPN_PLACE_NO_INSTANCE;
}

/* An interface that can be the SVI, and how it stands there */
struct svi {
	struct zevpn_if_id id;
	bool up;
	const struct vrf *vrf;
	bool vrf_found;
};

/* Of several SVIs one that serves the tenant, else one that is up, else any */
static int svi_rank(const struct svi *svi, const struct vrf *tenant)
{
	if (!svi->up)
		return 2;
	return svi->vrf == tenant ? 0 : 1;
}

/* The VLAN device of the VLAN on a bridge that filters, the lowest index of its rank */
static struct svi svi_of_vlan(const struct zevpn_place_facts *f)
{
	struct svi best = {};

	for (unsigned int i = 0; f->vxlan.vlan && i < f->n_vlan_ifs; i++) {
		const struct zevpn_place_vlan *v = &f->vlan_ifs[i];
		const struct svi svi = {
			.id = v->id, .up = v->up, .vrf = v->vrf, .vrf_found = v->vrf_found
		};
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
static ifindex_t macvlan_on(const struct zevpn_place_facts *f, const struct svi *svi)
{
	ifindex_t lowest = 0;

	for (unsigned int i = 0; svi->id.ifindex && i < f->n_macvlan_ifs; i++) {
		const struct zevpn_place_macvlan *m = &f->macvlan_ifs[i];

		if (m->up && m->lower == svi->id.ifindex && m->vrf == svi->vrf &&
		    (!lowest || m->ifindex < lowest))
			lowest = m->ifindex;
	}
	return lowest;
}

/* An L2 instance serves without an SVI too, but not on one in the VRF of another tenant */
static enum zevpn_word l2_svi_word(const struct zevpn_place_facts *f, const struct svi *svi)
{
	if (!svi->up || (svi->vrf_found && (svi->vrf == f->tenant || svi->vrf == f->default_vrf)))
		return ZEVPN_PLACE_UP;
	return ZEVPN_PLACE_VRF_MISMATCH;
}

/*
 * Whether the device is the one of the endpoint. A difference that was read comes
 * first, so the word is that of what has to be changed. A device without a local
 * address does not have the endpoint's: the kernel picks one for each packet.
 */
enum zevpn_word zevpn_endpoint_word(const struct zevpn_inst_endpoint *want,
				    enum zevpn_fact source_fact, const struct ipaddr *source,
				    enum zevpn_fact udp_port_fact, uint16_t udp_port)
{
	const bool source_read = source_fact != ZEVPN_FACT_UNKNOWN;
	const bool port_read = udp_port_fact != ZEVPN_FACT_UNKNOWN;

	if (IS_IPADDR_NONE(&want->source))
		return ZEVPN_PLACE_UP;
	if (source_read &&
	    (source_fact == ZEVPN_FACT_NONE || !ipaddr_is_same(source, &want->source)))
		return ZEVPN_PLACE_ENDPOINT_ADDRESS;
	if (port_read && (udp_port_fact == ZEVPN_FACT_NONE || udp_port != want->udp_port))
		return ZEVPN_PLACE_ENDPOINT_PORT;
	return source_read && port_read ? ZEVPN_PLACE_UP : ZEVPN_PLACE_ENDPOINT_UNREAD;
}

static enum zevpn_word word_of(const struct zevpn_place_facts *f, const struct svi *svi)
{
	const enum zevpn_word endpoint =
		zevpn_endpoint_word(&f->endpoint, f->vxlan.source_fact, &f->vxlan.source,
				    f->vxlan.udp_port_fact, f->vxlan.udp_port);
	bool l2 = f->kind == ZEVPN_INST_L2;

	if (!f->evpn)
		return ZEVPN_PLACE_EVPN_DISABLED;
	if (!f->transport)
		return ZEVPN_PLACE_TRANSPORT_DISABLED;
	if (!l2 && !f->tenant)
		return ZEVPN_PLACE_NO_VRF;
	if (f->carriers != 1)
		return f->carriers ? ZEVPN_PLACE_AMBIGUOUS : ZEVPN_PLACE_NO_VXLAN_DEVICE;
	if (f->vxlan.link_other_ns)
		return ZEVPN_PLACE_LINK_OTHER_NAMESPACE;
	if (endpoint != ZEVPN_PLACE_UP)
		return endpoint;
	if (!f->vxlan.up)
		return ZEVPN_PLACE_VXLAN_DEVICE_DOWN;
	if (!f->bridge.id.ifindex)
		return ZEVPN_PLACE_NO_BRIDGE;
	if (f->vxlan.blocked)
		return ZEVPN_PLACE_VLAN_BLOCKED;
	/* a single device takes the VNI from the VLAN, which only a bridge that filters gives */
	if (f->bridge.filters ? !f->vxlan.vlan : f->vxlan.single)
		return ZEVPN_PLACE_NO_VLAN;
	if (f->vlan_taken)
		return ZEVPN_PLACE_VLAN_CLAIMED_TWICE;
	if (l2)
		return l2_svi_word(f, svi);
	if (!svi->id.ifindex)
		return ZEVPN_PLACE_NO_SVI;
	if (!svi->up)
		return ZEVPN_PLACE_SVI_DOWN;
	if (svi->vrf != f->tenant)
		return ZEVPN_PLACE_VRF_MISMATCH;
	return ZEVPN_PLACE_UP;
}

struct zevpn_svi_wait zevpn_svi_wait_step(const struct zevpn_svi_wait *before, bool outside,
					  bool serves, int64_t now)
{
	if (!outside)
		return (struct zevpn_svi_wait){};
	if (before->over || (before->runs && now - before->since < ZEVPN_SVI_WAIT_USEC))
		return *before;
	if (before->runs || !serves)
		return (struct zevpn_svi_wait){ .over = true };
	return (struct zevpn_svi_wait){ .runs = true, .since = now };
}

enum zevpn_word zevpn_svi_wait_word(const struct zevpn_svi_wait *wait, enum zevpn_word word)
{
	return wait->over && word == ZEVPN_PLACE_UP ? ZEVPN_PLACE_VRF_MISMATCH : word;
}

enum zapi_evpn_svi zevpn_svi_word(const struct zevpn_svi_facts *f)
{
	if (!f->tenant)
		return ZAPI_EVPN_SVI_NO_TENANT;
	if (!f->up)
		return ZAPI_EVPN_SVI_NONE;
	if (!f->vrf_runs)
		return ZAPI_EVPN_SVI_NO_VRF;
	return f->in_vrf ? ZAPI_EVPN_SVI_ROUTED : ZAPI_EVPN_SVI_OUTSIDE;
}

struct zevpn_place zevpn_place_decide(const struct zevpn_place_facts *f)
{
	struct zevpn_place place = {};
	struct svi svi = {};

	/* only one device gives the rest */
	if ((f->tenant || f->kind == ZEVPN_INST_L2) && f->carriers == 1) {
		place.vxlan = f->vxlan.id;
		place.vlan = f->vxlan.vlan;
		place.bridge = f->bridge.id;
	}
	if (place.bridge.ifindex) {
		place.filters = f->bridge.filters;
		place.stay = f->vxlan.stay;
	}
	if (place.bridge.ifindex && f->bridge.filters)
		svi = svi_of_vlan(f);
	else if (place.bridge.ifindex)
		svi = (struct svi){ .id = f->bridge.id,
				    .up = f->bridge.up,
				    .vrf = f->bridge.vrf,
				    .vrf_found = f->bridge.vrf_found };
	place.svi = svi.id;
	place.svi_up = svi.up;
	if (f->kind == ZEVPN_INST_L3)
		place.macvlan = macvlan_on(f, &svi);
	else
		place.svi_outside = svi.up && svi.vrf_found && f->tenant_runs &&
				    svi.vrf == f->default_vrf && svi.vrf != f->tenant;
	place.word = word_of(f, &svi);
	place.has = zevpn_place_claims(place.word) && !f->vlan_taken;
	return place;
}

bool zevpn_endpoint_has_source(const struct zevpn_inst_endpoint *endpoint,
			       const struct ipaddr *source)
{
	return IS_IPADDR_NONE(&endpoint->source) || ipaddr_is_same(&endpoint->source, source);
}

struct ethaddr zevpn_endpoint_router_mac(const struct zevpn_inst_endpoint *endpoint,
					 const struct ipaddr *source)
{
	if (IS_IPADDR_NONE(&endpoint->source) || !ipaddr_is_same(&endpoint->source, source))
		return (struct ethaddr){};
	return endpoint->router_mac;
}

static bool same_content(const struct zevpn_content *a, const struct zevpn_content *b)
{
	return a->vrf_id == b->vrf_id && zapi_evpn_l2_said_same(&a->l2, &b->l2) &&
	       zapi_evpn_l3_said_same(&a->l3, &b->l3);
}

enum zevpn_tell zevpn_place_tell(enum zevpn_inst_kind kind, const struct zevpn_told *told,
				 uint32_t session, const struct zevpn_content *now, bool up,
				 bool requested)
{
	bool there = told->there && told->session == session;

	if (there && (!up || (kind == ZEVPN_INST_L3 && told->content.vrf_id != now->vrf_id)))
		return ZEVPN_TELL_DEL;
	if (up && (requested || !there || !same_content(&told->content, now)))
		return ZEVPN_TELL_ADD;
	return ZEVPN_TELL_NOTHING;
}

static bool same_if(struct zevpn_if_id a, struct zevpn_if_id b)
{
	return a.ifindex == b.ifindex && a.incarnation == b.incarnation;
}

/*
 * The rows of the instance on the device and the bridge are at another place. One
 * that does not have its place has none there.
 */
static bool rows_move(const struct zevpn_place *h, const struct zevpn_place *n)
{
	return !same_if(h->vxlan, n->vxlan) || !same_if(h->bridge, n->bridge) ||
	       h->filters != n->filters || h->stay != n->stay || h->vlan != n->vlan ||
	       h->has != n->has;
}

bool zevpn_stand_same(const struct zevpn_stand *a, const struct zevpn_stand *b)
{
	const struct zevpn_place *p = &a->place, *q = &b->place;

	return !rows_move(p, q) && same_if(p->svi, q->svi) && p->svi_up == q->svi_up &&
	       p->svi_outside == q->svi_outside && p->macvlan == q->macvlan &&
	       p->word == q->word && a->single == b->single && a->svi_vrf == b->svi_vrf &&
	       !memcmp(&a->vxlan_mac, &b->vxlan_mac, ETH_ALEN) &&
	       !memcmp(&a->svi_mac, &b->svi_mac, ETH_ALEN);
}

struct zevpn_l3_moves zevpn_l3_moves(const struct zevpn_stand *held, const struct zevpn_stand *now)
{
	const struct zevpn_place *h = &held->place, *n = &now->place;
	bool device = !same_if(h->vxlan, n->vxlan);
	bool svi = !same_if(h->svi, n->svi);
	bool was = h->word == ZEVPN_PLACE_UP, is = n->word == ZEVPN_PLACE_UP;
	struct zevpn_l3_moves m = {};

	m.release = held->single && h->vxlan.ifindex && (device || (h->has && !n->has));
	m.macs = rows_move(h, n);
	m.write = m.macs || svi || h->macvlan != n->macvlan || h->word != n->word;
	m.hops = svi || held->svi_vrf != now->svi_vrf ||
		 memcmp(&held->svi_mac, &now->svi_mac, ETH_ALEN) || (is && !was);
	m.leftovers = device && n->vxlan.ifindex;
	m.hold = is && now->single && (!was || device);
	m.neighbors = m.hold ||
		      (is && now->single && memcmp(&held->vxlan_mac, &now->vxlan_mac, ETH_ALEN));
	m.rest = held->single && was && !is;
	return m;
}

struct zevpn_l2_moves zevpn_l2_moves(const struct zevpn_place *h, const struct zevpn_place *n)
{
	bool was = h->word == ZEVPN_PLACE_UP, is = n->word == ZEVPN_PLACE_UP;
	struct zevpn_l2_moves m = {};

	m.rows = rows_move(h, n);
	m.svi = m.rows || !same_if(h->svi, n->svi) || h->svi_up != n->svi_up;
	m.write = m.svi || h->word != n->word;
	m.leftovers = n->vxlan.ifindex &&
		      (!same_if(h->vxlan, n->vxlan) || (n->vlan && h->vlan != n->vlan));
	m.read_hosts = is && (m.rows || !was);
	/* those that the kernel kept over a down of the SVI ended here, and it says nothing of them */
	m.read_neighbors = is && n->svi_up && (m.svi || !was);
	return m;
}
