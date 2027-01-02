// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The endpoint of an EVPN instance, decided from facts without I/O.
 * See zebra_evpn_endpoint.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_endpoint.h"

/* ---- the endpoint of now ---- */

static void decide_source(struct zevpn_ep *ep, const struct zevpn_dev_record *record)
{
	const struct zevpn_link_facts *facts = &record->facts;

	ep->source_fact = facts->source_fact;
	if (ep->source_fact == ZEVPN_FACT_VALUE && ipaddr_is_zero(&facts->source))
		ep->source_fact = ZEVPN_FACT_NONE;
	if (ep->source_fact == ZEVPN_FACT_VALUE)
		ep->source = facts->source;

	ep->udp_port_fact = facts->udp_port_fact;
	if (ep->udp_port_fact == ZEVPN_FACT_VALUE)
		ep->udp_port = facts->udp_port;
}

static void group_set(struct zevpn_ep *ep, struct in_addr group)
{
	if (!IN_MULTICAST(ntohl(group.s_addr))) {
		ep->group_fact = ZEVPN_FACT_NONE;
		return;
	}
	ep->group_fact = ZEVPN_FACT_VALUE;
	ep->group = group;
}

static void decide_group(struct zevpn_ep *ep, const struct zevpn_ep_facts *f,
			 const struct zevpn_dev_record *record)
{
	const struct zevpn_link_facts *facts = &record->facts;

	switch (facts->vxlan_mode) {
	case ZEVPN_VXLAN_MODE_UNKNOWN:
		break;
	case ZEVPN_VXLAN_MODE_PER_VNI:
		if (facts->vni_fact != ZEVPN_FACT_VALUE || facts->vni != f->vni)
			break;
		if (facts->remote_fact == ZEVPN_FACT_VALUE)
			group_set(ep, facts->remote);
		else
			ep->group_fact = facts->remote_fact;
		break;
	case ZEVPN_VXLAN_MODE_SINGLE:
		if (f->table == ZEVPN_EP_TABLE_VNI)
			group_set(ep, f->table_group);
		break;
	}
}

static void decide_link(struct zevpn_ep *ep, const struct zevpn_ep_facts *f,
			const struct zevpn_dev_record *record)
{
	switch (record->link_state) {
	case ZEVPN_LINK_NONE:
		ep->link_state = ZEVPN_EP_LINK_NONE;
		break;
	case ZEVPN_LINK_INDEX:
		ep->link = record->link;
		ep->link_state = f->record(record->link, f->arg) ? ZEVPN_EP_LINK_FOUND
								 : ZEVPN_EP_LINK_UNSEEN;
		break;
	case ZEVPN_LINK_UNKNOWN:
		ep->link_state = ZEVPN_EP_LINK_UNREAD;
		break;
	case ZEVPN_LINK_OTHER_NS:
		ep->link_state = ZEVPN_EP_LINK_OTHER_NS;
		break;
	}
}

/*
 * The live record of the master that record is attached to, NULL if it is
 * not the device the attachment was made to: one that ended, or another
 * one at its index.
 */
static const struct zevpn_dev_record *master_of(const struct zevpn_ep_facts *f,
						const struct zevpn_dev_record *record)
{
	const struct zevpn_dev_record *master;

	if (record->attachment.state != ZEVPN_MASTER_BOUND)
		return NULL;
	master = f->record(record->attachment.master, f->arg);
	if (!master || master->incarnation != record->attachment.incarnation)
		return NULL;

	switch (record->slave_type) {
	case ZEBRA_IF_SLAVE_VRF:
		return master->kind == ZEBRA_IF_VRF ? master : NULL;
	case ZEBRA_IF_SLAVE_BRIDGE:
		return master->kind == ZEBRA_IF_BRIDGE ? master : NULL;
	case ZEBRA_IF_SLAVE_BOND:
		return master->kind == ZEBRA_IF_BOND ? master : NULL;
	case ZEBRA_IF_SLAVE_NONE:
	case ZEBRA_IF_SLAVE_OTHER:
		break;
	}
	return NULL;
}

/*
 * The kernel looks a tunnel up in the VRF of its lower link, through the
 * bridges and bonds above that, and in the default VRF without a link. The
 * id of a VRF is the index of its device.
 */
static void decide_vrf(struct zevpn_ep *ep, const struct zevpn_ep_facts *f)
{
	const struct zevpn_dev_record *at;

	if (ep->link_state == ZEVPN_EP_LINK_NONE) {
		ep->vrf_known = true;
		ep->vrf = VRF_DEFAULT;
		return;
	}
	if (ep->link_state != ZEVPN_EP_LINK_FOUND)
		return;

	at = f->record(ep->link, f->arg);
	for (int masters = 0; at; masters++) {
		if (at->kind == ZEBRA_IF_VRF) {
			ep->vrf_known = true;
			ep->vrf = at->ifindex;
			return;
		}
		if (at->attachment.state == ZEVPN_MASTER_NONE) {
			ep->vrf_known = true;
			ep->vrf = VRF_DEFAULT;
			return;
		}
		if (masters == ZEVPN_EP_MASTERS_MAX)
			return;
		at = master_of(f, at);
	}
}

static enum zevpn_ep_underlay decide_underlay(const struct zevpn_ep *ep,
					      const struct zevpn_ep_facts *f)
{
	switch (f->declared) {
	case ZEVPN_EP_DECLARED_NONE:
		return ZEVPN_EP_UNDERLAY_NOT_DECLARED;
	case ZEVPN_EP_DECLARED_UNUSABLE:
		return ZEVPN_EP_UNDERLAY_UNKNOWN;
	case ZEVPN_EP_DECLARED_VRF:
		break;
	}
	if (!ep->vrf_known)
		return ZEVPN_EP_UNDERLAY_UNKNOWN;
	return ep->vrf == f->declared_vrf ? ZEVPN_EP_UNDERLAY_MATCH : ZEVPN_EP_UNDERLAY_MISMATCH;
}

struct zevpn_ep zevpn_ep_decide(const struct zevpn_ep_facts *facts)
{
	const struct zevpn_dev_record *record;
	struct zevpn_ep ep = {
		.device = facts->device,
		.link_state = ZEVPN_EP_LINK_UNREAD,
	};

	if (!facts->device) {
		ep.source_fact = ZEVPN_FACT_NONE;
		ep.udp_port_fact = ZEVPN_FACT_NONE;
		ep.group_fact = ZEVPN_FACT_NONE;
		ep.link_state = ZEVPN_EP_LINK_NONE;
		ep.underlay = decide_underlay(&ep, facts);
		return ep;
	}

	record = facts->record(facts->device, facts->arg);
	if (record && record->kind == ZEBRA_IF_VXLAN) {
		decide_source(&ep, record);
		decide_group(&ep, facts, record);
		decide_link(&ep, facts, record);
		decide_vrf(&ep, facts);
	}
	if (facts->kind == ZEVPN_INST_L3) {
		ep.group_fact = ZEVPN_FACT_NONE;
		ep.group.s_addr = INADDR_ANY;
	}
	ep.underlay = decide_underlay(&ep, facts);
	return ep;
}

/* ---- the pair ---- */

bool zevpn_ep_pim(const struct zevpn_ep_pair *pair)
{
	return IS_IPADDR_V4(&pair->source) && !ipaddr_is_zero(&pair->source) &&
	       pair->group.s_addr != INADDR_ANY;
}

ifindex_t zevpn_ep_record_bridge(const struct zevpn_dev_record *record)
{
	if (record->slave_type != ZEBRA_IF_SLAVE_BRIDGE)
		return 0;
	return record->attachment.master;
}

bool zevpn_ep_settled(const struct zevpn_ep_bridges *bridges)
{
	if (!bridges->has_record || bridges->record != bridges->number ||
	    bridges->pointer != bridges->number)
		return false;
	return !bridges->bound || bridges->bound == bridges->number;
}

static void effect_add(struct zevpn_ep_look *look, enum zevpn_ep_effect effect)
{
	look->effects[look->count++] = effect;
}

struct zevpn_ep_look zevpn_ep_effects(const struct zevpn_ep_pair *held, const struct zevpn_ep *ep,
				      const struct zevpn_ep_state *state)
{
	struct zevpn_ep_look look = { .before = *held, .now = *held };
	bool l3 = state->kind == ZEVPN_INST_L3;
	bool can_be_told = state->bound && state->up && state->selected;
	bool source_differs, group_differs, withdraw;

	if (state->bound && !state->settled)
		return look;

	look.now.held = state->bound;
	if (!state->bound || ep->source_fact == ZEVPN_FACT_NONE)
		look.now.source = (struct ipaddr){ .ipa_type = IPADDR_NONE };
	else if (ep->source_fact == ZEVPN_FACT_VALUE)
		look.now.source = ep->source;
	if (!state->bound || ep->group_fact == ZEVPN_FACT_NONE)
		look.now.group.s_addr = INADDR_ANY;
	else if (ep->group_fact == ZEVPN_FACT_VALUE)
		look.now.group = ep->group;

	source_differs = !ipaddr_is_same(&held->source, &look.now.source);
	group_differs = held->group.s_addr != look.now.group.s_addr;
	look.changed = held->held != look.now.held || source_differs || group_differs;
	if (!look.changed)
		return look;

	withdraw = state->told && (l3 ? source_differs || !state->bound : !can_be_told);
	if (withdraw)
		effect_add(&look, ZEVPN_EP_WITHDRAW);
	if (!l3 && (source_differs || group_differs)) {
		if (zevpn_ep_pim(held))
			effect_add(&look, ZEVPN_EP_PIM_LEAVE);
		if (zevpn_ep_pim(&look.now))
			effect_add(&look, ZEVPN_EP_PIM_JOIN);
	}
	effect_add(&look, ZEVPN_EP_REPLACE);
	if (l3 && source_differs && held->held && state->bound)
		effect_add(&look, ZEVPN_EP_RMACS);
	if (!l3 && source_differs)
		effect_add(&look, ZEVPN_EP_BASE);
	/* an L3 instance that was withdrawn can have another SVI now, and be up on that */
	if (state->announcer == ZEVPN_EP_BY_LOOK &&
	    (can_be_told || (l3 && withdraw && state->bound && state->selected)))
		effect_add(&look, ZEVPN_EP_ANNOUNCE);
	if (l3 && source_differs && state->single)
		effect_add(&look, ZEVPN_EP_NEXTHOPS);
	return look;
}

/* ---- the segments' base ---- */

enum zevpn_ep_base_answer zevpn_ep_base(const struct zevpn_ep_base_facts *facts)
{
	bool can = facts->announced && !ipaddr_is_zero(&facts->held->source);

	if (facts->is_base)
		return can ? ZEVPN_EP_BASE_IS : ZEVPN_EP_BASE_RELEASE;
	if (facts->other_base || !can)
		return ZEVPN_EP_BASE_NONE;
	if (facts->settled && facts->source_fact == ZEVPN_FACT_NONE)
		return ZEVPN_EP_BASE_NONE;
	return ZEVPN_EP_BASE_IS;
}

bool zevpn_ep_base_elects(const struct zevpn_ep_empty_facts *facts)
{
	return facts->announced || (facts->operative && facts->source_fact == ZEVPN_FACT_NONE);
}

/* ---- remote router MACs ---- */

struct ipaddr zl3vni_rmac_dst(const struct ipaddr *source, const struct ipaddr *nexthop)
{
	struct ipaddr dst = { .ipa_type = IPADDR_V4 };

	if (!IS_IPADDR_V6(nexthop) || !IS_MAPPED_IPV6(&nexthop->ipaddr_v6))
		return *nexthop;
	/* a source of all zeros is none, the kernel tunnels over IPv4 then */
	if (IS_IPADDR_V6(source) && !ipaddr_is_zero(source))
		return *nexthop;
	ipv4_mapped_ipv6_to_ipv4(&nexthop->ipaddr_v6, &dst.ipaddr_v4);
	return dst;
}

struct ipaddr zevpn_rmac_row(const struct ipaddr *source, const struct zevpn_rmac *rmac)
{
	return rmac->restored ? rmac->chosen : zl3vni_rmac_dst(source, &rmac->chosen);
}

static bool row_differs(const struct ipaddr *row, const struct ipaddr *source,
			const struct zevpn_rmac *rmac)
{
	struct ipaddr now = zevpn_rmac_row(source, rmac);

	return !ipaddr_is_same(row, &now);
}

bool zevpn_rmac_add(const struct ipaddr *source, struct zevpn_rmac *rmac,
		    const struct ipaddr *nexthop)
{
	struct ipaddr row = zevpn_rmac_row(source, rmac);

	rmac->chosen = *nexthop;
	rmac->restored = false;
	return row_differs(&row, source, rmac);
}

bool zevpn_rmac_leave(const struct ipaddr *source, struct zevpn_rmac *rmac,
		      const struct ipaddr *nexthop, const struct ipaddr *first)
{
	const struct ipaddr none = {};
	struct ipaddr row = zevpn_rmac_row(source, rmac);
	struct ipaddr at = rmac->chosen, gone = *nexthop;

	if (!first)
		return false;
	if (rmac->restored) {
		/* a destination, which can be the converted form of the next hop */
		at = zl3vni_rmac_dst(&none, &at);
		gone = zl3vni_rmac_dst(&none, &gone);
	}
	if (!ipaddr_is_same(&at, &gone))
		return false;
	rmac->chosen = *first;
	rmac->restored = false;
	return row_differs(&row, source, rmac);
}

bool zevpn_rmac_source(const struct ipaddr *before, const struct ipaddr *now,
		       const struct zevpn_rmac *rmac)
{
	struct ipaddr row = zevpn_rmac_row(before, rmac);

	return row_differs(&row, now, rmac);
}
