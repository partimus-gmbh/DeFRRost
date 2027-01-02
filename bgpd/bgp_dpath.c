// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of the BGP Domain Path between tenants: see bgp_dpath.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath.h"

static bool dpath_id_same(const struct bgp_dpath_id *a, const struct bgp_dpath_id *b)
{
	return a->global_admin == b->global_admin && a->local_admin == b->local_admin;
}

static bool dpath_has(const struct bgp_dpath *path, const struct bgp_dpath_id *id)
{
	for (uint16_t i = 0; i < path->length; i++)
		if (dpath_id_same(&path->domain[i].id, id))
			return true;
	return false;
}

struct bgp_dpath_from bgp_dpath_from(enum bgp_dpath_way way, const struct bgp_dpath *path)
{
	struct bgp_dpath_from from = { .origin = BGP_DPATH_NOT_KNOWN };

	switch (way) {
	case BGP_DPATH_WAY_MADE_HERE:
		from.origin = BGP_DPATH_HOME;
		break;
	case BGP_DPATH_WAY_FABRIC:
		from.origin = path->length ? BGP_DPATH_BY_GATEWAY : BGP_DPATH_THIS_DOMAIN;
		from.crossed_fabric = true;
		break;
	case BGP_DPATH_WAY_LEAKED:
		from.origin = BGP_DPATH_BY_GATEWAY;
		from.leaked = true;
		break;
	case BGP_DPATH_WAY_NOT_KNOWN:
	case BGP_DPATH_WAY_VPN:
	case BGP_DPATH_WAYS:
		break;
	}
	return from;
}

bool bgp_dpath_looped(const struct bgp_dpath *path, const struct bgp_dpath_tenant *tenant)
{
	return tenant->has_id && dpath_has(path, &tenant->id);
}

enum bgp_dpath_door bgp_dpath_leak(const struct bgp_dpath_tenant *source,
				   const struct bgp_dpath_from *from, const struct bgp_dpath *path,
				   struct bgp_dpath_domain *mark)
{
	if (bgp_dpath_looped(path, source))
		return BGP_DPATH_REFUSED_LOOPED;
	if (!source->has_id)
		return BGP_DPATH_AS_IT_IS;
	if (from->origin == BGP_DPATH_NOT_KNOWN)
		return BGP_DPATH_REFUSED_NOT_KNOWN;
	mark->id = source->id;
	mark->isf = from->crossed_fabric ? BGP_DPATH_ISF_EVPN : BGP_DPATH_ISF_LOCAL;
	return BGP_DPATH_WITH_DOMAIN;
}

enum bgp_dpath_door bgp_dpath_announce(const struct bgp_dpath_tenant *tenant,
				       const struct bgp_dpath_from *from,
				       const struct bgp_dpath *path, bool selected)
{
	if (bgp_dpath_looped(path, tenant))
		return BGP_DPATH_REFUSED_LOOPED;
	if (!tenant->has_id)
		return BGP_DPATH_AS_IT_IS;
	if (from->origin == BGP_DPATH_NOT_KNOWN)
		return BGP_DPATH_REFUSED_NOT_KNOWN;
	/* a gateway passes on what it uses itself, also where every path is announced */
	if (from->origin == BGP_DPATH_BY_GATEWAY && !selected)
		return BGP_DPATH_REFUSED_NOT_SELECTED;
	return BGP_DPATH_AS_IT_IS;
}

/*
 * Among paths of one length: the tenant's own first, then what this node leaked,
 * then what another gateway leaked. Two gateways that each took the other's would
 * both withdraw their own, and take it back.
 */
static int dpath_rank(const struct bgp_dpath_from *from)
{
	switch (from->origin) {
	case BGP_DPATH_HOME:
	case BGP_DPATH_THIS_DOMAIN:
		return 0;
	case BGP_DPATH_BY_GATEWAY:
		return from->leaked ? 1 : 2;
	case BGP_DPATH_NOT_KNOWN:
	case BGP_DPATH_ORIGINS:
		break;
	}
	return 3;
}

int bgp_dpath_cmp(const struct bgp_dpath_tenant *tenant, const struct bgp_dpath_from *a_from,
		  const struct bgp_dpath *a, const struct bgp_dpath_from *b_from,
		  const struct bgp_dpath *b)
{
	if (a->length != b->length)
		return a->length < b->length ? -1 : 1;
	return tenant->has_id ? dpath_rank(a_from) - dpath_rank(b_from) : 0;
}

/* The order and the number of times do not count */
static bool dpath_same_members(const struct bgp_dpath *a, const struct bgp_dpath *b)
{
	for (uint16_t i = 0; i < a->length; i++)
		if (!dpath_has(b, &a->domain[i].id))
			return false;
	for (uint16_t i = 0; i < b->length; i++)
		if (!dpath_has(a, &b->domain[i].id))
			return false;
	return true;
}

void bgp_dpath_aggregate_add(struct bgp_dpath_aggregate *aggregate,
			     const struct bgp_dpath_from *from, const struct bgp_dpath *path)
{
	if (!aggregate->begun) {
		aggregate->begun = true;
		aggregate->from = *from;
		aggregate->path = *path;
		return;
	}
	if (aggregate->from.origin == BGP_DPATH_NOT_KNOWN)
		return;
	if (from->origin == BGP_DPATH_NOT_KNOWN || !dpath_same_members(&aggregate->path, path)) {
		aggregate->from = (struct bgp_dpath_from){ .origin = BGP_DPATH_NOT_KNOWN };
		aggregate->path = (struct bgp_dpath){};
		return;
	}
	/* one contributor from the fabric is enough for its domain to be behind the aggregate */
	if (from->crossed_fabric && !aggregate->from.crossed_fabric)
		aggregate->from = *from;
}

static bool dpath_id_zero(const struct bgp_dpath_tenant *tenant)
{
	return tenant->has_id && !tenant->id.global_admin && !tenant->id.local_admin;
}

enum bgp_dpath_refusal bgp_dpath_refuses(const struct bgp_dpath_facts *one,
					 const struct bgp_dpath_facts *other, bool leaks)
{
	if (dpath_id_zero(&one->tenant) || dpath_id_zero(&other->tenant))
		return BGP_DPATH_ID_ZERO;
	if (one->tenant.has_id && other->tenant.has_id &&
	    dpath_id_same(&one->tenant.id, &other->tenant.id))
		return BGP_DPATH_ID_TWICE;
	if (leaks && one->tenant.has_id != other->tenant.has_id)
		return BGP_DPATH_ID_ON_ONE_SIDE;
	if ((one->vpn && one->tenant.has_id) || (other->vpn && other->tenant.has_id))
		return BGP_DPATH_ID_AND_VPN;
	return BGP_DPATH_ACCEPTED;
}
