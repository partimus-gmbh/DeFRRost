// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way out of an EVPN next hop, see zebra_evpn_way.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_way.h"

/* The device of a downstream VNI whose tenant is there and fits */
static enum evpn_way way_of_target(const struct evpn_way_facts *f)
{
	if (f->named_device)
		return EVPN_WAY_NAMED_DEVICE;
	if (f->table_device)
		return EVPN_WAY_TABLE_DEVICE;
	if (f->target_device)
		return EVPN_WAY_TARGET_DEVICE;
	return EVPN_WAY_NO_DEVICE;
}

enum evpn_way evpn_way_decide(const struct evpn_way_facts *f)
{
	if (!f->vrf)
		return EVPN_WAY_NO_VRF;
	if (!f->l3vni) {
		/* a tenant without an instance has a way for a downstream VNI alone */
		if (f->own || !f->target)
			return EVPN_WAY_NO_L3VNI;
		return way_of_target(f);
	}
	if (f->own != f->l3vni)
		return EVPN_WAY_VNI_MISMATCH;
	if (!f->up)
		return EVPN_WAY_L3VNI_DOWN;
	return f->target ? way_of_target(f) : EVPN_WAY_SVI;
}

bool evpn_way_holds(vni_t l3vni, vni_t own)
{
	return l3vni && own == l3vni;
}

static bool same_if(struct zevpn_if_id a, struct zevpn_if_id b)
{
	return a.ifindex == b.ifindex && a.incarnation == b.incarnation;
}

unsigned int evpn_way_offer_asks(const struct evpn_way_offer *held,
				 const struct evpn_way_offer *now)
{
	bool lent = held->up && held->single, lends = now->up && now->single;
	unsigned int work = 0;

	if (held->up != now->up || (now->up && !same_if(held->svi, now->svi)))
		work |= EVPN_LOOK_TENANT;
	/* the device matters where it is a single one */
	if (lent != lends || (lends && (!same_if(held->device, now->device) ||
					held->device_vrf != now->device_vrf ||
					!ipaddr_is_same(&held->source, &now->source))))
		work |= EVPN_LOOK_TENANT | EVPN_LOOK_ALL;
	return work;
}

bool evpn_way_ask(unsigned int *waits, unsigned int work)
{
	bool first = !*waits;

	*waits |= work;
	return first && work;
}
