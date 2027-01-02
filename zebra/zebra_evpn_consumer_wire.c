// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The tenants without an L3VNI in zebra, see zebra_evpn_consumer_wire.h. */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/memory.h"
#include "lib/vrf.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_consumer_wire.h"
#include "zebra/zebra_evpn_device.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_CONSUMER, "EVPN tenant without an L3VNI");

static int by_name(const struct zevpn_consumer *a, const struct zevpn_consumer *b)
{
	return strcmp(a->linux_vrf, b->linux_vrf);
}

static int by_vrf(const struct zevpn_consumer *a, const struct zevpn_consumer *b)
{
	return numcmp(a->held.vrf_id, b->held.vrf_id);
}

DECLARE_RBTREE_UNIQ(zevpn_consumers, struct zevpn_consumer, item, by_name);
DECLARE_RBTREE_UNIQ(zevpn_consumers_vrf, struct zevpn_consumer, vrf_item, by_vrf);

static struct zevpn_consumers_head consumers = INIT_RBTREE_UNIQ(consumers);
/* those whose VRF is there: a usable VRF is the only one of its number */
static struct zevpn_consumers_vrf_head consumers_vrf = INIT_RBTREE_UNIQ(consumers_vrf);
static bool consumers_due;

struct zevpn_consumer *zevpn_consumer_in(vrf_id_t vrf_id)
{
	const struct zevpn_consumer key = { .held.vrf_id = vrf_id };

	return zevpn_consumers_vrf_find(&consumers_vrf, &key);
}

void zevpn_consumers_hops_walk(void (*func)(vrf_id_t tenant, struct zebra_neigh_db_head *hops,
					    void *arg),
			       void *arg)
{
	struct zevpn_consumer *c;

	frr_each (zevpn_consumers_vrf, &consumers_vrf, c)
		func(c->held.vrf_id, c->hops, arg);
}

/* ---- what is there now ---- */

static int device_take(struct interface *ifp, void *arg)
{
	struct zevpn_consumer_device **devices = arg, *d;
	const struct zevpn_dev_record *record;
	const struct zebra_if *zif = ifp->info;

	if (!zif || !IS_ZEBRA_IF_VXLAN(ifp) || !IS_ZEBRA_VXLAN_IF_SVD(zif))
		return ZNS_WALK_CONTINUE;
	d = darr_append(*devices);
	*d = (struct zevpn_consumer_device){
		.id = { .ifindex = ifp->ifindex,
			.incarnation = zevpn_dev_live_incarnation(ifp->ifindex) },
		.vrf_id = ifp->vrf->vrf_id,
		.up = if_is_operative(ifp),
		.link_other_ns = zevpn_dev_link_is_away(ifp),
	};
	memcpy(&d->mac, ifp->hw_addr, ETH_ALEN);
	record = zevpn_dev_record_of(ifp->ifindex);
	if (record) {
		d->source_fact = record->facts.source_fact;
		d->source = record->facts.source;
		d->udp_port_fact = record->facts.udp_port_fact;
		d->udp_port = record->facts.udp_port;
	}
	return ZNS_WALK_CONTINUE;
}

/* ---- the one step ---- */

static void consumer_become(struct zevpn_consumer *c, const struct zevpn_consumer_stand *now)
{
	const struct zevpn_consumer_moves moves = zevpn_consumer_moves(&c->held, now);
	const vrf_id_t before = c->held.vrf_id;

	if (IS_ZEBRA_DEBUG_VXLAN && (moves.look || c->held.word != now->word))
		zlog_debug("EVPN tenant of VRF %s(%u) without an L3VNI: %s, device %u, was %s, device %u",
			   c->linux_vrf, now->vrf_id, zevpn_word_name(now->word) ?: "up",
			   now->device.ifindex, zevpn_word_name(c->held.word) ?: "up",
			   c->held.device.ifindex);
	if (moves.release)
		zebra_vxlan_hops_release(c->hops);
	if (moves.forget)
		zebra_vxlan_hops_end(c->hops);
	if (before != VRF_UNKNOWN)
		zevpn_consumers_vrf_del(&consumers_vrf, c);
	c->held = *now;
	c->device = now->device.ifindex
			    ? if_lookup_by_index_per_ns(zebra_ns_get(), now->device.ifindex)
			    : NULL;
	if (now->vrf_id != VRF_UNKNOWN)
		zevpn_consumers_vrf_add(&consumers_vrf, c);
	if (moves.hold || moves.write)
		zebra_vxlan_hops_hold(c->hops, now->vrf_id, c->device, moves.write);
	if (!moves.look || zebra_router_in_shutdown())
		return;
	if (before != VRF_UNKNOWN && before != now->vrf_id)
		zebra_rib_queue_evpn_look(before, EVPN_LOOK_TENANT);
	if (now->vrf_id != VRF_UNKNOWN)
		zebra_rib_queue_evpn_look(now->vrf_id,
					  EVPN_LOOK_TENANT | (moves.settle ? EVPN_LOOK_SETTLE : 0));
}

static struct zevpn_consumer *consumer_find(const char *linux_vrf)
{
	struct zevpn_consumer key = {};

	strlcpy(key.linux_vrf, linux_vrf, sizeof(key.linux_vrf));
	return zevpn_consumers_find(&consumers, &key);
}

const struct zevpn_consumer *zevpn_consumer_named(const char *linux_vrf)
{
	return consumer_find(linux_vrf);
}

static struct zevpn_consumer *consumer_of(const char *linux_vrf)
{
	struct zevpn_consumer *c = consumer_find(linux_vrf);

	if (c)
		return c;
	c = XCALLOC(MTYPE_ZEVPN_CONSUMER, sizeof(*c));
	strlcpy(c->linux_vrf, linux_vrf, sizeof(c->linux_vrf));
	c->held.word = ZEVPN_PLACE_NO_VRF;
	c->held.vrf_id = VRF_UNKNOWN;
	zebra_neigh_db_init(c->hops);
	zevpn_consumers_add(&consumers, c);
	return c;
}

static void consumer_end(struct zevpn_consumer *c)
{
	const struct zevpn_consumer_stand none = { .word = ZEVPN_PLACE_NO_VRF,
						   .vrf_id = VRF_UNKNOWN };

	consumer_become(c, &none);
	zebra_neigh_db_fini(c->hops);
	zevpn_consumers_del(&consumers, c);
	XFREE(MTYPE_ZEVPN_CONSUMER, c);
}

void zevpn_consumers_due(void)
{
	consumers_due = true;
}

void zevpn_consumers_look(void)
{
	const struct zevpn_inst_entry *inventory = NULL, *e;
	struct zevpn_consumer_device *devices = NULL;
	struct zevpn_consumer_facts facts = { .evpn = is_evpn_enabled() };
	struct zevpn_consumer_stand now;
	struct zevpn_consumer *c;
	const struct vrf *vrf;
	bool walked = false;

	if (!consumers_due)
		return;
	consumers_due = false;

	/* at its end zebra has none any more, and takes their neighbors along */
	if (!zebra_router_in_shutdown())
		inventory = zevpn_inventory_applied(&facts.transport);
	frr_each (zevpn_consumers, &consumers, c)
		c->declared = false;
	darr_foreach_p (inventory, e) {
		if (e->key.kind != ZEVPN_INST_CONSUMER)
			continue;
		consumer_of(e->linux_vrf)->declared = true;
	}
	/* first the ends: a VRF's number can have another name by now */
	frr_each_safe (zevpn_consumers, &consumers, c)
		if (!c->declared)
			consumer_end(c);
	frr_each (zevpn_consumers, &consumers, c) {
		vrf = zevpn_vrf_usable(c->linux_vrf);
		if (c->held.vrf_id == VRF_UNKNOWN || (vrf && vrf->vrf_id == c->held.vrf_id))
			continue;
		now = (struct zevpn_consumer_stand){ .word = ZEVPN_PLACE_NO_VRF,
						     .vrf_id = VRF_UNKNOWN };
		consumer_become(c, &now);
	}

	darr_foreach_p (inventory, e) {
		if (e->key.kind != ZEVPN_INST_CONSUMER)
			continue;
		if (!walked)
			zebra_ns_ifp_walk_all(device_take, &devices);
		walked = true;
		vrf = zevpn_vrf_usable(e->linux_vrf);
		facts.vrf_id = vrf ? vrf->vrf_id : VRF_UNKNOWN;
		facts.endpoint = e->endpoint;
		facts.devices = devices;
		facts.n_devices = darr_len(devices);
		now = zevpn_consumer_decide(&facts);
		consumer_become(consumer_of(e->linux_vrf), &now);
	}
	darr_free(devices);
}

void zevpn_consumers_let_go(const struct interface *ifp)
{
	struct zevpn_consumer_stand now;
	struct zevpn_consumer *c;

	frr_each (zevpn_consumers, &consumers, c) {
		if (c->device != ifp)
			continue;
		now = (struct zevpn_consumer_stand){ .word = ZEVPN_PLACE_NO_VXLAN_DEVICE,
						     .vrf_id = c->held.vrf_id };
		consumer_become(c, &now);
		consumers_due = true;
	}
}

void zevpn_consumers_terminate(void)
{
	struct zevpn_consumer *c;

	frr_each_safe (zevpn_consumers, &consumers, c)
		consumer_end(c);
}
