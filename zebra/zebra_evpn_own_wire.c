// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whose a MAC is in a bridge domain, see zebra_evpn_own_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan_private.h"

static struct {
	struct zown_table table;
	bool made;
	/* zebra has ended */
	bool over;
	/* asks again for what is noted */
	struct event *ask;
} own;

static struct zown_table *table_get(void);

/* ---- the devices ---- */

static bool facts_of(const struct interface *ifp, struct zown_facts *f)
{
	const struct zebra_if *zif = ifp ? ifp->info : NULL;

	*f = (struct zown_facts){};
	if (!zif || !CHECK_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE))
		return false;
	f->has_mac = ifp->hw_addr_len == ETH_ALEN;
	if (f->has_mac)
		memcpy(&f->mac, ifp->hw_addr, ETH_ALEN);
	f->has_mac = f->has_mac && !is_zero_mac(&f->mac);
	if (zif->brslave_info.br_if)
		f->bridge = zif->brslave_info.br_if->ifindex;
	if (IS_ZEBRA_IF_BRIDGE(ifp)) {
		f->kind = ZOWN_BRIDGE;
		f->incarnation = zevpn_dev_live_incarnation(ifp->ifindex);
		f->filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
	} else if (IS_ZEBRA_IF_VLAN(ifp)) {
		f->kind = ZOWN_VLAN;
		f->link = zif->link_ifindex;
		f->vid = zif->l2info.vl.vid;
	} else if (IS_ZEBRA_IF_MACVLAN(ifp)) {
		f->kind = ZOWN_MACVLAN;
		f->link = zif->link_ifindex;
	}
	return true;
}

void zevpn_own_look(ifindex_t ifindex)
{
	struct zown_table *table = table_get();
	struct zown_facts f;

	if (!table || ifindex <= 0)
		return;
	zown_look(table, ifindex,
		  facts_of(if_lookup_by_index_per_ns(zebra_ns_get(), ifindex), &f) ? &f : NULL);
}

/* ---- the questions ---- */

struct zown_place zevpn_own_place(const struct zevpn_facts *facts)
{
	if (facts->gap != ZEVPN_GAP_NONE)
		return (struct zown_place){};
	return (struct zown_place){
		.bridge = facts->tuple.bridge,
		.incarnation = zevpn_dev_live_incarnation(facts->tuple.bridge),
		.vlan = facts->tuple.vid,
	};
}

ifindex_t zevpn_own_device(const struct zown_place *place, const struct ethaddr *mac)
{
	const struct zown_table *table = table_get();

	return table ? zown_device(table, place, mac) : 0;
}

enum zown_mark zevpn_own_mark(struct zebra_evpn *zevpn, const struct ethaddr *macaddr)
{
	const struct zebra_mac *mac = zebra_evpn_mac_lookup(zevpn, macaddr);

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
	    !CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB))
		return ZOWN_MARK_NONE;
	return CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB_ANYCAST) ? ZOWN_MARK_ANYCAST : ZOWN_MARK_UNIQUE;
}

enum zown_owner zevpn_own_mac(struct zebra_evpn *zevpn, const struct ethaddr *mac,
			      ifindex_t *device)
{
	const struct zevpn_facts facts = zevpn_l2_dev_facts(zevpn);
	const struct zown_place place = zevpn_own_place(&facts);

	*device = zevpn_own_device(&place, mac);
	return zown_answer(zsvc_vni_mac_delivery(zevpn->vni, mac), zevpn_own_mark(zevpn, mac),
			   *device != 0);
}

struct own_show {
	struct vty *vty;
	struct json_object *list;
	unsigned int shown;
};

static void show_device(const struct zown_dev *dev, void *arg)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), dev->ifindex);
	const char *name = ifp ? ifp->name : "";
	struct own_show *show = arg;
	struct json_object *one;

	if (!show->list) {
		if (!show->shown++)
			vty_out(show->vty, " MACs of local devices:\n");
		vty_out(show->vty, "  %pEA interface: %s\n", &dev->facts.mac, name);
		return;
	}
	one = json_object_new_object();
	json_object_string_addf(one, "mac", "%pEA", &dev->facts.mac);
	json_object_string_add(one, "interface", name);
	json_object_array_add(show->list, one);
}

void zevpn_own_show(const struct zebra_evpn *zevpn, struct vty *vty, struct json_object *json)
{
	const struct zevpn_facts facts = zevpn_l2_dev_facts(zevpn);
	const struct zown_place place = zevpn_own_place(&facts);
	const struct zown_table *table = table_get();
	struct own_show show = { .vty = vty, .list = json ? json_object_new_array() : NULL };

	if (table)
		zown_walk(table, &place, show_device, &show);
	if (json)
		json_object_object_add(json, "ownedMacs", show.list);
}

/* ---- who asks again ---- */

static void ask_mac(const struct ethaddr *mac, void *arg)
{
	const struct zevpn_binding *binding = arg;

	if (binding->kind == ZEVPN_INST_L2)
		zebra_evpn_rcv_owner_changed(binding->inst.l2, mac, NULL);
	/* a row that a device was in the way of, or has let in so far */
	zfdb_br_kick_mac(binding, mac, NULL, false);
}

static void ask_instance(const struct zevpn_binding *binding, void *arg)
{
	const bool l2 = binding->kind == ZEVPN_INST_L2;
	const struct zevpn_facts facts = zevpn_dev_facts(binding->vxlan_if,
							 l2 ? binding->inst.l2->vni
							    : binding->inst.l3->vni);
	const struct zown_place place = zevpn_own_place(&facts);

	if (l2 && zevpn_moved_take(binding))
		zebra_evpn_rcv_place_changed(binding->inst.l2);
	zown_notes_at(arg, &place, ask_mac, (void *)binding);
}

/* Each instance judges by what is there now, not by what was noted */
static void ask_again(struct event *event)
{
	struct zown_table *table = table_get();
	struct zown_notes_head notes;

	if (!table)
		return;
	zown_notes_take(table, &notes);
	zevpn_bindings_each(ask_instance, &notes);
	zown_notes_drop(&notes);
}

void zevpn_own_ask(void)
{
	if (!own.over && !zebra_router_in_shutdown())
		event_add_event(zrouter.master, ask_again, NULL, 0, &own.ask);
}

static void noted(void *arg)
{
	zevpn_own_ask();
}

/* ---- the table ---- */

/* NULL once zebra has ended */
static struct zown_table *table_get(void)
{
	if (own.over)
		return NULL;
	if (!own.made) {
		zown_init(&own.table, noted, NULL);
		own.made = true;
	}
	return &own.table;
}

void zevpn_own_terminate(void)
{
	event_cancel(&own.ask);
	if (own.made)
		zown_fini(&own.table);
	own.made = false;
	own.over = true;
}
