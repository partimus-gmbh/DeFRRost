// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances (zebra_evpn_adapter.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/jhash.h"
#include "lib/json.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_binding.h"
#include "zebra/zebra_evpn_claim.h"
#include "zebra/zebra_evpn_consumer_wire.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_l3.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_req.h"
#include "zebra/zebra_evpn_undeclared_wire.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_BINDING, "EVPN instance binding");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_REQ_ID, "EVPN tagged request id");

DECLARE_DLIST(zevpn_bindings, struct zevpn_binding, item);

static int place_cmp(const struct zevpn_binding *a, const struct zevpn_binding *b)
{
	return numcmp(a->place.bridge, b->place.bridge) ?:
	       numcmp(a->place.incarnation, b->place.incarnation) ?:
	       numcmp(a->place.vlan, b->place.vlan) ?: numcmp(a->place_vni, b->place_vni);
}

DECLARE_RBTREE_UNIQ(zevpn_places, struct zevpn_binding, place_item, place_cmp);
DECLARE_DLIST(zevpn_moved, struct zevpn_binding, moved_item);
DECLARE_DLIST(zevpn_dues, struct zevpn_binding, due_item);

/* every live binding, usable before zebra's EVPN init */
static struct zevpn_bindings_head bindings = INIT_DLIST(bindings);
/* the L2 ones that are at a place, and those whose routes are to be asked for a new one */
static struct zevpn_places_head places = INIT_RBTREE_UNIQ(places);
static struct zevpn_moved_head moved = INIT_DLIST(moved);
/* one for each kind */
static struct zevpn_dues_head dues[] = {
	[ZEVPN_INST_L2] = INIT_DLIST(dues[ZEVPN_INST_L2]),
	[ZEVPN_INST_L3] = INIT_DLIST(dues[ZEVPN_INST_L3]),
};

/* the change mark's counter and the selection's value */
static uint64_t mark_counter;
static uint64_t selection_mark;
/* the source of the pulls when the selection last settled */
static struct zevpn_source source_answered;

static uint64_t mark_take(struct zevpn_mark_event *event)
{
	struct zevpn_mark_answer ans;

	event->selection_value = selection_mark;
	ans = zevpn_mark_step(&mark_counter, event);
	assert(!ans.exhausted);
	return ans.value;
}

/* The binding the adapter alone writes */
static struct zevpn_binding *writable(const struct zevpn_binding *binding)
{
	return (struct zevpn_binding *)binding;
}

static const struct zevpn_binding *binding_start(enum zevpn_inst_kind kind)
{
	struct zevpn_binding *binding = XCALLOC(MTYPE_ZEVPN_BINDING, sizeof(*binding));
	struct zevpn_mark_event start = { .kind = ZEVPN_MARK_START };

	binding->kind = kind;
	binding->mark = mark_take(&start);
	/* no device yet */
	binding->answered.gap = ZEVPN_GAP_NO_DEVICE;
	zevpn_bindings_add_tail(&bindings, binding);
	return binding;
}

const struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn)
{
	const struct zevpn_binding *binding = binding_start(ZEVPN_INST_L2);

	writable(binding)->inst.l2 = zevpn;
	return binding;
}

const struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni)
{
	const struct zevpn_binding *binding = binding_start(ZEVPN_INST_L3);

	writable(binding)->inst.l3 = zl3vni;
	return binding;
}

void zevpn_binding_end(const struct zevpn_binding **binding)
{
	struct zevpn_binding *gone = writable(*binding);

	if (!gone)
		return;
	zevpn_bindings_del(&bindings, gone);
	if (gone->place.bridge)
		zevpn_places_del(&places, gone);
	if (zevpn_moved_anywhere(gone))
		zevpn_moved_del(&moved, gone);
	if (zevpn_dues_anywhere(gone))
		zevpn_dues_del(&dues[gone->kind], gone);
	zevpn_vlan_claim(gone, NULL);
	XFREE(MTYPE_ZEVPN_BINDING, gone);
	*binding = NULL;
}

/*
 * An L2 binding settles: a change of what its pull answers, from the facts
 * as they are now, takes a mark through zevpn_mark_step(). The facts are
 * read through the binding's own VXLAN device, alive while it names it.
 */
static void l2_settle(struct zevpn_binding *b)
{
	struct zevpn_mark_event settle = { .kind = ZEVPN_MARK_SETTLE };
	struct zevpn_mark_answer ans;
	struct zown_place place;
	struct zevpn_facts f;

	if (b->kind != ZEVPN_INST_L2 || !b->inst.l2)
		return;
	f = zevpn_binding_facts(b);
	settle.value_before = b->answered;
	settle.value_now = (struct zevpn_l2_value){ .gap = f.gap, .tuple = f.tuple };
	settle.selection_value = selection_mark;
	ans = zevpn_mark_step(&mark_counter, &settle);
	assert(!ans.exhausted);
	if (ans.take)
		b->mark = ans.value;
	b->answered = settle.value_now;

	/* the devices there are others, whose MACs are this node's */
	place = zevpn_own_place(&f);
	if (zown_same_place(&b->place, &place))
		return;
	if (b->place.bridge)
		zevpn_places_del(&places, b);
	b->place = place;
	b->place_vni = b->inst.l2->vni;
	if (place.bridge)
		zevpn_places_add(&places, b);
	if (!zevpn_moved_anywhere(b))
		zevpn_moved_add_tail(&moved, b);
	zevpn_own_ask();
}

void zevpn_moved_take(void (*fn)(struct zebra_evpn *zevpn))
{
	struct zevpn_moved_head now = INIT_DLIST(now);
	struct zevpn_binding *b;

	/* one that moves meanwhile has asked for the next time */
	zevpn_moved_swap_all(&moved, &now);
	while ((b = zevpn_moved_pop(&now)))
		fn(b->inst.l2);
}

void zevpn_l2_at(const struct zown_place *place, void (*fn)(struct zebra_evpn *zevpn, void *arg),
		 void *arg)
{
	const bool every = place->vlan == ZOWN_EVERY_VLAN;
	struct zevpn_binding *b, ref = { .place = *place };
	struct zebra_evpn **at = NULL, **zevpn;

	if (every)
		ref.place.vlan = 0;
	/* fn can have the instances settle, which writes the order */
	for (b = zevpn_places_find_gteq(&places, &ref);
	     b && b->place.bridge == place->bridge && b->place.incarnation == place->incarnation &&
	     (every || b->place.vlan == place->vlan);
	     b = zevpn_places_next(&places, b))
		*darr_append(at) = b->inst.l2;
	darr_foreach_p (at, zevpn)
		fn(*zevpn, arg);
	darr_free(at);
}

/* A field write: its mark through zevpn_mark_step() */
static void field_written(struct zevpn_binding *binding, enum zevpn_mark_field field, bool differs)
{
	struct zevpn_mark_event write = {
		.kind = ZEVPN_MARK_WRITE,
		.field = field,
		.differs = differs,
	};
	struct zevpn_mark_answer ans;

	write.selection_value = selection_mark;
	ans = zevpn_mark_step(&mark_counter, &write);
	assert(!ans.exhausted);
	if (ans.take)
		binding->mark = ans.value;
}

/* ---- the endpoint ---- */

/* no interface of the kernel has it, so it has no record */
#define IFINDEX_LOST (-1)

static const struct zevpn_dev_record *dev_record(ifindex_t ifindex, void *arg);

static vni_t binding_vni(const struct zevpn_binding *b)
{
	return b->kind == ZEVPN_INST_L2 ? b->inst.l2->vni : b->inst.l3->vni;
}

/* An interface that zebra renamed can be without its index until the next message */
static ifindex_t record_index(const struct interface *ifp)
{
	return ifp->ifindex ? ifp->ifindex : IFINDEX_LOST;
}

struct zevpn_ep zevpn_ep_now(const struct zevpn_binding *binding)
{
	const struct interface *ifp = binding->vxlan_if;
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	const char *declared = zebra_evpn_underlay_name();
	const struct vrf *underlay = declared ? zevpn_vrf_usable(declared) : NULL;
	const struct zebra_vxlan_vni *vnip;
	struct zevpn_ep_facts f = {
		.kind = binding->kind,
		.vni = binding_vni(binding),
		.device = ifp ? record_index(ifp) : 0,
		.declared = underlay   ? ZEVPN_EP_DECLARED_VRF
			    : declared ? ZEVPN_EP_DECLARED_UNUSABLE
				       : ZEVPN_EP_DECLARED_NONE,
		.declared_vrf = underlay ? underlay->vrf_id : VRF_DEFAULT,
		.record = dev_record,
	};

	/* the table of the interface, whose form can be behind the record */
	if (zif && zif->zif_type == ZEBRA_IF_VXLAN && IS_ZEBRA_VXLAN_IF_SVD(zif) &&
	    VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table) {
		vnip = zebra_vxlan_if_vni_find(zif, f.vni);
		f.table = vnip ? ZEVPN_EP_TABLE_VNI : ZEVPN_EP_TABLE_NO_VNI;
		if (vnip)
			f.table_group = vnip->mcast_grp;
	}
	return zevpn_ep_decide(&f);
}

bool zevpn_ep_bridge_settled(const struct zevpn_binding *binding)
{
	const struct interface *ifp = binding->vxlan_if;
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	const struct zevpn_dev_record *record;
	struct zevpn_ep_bridges bridges = {};

	if (!zif)
		return false;
	record = dev_record(record_index(ifp), NULL);
	bridges.has_record = record;
	if (record)
		bridges.record = zevpn_ep_record_bridge(record);
	bridges.number = zif->brslave_info.bridge_ifindex;
	if (zif->brslave_info.br_if)
		bridges.pointer = zif->brslave_info.br_if->ifindex;
	bridges.bound = binding->held.place.bridge.ifindex;
	return zevpn_ep_settled(&bridges);
}

static bool device_is_single(const struct interface *ifp)
{
	const struct zevpn_dev_record *record = ifp ? dev_record(record_index(ifp), NULL) : NULL;

	return record && record->facts.vxlan_mode == ZEVPN_VXLAN_MODE_SINGLE;
}

/* A look. device: the one the instance has, or had until now. */
static bool ep_look(struct zevpn_binding *b, const struct interface *device)
{
	struct zevpn_ep_pair *pair = b->kind == ZEVPN_INST_L2 ? &b->inst.l2->pair
							      : &b->inst.l3->pair;
	struct zevpn_ep ep = zevpn_ep_now(b);
	struct zevpn_ep_state state = {
		.kind = b->kind,
		/* the address of a tunnel in another namespace is none here */
		.bound = b->vxlan_if && !zevpn_dev_link_is_away(b->vxlan_if),
		.settled = zevpn_ep_bridge_settled(b),
		.told = b->kind == ZEVPN_INST_L3 && zl3vni_told(b->inst.l3),
		.single = device_is_single(device),
	};
	struct zevpn_ep_look look = zevpn_ep_effects(pair, &ep, &state);

	b->chain = ep.chain;
	if (look.changed && IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s-VNI %u intf %s: local IP %pIA to %pIA, group %pI4 to %pI4%s",
			   b->kind == ZEVPN_INST_L2 ? "L2" : "L3", binding_vni(b),
			   b->vxlan_if ? b->vxlan_if->name : "none", &look.before.source,
			   &look.now.source, &look.before.group, &look.now.group,
			   look.now.held ? "" : ", none held");

	for (unsigned int i = 0; i < look.count; i++) {
		switch (look.effects[i]) {
		case ZEVPN_EP_WITHDRAW:
			zl3vni_withdraw(b->inst.l3);
			break;
		case ZEVPN_EP_PIM_LEAVE:
			zebra_vxlan_sg_deref(&look.before.source, look.before.group);
			break;
		case ZEVPN_EP_PIM_JOIN:
			zebra_vxlan_sg_ref(&look.now.source, look.now.group);
			break;
		case ZEVPN_EP_REPLACE:
			*pair = look.now;
			break;
		case ZEVPN_EP_RMACS:
			zl3vni_rmacs_source_changed(b->inst.l3, &look.before.source);
			break;
		case ZEVPN_EP_BASE:
			zebra_evpn_es_set_base_evpn(b->inst.l2);
			break;
		case ZEVPN_EP_NEXTHOPS:
			zevpn_l3_offer(b->inst.l3, b->inst.l3->vrf_id);
			break;
		}
	}
	return look.changed;
}

bool zevpn_ep_look(const struct zevpn_binding *binding)
{
	return ep_look(writable(binding), binding->vxlan_if);
}

static const char *fact_state(enum zevpn_fact fact)
{
	switch (fact) {
	case ZEVPN_FACT_UNKNOWN:
		return "unknown";
	case ZEVPN_FACT_NONE:
		return "none";
	case ZEVPN_FACT_VALUE:
		return "set";
	}
	return "unknown";
}

static const char *link_state(enum zevpn_ep_link link)
{
	switch (link) {
	case ZEVPN_EP_LINK_NONE:
		return "none";
	case ZEVPN_EP_LINK_FOUND:
		return "found";
	case ZEVPN_EP_LINK_UNSEEN:
		return "unseen";
	case ZEVPN_EP_LINK_UNREAD:
		return "unknown";
	case ZEVPN_EP_LINK_OTHER_NS:
		return "otherNamespace";
	}
	return "unknown";
}

static const char *underlay_verdict(enum zevpn_ep_underlay underlay)
{
	switch (underlay) {
	case ZEVPN_EP_UNDERLAY_NOT_DECLARED:
		return "notDeclared";
	case ZEVPN_EP_UNDERLAY_MATCH:
		return "match";
	case ZEVPN_EP_UNDERLAY_MISMATCH:
		return "mismatch";
	case ZEVPN_EP_UNDERLAY_UNKNOWN:
		return "unknown";
	}
	return "unknown";
}

static void ep_show_json(const struct zevpn_ep *ep, const struct zevpn_dev_record *link,
			 const char *declared, json_object *json)
{
	json_object_string_add(json, "sourceState", fact_state(ep->source_fact));
	if (ep->source_fact == ZEVPN_FACT_VALUE)
		json_object_string_addf(json, "source", "%pIA", &ep->source);
	json_object_string_add(json, "udpPortState", fact_state(ep->udp_port_fact));
	if (ep->udp_port_fact == ZEVPN_FACT_VALUE)
		json_object_int_add(json, "udpPort", ep->udp_port);
	json_object_string_add(json, "groupState", fact_state(ep->group_fact));
	if (ep->group_fact == ZEVPN_FACT_VALUE)
		json_object_string_addf(json, "group", "%pI4", &ep->group);
	json_object_string_add(json, "linkState", link_state(ep->link_state));
	if (link)
		json_object_string_add(json, "link", link->name);
	if (ep->link)
		json_object_int_add(json, "linkIfindex", ep->link);
	if (ep->vrf_known)
		json_object_string_add(json, "underlayVrf", vrf_id_to_name(ep->vrf));
	if (declared)
		json_object_string_add(json, "declaredUnderlayVrf", declared);
	json_object_string_add(json, "underlay", underlay_verdict(ep->underlay));
}

static void ep_show_text(const struct zevpn_ep *ep, const struct zevpn_dev_record *link,
			 const char *declared, struct vty *vty)
{
	vty_out(vty, "   Source: ");
	if (ep->source_fact == ZEVPN_FACT_VALUE)
		vty_out(vty, "%pIA", &ep->source);
	else
		vty_out(vty, "%s", fact_state(ep->source_fact));
	vty_out(vty, ", UDP port: ");
	if (ep->udp_port_fact == ZEVPN_FACT_VALUE)
		vty_out(vty, "%u", ep->udp_port);
	else
		vty_out(vty, "%s", fact_state(ep->udp_port_fact));
	vty_out(vty, ", group: ");
	if (ep->group_fact == ZEVPN_FACT_VALUE)
		vty_out(vty, "%pI4\n", &ep->group);
	else
		vty_out(vty, "%s\n", fact_state(ep->group_fact));
	vty_out(vty, "   Lower link: ");
	if (link)
		vty_out(vty, "%s (%d)\n", link->name, ep->link);
	else if (ep->link)
		vty_out(vty, "%s (%d)\n", link_state(ep->link_state), ep->link);
	else
		vty_out(vty, "%s\n", link_state(ep->link_state));
	vty_out(vty, "   Underlay VRF: %s, declared: %s, %s\n",
		ep->vrf_known ? vrf_id_to_name(ep->vrf) : "unknown", declared ? declared : "none",
		underlay_verdict(ep->underlay));
}

void zevpn_ep_show(const struct zevpn_binding *binding, const char *no_device, struct vty *vty,
		   json_object *json)
{
	const char *device = binding->vxlan_if ? binding->vxlan_if->name : NULL;
	const char *declared = zebra_evpn_underlay_name();
	struct zevpn_ep ep = zevpn_ep_now(binding);
	/* by the record: also a lower link that zebra has under another name so far */
	const struct zevpn_dev_record *link = ep.link_state == ZEVPN_EP_LINK_FOUND
						      ? dev_record(ep.link, NULL)
						      : NULL;
	json_object *json_ep;

	if (!json) {
		vty_out(vty, " Endpoint: %s%s\n", device ? device : "no VXLAN device, ",
			device ? "" : no_device);
		ep_show_text(&ep, link, declared, vty);
		return;
	}
	json_ep = json_object_new_object();
	if (device)
		json_object_string_add(json_ep, "device", device);
	else
		json_object_string_add(json_ep, "noDeviceReason", no_device);
	ep_show_json(&ep, link, declared, json_ep);
	json_object_object_add(json, "endpoint", json_ep);
}

void zevpn_bindings_walk(const struct interface *ifp,
			 void (*fn)(const struct zevpn_binding *binding,
				    const struct interface *ifp))
{
	struct zevpn_binding *b;

	frr_each (zevpn_bindings, &bindings, b)
		if (b->vxlan_if == ifp)
			fn(b, ifp);
}

/* The places that the binding has now and not with these devices */
static void places_left(const struct zevpn_binding *b, const struct zevpn_devices *to)
{
	vlanid_t vlan = zevpn_rows_vlan(b);

	if (b->vxlan_if && b->vxlan_if != to->vxlan)
		zfdb_device_left(b->vxlan_if,
				 b->kind == ZEVPN_INST_L2 ? b->inst.l2->vni : b->inst.l3->vni);
	if (b->bridge_if && (!b->held.place.filters || vlan) &&
	    (!zevpn_on_bridge(b, to->bridge) || b->held.place.filters != to->at.place.filters ||
	     b->held.place.vlan != to->at.place.vlan))
		zfdb_vlan_left(b->bridge_if, vlan);
}

/*
 * The rows of the instance where it is are due, by what changes: the flood entries
 * hang on the device alone, the rows of MACs on the whole place, the neighbors on
 * the SVI and on the MACs.
 */
static void rows_kick(const struct zevpn_binding *b, bool device, bool place, bool svi)
{
	const struct zebra_if *br_zif = b->bridge_if ? b->bridge_if->info : NULL;

	if (device && b->kind == ZEVPN_INST_L2)
		zflood_kick_instance(b->inst.l2);
	if (!place) {
		if (svi)
			zneigh_kick_instance(b);
		return;
	}
	if (br_zif)
		zfdb_br_kick_vlan_rows(b->bridge_if, IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif)
							     ? b->held.place.vlan
							     : 0);
	if (b->vxlan_if)
		zfdb_dev_kick_instance(b, b->vxlan_if);
	else
		zneigh_kick_instance(b);
}

void zevpn_bind(const struct zevpn_binding *binding, const struct zevpn_devices *to,
		bool other_device)
{
	struct zevpn_binding *b = writable(binding);
	const struct interface *before = b->vxlan_if;
	const bool device = other_device || b->vxlan_if != to->vxlan;
	const struct zevpn_place *held = &b->held.place, *now = &to->at.place;
	const bool bridge = !zevpn_on_bridge(b, to->bridge);
	const bool vlan = held->vlan != now->vlan;
	const bool place = device || bridge || held->filters != now->filters || vlan ||
			   held->has != now->has || held->stay != now->stay;
	const bool svi = b->svi_if != to->svi;

	/* what is wished follows from the binding: the rows here go, and those there come */
	rows_kick(b, device, place, svi);
	places_left(b, to);
	/* what the end of the pair tells is of an instance that stands there already */
	b->held = to->at;
	if (other_device) {
		b->vxlan_if = NULL;
		ep_look(b, before);
	}
	field_written(b, ZEVPN_FIELD_VXLAN, other_device || b->vxlan_if != to->vxlan);
	field_written(b, ZEVPN_FIELD_BRIDGE, bridge);
	field_written(b, ZEVPN_FIELD_VLAN, vlan);
	field_written(b, ZEVPN_FIELD_SVI, b->svi_if != to->svi);
	field_written(b, ZEVPN_FIELD_MACVLAN, b->mac_vlan_if != to->macvlan);
	b->vxlan_if = to->vxlan;
	b->bridge_if = to->bridge;
	b->svi_if = to->svi;
	b->mac_vlan_if = to->macvlan;
	/* of a bridge that ends nobody claims anything any more */
	if (!to->bridge)
		zevpn_vlan_claim(b, NULL);
	l2_settle(b);
	rows_kick(b, device, place, svi);
}

void zevpn_word_set(const struct zevpn_binding *binding, enum zevpn_word word)
{
	struct zevpn_binding *b = writable(binding);
	const bool refused = zevpn_place_refuses(b->held.place.word);

	b->held.place.word = word;
	if (b->kind == ZEVPN_INST_L2 && refused != zevpn_place_refuses(word))
		zflood_kick_instance(b->inst.l2);
}

bool zevpn_has_place(const struct zevpn_binding *binding)
{
	return binding->held.place.has;
}

void zevpn_source_settle(void)
{
	struct zevpn_mark_event source = { .kind = ZEVPN_MARK_SOURCE };
	struct zevpn_mark_answer ans;

	source.source_before = source_answered;
	source.source_now = (struct zevpn_source){
		.selection = zebra_evpn_selection_number(),
		.on = zebra_evpn_on(),
	};
	source.selection_value = selection_mark;
	ans = zevpn_mark_step(&mark_counter, &source);
	assert(!ans.exhausted);
	if (ans.take)
		selection_mark = ans.value;
	source_answered = source.source_now;
}

/* ---- a device's end ---- */

struct zebra_evpn **zevpn_l2_on_device(const struct interface *ifp, vni_t vni)
{
	struct zebra_evpn **on = NULL;
	struct zevpn_binding *b;

	frr_each (zevpn_bindings, &bindings, b)
		if (b->kind == ZEVPN_INST_L2 && b->vxlan_if == ifp &&
		    (!vni || b->inst.l2->vni == vni))
			*darr_append(on) = b->inst.l2;
	return on;
}

void zevpn_free_walk(const struct interface *ifp)
{
	struct zevpn_binding *b;

	/* zevpn_interface_ends() was in front */
	frr_each (zevpn_bindings, &bindings, b)
		assert(b->vxlan_if != ifp && b->bridge_if != ifp && b->svi_if != ifp &&
		       b->mac_vlan_if != ifp);
}

/* ---- the look behind an event ---- */

/* for who marks and has no zevpn_look_due() behind it */
static struct event *look_event;

static void look_event_run(struct event *event)
{
	zevpn_look_due();
}

void zevpn_look_ask(void)
{
	/* at its end zebra takes every tenant away, there is nothing behind that */
	if (!zebra_router_in_shutdown())
		event_add_event(zrouter.master, look_event_run, NULL, 0, &look_event);
}

void zevpn_due(const struct zevpn_binding *binding)
{
	struct zevpn_binding *b = writable(binding);

	if (!zevpn_dues_anywhere(b))
		zevpn_dues_add_tail(&dues[b->kind], b);
	zevpn_look_ask();
}

void zevpn_due_vni(vni_t vni)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

	if (zl3vni)
		zevpn_due(zl3vni->binding);
	if (zevpn)
		zevpn_due(zevpn->binding);
}

void zevpn_due_all(bool asked)
{
	struct zevpn_binding *b;

	frr_each (zevpn_bindings, &bindings, b) {
		b->asked |= asked;
		zevpn_due(b);
	}
}

void zevpn_due_asked(const struct zevpn_binding *binding)
{
	writable(binding)->asked = true;
	zevpn_due(binding);
}

struct zevpn_if_facts zevpn_if_facts_of(ifindex_t ifindex)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	struct zevpn_if_facts f = { .ifindex = ifindex, .ifp = ifp };

	if (!zif)
		return f;
	f.kind = zif->zif_type;
	f.up = if_is_operative(ifp);
	f.vrf = ifp->vrf;
	memcpy(&f.mac, ifp->hw_addr, ETH_ALEN);
	f.link_ifindex = zif->link_ifindex;
	f.link = zif->link;
	if (f.kind == ZEBRA_IF_VLAN)
		f.vlan = zif->l2info.vl.vid;
	f.filters = f.kind == ZEBRA_IF_BRIDGE && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
	f.bridge_ifindex = zif->brslave_info.bridge_ifindex;
	f.bridge = zif->brslave_info.br_if;
	f.stay = zif->brslave_info.entered;
	return f;
}

static bool if_facts_same(const struct zevpn_if_facts *a, const struct zevpn_if_facts *b)
{
	return a->ifp == b->ifp && a->kind == b->kind && a->up == b->up && a->vrf == b->vrf &&
	       !memcmp(&a->mac, &b->mac, ETH_ALEN) && a->link_ifindex == b->link_ifindex &&
	       a->link == b->link && a->vlan == b->vlan && a->filters == b->filters &&
	       a->bridge_ifindex == b->bridge_ifindex && a->bridge == b->bridge &&
	       a->stay == b->stay;
}

static bool stands_on(const struct zevpn_binding *b, const struct zevpn_if_facts *f)
{
	const struct zebra_if *vxlan_zif = b->vxlan_if ? b->vxlan_if->info : NULL;
	/* what the last message of the VXLAN device named, seen or not */
	ifindex_t bridge = vxlan_zif ? vxlan_zif->brslave_info.bridge_ifindex : 0;
	const ifindex_t ifindex = f->ifindex;

	if ((b->vxlan_if && b->vxlan_if->ifindex == ifindex) || bridge == ifindex ||
	    b->held.place.bridge.ifindex == ifindex ||
	    (b->svi_if && b->svi_if->ifindex == ifindex) ||
	    (b->mac_vlan_if && b->mac_vlan_if->ifindex == ifindex) ||
	    zevpn_ep_chain_has(&b->chain, ifindex))
		return true;
	if (!f->link_ifindex)
		return false;
	if (f->kind == ZEBRA_IF_VLAN)
		return f->vlan == b->held.place.vlan &&
		       (f->link_ifindex == bridge ||
			f->link_ifindex == b->held.place.bridge.ifindex);
	return f->kind == ZEBRA_IF_MACVLAN && b->svi_if && f->link_ifindex == b->svi_if->ifindex;
}

static int due_vni_of(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	if (vnip)
		zevpn_due_vni(vnip->vni);
	return 0;
}

/* Each that stands on a device which was so and is so now */
static void touched(const struct zevpn_if_facts *before, const struct zevpn_if_facts *now)
{
	struct zebra_if *zif = now->ifp ? now->ifp->info : NULL;
	struct zevpn_binding *b;

	/* an instance without a device hears of one that has its VNI */
	if (zif && zif->zif_type == ZEBRA_IF_VXLAN &&
	    (!IS_ZEBRA_VXLAN_IF_SVD(zif) || VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table))
		zebra_vxlan_if_vni_iterate(zif, due_vni_of, NULL);
	/* a tenant without an L3VNI goes by what all single VXLAN devices are */
	if (before->kind == ZEBRA_IF_VXLAN || now->kind == ZEBRA_IF_VXLAN) {
		zevpn_consumers_due();
		zevpn_look_ask();
	}
	frr_each (zevpn_bindings, &bindings, b)
		if (!zevpn_dues_anywhere(b) && (stands_on(b, now) || stands_on(b, before)))
			zevpn_due(b);
}

void zevpn_touched(ifindex_t ifindex)
{
	const struct zevpn_if_facts now = zevpn_if_facts_of(ifindex);
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);

	if (ifp && ifp->info && IS_ZEBRA_IF_VXLAN(ifp) && !if_is_operative(ifp))
		zebra_vxlan_svd_nh_device_ends(ifp);
	touched(&now, &now);
}

void zevpn_message_applied(const struct zevpn_if_facts *before, const struct zevpn_dev_intake *dev)
{
	const struct zevpn_if_facts now = zevpn_if_facts_of(before->ifindex);

	if (dev->changes || dev->had_record != dev->has_record ||
	    dev->before.incarnation != dev->after.incarnation || !if_facts_same(before, &now))
		touched(before, &now);
}

static void claims_of(enum zevpn_inst_kind kind)
{
	struct zevpn_binding *b;

	frr_each (zevpn_dues, &dues[kind], b)
		zevpn_vlan_claim(b, zevpn_claim_now(b));
}

void zevpn_look_due(void)
{
	struct zevpn_dues_head l2 = INIT_DLIST(l2), l3 = INIT_DLIST(l3);
	struct zevpn_binding *b;
	bool asked;

	zevpn_consumers_look();
	/* what an instance needs at zebra's end goes on without a round */
	if (zebra_router_in_shutdown())
		return;
	claims_of(ZEVPN_INST_L3);
	claims_of(ZEVPN_INST_L2);
	zevpn_vlans_step();
	/* those marked so far have their turn now */
	event_cancel(&look_event);
	zevpn_dues_swap_all(&dues[ZEVPN_INST_L3], &l3);
	zevpn_dues_swap_all(&dues[ZEVPN_INST_L2], &l2);
	/* no look makes or ends an instance. A tenant's bridge domains find its L3VNI as it is now */
	while ((b = zevpn_dues_pop(&l3))) {
		asked = b->asked;
		b->asked = false;
		zevpn_l3_look(b->inst.l3, asked);
	}
	while ((b = zevpn_dues_pop(&l2))) {
		asked = b->asked;
		b->asked = false;
		zevpn_l2_look(b->inst.l2, asked);
	}
	zebra_evpn_es_base_settle();
}

void zevpn_interface_ends(const struct interface *ifp, bool freed)
{
	struct zevpn_binding *b;

	zevpn_consumers_let_go(ifp);
	if (IS_ZEBRA_IF_VXLAN(ifp)) {
		zevpn_consumers_due();
		zevpn_look_ask();
	}
	/* while the binding still has the device */
	zevpn_l2_device_end(ifp, 0, !freed);
	frr_each (zevpn_bindings, &bindings, b) {
		if (b->vxlan_if != ifp && b->bridge_if != ifp && b->svi_if != ifp &&
		    b->mac_vlan_if != ifp)
			continue;
		if (b->kind == ZEVPN_INST_L3)
			zevpn_l3_let_go(b->inst.l3, ifp);
		else
			zevpn_l2_let_go(b->inst.l2, ifp);
		zevpn_due(b);
	}
	/* those that the tenants have just left too */
	if (IS_ZEBRA_IF_VXLAN(ifp))
		zebra_vxlan_svd_nh_device_ends(ifp);
}

/* ---- the facts of the remote MAC writes ---- */

struct zevpn_facts zevpn_dev_facts(struct interface *ifp, vni_t vni)
{
	struct zevpn_facts f = { .ifp = ifp };
	const struct zebra_if *br_zif;

	f.zif = ifp ? ifp->info : NULL;
	f.br_ifp = f.zif ? f.zif->brslave_info.br_if : NULL;
	/* the VNI entry only on a VXLAN device, a single one with its table */
	if (f.zif && f.zif->zif_type == ZEBRA_IF_VXLAN &&
	    (!IS_ZEBRA_VXLAN_IF_SVD(f.zif) || VNI_INFO_FROM_ZEBRA_IF(f.zif)->vni_table))
		f.vnip = zebra_vxlan_if_vni_find(f.zif, vni);
	f.fdb_vid = f.vnip ? zebra_vxlan_if_fdb_vid(f.zif, f.vnip) : 0;
	br_zif = f.br_ifp ? f.br_ifp->info : NULL;
	f.vlan_unmapped = br_zif && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif) && f.vnip &&
			  !f.vnip->access_vlan;

	if (!f.ifp)
		f.gap = ZEVPN_GAP_NO_DEVICE;
	else if (!f.zif)
		f.gap = ZEVPN_GAP_NO_INFO;
	else if (!f.br_ifp)
		f.gap = ZEVPN_GAP_NO_BRIDGE;
	else if (!f.vnip)
		f.gap = ZEVPN_GAP_NO_VNI_ENTRY;
	else if (f.vlan_unmapped)
		f.gap = ZEVPN_GAP_VLAN_UNMAPPED;
	if (f.gap == ZEVPN_GAP_NONE)
		f.tuple = (struct zevpn_tuple){
			.bridge = f.br_ifp->ifindex,
			.vid = f.fdb_vid,
			.vxlan = f.ifp->ifindex,
			.vni = vni,
		};
	return f;
}

struct zevpn_facts zevpn_binding_facts(const struct zevpn_binding *b)
{
	struct zevpn_facts f = {
		.ifp = b->vxlan_if,
		.zif = b->vxlan_if ? b->vxlan_if->info : NULL,
		.br_ifp = b->bridge_if,
		.fdb_vid = zevpn_rows_vlan(b),
		.vlan_unmapped = b->held.place.filters && !b->held.place.vlan,
	};

	if (!f.ifp)
		f.gap = ZEVPN_GAP_NO_DEVICE;
	else if (!f.zif)
		f.gap = ZEVPN_GAP_NO_INFO;
	else if (!f.br_ifp)
		f.gap = ZEVPN_GAP_NO_BRIDGE;
	else if (f.vlan_unmapped)
		f.gap = ZEVPN_GAP_VLAN_UNMAPPED;
	else
		f.tuple = (struct zevpn_tuple){
			.bridge = b->held.place.bridge.ifindex,
			.vid = f.fdb_vid,
			.vxlan = f.ifp->ifindex,
			.vni = binding_vni(b),
		};
	return f;
}

struct zevpn_facts zevpn_l2_dev_facts(const struct zebra_evpn *zevpn)
{
	return zevpn_binding_facts(zevpn->binding);
}

struct zevpn_target zevpn_l2_target(vni_t vni)
{
	struct zevpn_target t = {};
	struct zevpn_mark_event answer = { .kind = ZEVPN_MARK_ANSWER };
	struct zebra_evpn *zevpn = NULL;

	/* what changed unseen by a settle is seen here */
	zevpn_source_settle();
	answer.evpn_on = zebra_evpn_on();
	if (answer.evpn_on)
		zevpn = zebra_evpn_lookup(vni);
	if (zevpn) {
		t.facts = zevpn_l2_dev_facts(zevpn);
		answer.live = true;
		answer.binding_value = zevpn->binding->mark;
	} else {
		t.facts.gap = answer.evpn_on ? ZEVPN_GAP_NO_INSTANCE : ZEVPN_GAP_EVPN_OFF;
	}
	answer.selection_value = selection_mark;
	t.mark = zevpn_mark_step(&mark_counter, &answer).value;
	return t;
}

struct zevpn_facts zevpn_dev_target(ifindex_t ifindex, vni_t vni)
{
	return zevpn_dev_facts(if_lookup_by_index_per_ns(zebra_ns_get(), ifindex), vni);
}

/* What can be an SVI on the bridge */
struct svi_candidates {
	const struct interface *bridge;
	/* the VRF of that name, if one of them is there */
	const char *tenant_vrf;
	const struct vrf *tenant;
	struct zevpn_place_vlan *vlan_ifs; /* darr */
};

static void svi_tenant(struct svi_candidates *found, const struct interface *ifp)
{
	if (found->tenant_vrf && strmatch(ifp->vrf->name, found->tenant_vrf))
		found->tenant = ifp->vrf;
}

static int svi_candidate(struct interface *ifp, void *arg)
{
	struct svi_candidates *found = arg;
	const struct zebra_if *zif = ifp->info;

	if (!IS_ZEBRA_IF_VLAN(ifp) || zif->link != found->bridge)
		return ZNS_WALK_CONTINUE;
	*darr_append(found->vlan_ifs) = (struct zevpn_place_vlan){
		.id = { .ifindex = ifp->ifindex },
		.vlan = zif->l2info.vl.vid,
		.up = if_is_operative(ifp),
		.vrf = ifp->vrf,
	};
	svi_tenant(found, ifp);
	return ZNS_WALK_CONTINUE;
}

/* The one of the tenant that comes first as an SVI, none of all is up */
static struct interface *svi_to_be(const struct svi_candidates *found)
{
	const struct zevpn_place_vlan *vlan_if;
	ifindex_t lowest = 0;

	darr_foreach_p (found->vlan_ifs, vlan_if)
		if (vlan_if->vrf == found->tenant && (!lowest || vlan_if->id.ifindex < lowest))
			lowest = vlan_if->id.ifindex;
	return lowest ? if_lookup_by_index_per_ns(zebra_ns_get(), lowest) : NULL;
}

struct zevpn_l2_devices zevpn_l2_devices_now(vni_t vni, const char *tenant_vrf)
{
	struct zevpn_place_facts f = { .kind = ZEVPN_INST_L2, .carriers = 1 };
	struct svi_candidates found = { .tenant_vrf = tenant_vrf };
	struct zevpn_l2_devices devices = {};
	struct zebra_vni_carriers carriers;
	struct interface *bridge;
	struct zevpn_place place;

	zebra_vxlan_vni_carriers(vni, NULL, &carriers);
	devices.carriers = carriers.count;
	if (carriers.count != 1)
		return devices;
	bridge = zebra_vxlan_if_bridge(carriers.ifp[0]->info);
	if (!bridge)
		return devices;
	devices.bridge = bridge;

	f.vxlan.id.ifindex = carriers.ifp[0]->ifindex;
	f.vxlan.vlan = carriers.vnip[0]->access_vlan;
	f.bridge.id.ifindex = bridge->ifindex;
	f.bridge.filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)bridge->info);
	f.bridge.up = if_is_operative(bridge);
	f.bridge.vrf = bridge->vrf;
	found.bridge = bridge;
	if (!f.bridge.filters)
		svi_tenant(&found, bridge);
	else if (f.vxlan.vlan)
		zebra_l2_uppers_walk(bridge->ifindex, f.vxlan.vlan, svi_candidate, &found);
	f.tenant = found.tenant;
	f.vlan_ifs = found.vlan_ifs;
	f.n_vlan_ifs = darr_len(found.vlan_ifs);
	place = zevpn_place_decide(&f);

	devices.vlan = place.filters ? place.vlan : 0;
	if (place.svi.ifindex == bridge->ifindex)
		devices.svi = bridge;
	else if (place.svi.ifindex)
		devices.svi = if_lookup_by_index_per_ns(zebra_ns_get(), place.svi.ifindex);
	if (devices.svi && devices.svi->vrf == found.tenant)
		devices.link = devices.svi;
	else if (!place.svi_up && found.tenant)
		devices.link = svi_to_be(&found);
	darr_free(found.vlan_ifs);
	return devices;
}

/* ---- tagged requests: the router over zevpn_req_step() ---- */

/* The most requester classes */
#define REQ_CLASSES 6

PREDECL_HASH(req_ids);

/* an id held by a class, LIVE or FORGOTTEN */
struct req_id {
	struct req_ids_item item;
	uint8_t cls;
	uint32_t id;
	enum zevpn_req_slot slot;
	/* where the request is, and that it is taken back */
	struct zreq_track *track;
	/* the device that it is for */
	ifindex_t ifindex;
	int64_t incarnation;
};

static int req_id_cmp(const struct req_id *a, const struct req_id *b)
{
	if (a->cls != b->cls)
		return numcmp(a->cls, b->cls);
	return numcmp(a->id, b->id);
}

static uint32_t req_id_hash(const struct req_id *a)
{
	return jhash_2words(a->cls, a->id, 0x7a91);
}

DECLARE_HASH(req_ids, struct req_id, item, req_id_cmp, req_id_hash);

static struct req_ids_head req_held = INIT_HASH(req_held);

static struct req_id *req_id_find(uint8_t cls, uint32_t id)
{
	struct req_id ref = { .cls = cls, .id = id };

	return req_ids_find(&req_held, &ref);
}

static void req_id_free(struct req_id *held)
{
	zreq_track_leave(&held->track);
	XFREE(MTYPE_ZEVPN_REQ_ID, held);
}

static enum zevpn_req_slot req_store_get(void *arg, uint8_t cls, uint32_t id)
{
	struct req_id *held = req_id_find(cls, id);

	return held ? held->slot : ZEVPN_REQ_FREE;
}

static void req_store_set(void *arg, uint8_t cls, uint32_t id, enum zevpn_req_slot slot)
{
	struct req_id *held = req_id_find(cls, id);

	if (slot == ZEVPN_REQ_FREE) {
		if (held) {
			req_ids_del(&req_held, held);
			req_id_free(held);
		}
		return;
	}
	if (!held) {
		held = XCALLOC(MTYPE_ZEVPN_REQ_ID, sizeof(*held));
		held->cls = cls;
		held->id = id;
		req_ids_add(&req_held, held);
	}
	held->slot = slot;
}

static void req_store_clear(void *arg)
{
	struct req_id *held;

	while ((held = req_ids_pop(&req_held)))
		req_id_free(held);
}

static struct zevpn_req_table req_table;
static bool req_table_made;

static struct {
	zevpn_req_result_fn result;
	void (*room)(void *arg);
	void *arg;
} req_classes[REQ_CLASSES + 1];

static struct zevpn_req_table *req_table_get(void)
{
	static const struct zevpn_req_store store = {
		.get = req_store_get,
		.set = req_store_set,
		.clear = req_store_clear,
	};

	if (!req_table_made) {
		zevpn_req_table_init(&req_table, REQ_CLASSES, UINT32_MAX, &store);
		req_table_made = true;
	}
	return &req_table;
}

static struct zevpn_req_answer req_step(enum zevpn_req_event_kind kind, uint8_t cls, uint32_t id)
{
	struct zevpn_req_event event = { .kind = kind, .cls = cls, .id = id };

	return zevpn_req_step(req_table_get(), &event);
}

uint8_t zevpn_req_register(zevpn_req_result_fn result, void *arg)
{
	struct zevpn_req_answer ans;

	/* a class whose results go nowhere would hold its ids for nothing */
	if (!result)
		return ZEVPN_REQ_CLASS_NONE;
	ans = req_step(ZEVPN_REQ_REGISTER, 0, 0);
	if (ans.verdict != ZEVPN_REQ_DONE)
		return ZEVPN_REQ_CLASS_NONE;
	req_classes[ans.cls].result = result;
	req_classes[ans.cls].arg = arg;
	return ans.cls;
}

void zevpn_req_on_room(uint8_t cls, void (*room)(void *arg))
{
	if (cls != ZEVPN_REQ_CLASS_NONE)
		req_classes[cls].room = room;
}

/* The request goes out, it is for this device and no other */
static void req_send(uint8_t cls, uint32_t id, ifindex_t ifindex, int64_t incarnation,
		     struct zebra_dplane_ctx *ctx)
{
	struct req_id *held = req_id_find(cls, id);

	held->ifindex = ifindex;
	held->incarnation = incarnation;
	held->track = zreq_track_new();
	dplane_ctx_set_track(ctx, held->track);
	dplane_tagged_enqueue(&ctx);
}

/* The requester decided about the device that has the index now */
static void req_tc_send(uint8_t cls, uint32_t id, ifindex_t ifindex, struct zebra_dplane_ctx *ctx)
{
	req_send(cls, id, ifindex, zevpn_dev_live_incarnation(ifindex), ctx);
}

uint32_t zevpn_req_tc(uint8_t cls, enum dplane_tc_own_ask ask, ifindex_t ifindex,
		      const struct zebra_tc_own *filter)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_tc_ctx(ask, ifindex, filter, cls, ans.id);
	req_tc_send(cls, ans.id, ifindex, ctx);
	return ans.id;
}

uint32_t zevpn_req_tc_vlans(uint8_t cls, ifindex_t ifindex,
			    const struct zebra_tc_vlans_write vlans[])
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_tc_vlans_ctx(ifindex, vlans, cls, ans.id);
	req_tc_send(cls, ans.id, ifindex, ctx);
	return ans.id;
}

uint32_t zevpn_req_fdb_dev(uint8_t cls, const struct zfdb_key *key,
			   const struct zfdb_dev_wish *wish, bool ours)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_fdb_dev_ctx(key, wish, ours, cls, ans.id);
	req_send(cls, ans.id, key->ifindex, key->incarnation, ctx);
	return ans.id;
}

uint32_t zevpn_req_fdb_br(uint8_t cls, const struct zfdb_key *key,
			  const struct zfdb_br_operation *op, const struct zfdb_br_say *say,
			  unsigned int n_say)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_fdb_br_ctx(key, op, say, n_say, cls, ans.id);
	req_send(cls, ans.id, key->ifindex, key->incarnation, ctx);
	return ans.id;
}

struct zreq_look zevpn_req_look(uint8_t cls, uint32_t id)
{
	const struct req_id *held = req_id_find(cls, id);

	return zreq_track_look(held ? held->track : NULL);
}

uint32_t zevpn_req_neigh(uint8_t cls, const struct zfdb_key *key, const struct zneigh_wish *wish)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_neigh_set_ctx(key, wish, cls, ans.id);
	req_send(cls, ans.id, key->ifindex, key->incarnation, ctx);
	return ans.id;
}

uint32_t zevpn_req_vtep(uint8_t cls, const struct zfdb_key *key, bool add)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);
	struct zevpn_req_answer ans;
	struct zebra_dplane_ctx *ctx;

	if (!ifp)
		return 0;
	ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_vtep_ctx(add, ifp, key->vni, &key->ip, cls, ans.id);
	req_send(cls, ans.id, key->ifindex, key->incarnation, ctx);
	return ans.id;
}

uint32_t zevpn_req_nh_fdb(uint8_t cls, uint32_t number, const struct znh_operation *op)
{
	struct zevpn_req_answer ans = req_step(ZEVPN_REQ_RESERVE, cls, 0);
	struct zebra_dplane_ctx *ctx;

	if (ans.verdict != ZEVPN_REQ_DONE)
		return 0;
	/* only class 0 is refused, and that has no id */
	ctx = dplane_tagged_nh_fdb_set_ctx(number, op, cls, ans.id);
	dplane_tagged_enqueue(&ctx);
	return ans.id;
}

void zevpn_req_forget(uint8_t cls, uint32_t id)
{
	req_step(ZEVPN_REQ_FORGET, cls, id);
}

/*
 * A request for a row or a tc filter names the device by its index, which the
 * next device can have. So the dataplane ends each one that is still in its
 * queue, and the kernel never has it: also one that its requester forgot, since
 * the wish of the row changed. Of rows few are held at a time, see ZFDB_OUT_MAX.
 */
static void req_device_ended(ifindex_t ifindex, int64_t incarnation)
{
	struct req_id *held;

	frr_each (req_ids, &req_held, held)
		if (held->track && held->ifindex == ifindex && held->incarnation == incarnation)
			zreq_track_withdraw(&held->track);
}

bool zevpn_req_route(struct zebra_dplane_ctx *ctx)
{
	uint8_t cls = dplane_ctx_get_tag_class(ctx);
	uint32_t id = dplane_ctx_get_tag_id(ctx);
	struct zevpn_req_answer ans;

	if (cls == ZEVPN_REQ_CLASS_NONE)
		return false;
	ans = req_step(ZEVPN_REQ_RESULT, cls, id);
	if (ans.verdict == ZEVPN_REQ_DELIVER && req_classes[cls].result)
		req_classes[cls].result(id, ctx, req_classes[cls].arg);
	if (cls <= REQ_CLASSES && req_classes[cls].room)
		req_classes[cls].room(req_classes[cls].arg);
	return true;
}

uint64_t zevpn_req_discarded(uint8_t cls)
{
	struct zevpn_req_table *table = req_table_get();

	if (cls == ZEVPN_REQ_CLASS_NONE || cls > REQ_CLASSES)
		return table->discarded;
	return table->cls[cls].discarded;
}

uint32_t zevpn_req_held(uint8_t cls)
{
	struct zevpn_req_table *table = req_table_get();

	if (cls == ZEVPN_REQ_CLASS_NONE || cls > REQ_CLASSES)
		return 0;
	return table->cls[cls].held;
}

static void zevpn_dev_terminate_table(void);

void zevpn_adapter_terminate(void)
{
	struct zevpn_binding *binding;

	event_cancel(&look_event);
	zevpn_vlans_stop();
	while ((binding = zevpn_bindings_pop(&bindings)))
		XFREE(MTYPE_ZEVPN_BINDING, binding);

	req_step(ZEVPN_REQ_TERMINATE, 0, 0);
	memset(req_classes, 0, sizeof(req_classes));
	zevpn_dev_terminate_table();
}

/*
 * The records of kernel devices. The table and its reverse index of
 * unseen attachments by master index are private: outside this file a record is
 * read through zevpn_dev_walk(), zevpn_dev_record_of() and zevpn_port_view_of()
 * alone.
 */
DEFINE_HOOK(zevpn_dev_changed, (ifindex_t ifindex, const struct zevpn_dev_intake *in),
	    (ifindex, in));

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_DEV, "EVPN kernel device record");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_DEV_WAITERS, "EVPN device records waiting on a master");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_PORT, "EVPN VXLAN port");

PREDECL_HASH(zevpn_devs);
PREDECL_DLIST(zevpn_unseen);
PREDECL_HASH(zevpn_waiters);

struct zevpn_dev {
	struct zevpn_devs_item item;
	/* in its master's waiters while its attachment is unseen */
	struct zevpn_unseen_item unseen;
	struct zevpn_dev_record rec;
	/*
	 * a VXLAN device or the bond of a segment, in a bridge: its VLANs, and
	 * its place in port_parts
	 */
	struct zevpn_port_part *port;
	unsigned int port_at;
	/*
	 * the counter was at its end when the attachment changed: the record
	 * keeps an attachment that is over, so it has no port any more
	 */
	bool port_refused;
	/* it was down since the last zevpn_dev_take_down() */
	bool seen_down;
};

/* the records unseen to one master index */
struct zevpn_dev_waiters {
	struct zevpn_waiters_item item;
	ifindex_t master;
	struct zevpn_unseen_head devs;
};

static int zevpn_dev_cmp(const struct zevpn_dev *a, const struct zevpn_dev *b)
{
	return numcmp(a->rec.ifindex, b->rec.ifindex);
}

static uint32_t zevpn_dev_hash(const struct zevpn_dev *a)
{
	return jhash_1word(a->rec.ifindex, 0x5d3c);
}

static int zevpn_waiters_cmp(const struct zevpn_dev_waiters *a, const struct zevpn_dev_waiters *b)
{
	return numcmp(a->master, b->master);
}

static uint32_t zevpn_waiters_hash(const struct zevpn_dev_waiters *a)
{
	return jhash_1word(a->master, 0x9e11);
}

DECLARE_HASH(zevpn_devs, struct zevpn_dev, item, zevpn_dev_cmp, zevpn_dev_hash);
DECLARE_DLIST(zevpn_unseen, struct zevpn_dev, unseen);
DECLARE_HASH(zevpn_waiters, struct zevpn_dev_waiters, item, zevpn_waiters_cmp, zevpn_waiters_hash);

static struct zevpn_devs_head devs = INIT_HASH(devs);
static struct zevpn_waiters_head waiters = INIT_HASH(waiters);
static struct zevpn_dev_counters dev_counters;
static struct zevpn_dev_stats dev_stats;
static bool dev_terminated;

static struct zevpn_dev *dev_find(ifindex_t ifindex)
{
	struct zevpn_dev ref = { .rec.ifindex = ifindex };

	return zevpn_devs_find(&devs, &ref);
}

static const struct zevpn_dev_record *dev_record(ifindex_t ifindex, void *arg)
{
	const struct zevpn_dev *dev = dev_find(ifindex);

	return dev ? &dev->rec : NULL;
}

static struct zevpn_dev_waiters *waiters_find(ifindex_t master)
{
	struct zevpn_dev_waiters ref = { .master = master };

	return zevpn_waiters_find(&waiters, &ref);
}

/* The reverse index holds exactly the records whose attachment is unseen */
static void unseen_leave(struct zevpn_dev *dev)
{
	struct zevpn_dev_waiters *w;

	if (dev->rec.attachment.state != ZEVPN_MASTER_UNSEEN)
		return;
	w = waiters_find(dev->rec.attachment.master);
	assert(w);
	zevpn_unseen_del(&w->devs, dev);
	if (!zevpn_unseen_count(&w->devs)) {
		zevpn_waiters_del(&waiters, w);
		zevpn_unseen_fini(&w->devs);
		XFREE(MTYPE_ZEVPN_DEV_WAITERS, w);
	}
}

static void unseen_join(struct zevpn_dev *dev)
{
	struct zevpn_dev_waiters *w;

	if (dev->rec.attachment.state != ZEVPN_MASTER_UNSEEN)
		return;
	w = waiters_find(dev->rec.attachment.master);
	if (!w) {
		w = XCALLOC(MTYPE_ZEVPN_DEV_WAITERS, sizeof(*w));
		w->master = dev->rec.attachment.master;
		zevpn_unseen_init(&w->devs);
		zevpn_waiters_add(&waiters, w);
	}
	zevpn_unseen_add_tail(&w->devs, dev);
}

/* A make binds, a delete loses every attachment unseen to the index */
static void waiters_settle(enum zevpn_dev_action action, ifindex_t master, int64_t incarnation)
{
	struct zevpn_dev_waiters *w = waiters_find(master);
	struct zevpn_dev *dev;

	if (!w)
		return;
	while ((dev = zevpn_unseen_pop(&w->devs))) {
		dev_stats.visits++;
		if (action == ZEVPN_DEV_ACT_RESOLVE) {
			dev->rec.attachment = zevpn_dev_resolve(dev->rec.attachment, incarnation);
			dev_stats.resolved++;
		} else {
			dev->rec.attachment = zevpn_dev_invalidate(dev->rec.attachment);
			dev_stats.lost++;
		}
	}
	zevpn_waiters_del(&waiters, w);
	zevpn_unseen_fini(&w->devs);
	XFREE(MTYPE_ZEVPN_DEV_WAITERS, w);
}

/*
 * The VLANs of the ports. What to do is decided in zebra_evpn_port.c,
 * here are the parts, the question that is out and the timer of the next.
 */

/* every part, in no order */
static const struct zevpn_port_part **port_parts;
static struct zevpn_port_loop port_loop;
/* computes the next question: at once after an event, else when one is due */
static struct event *t_ports;
static bool ports_awake;

static void ports_ask(struct event *event);

static int64_t usec_of(const struct timeval *tv)
{
	return tv->tv_sec * INT64_C(1000000) + tv->tv_usec;
}

static int64_t now_usec(void)
{
	struct timeval now;

	monotime(&now);
	return usec_of(&now);
}

/* A part or the loop changed: once for all that is handled until then */
static void ports_wake(void)
{
	if (ports_awake || port_loop.stopped)
		return;
	ports_awake = true;
	event_cancel(&t_ports);
	event_add_event(zrouter.master, ports_ask, NULL, 0, &t_ports);
}

static void port_free(struct zevpn_dev *dev)
{
	if (!dev->port)
		return;
	zevpn_port_end(dev->port);
	XFREE(MTYPE_ZEVPN_PORT, dev->port);
}

static void port_end(struct zevpn_dev *dev)
{
	const struct zevpn_port_part *last;

	if (!dev->port)
		return;
	/* the last one takes its place */
	last = *darr_last(port_parts);
	port_parts[dev->port_at] = last;
	dev_find(last->id.ifindex)->port_at = dev->port_at;
	darr_pop(port_parts);
	port_free(dev);
	ports_wake();
}

static void port_make(struct zevpn_dev *dev)
{
	const struct zevpn_port_id id = {
		.ifindex = dev->rec.ifindex,
		.incarnation = dev->rec.incarnation,
		.attachment = dev->rec.attachment.number,
	};

	dev->port = XCALLOC(MTYPE_ZEVPN_PORT, sizeof(*dev->port));
	zevpn_port_make(dev->port, &id, now_usec());
	dev->port_at = darr_len(port_parts);
	darr_push(port_parts, dev->port);
	ports_wake();
}

/* The segment that the device of the record holds, NULL for none */
static struct zebra_evpn_es *port_es(const struct zevpn_dev_record *rec)
{
	struct interface *ifp;
	struct zebra_if *zif;

	if (rec->kind != ZEBRA_IF_BOND)
		return NULL;
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), rec->ifindex);
	zif = ifp ? ifp->info : NULL;
	return zif ? zif->es_info.es : NULL;
}

/* The part is the one of the device's attachment, if somebody asks for its VLANs */
static void port_settle(struct zevpn_dev *dev)
{
	const struct zevpn_dev_record *rec = &dev->rec;
	bool is_port = !dev->port_refused && rec->slave_type == ZEBRA_IF_SLAVE_BRIDGE &&
		       rec->attachment.state != ZEVPN_MASTER_NONE &&
		       (rec->kind == ZEBRA_IF_VXLAN || port_es(rec));

	if (dev->port && (!is_port || dev->port->id.attachment != rec->attachment.number))
		port_end(dev);
	if (is_port && !dev->port)
		port_make(dev);
}

/* The record took a link message */
static void port_follow(struct zevpn_dev *dev, enum zevpn_dev_class dev_class)
{
	switch (dev_class) {
	case ZEVPN_DEV_MADE:
	case ZEVPN_DEV_ATTACHMENT:
	case ZEVPN_DEV_KIND:
	case ZEVPN_DEV_RENAMED:
	case ZEVPN_DEV_UPDATED:
	case ZEVPN_DEV_UNCHANGED:
		break;
	case ZEVPN_DEV_EXHAUSTED:
		dev->port_refused = true;
		break;
	case ZEVPN_DEV_ENDED:
	case ZEVPN_DEV_UNKNOWN_DELETE:
	case ZEVPN_DEV_IGNORED:
	case ZEVPN_DEV_INVALID:
	case ZEVPN_DEV_REFUSED:
		return;
	}
	port_settle(dev);
}

void zevpn_port_segment(ifindex_t ifindex)
{
	struct zevpn_dev *dev = dev_find(ifindex);

	if (dev)
		port_settle(dev);
}

void zebra_evpn_es_dp_port(const struct zebra_evpn_es *es, struct zevpn_dp_vlans *vlans)
{
	const struct zevpn_dev *dev = es->zif ? dev_find(es->zif->ifp->ifindex) : NULL;

	zevpn_port_vlans(dev ? dev->port : NULL, vlans);
}

/* A step of the part: its segment stands on the facts and on the doubt */
static struct zevpn_port_out port_step(struct zevpn_dev *dev, struct zevpn_port_event *event,
				       int64_t sent, int64_t now)
{
	const enum zevpn_rows_doubt before = zevpn_port_doubt(dev->port);
	const struct zevpn_port_out out = zevpn_port_step(dev->port, event, sent, now);
	struct zebra_evpn_es *es = port_es(&dev->rec);

	if (!es || (!out.changed && zevpn_port_doubt(dev->port) == before))
		return out;
	if (IS_ZEBRA_DEBUG_EVPN_MH_ES)
		zlog_debug("es %s: the VLANs of %s(%d), %u rows, PVID %u, seen %d, asked again: %s",
			   es->esi_str, dev->rec.name, dev->rec.ifindex, dev->port->facts.count,
			   dev->port->facts.pvid, dev->port->seen,
			   zevpn_port_why_name(dev->port->why));
	zebra_evpn_mh_dp_es_changed(es);
	return out;
}

void zevpn_port_bell(ifindex_t ifindex)
{
	struct zevpn_port_event event = { .type = ZEVPN_PORT_EV_BELL };
	struct zevpn_dev *dev = dev_find(ifindex);

	if (!dev || !dev->port)
		return;
	port_step(dev, &event, port_loop.sent, now_usec());
	ports_wake();
}

static struct zevpn_port_read port_read(ifindex_t ifindex, const struct dplane_port_vlan_dump *dump)
{
	struct zevpn_port_read read = {};

	/* it is not whole: its error is of the read, not an answer of the kernel */
	if (!dump->asked || !dump->answered)
		return read;
	read.ended = true;
	read.error = -dump->err;
	if (!read.error)
		read.bad = zevpn_port_read(ifindex, dump->msgs, dump->len, &read.facts);
	return read;
}

/* The states of the VLANs on a VXLAN device's port, as it was seen and as it is */
struct port_states {
	const struct zevpn_port_facts *before, *now;
};

static int due_of_state(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	const struct port_states *s = arg;

	if (vnip && zevpn_port_blocks(s->before, vnip->access_vlan) !=
			    zevpn_port_blocks(s->now, vnip->access_vlan))
		zevpn_due_vni(vnip->vni);
	return 0;
}

/* An answer is about to be taken: whose VLAN is blocked now, or is no longer, has a look */
static void states_applied(ifindex_t ifindex, const struct port_states *states)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	struct zebra_if *zif = ifp ? ifp->info : NULL;

	if (zif && zif->zif_type == ZEBRA_IF_VXLAN &&
	    (!IS_ZEBRA_VXLAN_IF_SVD(zif) || VNI_INFO_FROM_ZEBRA_IF(zif)->vni_table))
		zebra_vxlan_if_vni_iterate(zif, due_of_state, (void *)states);
}

/* What the question that was sent at that time brought for one of its ports */
static void port_answered(const struct dplane_port_vlan *answer, bool any_reached, int64_t sent,
			  int64_t now)
{
	const struct zevpn_port_id id = {
		.ifindex = answer->ask.ifindex,
		.incarnation = answer->ask.incarnation,
		.attachment = answer->ask.attachment,
	};
	struct zevpn_dev *dev = dev_find(id.ifindex);
	struct zevpn_port_read first, second;
	struct zevpn_port_verdict verdict;
	struct zevpn_port_event event;
	struct zevpn_port_out out;

	if (!dev || !zevpn_port_named(dev->port, &id))
		return;
	first = port_read(id.ifindex, &answer->reads[0]);
	second = port_read(id.ifindex, &answer->reads[1]);
	verdict = zevpn_port_pair(&first, &second);
	event = zevpn_port_result(answer->reads[0].asked, any_reached, &verdict,
				  usec_of(&answer->began));
	if (event.type == ZEVPN_PORT_EV_TAKEN) {
		event.facts = first.facts;
		memset(&first.facts, 0, sizeof(first.facts));
		states_applied(id.ifindex, &(struct port_states){ .before = &dev->port->facts,
								  .now = &event.facts });
	}
	out = port_step(dev, &event, sent, now);
	zevpn_port_facts_free(&first.facts);
	zevpn_port_facts_free(&second.facts);
	if (out.changed && dev->rec.kind == ZEBRA_IF_VXLAN)
		zevpn_undeclared_bell();
	if (out.tell_unreadable)
		zlog_warn("The VLANs of %s(%d) cannot be read: %s. What was last seen of them stays",
			  dev->rec.name, id.ifindex, zevpn_port_bad_name(dev->port->bad));
}

/* The one end of a question, however it came back */
static void question_back(const struct dplane_port_vlan *answers, unsigned int count,
			  int64_t read_time)
{
	int64_t sent = port_loop.sent, now = now_usec();
	bool any_reached = false;

	zevpn_port_back(&port_loop, read_time, now);
	for (unsigned int i = 0; i < count; i++)
		any_reached = any_reached || answers[i].reads[0].asked;
	for (unsigned int i = 0; i < count; i++)
		port_answered(&answers[i], any_reached, sent, now);
	ports_wake();
	zevpn_look_due();
}

void zevpn_port_answer(struct zebra_dplane_ctx *ctx)
{
	unsigned int count;
	const struct dplane_port_vlan *answers = dplane_ctx_get_port_vlans(ctx, &count);

	question_back(answers, count, dplane_ctx_get_port_vlan_read_usec(ctx));
}

static void ports_ask(struct event *event)
{
	struct zevpn_port_event asked = { .type = ZEVPN_PORT_EV_ASKED };
	struct dplane_port_vlan unread[ZEVPN_PORT_ASK_MAX] = {};
	struct dplane_port_vlan_ask asks[ZEVPN_PORT_ASK_MAX];
	int64_t now = now_usec();
	struct zevpn_port_ask next;

	static_assert(ZEVPN_PORT_ASK_MAX <= DPLANE_PORT_VLAN_PORTS,
		      "a question has room for the ports of an ask");

	ports_awake = false;
	if (zebra_router_in_shutdown())
		port_loop.stopped = true;
	zevpn_port_next(&port_loop, port_parts, darr_len(port_parts), now, &next);
	if (!next.count) {
		if (next.at != INT64_MAX) {
			struct timeval wait = { .tv_sec = (next.at - now) / 1000000,
						.tv_usec = (next.at - now) % 1000000 };

			event_add_timer_tv(zrouter.master, ports_ask, NULL, &wait, &t_ports);
		}
		return;
	}
	for (unsigned int i = 0; i < next.count; i++) {
		const struct zevpn_port_id *id = &port_parts[next.which[i]]->id;

		asks[i] = (struct dplane_port_vlan_ask){ .ifindex = id->ifindex,
							 .incarnation = id->incarnation,
							 .attachment = id->attachment };
		unread[i].ask = asks[i];
		zevpn_port_step(dev_find(id->ifindex)->port, &asked, now, now);
	}
	zevpn_port_sent(&port_loop, now);
	if (dplane_port_vlan_read(asks, next.count) != ZEBRA_DPLANE_REQUEST_QUEUED)
		question_back(unread, next.count, 0);
}

bool zevpn_port_view_of(ifindex_t ifindex, struct zevpn_port_view *view)
{
	const struct zevpn_dev *dev = dev_find(ifindex);

	if (!dev || dev->rec.kind != ZEBRA_IF_VXLAN)
		return false;
	*view = (struct zevpn_port_view){
		.device = &dev->rec,
		.master = dev_record(dev->rec.attachment.master, NULL),
		.part = dev->port,
		.refused = dev->port_refused,
	};
	return true;
}

bool zevpn_port_blocked(ifindex_t ifindex, vlanid_t vlan)
{
	const struct zevpn_dev *dev = dev_find(ifindex);

	return dev && dev->port && zevpn_port_blocks(&dev->port->facts, vlan);
}

static void devs_clear(void)
{
	struct zevpn_dev_waiters *w;
	struct zevpn_dev *dev;
	uint32_t bucket = 0;

	/* pop_all goes over the buckets once, pop from the first one each time */
	while ((w = zevpn_waiters_pop_all(&waiters, &bucket))) {
		while (zevpn_unseen_pop(&w->devs))
			;
		zevpn_unseen_fini(&w->devs);
		XFREE(MTYPE_ZEVPN_DEV_WAITERS, w);
	}
	zevpn_waiters_fini(&waiters);
	bucket = 0;
	while ((dev = zevpn_devs_pop_all(&devs, &bucket))) {
		port_free(dev);
		XFREE(MTYPE_ZEVPN_DEV, dev);
	}
	zevpn_devs_fini(&devs);
	darr_free(port_parts);
	port_loop.stopped = true;
	event_cancel(&t_ports);
}

/* the intake takes install, update and delete contexts only */
static enum zevpn_dev_op dev_op(enum dplane_op_e op)
{
	if (op == DPLANE_OP_INTF_DELETE)
		return ZEVPN_DEV_OP_DELETE;
	if (op == DPLANE_OP_INTF_UPDATE)
		return ZEVPN_DEV_OP_UPDATE;
	return ZEVPN_DEV_OP_INSTALL;
}

/* The event a context is: its operation, family, index and facts */
static struct zevpn_dev_event dev_event(const struct zebra_dplane_ctx *ctx)
{
	struct zevpn_dev_event ev = {
		.op = dev_op(dplane_ctx_get_op(ctx)),
		.family = dplane_ctx_get_ifp_family(ctx),
		.ifindex = dplane_ctx_get_ifindex(ctx),
		.startup = dplane_ctx_get_startup(ctx),
		.kind = dplane_ctx_get_ifp_zif_type(ctx),
		.slave_type = dplane_ctx_get_ifp_zif_slave_type(ctx),
		.flags = (uint32_t)dplane_ctx_get_ifp_flags(ctx),
		.master = dplane_ctx_get_ifp_master_ifindex(ctx),
		.link_other_ns = dplane_ctx_get_ifp_link_other_ns(ctx),
		.typed_link_read = dplane_ctx_get_ifp_typed_link_read(ctx),
		.generic_link = dplane_ctx_get_ifp_link_ifindex(ctx),
		.facts = *dplane_ctx_get_ifp_link_facts(ctx),
	};

	strlcpy(ev.name, dplane_ctx_get_ifname(ctx), sizeof(ev.name));
	if (ev.kind == ZEBRA_IF_VXLAN)
		ev.typed_link = dplane_ctx_get_ifp_vxlan_info(ctx)->ifindex_link;
	else if (ev.kind == ZEBRA_IF_GRE || ev.kind == ZEBRA_IF_GRETAP ||
		 ev.kind == ZEBRA_IF_IP6GRE || ev.kind == ZEBRA_IF_IP6GRETAP)
		ev.typed_link = dplane_ctx_get_ifp_gre_info(ctx)->ifindex_link;
	return ev;
}

static enum zevpn_dev_count_op count_op(enum zevpn_dev_op op)
{
	switch (op) {
	case ZEVPN_DEV_OP_DELETE:
		return ZEVPN_DEV_COUNT_DELETE;
	case ZEVPN_DEV_OP_UPDATE:
		return ZEVPN_DEV_COUNT_UPDATE;
	case ZEVPN_DEV_OP_INSTALL:
		break;
	}
	return ZEVPN_DEV_COUNT_INSTALL;
}

struct zevpn_dev_intake zevpn_dev_intake(const struct zebra_dplane_ctx *ctx)
{
	struct zevpn_dev_event ev = dev_event(ctx);
	struct zevpn_dev *dev = ev.ifindex > 0 ? dev_find(ev.ifindex) : NULL;
	struct zevpn_dev *master = NULL;
	struct zevpn_dev_intake in = {};
	struct zevpn_dev_out out;

	if (ev.master > 0 && ev.master != ev.ifindex)
		master = dev_find(ev.master);
	if (dev) {
		in.had_record = true;
		in.before = dev->rec;
	}
	out = zevpn_dev_step(dev_terminated, dev ? &dev->rec : NULL,
			     master ? master->rec.incarnation : 0, dev_counters, &ev);

	dev_stats.families[ev.family][count_op(ev.op)]++;
	dev_stats.classes[out.dev_class]++;
	for (int i = 0; i < ZEVPN_DEV_CHANGES; i++)
		if (CHECK_FLAG(out.changes, 1U << i))
			dev_stats.changes[i]++;
	dev_counters = out.counters;

	if (out.has_record) {
		if (!dev) {
			dev = XCALLOC(MTYPE_ZEVPN_DEV, sizeof(*dev));
			dev->rec = out.record;
			zevpn_devs_add(&devs, dev);
		} else {
			unseen_leave(dev);
			dev->rec = out.record;
		}
		unseen_join(dev);
		port_follow(dev, out.dev_class);
	} else if (dev) {
		unseen_leave(dev);
		port_end(dev);
		zevpn_devs_del(&devs, dev);
		XFREE(MTYPE_ZEVPN_DEV, dev);
	}
	if (out.action == ZEVPN_DEV_ACT_RESOLVE || out.action == ZEVPN_DEV_ACT_INVALIDATE)
		waiters_settle(out.action, out.action_ifindex, out.action_incarnation);
	/*
	 * Its rows went with it. The last words about them are requests of their
	 * own, made behind the withdrawal. The instances on it end behind this.
	 */
	if (in.had_record && (!out.has_record || out.record.incarnation != in.before.incarnation)) {
		req_device_ended(ev.ifindex, in.before.incarnation);
		zfdb_dev_device_ended(ev.ifindex, in.before.incarnation);
	}
	if (out.has_record && (out.record.flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING))
		dev->seen_down = true;
	/* the bridge's messages about its port, which the step passes over */
	if (ev.family == AF_BRIDGE)
		zevpn_port_bell(ev.ifindex);

	in.dev_class = out.dev_class;
	in.changes = out.changes;
	in.has_record = out.has_record;
	if (out.has_record)
		in.after = dev_find(ev.ifindex)->rec;
	if (in.had_record != in.has_record || in.before.incarnation != in.after.incarnation ||
	    CHECK_FLAG(in.changes, ZEVPN_DEV_CHG_ATTACHMENT | ZEVPN_DEV_CHG_KIND |
					   ZEVPN_DEV_CHG_NAME | ZEVPN_DEV_CHG_SLAVE_TYPE |
					   ZEVPN_DEV_CHG_VXLAN_MODE))
		hook_call(zevpn_dev_changed, ev.ifindex, &in);
	return in;
}

const struct zevpn_dev_stats *zevpn_dev_stats(void)
{
	return &dev_stats;
}

static int dev_by_index(const void *a, const void *b)
{
	const struct zevpn_dev *const *x = a, *const *y = b;

	return numcmp((*x)->rec.ifindex, (*y)->rec.ifindex);
}

void zevpn_dev_walk(void (*fn)(const struct zevpn_dev_record *record, void *arg), void *arg)
{
	const struct zevpn_dev **sorted = NULL;
	const struct zevpn_dev *dev;
	uint i;

	frr_each (zevpn_devs_const, &devs, dev)
		darr_push(sorted, dev);
	if (sorted)
		qsort(sorted, darr_len(sorted), sizeof(*sorted), dev_by_index);
	darr_foreach_i (sorted, i)
		fn(&sorted[i]->rec, arg);
	darr_free(sorted);
}

const struct zevpn_dev_record *zevpn_dev_record_of(ifindex_t ifindex)
{
	return dev_record(ifindex, NULL);
}

bool zevpn_dev_link_is_away(const struct interface *vxlan)
{
	const struct zevpn_dev_record *record = zevpn_dev_record_of(vxlan->ifindex);

	return record && record->link_state == ZEVPN_LINK_OTHER_NS;
}

int64_t zevpn_dev_live_incarnation(ifindex_t ifindex)
{
	const struct zevpn_dev *dev = dev_find(ifindex);

	return dev ? dev->rec.incarnation : 0;
}

bool zevpn_dev_take_down(ifindex_t ifindex)
{
	struct zevpn_dev *dev = dev_find(ifindex);
	bool down = dev && dev->seen_down;

	if (down)
		dev->seen_down = false;
	return down;
}

static void zevpn_dev_terminate_table(void)
{
	zfdb_dev_terminate();
	if (zevpn_dev_terminate(dev_terminated) == ZEVPN_DEV_ACT_CLEAR_TABLE)
		devs_clear();
	dev_terminated = true;
}
