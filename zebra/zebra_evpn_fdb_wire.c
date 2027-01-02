// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's rows of MACs, from zebra's tables to the dataplane.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/json.h"
#include "lib/linklist.h"
#include "lib/monotime.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_fdb_look.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_nhg_wire.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vxlan_private.h"

static struct {
	struct zfdb_table table;
	bool made;
	/* zebra has ended, the last kicks of its tables find nothing */
	bool over;
	uint8_t req_class;
	struct event *turn;
	/* the time turn is planned for */
	int64_t turn_at;
} dev_rows;

/* When the rows of all kinds are sent */
static struct {
	struct zfdb_turns turns;
	struct event *event;
} sending;

/* ---- the claims ---- */

/* The instance is bound to the device of the key, that has a bridge and the VNI */
static bool claim_bound(const struct zevpn_binding *binding, const struct zfdb_key *key)
{
	return binding && binding->vxlan_if && binding->vxlan_if->ifindex == key->ifindex &&
	       binding->bridge_if;
}

static bool claim_mac(const struct zfdb_key *key, struct zfdb_dev_claim *claim)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(key->vni);
	struct zebra_mac *mac;

	mac = zevpn && zevpn->mac_table ? zebra_evpn_mac_lookup(zevpn, &key->mac) : NULL;
	if (!mac)
		return false;

	claim->owner = ZFDB_DEV_OWNER_MAC;
	claim->bound = claim_bound(zevpn->binding, key) && zevpn_has_place(zevpn->binding);
	claim->frozen = zebra_evpn_mac_frozen(mac);
	/* of the host here, whose segment the network reaches, or of the peer */
	claim->is_static = zevpn_mac_is_sticky(&mac->own) ||
			   zebra_evpn_rcv_mac_is_remote_static(zevpn, mac);
	claim->peer_static = zebra_evpn_mac_is_static(mac);
	claim->sequence = mac->own.remote_seq;
	if (zevpn_mac_at_node(&mac->own)) {
		claim->place = ZFDB_DEV_PLACE_LOCAL;
		claim->gateway = mac->own.gateway;
	} else if (mac->own.remote != ZEVPN_MAC_REMOTE_NONE) {
		claim->place = ZFDB_DEV_PLACE_REMOTE;
		claim->vtep = mac->fwd_info.r_vtep_ip;
	}
	claim->has_segment = !!mac->es;
	if (claim->has_segment)
		claim->goes = zebra_evpn_mac_place(mac);
	return true;
}

static bool claim_router_mac(const struct zfdb_key *key, struct zfdb_dev_claim *claim)
{
	struct zebra_l3vni *zl3vni = zl3vni_lookup(key->vni);
	const struct zebra_rmac *zrmac;

	zrmac = zl3vni && zl3vni->rmac_table ? zl3vni_rmac_lookup(zl3vni, &key->mac) : NULL;
	if (!zrmac)
		return false;

	claim->owner = ZFDB_DEV_OWNER_ROUTER_MAC;
	claim->bound = claim_bound(zl3vni->binding, key) && zevpn_has_place(zl3vni->binding);
	claim->place = ZFDB_DEV_PLACE_REMOTE;
	claim->vtep = zl3vni_rmac_row(zl3vni, zrmac);
	return true;
}

/* ---- what the table asks for ---- */

static int64_t now_usec(void)
{
	struct timeval now;

	monotime(&now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_usec;
}

static int64_t call_now(void *arg)
{
	return now_usec();
}

static bool call_device_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return incarnation && zevpn_dev_live_incarnation(ifindex) == incarnation;
}

/* The instance of the VNI that is bound to the device of the key */
static const struct zevpn_binding *binding_of(const struct zfdb_key *key, bool l3)
{
	const struct zebra_evpn *zevpn = l3 ? NULL : zebra_evpn_lookup(key->vni);
	const struct zebra_l3vni *zl3vni = l3 ? zl3vni_lookup(key->vni) : NULL;
	const struct zevpn_binding *binding = zevpn ? zevpn->binding
						    : (zl3vni ? zl3vni->binding : NULL);

	return binding && claim_bound(binding, key) ? binding : NULL;
}

/* Without the device's row the bridge has none either */
static void call_turned(void *arg, const struct zfdb_key *key)
{
	const struct zevpn_binding *binding = binding_of(key, false) ?: binding_of(key, true);

	if (binding)
		zfdb_br_kick_mac(binding, &key->mac, 0, true);
}

static struct zfdb_dev_wish call_wish(void *arg, const struct zfdb_key *key)
{
	struct zfdb_dev_claim claims[2] = {};
	unsigned int n = 0;

	if (claim_mac(key, &claims[n]))
		n++;
	if (claim_router_mac(key, &claims[n]))
		n++;
	return zfdb_dev_wish(claims, n);
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			  bool ours)
{
	if (wish->to == ZFDB_DEV_TO_NONE)
		zfdb_br_send_first(key->vni, &key->mac);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("device row of MAC %pEA VNI %u on %u: VTEP %pIA group %u%s%s",
			   &key->mac, key->vni, key->ifindex, &wish->vtep, wish->group,
			   wish->is_static ? " static" : "",
			   wish->to == ZFDB_DEV_TO_NONE ? ", none wished" : "");
	return zevpn_req_fdb_dev(dev_rows.req_class, key, wish, ours);
}

static void call_forget(void *arg, uint32_t request)
{
	zevpn_req_forget(dev_rows.req_class, request);
}

static void take_turn(struct event *event)
{
	zfdb_table_turn(&dev_rows.table);
}

static void call_wake_at(void *arg, int64_t when)
{
	int64_t now = now_usec(), left = when - now;

	/*
	 * This is asked with each answer. A turn that is due waits behind the
	 * loop's other work already: planned anew it would never come while
	 * that goes on.
	 */
	if (event_is_scheduled(dev_rows.turn) && dev_rows.turn_at <= MAX(when, now))
		return;
	dev_rows.turn_at = when;
	event_cancel(&dev_rows.turn);
	/* rounded up: a turn before its time finds nothing */
	event_add_timer_msec(zrouter.master, take_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &dev_rows.turn);
}

static void call_refused(void *arg, const struct zfdb_key *key, const struct zfdb_dev_wish *wish,
			 int err)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);

	zlog_warn("The kernel refused the VXLAN entry of MAC %pEA VNI %u on %s to VTEP %pIA nexthop group %u: %s. It is tried again, further ones with this error are counted only",
		  &key->mac, key->vni, ifp ? ifp->name : "a device zebra does not have",
		  &wish->vtep, wish->group, safe_strerror(err));
}

static const struct zfdb_dev_calls calls = {
	.now = call_now,
	.device_lives = call_device_lives,
	.wish = call_wish,
	.send = call_send,
	.forget = call_forget,
	.wake = zfdb_rows_look,
	.wake_at = call_wake_at,
	.refused = call_refused,
	.turned = call_turned,
	.names = zebra_evpn_group_named,
};

static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const struct dplane_fdb_dev *op = dplane_ctx_get_fdb_dev(ctx);

	zfdb_dev_table_answer(&dev_rows.table, &op->key, id, &op->result);
	/* the group can have gone without a word that zebra heard */
	if (op->result.outcome == ZFDB_DEV_REFUSED && op->wish.to == ZFDB_DEV_TO_GROUP)
		zebra_evpn_group_kick(op->wish.group);
}

/* NULL once zebra has ended */
static struct zfdb_table *table_get(void)
{
	if (dev_rows.over)
		return NULL;
	if (!dev_rows.made) {
		zfdb_dev_table_init(&dev_rows.table, &calls, NULL);
		dev_rows.req_class = zevpn_req_register(answered, NULL);
		zevpn_req_on_room(dev_rows.req_class, zfdb_rows_look);
		dev_rows.made = true;
	}
	return &dev_rows.table;
}

/* ---- when all kinds are sent ---- */

static unsigned int sending_out(void *arg)
{
	return zflood_out() + zevpn_req_held(dev_rows.req_class) + zfdb_br_out() + zneigh_out();
}

static void sending_turn(struct event *event)
{
	zfdb_rows_take();
}

static void sending_plan(void *arg)
{
	event_add_event(zrouter.master, sending_turn, NULL, 0, &sending.event);
}

/* NULL once zebra has ended */
static struct zfdb_turns *turns_get(void)
{
	static const struct zfdb_turns_calls turns_calls = {
		.out = sending_out,
		.plan = sending_plan,
	};
	struct zfdb_table *device = table_get(), *bridge = zfdb_br_table();
	struct znh_tables *things = zebra_evpn_nh_tables();
	struct zfdb_table *neigh = zneigh_table(), *flood = zflood_table();

	if (!flood || !device || !bridge || !neigh || !things)
		return NULL;
	if (!sending.turns.calls) {
		sending.turns = (struct zfdb_turns){
			.calls = &turns_calls,
			.out_max = ZFDB_OUT_MAX,
			.flood = flood,
			.bridge = bridge,
			.device = device,
			.neigh = neigh,
		};
		zfdb_turns_things(&sending.turns, &things->hops, &things->groups);
	}
	return &sending.turns;
}

void zfdb_rows_look(void *arg)
{
	struct zfdb_turns *turns = turns_get();

	if (turns)
		zfdb_turns_look(turns);
}

void zfdb_rows_take(void)
{
	struct zfdb_turns *turns = turns_get();

	if (!turns)
		return;
	zfdb_br_round(true);
	zfdb_turns_take(turns);
	zfdb_br_round(false);
}

static void sending_ends(void)
{
	event_cancel(&sending.event);
	sending.turns.planned = false;
}

/* ---- the kicks ---- */

static struct zfdb_key key_of(const struct interface *ifp, vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_key key = { .vni = vni };

	if (ifp && ifp->ifindex > 0) {
		key.ifindex = ifp->ifindex;
		key.incarnation = zevpn_dev_live_incarnation(ifp->ifindex);
	}
	if (mac)
		key.mac = *mac;
	return key;
}

/* The instance has the place on the device: what it says of a MAC there counts */
static bool serves_on(const struct zevpn_binding *binding, const struct interface *vxlan_if)
{
	return binding->vxlan_if == vxlan_if && binding->bridge_if && zevpn_has_place(binding);
}

/* An instance of the VNI serves on the device, of either kind */
static bool vni_served_on(const struct interface *vxlan_if, vni_t vni)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);

	return (zevpn && serves_on(zevpn->binding, vxlan_if)) ||
	       (zl3vni && serves_on(zl3vni->binding, vxlan_if));
}

/*
 * Zebra starts, and no instance serves on the device: no wish is about the row that an
 * earlier zebra may have left. What this one wrote has an object.
 */
static bool row_waits(struct zfdb_table *table, const struct interface *vxlan_if,
		      const struct zfdb_key *key)
{
	return zfdb_look_starts() && !vni_served_on(vxlan_if, key->vni) &&
	       !zfdb_dev_table_find(table, key);
}

void zfdb_dev_kick(const struct interface *ifp, vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, mac);

	if (table && key.incarnation && !row_waits(table, ifp, &key))
		zfdb_table_kick(table, &key);
}

void zfdb_dev_kick_es(const struct zebra_evpn_es *es)
{
	struct zebra_mac *mac;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->mac_list, node, mac))
		zebra_evpn_mac_fwd_changed(mac);
}

struct kick_walk {
	const struct interface *ifp;
	vni_t vni;
	/* where the bridge has the rows of the VNI on this device */
	const struct interface *br_if;
	vlanid_t vlan;
};

static void kick_mac(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_mac *mac = bucket->data;
	const struct kick_walk *walk = arg;

	if (mac->by_device)
		zfdb_dev_kick(walk->ifp, walk->vni, &mac->macaddr);
	if (walk->br_if && mac->by_bridge)
		zfdb_br_kick(walk->br_if, walk->vlan, &mac->macaddr, 0, false);
}

static void kick_router_mac(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_rmac *zrmac = bucket->data;
	const struct kick_walk *walk = arg;

	zfdb_dev_kick(walk->ifp, walk->vni, &zrmac->macaddr);
	if (walk->br_if)
		zfdb_br_kick(walk->br_if, walk->vlan, &zrmac->macaddr, 0, false);
}

void zfdb_dev_kick_instance(const struct zevpn_binding *binding, const struct interface *ifp)
{
	struct zfdb_table *table = table_get();
	struct kick_walk walk = { .ifp = ifp };
	struct zevpn_facts facts;
	struct zfdb_key key;
	struct hash *macs;

	walk.vni = binding->kind == ZEVPN_INST_L2 ? binding->inst.l2->vni : binding->inst.l3->vni;
	key = key_of(ifp, walk.vni, NULL);
	if (!table || !key.incarnation)
		return;
	/* those that are in no table any more */
	zfdb_table_kick_vni(table, key.ifindex, key.incarnation, key.vni);
	facts = zevpn_binding_facts(binding);
	if (facts.gap == ZEVPN_GAP_NONE && facts.ifp == ifp) {
		walk.br_if = facts.br_ifp;
		walk.vlan = facts.fdb_vid;
		zfdb_br_kick_vlan_rows(walk.br_if, walk.vlan);
	}

	macs = binding->kind == ZEVPN_INST_L2 ? binding->inst.l2->mac_table
					      : binding->inst.l3->rmac_table;
	/* those without an object: in the start only where the instance serves */
	if (macs && (!zfdb_look_starts() || serves_on(binding, ifp)))
		hash_iterate(macs, binding->kind == ZEVPN_INST_L2 ? kick_mac : kick_router_mac,
			     &walk);
	zneigh_kick_instance(binding);
}

void zfdb_dev_kick_device(const struct interface *ifp)
{
	zevpn_bindings_walk(ifp, zfdb_dev_kick_instance);
}

void zfdb_dev_write(const struct interface *ifp, vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, mac);

	if (table && key.incarnation && !row_waits(table, ifp, &key))
		zfdb_table_write(table, &key);
}

void zfdb_dev_send_first(const struct interface *ifp, vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, mac);

	if (table && key.incarnation)
		zfdb_table_send_key(table, &key);
}

struct zfdb_dev_wish zfdb_dev_wished(const struct interface *ifp, vni_t vni,
				     const struct ethaddr *mac, bool *refused)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, mac);
	const struct zfdb_dev_obj *obj;

	if (!table || !key.incarnation)
		return (struct zfdb_dev_wish){};
	obj = zfdb_dev_table_find(table, &key);
	*refused = obj && obj->last.outcome == ZFDB_DEV_REFUSED;
	return call_wish(NULL, &key);
}

const struct zfdb_dev_obj *zfdb_dev_find(const struct interface *ifp, vni_t vni,
					 const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, mac);

	return table && key.incarnation ? zfdb_dev_table_find(table, &key) : NULL;
}

/* ---- the show ---- */

const char *zfdb_row_state(const struct zfdb_shown *row)
{
	if (!row->obj)
		return row->answer ? row->answer : "none";
	if (row->obj->state == ZFDB_DUE || row->obj->state == ZFDB_OUT)
		return "waiting";
	if (row->obj->asleep)
		return "asleep";
	return row->answer ? row->answer : "none";
}

void zfdb_row_show(struct vty *vty, struct json_object *json, const struct zfdb_shown *row)
{
	const struct zfdb_obj *obj = row->obj;
	const char *state = zfdb_row_state(row);
	/* a row that was read at the start stands without an answer */
	bool answered = obj && obj->since;
	int64_t now = now_usec();
	int64_t since = answered ? (now - obj->since) / 1000000 : 0;
	int64_t next = -1;
	struct json_object *json_row;

	if (obj && obj->state == ZFDB_HOLD)
		next = obj->next_try > now ? (obj->next_try - now) / 1000 : 0;

	if (json) {
		json_row = json_object_new_object();
		json_object_string_add(json_row, "state", state);
		if (row->err) {
			json_object_int_add(json_row, "errno", row->err);
			json_object_string_add(json_row, "error", safe_strerror(row->err));
		}
		if (answered)
			json_object_int_add(json_row, "answeredSecondsAgo", since);
		if (next >= 0)
			json_object_int_add(json_row, "nextTryMsecs", next);
		json_object_object_add(json, row->name, json_row);
		return;
	}

	vty_out(vty, " %s's entry: %s", row->whose, state);
	if (row->err)
		vty_out(vty, " (%s)", safe_strerror(row->err));
	if (answered)
		vty_out(vty, ", answered %" PRId64 " s ago", since);
	if (next >= 0)
		vty_out(vty, ", next try in %" PRId64 " ms", next);
	vty_out(vty, "\n");
}

void zfdb_dev_show(struct vty *vty, struct json_object *json, const struct interface *ifp,
		   vni_t vni, const struct ethaddr *mac)
{
	const struct zfdb_dev_obj *obj = zfdb_dev_find(ifp, vni, mac);
	struct zfdb_shown row = {
		.name = "vxlanRow",
		.whose = "VXLAN device",
		.obj = obj ? &obj->base : NULL,
	};

	if (obj && obj->last.outcome != ZFDB_DEV_OUTCOME_NONE) {
		row.answer = zfdb_dev_outcome_name(obj->last.outcome);
		row.err = obj->last.err;
	}
	zfdb_row_show(vty, json, &row);
}

unsigned int zfdb_dev_open(const struct interface *ifp, vni_t vni)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(ifp, vni, NULL);

	return table && key.incarnation ? zfdb_table_open(table, key.ifindex, key.incarnation, vni)
					: 0;
}

/* ---- the ends ---- */

void zfdb_dev_device_ended(ifindex_t ifindex, int64_t incarnation)
{
	zflood_device_ended(ifindex, incarnation);
	if (dev_rows.made)
		zfdb_table_device_ended(&dev_rows.table, ifindex, incarnation);
	zfdb_br_device_ended(ifindex, incarnation);
	zneigh_device_ended(ifindex, incarnation);
}

/* ---- what the kernel says of both ---- */

static struct {
	struct zfdb_look look;
	/* the end of the start, or of a pause */
	struct event *timer;
	/* the places it has to look at beside those of the instances */
	struct zfdb_left left;
	/* the MACs it has found since zebra started */
	unsigned int found;
} looking;

static void look_does(enum zfdb_look_event event);

static void look_pause_ends(struct event *event)
{
	look_does(ZFDB_LOOK_EV_PAUSE_ENDS);
}

static void look_start_ends(struct event *event)
{
	/* first, so that the read of all rows is for the flood entries too */
	zflood_start_time_over();
	look_does(ZFDB_LOOK_EV_STARTED);
	zneigh_start_ends();
}

static void look_does(enum zfdb_look_event event)
{
	enum zfdb_look_do todo = zfdb_look_step(&looking.look, event);

	if (todo == ZFDB_LOOK_DO_READ) {
		/*
		 * Without EVPN no key is its, but for what was, and who becomes it
		 * asks. A flood entry says by itself that zebra wrote it
		 */
		if (!is_evpn_enabled() && !zfdb_look_left() && !zflood_look_needed())
			todo = zfdb_look_step(&looking.look, ZFDB_LOOK_EV_READ);
		else if (dplane_fdb_read(zebra_ns_get(), 0) == ZEBRA_DPLANE_REQUEST_FAILURE)
			todo = zfdb_look_step(&looking.look, ZFDB_LOOK_EV_READ_FAILED);
		else
			zflood_look_begins();
	}
	if (todo == ZFDB_LOOK_DO_PAUSE)
		event_add_timer(zrouter.master, look_pause_ends, NULL, looking.look.pause,
				&looking.timer);
	zfdb_left_follow(&looking.left, &looking.look);
}

bool zfdb_look_starts(void)
{
	return !zfdb_look_started(&looking.look);
}

bool zfdb_look_left(void)
{
	return darr_len(looking.left.places);
}

static struct zfdb_place_key place_of(const struct interface *ifp, vni_t vni, vlanid_t vlan)
{
	return (struct zfdb_place_key){
		.ifindex = ifp->ifindex,
		.incarnation = zevpn_dev_live_incarnation(ifp->ifindex),
		.vni = vni,
		.vlan = vlan,
	};
}

bool zfdb_device_was_left(const struct interface *vxlan_if, vni_t vni)
{
	const struct zfdb_place_key place = place_of(vxlan_if, vni, 0);

	return zfdb_left_has(&looking.left, &place);
}

void zfdb_device_left(const struct interface *vxlan_if, vni_t vni)
{
	const struct zfdb_place_key place = place_of(vxlan_if, vni, 0);

	zfdb_left_note(&looking.left, &looking.look, &place);
}

void zfdb_vlan_left(const struct interface *br_if, vlanid_t vlan)
{
	const struct zfdb_place_key place = place_of(br_if, 0, vlan);

	zfdb_left_note(&looking.left, &looking.look, &place);
}

void zfdb_look_start(unsigned int seconds)
{
	zflood_start(seconds);
	event_add_timer(zrouter.master, look_start_ends, NULL, seconds, &looking.timer);
}

void zfdb_look_ask(void)
{
	/* the look is over then, and no pause may begin again */
	if (!zebra_router_in_shutdown())
		look_does(ZFDB_LOOK_EV_ASKED);
}

void zfdb_look_read_done(bool whole)
{
	zflood_look_ends(whole);
	look_does(whole ? ZFDB_LOOK_EV_READ : ZFDB_LOOK_EV_READ_FAILED);
}

/* Of both kinds of instance. One that is held, for want of its tenant, is none yet */
static bool vni_of_evpn(vni_t vni)
{
	return zebra_evpn_vni_admitted(vni) || zebra_evpn_l3vni_admitted(vni);
}

/*
 * An instance of the VNI has the MAC, more than for the sake of a neighbor, and the
 * place on the device. One without a place, since two devices carry the VNI or two
 * instances claim the VLAN, may have the MAC, but no wish of it is about the row.
 */
static bool vni_has_mac(const struct interface *vxlan_if, vni_t vni, const struct ethaddr *mac)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);
	const struct zebra_mac *zmac;

	if (zevpn && zevpn->mac_table && serves_on(zevpn->binding, vxlan_if)) {
		zmac = zebra_evpn_mac_lookup(zevpn, mac);
		if (zmac &&
		    (zevpn_mac_at_node(&zmac->own) || zmac->own.remote != ZEVPN_MAC_REMOTE_NONE))
			return true;
	}
	return zl3vni && zl3vni->rmac_table && serves_on(zl3vni->binding, vxlan_if) &&
	       zl3vni_rmac_lookup(zl3vni, mac);
}

struct vlan_vni {
	vlanid_t vlan;
	vni_t vni;
};

static int vlan_vni_find(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	struct vlan_vni *find = arg;

	if (vnip->access_vlan != find->vlan)
		return HASHWALK_CONTINUE;
	find->vni = vnip->vni;
	return HASHWALK_ABORT;
}

/* The VNI that the device has in the VLAN of its bridge, 0 for none */
static vni_t vni_in_vlan(const struct interface *vxlan_if, const struct interface *br_if,
			 vlanid_t vlan)
{
	const struct zebra_if *br_zif = br_if->info;
	struct zebra_if *zif = vxlan_if->info;
	struct vlan_vni find = { .vlan = vlan };
	const struct zevpn_binding *has;
	const struct zebra_vxlan_vni *vnip;
	const struct zevpn_vlan *place;

	if (!IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif)) {
		vnip = IS_ZEBRA_VXLAN_IF_VNI(zif) ? zebra_vxlan_if_vni_find(zif, 0) : NULL;
		return vnip ? vnip->vni : 0;
	}
	if (!vlan)
		return 0;
	/* mostly it is the one that has the VLAN, but that can be on another port */
	place = zevpn_vlan_at(br_if, vlan);
	has = zevpn_vlan_holder(place, ZEVPN_INST_L2) ?: zevpn_vlan_holder(place, ZEVPN_INST_L3);
	if (has && has->vxlan_if == vxlan_if && has->held.place.vlan == vlan)
		return has->kind == ZEVPN_INST_L2 ? has->inst.l2->vni : has->inst.l3->vni;
	zebra_vxlan_if_vni_iterate(zif, vlan_vni_find, &find);
	return find.vni;
}

static void dev_ring(const struct interface *vxlan_if, vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = key_of(vxlan_if, vni, mac);

	if (table && key.incarnation)
		zfdb_table_heard(table, &key);
}

/*
 * What counts for a key without an object. Only a marked row has to know it. place
 * is where the row is, vni the VNI that it is for on the device, 0 if the bridge's
 * VLAN has none.
 */
static enum zfdb_heard_ring heard(struct zfdb_heard *say, const struct zfdb_place_key *place,
				  const struct interface *vxlan_if, vni_t vni,
				  const struct ethaddr *mac)
{
	if (say->sent == ZFDB_HEARD_SENT_BY_NOBODY && say->row == ZFDB_HEARD_MARKED) {
		bool now = vni && vni_of_evpn(vni);

		say->of_evpn = now || zfdb_left_has(&looking.left, place);
		say->known = now && vni_has_mac(vxlan_if, vni, mac);
		say->started = zfdb_look_started(&looking.look);
	}
	return zfdb_heard(say);
}

static void leftover_found(const struct interface *vxlan_if, vni_t vni, const struct ethaddr *mac)
{
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("MAC %pEA VNI %u has a row on %s that nobody has asked for", mac, vni,
			   vxlan_if->name);
	looking.found++;
	look_does(ZFDB_LOOK_EV_FOUND);
}

static void dev_row_heard(struct interface *vxlan_if, vni_t vni, const struct ethaddr *mac,
			  const struct zfdb_dev_row *row)
{
	const struct zfdb_dev_obj *obj = zfdb_dev_find(vxlan_if, vni, mac);
	const struct zfdb_dev_wish *sent = obj ? &obj->sent : NULL;
	struct zfdb_heard say = {
		.sent = zfdb_heard_dev_sent(sent),
		.row = zfdb_heard_dev_row(row, sent),
	};
	const struct zfdb_place_key place = place_of(vxlan_if, vni, 0);
	enum zfdb_heard_ring ring = heard(&say, &place, vxlan_if, vni, mac);
	struct zevpn_facts facts;

	if (ring == ZFDB_HEARD_NOTHING)
		return;
	dev_ring(vxlan_if, vni, mac);
	if (ring != ZFDB_HEARD_BOTH_KEYS)
		return;
	facts = zevpn_dev_facts(vxlan_if, vni);
	if (facts.gap == ZEVPN_GAP_NONE)
		zfdb_br_ring(facts.br_ifp, facts.fdb_vid, mac);
	leftover_found(vxlan_if, vni, mac);
}

/*
 * The object of the row is in the bridge that the row names, wherever zebra has
 * the device by now. A leftover is one where the two are the same.
 */
static void br_row_heard(const struct interface *vxlan_if, const struct interface *br_if,
			 vlanid_t vlan, const struct ethaddr *mac, const struct zfdb_br_row *row)
{
	const struct zebra_if *zif = vxlan_if->info;
	const struct zfdb_br_obj *obj;
	struct zfdb_place_key place;
	enum zfdb_heard_ring ring;
	struct zfdb_heard say;
	vni_t vni = 0;

	if (!br_if)
		return;
	/* without filtering a row with a VLAN is a copy, and the one without is the key's */
	if (vlan && !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info))
		return;
	obj = zfdb_br_find_in(br_if, vlan, mac);
	say = (struct zfdb_heard){
		.sent = zfdb_heard_br_sent(obj),
		.row = zfdb_heard_br_row(row, obj),
	};
	if (!obj && say.row == ZFDB_HEARD_MARKED && zif->brslave_info.br_if == br_if)
		vni = vni_in_vlan(vxlan_if, br_if, vlan);
	place = place_of(br_if, 0, vlan);
	ring = heard(&say, &place, vxlan_if, vni, mac);
	if (ring == ZFDB_HEARD_NOTHING)
		return;
	zfdb_br_ring(br_if, vlan, mac);
	if (ring != ZFDB_HEARD_BOTH_KEYS)
		return;
	/* a VLAN that has no VNI any more does not lead to a row of the device */
	if (vni)
		dev_ring(vxlan_if, vni, mac);
	leftover_found(vxlan_if, vni, mac);
}

void zfdb_row_heard(struct interface *vxlan_if, vni_t vni, vlanid_t vlan,
		    const struct ethaddr *mac, const struct dplane_fdb_row *row, bool there)
{
	struct zebra_if *zif = vxlan_if->info;
	const struct zebra_vxlan_vni *vnip;

	switch (row->of) {
	case DPLANE_FDB_ROW_OF_NONE:
		return;
	case DPLANE_FDB_ROW_OF_DEVICE:
		/* the kernel names no VNI that is the device's own */
		if (IS_ZEBRA_VXLAN_IF_VNI(zif)) {
			vnip = zebra_vxlan_if_vni_find(zif, 0);
			vni = vnip ? vnip->vni : 0;
		}
		if (vni)
			dev_row_heard(vxlan_if, vni, mac, there ? &row->dev : NULL);
		return;
	case DPLANE_FDB_ROW_OF_BRIDGE:
		br_row_heard(vxlan_if, zfdb_row_bridge(row), vlan, mac, there ? &row->br : NULL);
		return;
	}
}

void zfdb_look_show(struct vty *vty, struct json_object *json)
{
	const char *state = zfdb_look_state_name(looking.look.state);
	bool over = zfdb_look_started(&looking.look);
	unsigned long left = over ? 0 : event_timer_remain_second(looking.timer);
	struct json_object *json_look;

	if (json) {
		json_look = json_object_new_object();
		json_object_boolean_add(json_look, "startOver", over);
		if (!over)
			json_object_int_add(json_look, "startEndsInSeconds", left);
		json_object_string_add(json_look, "look", state);
		json_object_int_add(json_look, "wholeReads", looking.look.reads);
		json_object_int_add(json_look, "found", looking.found);
		zflood_unknown_show(vty, json_look);
		json_object_object_add(json, "leftoverRows", json_look);
		return;
	}
	if (over)
		vty_out(vty, "Leftover forwarding rows: %u found, the look %s\n", looking.found,
			looking.look.state == ZFDB_LOOK_OVER ? "is over" : state);
	else
		vty_out(vty, "Leftover forwarding rows: looked for in %lu seconds\n", left);
	zflood_unknown_show(vty, NULL);
}

static void looking_ends(void)
{
	event_cancel(&looking.timer);
	look_does(ZFDB_LOOK_EV_STOP);
}

void zfdb_dev_stop(void)
{
	struct zfdb_table *table = table_get();

	/*
	 * The last words, all of them: no turn comes any more. A bridge's row
	 * that leads to a device goes in front of the device's, the neighbors
	 * and what the rows name are the last.
	 */
	looking_ends();
	zflood_stop();
	zfdb_br_stop();
	if (table)
		zfdb_table_stop(table);
	zneigh_stop();
	zebra_evpn_nh_stop();
	sending_ends();
	event_cancel(&dev_rows.turn);
}

void zfdb_dev_terminate(void)
{
	event_cancel(&looking.timer);
	sending_ends();
	event_cancel(&dev_rows.turn);
	if (dev_rows.made)
		zfdb_table_fini(&dev_rows.table);
	dev_rows.made = false;
	dev_rows.over = true;
	zflood_terminate();
	zfdb_br_terminate();
	zneigh_terminate();
	zebra_evpn_nh_terminate();
}
