// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's rows of MACs, from zebra's tables to the dataplane.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/linklist.h"
#include "lib/monotime.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_fdb_read_wire.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"

/* What the speakers of a (bridge, VLAN) were found to be in a round of sending */
#define SPEAKERS_KEPT 1024

static struct {
	struct zfdb_table table;
	bool made;
	/* zebra has ended, the last kicks of its tables find nothing */
	bool over;
	uint8_t req_class;
	struct event *turn;
	/* the time turn is planned for */
	int64_t turn_at;
	/* the round of sending, 0 outside of one */
	uint64_t round;
	uint64_t rounds;
} br_rows;

static struct {
	uint64_t round;
	ifindex_t ifindex;
	uint32_t vlan;
	struct zfdb_br_speakers speakers;
} kept[SPEAKERS_KEPT];

static struct zfdb_table *table_get(void);

/* ---- places ---- */

/* The port in the bridge as a place, or none if it is not in it */
static struct zfdb_br_place place_in(const struct interface *port, const struct interface *br_if)
{
	const struct zebra_if *zif = port ? port->info : NULL;

	if (!zif || !br_if || zif->brslave_info.br_if != br_if)
		return (struct zfdb_br_place){};
	return (struct zfdb_br_place){
		.port = port->ifindex,
		.entered = zif->brslave_info.entered,
	};
}

/* ---- who speaks for a key ---- */

struct speakers_walk {
	const struct interface *br_if;
	vlanid_t vlan;
	struct zfdb_br_speakers found;
};

static void speaker_l2(const struct zevpn_binding *binding, void *arg)
{
	struct speakers_walk *walk = arg;
	struct zebra_evpn *zevpn;

	if (binding->kind != ZEVPN_INST_L2)
		return;
	zevpn = binding->inst.l2;
	if (walk->found.l2 && walk->found.l2->vni < zevpn->vni)
		return;
	if (zebra_vxlan_bound_via(zevpn->binding->vxlan_if, zevpn->vni, walk->br_if, walk->vlan))
		walk->found.l2 = zevpn;
}

static void speaker_l3(struct zebra_l3vni *zl3vni, struct speakers_walk *walk)
{
	if (walk->found.l3 && walk->found.l3->vni < zl3vni->vni)
		return;
	if (zebra_vxlan_bound_via(zl3vni->binding->vxlan_if, zl3vni->vni, walk->br_if, walk->vlan))
		walk->found.l3 = zl3vni;
}

static void speaker_l3_each(struct hash_bucket *bucket, void *arg)
{
	speaker_l3(bucket->data, arg);
}

static int speaker_vni(struct zebra_if *zif, struct zebra_vxlan_vni *vnip, void *arg)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vnip->vni);
	struct zebra_l3vni *zl3vni = zl3vni_lookup(vnip->vni);

	if (zevpn)
		speaker_l2(zevpn->binding, arg);
	if (zl3vni)
		speaker_l3(zl3vni, arg);
	return HASHWALK_CONTINUE;
}

static int speaker_port(struct interface *port, void *arg)
{
	if (IS_ZEBRA_IF_VXLAN(port))
		zebra_vxlan_if_vni_iterate(port->info, speaker_vni, arg);
	return ZNS_WALK_CONTINUE;
}

static struct zfdb_br_speakers speakers_find(const struct interface *br_if, vlanid_t vlan)
{
	struct speakers_walk walk = { .br_if = br_if, .vlan = vlan };
	bool filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info);
	struct zebra_l3vni *zl3vni;
	struct zebra_evpn *zevpn;
	vni_t vni;

	/* a VNI without a VLAN has no row on a bridge that filters */
	if (filters != !!vlan)
		return walk.found;
	/* such a bridge has few instances, and there are as many bridges as instances */
	if (!filters) {
		zebra_l2_bridge_port_walk(br_if, speaker_port, &walk);
		return walk.found;
	}
	vni = zebra_l2_bridge_if_vni_find(br_if->info, vlan);
	zevpn = vni ? zebra_evpn_lookup(vni) : NULL;
	if (zevpn && zebra_vxlan_bound_via(zevpn->binding->vxlan_if, vni, br_if, vlan))
		walk.found.l2 = zevpn;
	zl3vni = vni ? zl3vni_lookup(vni) : NULL;
	if (zl3vni && zebra_vxlan_bound_via(zl3vni->binding->vxlan_if, vni, br_if, vlan))
		walk.found.l3 = zl3vni;
	if (!walk.found.l2)
		zevpn_bindings_each(speaker_l2, &walk);
	if (!walk.found.l3 && zrouter.l3vni_table)
		hash_iterate(zrouter.l3vni_table, speaker_l3_each, &walk);
	return walk.found;
}

struct zfdb_br_speakers zfdb_br_speakers(const struct interface *br_if, vlanid_t vlan)
{
	uint32_t slot = (br_if->ifindex * 31U + vlan) % SPEAKERS_KEPT;

	/* nothing of the tables changes in a round */
	if (br_rows.round && kept[slot].round == br_rows.round &&
	    kept[slot].ifindex == br_if->ifindex && kept[slot].vlan == vlan)
		return kept[slot].speakers;
	kept[slot].speakers = speakers_find(br_if, vlan);
	kept[slot].round = br_rows.round;
	kept[slot].ifindex = br_if->ifindex;
	kept[slot].vlan = vlan;
	return kept[slot].speakers;
}

/*
 * The L2 instances that were found by a look through all of them, for a VLAN
 * whose VNI the bridge's table does not name: it keeps one VNI of a VLAN, and
 * none any more once that has left, whoever else is there. Most VLANs without
 * a VNI are in no instance at all, and each of their hosts asks. So what was
 * found is kept until somebody tells that who has a VLAN has changed.
 */
#define LISTENERS_KEPT 4096

static struct {
	/* it grows with each change, what was found before counts no more */
	uint64_t change;
	struct {
		uint64_t change;
		ifindex_t br_ifindex;
		vlanid_t vlan;
		/* 0: there is none */
		vni_t vni;
	} kept[LISTENERS_KEPT];
} listeners = { .change = 1 };

void zfdb_br_listeners_changed(void)
{
	listeners.change++;
}

static struct zebra_evpn *l2_bound(vni_t vni, const struct interface *br_if, vlanid_t vlan)
{
	struct zebra_evpn *zevpn = vni ? zebra_evpn_lookup(vni) : NULL;

	return zevpn && zebra_vxlan_bound_via(zevpn->binding->vxlan_if, vni, br_if, vlan) ? zevpn
											  : NULL;
}

static struct zebra_evpn *l2_looked_for(const struct interface *br_if, vlanid_t vlan)
{
	__typeof__(listeners.kept[0]) *last =
		&listeners.kept[(br_if->ifindex * 31U + vlan) % LISTENERS_KEPT];
	struct zebra_evpn *zevpn;

	if (last->change == listeners.change && last->br_ifindex == br_if->ifindex &&
	    last->vlan == vlan) {
		zevpn = l2_bound(last->vni, br_if, vlan);
		if (zevpn || !last->vni)
			return zevpn;
	}
	zevpn = zfdb_br_speakers(br_if, vlan).l2;
	last->change = listeners.change;
	last->br_ifindex = br_if->ifindex;
	last->vlan = vlan;
	last->vni = zevpn ? zevpn->vni : 0;
	return zevpn;
}

struct zebra_evpn *zfdb_br_listener(const struct interface *br_if, vlanid_t vlan)
{
	struct zebra_evpn *zevpn;

	/* without filtering a bridge has few instances */
	if (!vlan || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info))
		return zfdb_br_speakers(br_if, vlan).l2;
	zevpn = l2_bound(zebra_l2_bridge_if_vni_find(br_if->info, vlan), br_if, vlan);
	return zevpn ? zevpn : l2_looked_for(br_if, vlan);
}

/* ---- the claims ---- */

/* NULL also once the bridge has ended: another one can have its index */
static struct interface *bridge_of(const struct zfdb_key *key)
{
	struct interface *br_if = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);

	return br_if && br_if->info && zevpn_dev_live_incarnation(key->ifindex) == key->incarnation
		       ? br_if
		       : NULL;
}

static struct zfdb_key key_of(const struct interface *br_if, vlanid_t vlan,
			      const struct ethaddr *mac)
{
	struct zfdb_key key = { .vlan = vlan };

	if (br_if && br_if->ifindex > 0) {
		key.ifindex = br_if->ifindex;
		key.incarnation = zevpn_dev_live_incarnation(br_if->ifindex);
	}
	if (mac)
		key.mac = *mac;
	return key;
}

/* The key of a MAC of the instance: without an incarnation if there is none */
static struct zfdb_key key_at(const struct zevpn_binding *binding, const struct ethaddr *mac)
{
	vni_t vni = binding->kind == ZEVPN_INST_L2 ? binding->inst.l2->vni : binding->inst.l3->vni;
	struct zevpn_facts facts = zevpn_dev_facts(binding->vxlan_if, vni);

	if (facts.gap != ZEVPN_GAP_NONE)
		return (struct zfdb_key){};
	return key_of(facts.br_ifp, facts.fdb_vid, mac);
}

static struct zfdb_br_claim claim_of(const struct zevpn_binding *binding, vni_t vni,
				     const struct interface *br_if)
{
	return (struct zfdb_br_claim){
		.there = true,
		.vni = vni,
		.vxlan = place_in(binding->vxlan_if, br_if),
	};
}

static void claim_device(struct zfdb_br_claim *claim, const struct zevpn_binding *binding,
			 const struct ethaddr *mac)
{
	claim->to = zfdb_dev_wished(binding->vxlan_if, claim->vni, mac, &claim->to_refused);
	claim->is_static = claim->to.is_static;
}

static struct zfdb_br_claim claim_mac(struct zebra_evpn *zevpn, const struct zfdb_key *key,
				      const struct interface *br_if)
{
	struct zfdb_br_claim claim = claim_of(zevpn->binding, zevpn->vni, br_if);
	struct zebra_mac *mac = zevpn->mac_table ? zebra_evpn_mac_lookup(zevpn, &key->mac) : NULL;

	if (!mac)
		return claim;
	claim.frozen = zebra_evpn_mac_frozen(mac);
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		claim.place = ZFDB_DEV_PLACE_LOCAL;
		claim.at = place_in(zebra_evpn_mac_access_port(mac), br_if);
		claim.gateway = CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB);
		claim.peer_static = zebra_evpn_mac_is_static(mac);
		claim.inactive = CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL_INACTIVE);
		if (claim.peer_static)
			claim.goes = zebra_evpn_mac_place(mac);
	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		claim.place = ZFDB_DEV_PLACE_REMOTE;
	}
	if (claim.place == ZFDB_DEV_PLACE_REMOTE || claim.goes.at == ZFDB_PLACE_NETWORK)
		claim_device(&claim, zevpn->binding, &key->mac);
	return claim;
}

static struct zfdb_br_claim claim_router_mac(struct zebra_l3vni *zl3vni, const struct zfdb_key *key,
					     const struct interface *br_if)
{
	struct zfdb_br_claim claim = claim_of(zl3vni->binding, zl3vni->vni, br_if);
	const struct zebra_mac *zrmac;

	zrmac = zl3vni->rmac_table ? zl3vni_rmac_lookup(zl3vni, &key->mac) : NULL;
	if (zrmac && CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE)) {
		claim.place = ZFDB_DEV_PLACE_REMOTE;
		claim_device(&claim, zl3vni->binding, &key->mac);
	}
	return claim;
}

/* ---- what the table asks for ---- */

static int64_t call_now(void *arg)
{
	struct timeval now;

	monotime(&now);
	return (int64_t)now.tv_sec * 1000000 + now.tv_usec;
}

static bool call_device_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return incarnation && zevpn_dev_live_incarnation(ifindex) == incarnation;
}

/* The key of the MAC where the VNI is now, without an incarnation if it is nowhere */
static struct zfdb_key key_of_vni(vni_t vni, const struct ethaddr *mac)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct zebra_l3vni *zl3vni = zevpn ? NULL : zl3vni_lookup(vni);
	const struct zevpn_binding *binding = zevpn ? zevpn->binding
						    : (zl3vni ? zl3vni->binding : NULL);

	return binding ? key_at(binding, mac) : (struct zfdb_key){};
}

/* The place at which the VNI is now has told a remote FIB of the same row of the device */
static bool told_elsewhere(const struct zfdb_key *key, const struct zfdb_br_told *told)
{
	const struct zfdb_key now = key_of_vni(told->vni, &key->mac);
	const struct zfdb_br_obj *obj;

	if (!now.incarnation || zfdb_key_same(&now, key))
		return false;
	obj = zfdb_br_table_find(&br_rows.table, &now);
	return obj && obj->told.what == ZFDB_BR_NET && obj->told.vni == told->vni;
}

/* The one question about a place, whoever is about to write there */
static bool call_holds(void *arg, const struct zfdb_key *key, const struct zfdb_br_place *place)
{
	const struct interface *port = if_lookup_by_index_per_ns(zebra_ns_get(), place->port);
	const struct zfdb_br_place now = place_in(port, bridge_of(key));

	return now.port && now.entered == place->entered;
}

static bool call_no_vlan(void *arg, const struct zfdb_key *key)
{
	const struct interface *br_if = bridge_of(key);

	return br_if && IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info);
}

static void call_wish(void *arg, const struct zfdb_key *key, const struct zfdb_br_told *told,
		      struct zfdb_br_event *send)
{
	const struct interface *br_if = bridge_of(key);
	struct zfdb_br_facts facts = { .stopping = zebra_router_in_shutdown() };
	struct zfdb_br_speakers speakers = {};

	if (br_if) {
		facts.no_vlan = !key->vlan && call_no_vlan(arg, key);
		speakers = zfdb_br_speakers(br_if, key->vlan);
	}
	if (speakers.l2)
		facts.l2 = claim_mac(speakers.l2, key, br_if);
	if (speakers.l3)
		facts.l3 = claim_router_mac(speakers.l3, key, br_if);

	send->wish = zfdb_br_wish(&facts, &send->asleep);
	send->no_vlan = facts.no_vlan;
	send->vxlan[0] = facts.l2.vxlan.port;
	send->vxlan[1] = facts.l3.vxlan.port;
	send->shared = told->what == ZFDB_BR_NET && told_elsewhere(key, told);
}

struct own_walk {
	const struct zfdb_key *key;
	bool found;
};

/* The bridge, its SVI of the VLAN or a macvlan on that has the MAC */
static int device_has_mac(struct interface *ifp, void *arg)
{
	struct own_walk *walk = arg;
	const struct zebra_if *zif = ifp->info;

	if (!zif || ifp->hw_addr_len != ETH_ALEN || memcmp(ifp->hw_addr, &walk->key->mac, ETH_ALEN))
		return ZNS_WALK_CONTINUE;
	if (zif->zif_type == ZEBRA_IF_MACVLAN && zif->link) {
		ifp = zif->link;
		zif = ifp->info;
	}
	if (zif && zif->zif_type == ZEBRA_IF_VLAN && zif->link &&
	    zif->l2info.vl.vid == walk->key->vlan)
		ifp = zif->link;
	walk->found |= ifp->ifindex == walk->key->ifindex;
	return walk->found ? ZNS_WALK_STOP : ZNS_WALK_CONTINUE;
}

/*
 * Whether a local row on the bridge may make room, where no set has a say:
 * one that no device explains. The devices are asked only once such a row was
 * in the way: that is a walk over all of them.
 */
static bool local_goes(const struct zfdb_key *key)
{
	const struct zfdb_br_obj *obj = zfdb_br_table_find(&br_rows.table, key);
	struct own_walk walk = { .key = key };

	if (!obj || obj->last.outcome != ZFDB_BR_REFUSED || obj->last.err)
		return false;
	zebra_ns_ifp_walk_all(device_has_mac, &walk);
	return !walk.found;
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, struct zfdb_br_do *todo)
{
	static const char *const wants[] = { "none", "net", "access", "host", "release", "own" };
	static const char *const asks[] = { "", ", gateway leave", ", gateway on",
					    ", gateway off" };
	const struct zfdb_br_wish *wish = &todo->op.wish;

	if (wish->want == ZFDB_BR_NET || wish->want == ZFDB_BR_ACCESS)
		todo->op.local_goes = local_goes(key);
	/* what the bridge sends to the device finds its row there */
	if (wish->want == ZFDB_BR_NET)
		zfdb_dev_send_first(if_lookup_by_index_per_ns(zebra_ns_get(), wish->port),
				    wish->vni, &key->mac);
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("bridge row of MAC %pEA VLAN %u on %u: %s port %u%s%s, unlearn %u%s",
			   &key->mac, key->vlan, key->ifindex, wants[wish->want], wish->port,
			   wish->sticky ? " sticky" : "", wish->inactive ? " inactive" : "",
			   todo->op.unlearn, asks[todo->op.gateway]);
	return zevpn_req_fdb_br(br_rows.req_class, key, &todo->op, todo->say, todo->n_say);
}

static bool call_own_address(void *arg, const struct zfdb_key *key)
{
	const struct interface *br_if = bridge_of(key);

	return br_if && br_if->hw_addr_len == ETH_ALEN &&
	       !memcmp(br_if->hw_addr, &key->mac, ETH_ALEN);
}

static bool call_keep(void *arg, const struct zfdb_key *key)
{
	const struct interface *br_if = bridge_of(key);
	struct zebra_l3vni *zl3vni;

	if (!br_if || zebra_router_in_shutdown())
		return false;
	zl3vni = zfdb_br_speakers(br_if, key->vlan).l3;
	return zl3vni && zl3vni->rmac_table && zl3vni_rmac_lookup(zl3vni, &key->mac);
}

static void call_read(void *arg, const struct zfdb_key *key)
{
	const struct interface *br_if = bridge_of(key);

	if (br_if && !zebra_router_in_shutdown())
		dplane_fdb_read_specific_mac(zebra_ns_get(), br_if, &key->mac, key->vlan);
}

static void call_host_ends(void *arg, const struct zfdb_key *key, ifindex_t port)
{
	const struct interface *br_if = bridge_of(key);
	struct zebra_evpn *zevpn = br_if ? zfdb_br_speakers(br_if, key->vlan).l2 : NULL;
	struct zebra_mac *mac = zevpn ? zebra_evpn_mac_lookup(zevpn, &key->mac) : NULL;

	if (!mac || !CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) ||
	    CHECK_FLAG(mac->flags, ZEBRA_MAC_IRB) || zebra_evpn_mac_is_static(mac))
		return;
	if (place_in(zebra_evpn_mac_access_port(mac), br_if).port == port)
		zebra_evpn_del_local_mac(zevpn, mac, false);
}

/* No kernel is asked: the index may be another bridge's by now */
static void call_ended(void *arg, const struct zfdb_key *key, const struct zfdb_br_told *told)
{
	bool shared = told->what == ZFDB_BR_NET && told_elsewhere(key, told);
	const struct zfdb_br_operation op = { .wish.want = ZFDB_BR_RELEASE, .words_alone = true };
	struct zfdb_br_say say[ZFDB_BR_SAY_MAX];
	unsigned int n = zfdb_br_last_words(told, shared, say);

	if (n)
		zevpn_req_forget(br_rows.req_class,
				 zevpn_req_fdb_br(br_rows.req_class, key, &op, say, n));
}

static void call_forget(void *arg, uint32_t request)
{
	zevpn_req_forget(br_rows.req_class, request);
}

void zfdb_br_round(bool begins)
{
	br_rows.round = begins ? ++br_rows.rounds : 0;
}

static void take_turn(struct event *event)
{
	zfdb_br_round(true);
	zfdb_table_turn(&br_rows.table);
	zfdb_br_round(false);
}

/* As the device's table: a turn that is due is not planned anew */
static void call_wake_at(void *arg, int64_t when)
{
	int64_t now = call_now(NULL), left = when - now;

	if (event_is_scheduled(br_rows.turn) && br_rows.turn_at <= MAX(when, now))
		return;
	br_rows.turn_at = when;
	event_cancel(&br_rows.turn);
	event_add_timer_msec(zrouter.master, take_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &br_rows.turn);
}

static void call_refused(void *arg, const struct zfdb_key *key, const struct zfdb_br_wish *wish,
			 int err)
{
	const struct interface *br_if = bridge_of(key);

	if (wish->want == ZFDB_BR_OWN && wish->gateway == ZFDB_GW_ASK_OFF) {
		zlog_warn("The kernel refused to delete the own entry of bridge %s for the gateway's MAC %pEA VLAN %u: %s. The bridge goes on delivering the MAC to this node. It is tried again, further ones with this error are counted only",
			  br_if ? br_if->name : "zebra does not have", &key->mac, key->vlan,
			  safe_strerror(err));
		return;
	}
	if (wish->want == ZFDB_BR_OWN) {
		zlog_warn("The kernel refused the own entry of bridge %s for the gateway's MAC %pEA VLAN %u: %s. The bridge does not deliver the MAC to this node. It is tried again, further ones with this error are counted only",
			  br_if ? br_if->name : "zebra does not have", &key->mac, key->vlan,
			  safe_strerror(err));
		return;
	}
	if (wish->want == ZFDB_BR_NONE || wish->want == ZFDB_BR_RELEASE) {
		zlog_warn("The kernel refused to delete the entry of MAC %pEA VLAN %u on bridge %s: %s. It is tried again, further ones with this error are counted only",
			  &key->mac, key->vlan, br_if ? br_if->name : "zebra does not have",
			  safe_strerror(err));
		return;
	}
	zlog_warn("The kernel refused the entry of MAC %pEA VLAN %u on bridge %s to port %s: %s. It is tried again, further ones with this error are counted only",
		  &key->mac, key->vlan, br_if ? br_if->name : "zebra does not have",
		  ifindex2ifname(wish->port, VRF_DEFAULT), safe_strerror(err));
}

static const struct zfdb_br_calls calls = {
	.now = call_now,
	.device_lives = call_device_lives,
	.holds = call_holds,
	.forget = call_forget,
	.wake = zfdb_rows_look,
	.wake_at = call_wake_at,
	.wish = call_wish,
	.no_vlan = call_no_vlan,
	.own_address = call_own_address,
	.send = call_send,
	.keep = call_keep,
	.read = call_read,
	.host_ends = call_host_ends,
	.refused = call_refused,
	.ended = call_ended,
};

static struct zfdb_gw gw_of(const struct zfdb_key *key)
{
	const struct zfdb_br_obj *obj = zfdb_br_table_find(&br_rows.table, key);

	return obj && obj->gw ? *obj->gw : (struct zfdb_gw){};
}

static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const struct dplane_fdb_br *br = dplane_ctx_get_fdb_br(ctx);
	struct zfdb_gw before = gw_of(&br->key), now;

	zfdb_br_table_answer(&br_rows.table, &br->key, id, &br->op.result);
	/* the next step of the set goes by what is known now */
	now = gw_of(&br->key);
	if (now.known != before.known || now.err != before.err || now.there != before.there)
		zsvc_irb_devices_schedule();
}

/* NULL once zebra has ended */
static struct zfdb_table *table_get(void)
{
	if (br_rows.over)
		return NULL;
	if (!br_rows.made) {
		zfdb_br_table_init(&br_rows.table, &calls, NULL);
		br_rows.req_class = zevpn_req_register(answered, NULL);
		zevpn_req_on_room(br_rows.req_class, zfdb_rows_look);
		br_rows.made = true;
	}
	return &br_rows.table;
}

/* ---- the kicks ---- */

void zfdb_br_kick(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac,
		  const struct interface *unlearn, bool read_again)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(br_if, vlan, mac);
	const struct zfdb_br_place place = place_in(unlearn, br_if);

	if (!table || !key.incarnation || is_zero_mac(mac) || is_mcast_mac(mac))
		return;
	zfdb_br_table_kick(table, &key, place.port ? &place : NULL, read_again);
}

void zfdb_br_kick_mac(const struct zevpn_binding *binding, const struct ethaddr *mac,
		      const struct interface *unlearn, bool make)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = binding ? key_at(binding, mac) : (struct zfdb_key){};
	struct zfdb_br_place place = {};

	if (!table || !key.incarnation)
		return;
	if (unlearn)
		place = place_in(unlearn, bridge_of(&key));
	if (make || place.port || zfdb_br_table_find(table, &key))
		zfdb_br_table_kick(table, &key, place.port ? &place : NULL, false);
}

static struct zfdb_key gw_key(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac)
{
	return (struct zfdb_key){
		.ifindex = bridge,
		.incarnation = zevpn_dev_live_incarnation(bridge),
		.vlan = vlan,
		.mac = *mac,
	};
}

bool zfdb_gw_ask(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac,
		 enum zfdb_gw_event_kind word)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = gw_key(bridge, vlan, mac);

	return table && key.incarnation && zfdb_br_table_ask(table, &key, word);
}

const struct zfdb_gw *zfdb_gw_find(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = gw_key(bridge, vlan, mac);
	const struct zfdb_br_obj *obj = table ? zfdb_br_table_find(table, &key) : NULL;

	return obj ? obj->gw : NULL;
}

void zfdb_gw_pass_ends(void)
{
	struct zfdb_table *table = table_get();

	if (table)
		zfdb_br_table_pass_ends(table);
}

unsigned int zfdb_gw_count(void)
{
	struct zfdb_table *table = table_get();

	return table ? zfdb_br_table_gateways(table) : 0;
}

void zfdb_gw_entry_heard(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac,
			 bool there)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = gw_key(br_if->ifindex, vlan, mac);

	if (table)
		zfdb_br_table_entry_heard(table, &key, there);
}

void zfdb_br_write(const struct zevpn_binding *binding, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_at(binding, mac);

	if (table && key.incarnation)
		zfdb_table_write(table, &key);
}

void zfdb_br_send_first(vni_t vni, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of_vni(vni, mac);

	if (table && key.incarnation)
		zfdb_br_table_send_first(table, &key);
}

void zfdb_br_kick_vlan_rows(const struct interface *br_if, vlanid_t vlan)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(br_if, vlan, NULL);

	zfdb_br_listeners_changed();
	if (table && key.incarnation)
		zfdb_table_kick_vni(table, key.ifindex, key.incarnation, key.vlan);
	zneigh_kick_vlan(br_if, vlan);
}

void zfdb_br_kick_bridge(const struct interface *br_if)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(br_if, 0, NULL);

	zfdb_br_listeners_changed();
	if (table && key.incarnation)
		zfdb_table_kick_device(table, key.ifindex, key.incarnation);
	zneigh_kick_bridge(br_if);
}

/* Where zebra has the MAC as one of this node, or that it has it otherwise */
static struct zfdb_br_has has_of(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct zebra_mac *zmac = zebra_evpn_mac_lookup(zevpn, mac);
	const struct interface *port;

	if (!zmac)
		return (struct zfdb_br_has){};
	if (!CHECK_FLAG(zmac->flags, ZEBRA_MAC_LOCAL))
		return (struct zfdb_br_has){ .other = true };
	port = zebra_evpn_mac_access_port(zmac);
	return (struct zfdb_br_has){ .local = true, .port = port ? port->ifindex : 0 };
}

bool zfdb_br_row_heard(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac,
		       const struct zfdb_br_word *word)
{
	const struct zfdb_br_known known = zfdb_br_known(br_if, vlan, mac);
	struct zebra_evpn *zevpn = zfdb_br_listener(br_if, vlan);
	const struct zfdb_br_has has = zevpn ? has_of(zevpn, mac) : (struct zfdb_br_has){};
	enum zfdb_br_heard heard = zfdb_br_heard(word, &known, &has);

	/* what is no host's word leaves zebra and the kernel apart: a row of nobody's too */
	if (heard != ZFDB_BR_HEARD_ECHO && (known.object || (zevpn && heard != ZFDB_BR_HEARD_HOST)))
		zfdb_br_kick(br_if, vlan, mac, 0, heard == ZFDB_BR_HEARD_AGAIN);
	return zevpn && heard == ZFDB_BR_HEARD_HOST;
}

bool zfdb_br_row_gone(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac,
		      const struct interface *port)
{
	const struct zfdb_br_known known = zfdb_br_known(br_if, vlan, mac);
	struct zebra_evpn *zevpn = zfdb_br_listener(br_if, vlan);
	const struct zfdb_br_has has = zevpn ? has_of(zevpn, mac) : (struct zfdb_br_has){};
	bool ends = zfdb_br_heard_end(port->ifindex, &known, &has);

	if (known.object || (has.local && !ends))
		zfdb_br_kick(br_if, vlan, mac, 0, false);
	return ends;
}

const struct zfdb_br_obj *zfdb_br_find_in(const struct interface *br_if, vlanid_t vlan,
					  const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = key_of(br_if, vlan, mac);

	return table ? zfdb_br_table_find(table, &key) : NULL;
}

void zfdb_br_ring(const struct interface *br_if, vlanid_t vlan, const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	const struct zfdb_key key = key_of(br_if, vlan, mac);

	if (table && key.incarnation)
		zfdb_table_heard(table, &key);
}

static void kick_known(struct hash_bucket *bucket, void *arg)
{
	const struct zebra_mac *mac = bucket->data;

	zfdb_br_kick_mac(arg, &mac->macaddr, 0, true);
}

static void kick_all_of(const struct zevpn_binding *binding, void *arg)
{
	struct interface *br_if = arg;
	const struct zebra_if *zif = binding->vxlan_if ? binding->vxlan_if->info : NULL;
	struct hash *macs = binding->kind == ZEVPN_INST_L2 ? binding->inst.l2->mac_table
							   : binding->inst.l3->rmac_table;
	struct zevpn_facts facts;

	if (!zif || zif->brslave_info.br_if != br_if)
		return;
	if (macs)
		hash_iterate(macs, kick_known, (void *)binding);
	zneigh_kick_instance(binding);
	/* copies of rows stand at the new key that nobody has told of */
	if (binding->kind != ZEVPN_INST_L2)
		return;
	facts = zevpn_l2_dev_facts(binding->inst.l2);
	if (facts.gap == ZEVPN_GAP_NONE)
		zfdb_read_hosts(br_if, facts.fdb_vid);
}

/*
 * When a VLAN changes from one VNI to another, the instance that has the VLAN
 * afterwards gets its MAC and neighbor rows and hears the VLAN's hosts, without
 * a route having to change. No promise for the time in which two VNIs share it.
 */
void zfdb_br_kick_vlan(struct interface *br_if, vlanid_t vlan)
{
	struct zfdb_br_speakers has = {};
	const struct interface *svi;

	zfdb_br_kick_vlan_rows(br_if, vlan);
	if (br_if && br_if->info)
		has = zfdb_br_speakers(br_if, vlan);
	if (has.l3)
		kick_all_of(has.l3->binding, br_if);
	if (!has.l2)
		return;
	kick_all_of(has.l2->binding, br_if);
	svi = zvni_map_to_svi(vlan, br_if);
	if (svi && !zebra_evpn_full_read_ahead())
		dplane_neigh_read_for_vlan(zebra_ns_get(), svi);
}

void zfdb_br_filtering_switched(struct interface *br_if)
{
	zfdb_br_kick_bridge(br_if);
	/*
	 * The rows of plain hosts too: they stand at the old VLANs, about which
	 * no message is for an instance any more.
	 */
	zevpn_bindings_each(kick_all_of, br_if);
	/* and those of nobody, which another VLAN than before leads to now */
	zfdb_look_ask();
}

struct zfdb_table *zfdb_br_table(void)
{
	return table_get();
}

unsigned int zfdb_br_out(void)
{
	return zevpn_req_held(br_rows.req_class);
}

struct zfdb_br_known zfdb_br_known(const struct interface *br_if, vlanid_t vlan,
				   const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_of(br_if, vlan, mac);

	if (!table || !key.incarnation)
		return (struct zfdb_br_known){};
	return zfdb_br_table_known(table, &key);
}

const struct zfdb_br_obj *zfdb_br_find(const struct zevpn_binding *binding,
				       const struct ethaddr *mac)
{
	struct zfdb_table *table = table_get();
	struct zfdb_key key = key_at(binding, mac);

	return table && key.incarnation ? zfdb_br_table_find(table, &key) : NULL;
}

/* What a gateway set of this node asks of the row, and what the kernel has of the own entry */
static void gw_show(struct vty *vty, struct json_object *json, const struct zfdb_gw *gw)
{
	static const char *const words[] = { "nothing", "on", "off" };
	static const char *const kernel[] = { "unknown", "in", "out" };
	const int64_t since = monotime(NULL) - gw->since / 1000000;
	struct json_object *json_gw;

	if (json) {
		json_gw = json_object_new_object();
		json_object_string_add(json_gw, "asked", words[gw->word]);
		if (gw->wait)
			json_object_boolean_true_add(json_gw, "waiting");
		json_object_int_add(json_gw, "askedSecondsAgo", since);
		json_object_string_add(json_gw, "kernel", kernel[gw->known]);
		if (gw->err) {
			json_object_int_add(json_gw, "errno", gw->err);
			json_object_string_add(json_gw, "error", safe_strerror(gw->err));
		}
		json_object_object_add(json, "gatewayEntry", json_gw);
		return;
	}
	vty_out(vty, " Gateway's own entry: asked %s %" PRId64 " s ago%s, kernel %s",
		words[gw->word], since, gw->wait ? ", waiting for a step before" : "",
		kernel[gw->known]);
	if (gw->err)
		vty_out(vty, " (%s)", safe_strerror(gw->err));
	vty_out(vty, "\n");
}

void zfdb_br_show(struct vty *vty, struct json_object *json, const struct zevpn_binding *binding,
		  const struct ethaddr *mac)
{
	const struct zfdb_br_obj *obj = zfdb_br_find(binding, mac);
	struct zfdb_shown row = {
		.name = "bridgeRow",
		.whose = "Bridge",
		.obj = obj ? &obj->base : NULL,
	};

	if (obj && obj->last.outcome != ZFDB_BR_OUTCOME_NONE) {
		row.err = obj->last.err;
		/* without an errno it was no write that failed: the row there is not to go */
		row.answer = obj->last.outcome == ZFDB_BR_REFUSED && !row.err
				     ? "localRow"
				     : zfdb_br_outcome_name(obj->last.outcome);
	}
	zfdb_row_show(vty, json, &row);
	if (obj && obj->gw)
		gw_show(vty, json, obj->gw);
}

/* ---- the ends ---- */

void zfdb_br_device_ended(ifindex_t ifindex, int64_t incarnation)
{
	/* another bridge can have the number */
	zfdb_br_listeners_changed();
	if (!br_rows.made)
		return;
	/* the rows went with the bridge, a remote FIB hears that of each */
	zfdb_table_device_ended(&br_rows.table, ifindex, incarnation);
}

void zfdb_br_stop(void)
{
	struct zfdb_table *table = table_get();

	if (table) {
		zfdb_br_round(true);
		zfdb_table_stop(table);
		zfdb_br_round(false);
	}
	event_cancel(&br_rows.turn);
}

void zfdb_br_terminate(void)
{
	event_cancel(&br_rows.turn);
	if (br_rows.made)
		zfdb_table_fini(&br_rows.table);
	br_rows.made = false;
	br_rows.over = true;
}
