// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbor rows of SVIs and zebra's tables, see zebra_evpn_neigh_wire.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/monotime.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vxlan_private.h"

static struct {
	struct zfdb_table table;
	bool made;
	/* zebra has ended, the last kicks of its tables find nothing */
	bool over;
	/* the time in which rows of an earlier zebra wait for a route */
	bool start_over;
	uint8_t req_class;
	struct event *turn;
	/* the time turn is planned for */
	int64_t turn_at;
} rows;

/* ---- the SVI of a bridge's VLAN, up or not ---- */

struct svi_place {
	/* NULL: the device is no SVI */
	const struct interface *br_if;
	vlanid_t vlan;
};

static struct svi_place place_of(const struct interface *svi)
{
	const struct zebra_if *zif = svi->info;

	if (!zif)
		return (struct svi_place){};
	if (IS_ZEBRA_IF_BRIDGE(svi))
		return (struct svi_place){ .br_if = svi };
	if (!IS_ZEBRA_IF_VLAN(svi) || !zif->link || !zif->link->info ||
	    !IS_ZEBRA_IF_BRIDGE(zif->link))
		return (struct svi_place){};
	return (struct svi_place){ .br_if = zif->link, .vlan = zif->l2info.vl.vid };
}

struct svi_walk {
	const struct interface *br_if;
	vlanid_t vlan;
	const struct interface *found;
};

static int svi_find(struct interface *ifp, void *arg)
{
	struct svi_walk *walk = arg;
	const struct zebra_if *zif = ifp->info;

	if (!zif || zif->zif_type != ZEBRA_IF_VLAN || zif->link != walk->br_if ||
	    zif->l2info.vl.vid != walk->vlan)
		return ZNS_WALK_CONTINUE;
	walk->found = ifp;
	return ZNS_WALK_STOP;
}

/* The SVI of the VLAN, that of a bridge that does not filter is the bridge */
static const struct interface *svi_at(const struct interface *br_if, vlanid_t vlan)
{
	struct svi_walk walk = { .br_if = br_if, .vlan = vlan };
	/* the addresses of an instance come one behind the other */
	static ifindex_t last;
	struct interface *ifp;

	if (!br_if || !br_if->info)
		return NULL;
	if (!IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info))
		return br_if;
	if (!vlan)
		return NULL;
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), last);
	if (ifp && svi_find(ifp, &walk) == ZNS_WALK_STOP)
		return ifp;
	zebra_ns_ifp_walk_all(svi_find, &walk);
	last = walk.found ? walk.found->ifindex : IFINDEX_INTERNAL;
	return walk.found;
}

static const struct interface *svi_of(const struct zevpn_binding *binding)
{
	vni_t vni = binding->kind == ZEVPN_INST_L2 ? binding->inst.l2->vni : binding->inst.l3->vni;
	struct zevpn_facts facts = zevpn_dev_facts(binding->vxlan_if, vni);

	return facts.gap == ZEVPN_GAP_NONE ? svi_at(facts.br_ifp, facts.fdb_vid) : NULL;
}

/* Without an incarnation if there is no such device */
static struct zfdb_key key_on(const struct interface *svi, const struct ipaddr *ip)
{
	if (!svi || svi->ifindex <= 0)
		return (struct zfdb_key){};
	return zneigh_key(svi->ifindex, zevpn_dev_live_incarnation(svi->ifindex), ip);
}

/* ---- the facts ---- */

/* An SVI that can have a neighbor of an instance: a bridge that filters needs a VLAN, no other has one */
static bool place_right(const struct svi_place *place)
{
	return place->br_if && place->br_if->info &&
	       IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)place->br_if->info) ==
		       !!place->vlan;
}

/* The tenant whose VRF the SVI is in, if its VNI is on the SVI's VLAN. Asked for each neighbor */
static struct zebra_l3vni *l3_on(const struct interface *svi)
{
	const struct svi_place place = place_of(svi);
	const struct zebra_vrf *zvrf = svi->vrf->info;
	struct zebra_l3vni *zl3vni;

	if (!place_right(&place) || !zvrf || !zvrf->l3vni)
		return NULL;
	zl3vni = zl3vni_lookup(zvrf->l3vni);
	return zl3vni && zebra_vxlan_bound_via(zl3vni->binding->vxlan_if, zl3vni->vni, place.br_if,
					       place.vlan)
		       ? zl3vni
		       : NULL;
}

/*
 * The L2 instances that were found by a look through all of them, for a VLAN
 * whose VNI the bridge's table does not name: it keeps one VNI of a VLAN, and
 * none any more once that has left, whoever else is there. Most VLANs without
 * a VNI are in no instance at all, and each of their neighbors asks. So what
 * was found is kept until somebody tells that who has a VLAN has changed.
 */
#define LOOKS_KEPT 4096

static struct {
	/* it grows with each change, what was found before counts no more */
	uint64_t change;
	struct {
		uint64_t change;
		ifindex_t br_ifindex;
		vlanid_t vlan;
		/* 0: there is none */
		vni_t vni;
	} kept[LOOKS_KEPT];
} looks = { .change = 1 };

static struct zebra_evpn *l2_bound(vni_t vni, const struct svi_place *place)
{
	struct zebra_evpn *zevpn = vni ? zebra_evpn_lookup(vni) : NULL;

	return zevpn && zebra_vxlan_bound_via(zevpn->binding->vxlan_if, vni, place->br_if,
					      place->vlan)
		       ? zevpn
		       : NULL;
}

static struct zebra_evpn *l2_looked_for(const struct svi_place *place)
{
	ifindex_t br_ifindex = place->br_if->ifindex;
	__typeof__(looks.kept[0]) *kept =
		&looks.kept[(br_ifindex * 31U + place->vlan) % LOOKS_KEPT];
	struct zebra_evpn *zevpn;

	if (kept->change == looks.change && kept->br_ifindex == br_ifindex &&
	    kept->vlan == place->vlan) {
		zevpn = l2_bound(kept->vni, place);
		if (zevpn || !kept->vni)
			return zevpn;
	}
	zevpn = zfdb_br_speakers(place->br_if, place->vlan).l2;
	kept->change = looks.change;
	kept->br_ifindex = br_ifindex;
	kept->vlan = place->vlan;
	kept->vni = zevpn ? zevpn->vni : 0;
	return zevpn;
}

/* The L2 instance on the SVI's VLAN. Asked for each neighbor */
static struct zebra_evpn *l2_on(const struct interface *svi)
{
	const struct svi_place place = place_of(svi);
	struct zebra_evpn *zevpn;

	if (!place_right(&place))
		return NULL;
	/* such a bridge has few instances */
	if (!place.vlan)
		return zfdb_br_speakers(place.br_if, 0).l2;
	zevpn = l2_bound(zebra_l2_bridge_if_vni_find(place.br_if->info, place.vlan), &place);
	return zevpn ? zevpn : l2_looked_for(&place);
}

static void facts_l3(struct zneigh_facts *facts, const struct interface *svi,
		     const struct ipaddr *ip)
{
	struct zebra_l3vni *zl3vni = l3_on(svi);
	const struct zebra_neigh *nh = zl3vni ? zl3vni_nh_lookup(zl3vni, ip) : NULL;

	facts->has_l3 = !!zl3vni;
	if (!nh)
		return;
	facts->next_hop = true;
	facts->next_hop_mac = nh->emac;
}

static void facts_l2(struct zneigh_facts *facts, struct zebra_evpn *zevpn, const struct ipaddr *ip,
		     const struct ethaddr *noted)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, ip);

	facts->has_l2 = true;
	if (!is_zero_mac(noted)) {
		facts->refused = zebra_evpn_rcv_local_neigh_refusal(zevpn, n, ip, noted);
		facts->refused_mac = *noted;
	}
	if (!n)
		return;
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
		facts->kind = ZNEIGH_KIND_LOCAL;
	else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
		facts->kind = ZNEIGH_KIND_REMOTE;
	facts->gateway = CHECK_FLAG(n->flags, ZEBRA_NEIGH_IRB);
	facts->frozen = zebra_evpn_neigh_frozen(n);
	facts->peer_active = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
	facts->peer_proxy = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_PROXY);
	facts->active = !CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE);
	facts->router = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	facts->mac = n->emac;
}

/* ---- what the table asks for ---- */

static struct zneigh_facts call_facts(void *arg, const struct zfdb_key *key,
				      const struct ethaddr *noted)
{
	const struct interface *svi = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);
	struct zneigh_facts facts = {};
	struct zebra_evpn *zevpn;

	/* another device can have the index by now */
	if (!svi || zevpn_dev_live_incarnation(key->ifindex) != key->incarnation)
		return facts;
	facts_l3(&facts, svi, &key->ip);
	zevpn = zneigh_claim(&facts) == ZNEIGH_OWNER_L3 ? NULL : l2_on(svi);
	if (zevpn)
		facts_l2(&facts, zevpn, &key->ip, noted);
	return facts;
}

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

static bool call_start_over(void *arg)
{
	return rows.start_over;
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish)
{
	static const char *const wants[] = { "none", "the kernel's own", "remote", "synchronized",
					     "empty" };

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("neighbor row of %pIA on %u: %s MAC %pEA%s, refused MAC %pEA", &key->ip,
			   key->ifindex, wants[wish->want], &wish->mac,
			   wish->router ? " router" : "", &wish->refused);
	return zevpn_req_neigh(rows.req_class, key, wish);
}

static void call_forget(void *arg, uint32_t request)
{
	zevpn_req_forget(rows.req_class, request);
}

static void take_turn(struct event *event)
{
	zfdb_br_round(true);
	zfdb_table_turn(&rows.table);
	zfdb_br_round(false);
}

/* As the device's table: a turn that is due is not planned anew */
static void call_wake_at(void *arg, int64_t when)
{
	int64_t now = call_now(NULL), left = when - now;

	if (event_is_scheduled(rows.turn) && rows.turn_at <= MAX(when, now))
		return;
	rows.turn_at = when;
	event_cancel(&rows.turn);
	event_add_timer_msec(zrouter.master, take_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &rows.turn);
}

static void call_refused(void *arg, const struct zfdb_key *key, const struct zneigh_wish *wish,
			 int err)
{
	const struct interface *svi = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);

	zlog_warn("The kernel refused the neighbor %pIA MAC %pEA on %s: %s. It is tried again, further ones with this error are counted only",
		  &key->ip, &wish->mac, svi ? svi->name : "a device zebra does not have",
		  safe_strerror(err));
}

static const struct zneigh_calls calls = {
	.now = call_now,
	.device_lives = call_device_lives,
	.forget = call_forget,
	.wake = zfdb_rows_look,
	.wake_at = call_wake_at,
	.facts = call_facts,
	.start_over = call_start_over,
	.send = call_send,
	.refused = call_refused,
};

static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const struct dplane_neigh_set *op = dplane_ctx_get_neigh_set(ctx);

	zneigh_table_answer(&rows.table, &op->key, id, &op->result);
}

struct zfdb_table *zneigh_table(void)
{
	if (rows.over)
		return NULL;
	if (!rows.made) {
		zneigh_table_init(&rows.table, &calls, NULL);
		rows.req_class = zevpn_req_register(answered, NULL);
		zevpn_req_on_room(rows.req_class, zfdb_rows_look);
		rows.made = true;
	}
	return &rows.table;
}

unsigned int zneigh_out(void)
{
	return zevpn_req_held(rows.req_class);
}

/* ---- the kicks ---- */

bool zneigh_has_svi(const struct zevpn_binding *binding)
{
	return !!svi_of(binding);
}

void zneigh_kick_on(const struct interface *svi, const struct ipaddr *ip)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(svi, ip);

	if (table && key.incarnation)
		zneigh_table_kick(table, &key);
}

void zneigh_kick(const struct zevpn_binding *binding, const struct ipaddr *ip)
{
	zneigh_kick_on(svi_of(binding), ip);
}

void zneigh_refused(const struct zevpn_binding *binding, const struct ipaddr *ip,
		    const struct ethaddr *mac)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(svi_of(binding), ip);

	if (table && key.incarnation)
		zneigh_table_note(table, &key, mac);
}

void zneigh_given_up(const struct zevpn_binding *binding, const struct ipaddr *ip,
		     const struct ethaddr *mac)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(svi_of(binding), ip);

	if (table && key.incarnation)
		zneigh_table_give_up(table, &key, mac);
}

static void kick_all_on(const struct zevpn_binding *binding, const struct interface *svi)
{
	struct zebra_neigh *n;

	if (binding->kind == ZEVPN_INST_L2)
		frr_each (zebra_neigh_db, binding->inst.l2->neigh_table, n) {
			zebra_evpn_neigh_remote_settle(n, true);
			zneigh_kick_on(svi, &n->ip);
		}
	else
		frr_each (zebra_neigh_db, binding->inst.l3->nh_table, n)
			zneigh_kick_on(svi, &n->ip);
}

void zneigh_kick_instance(const struct zevpn_binding *binding)
{
	const struct interface *svi = svi_of(binding);

	looks.change++;
	if (svi)
		kick_all_on(binding, svi);
}

static void kick_rows_on(const struct interface *svi)
{
	struct zfdb_table *table = zneigh_table();
	static const struct ipaddr none;
	const struct zfdb_key key = key_on(svi, &none);

	if (table && key.incarnation)
		zfdb_table_kick_device(table, key.ifindex, key.incarnation);
}

void zneigh_kick_vlan(const struct interface *br_if, vlanid_t vlan)
{
	const struct interface *svi = svi_at(br_if, vlan);

	looks.change++;
	if (svi)
		kick_rows_on(svi);
}

static int kick_svi_of(struct interface *ifp, void *arg)
{
	if (IS_ZEBRA_IF_VLAN(ifp) && place_of(ifp).br_if == arg)
		kick_rows_on(ifp);
	return ZNS_WALK_CONTINUE;
}

void zneigh_kick_bridge(const struct interface *br_if)
{
	looks.change++;
	if (!br_if)
		return;
	kick_rows_on(br_if);
	zebra_ns_ifp_walk_all(kick_svi_of, (void *)br_if);
}

void zneigh_svi_changed(const struct interface *svi)
{
	const struct zebra_l3vni *zl3vni = l3_on(svi);
	const struct zebra_evpn *zevpn = l2_on(svi);

	kick_rows_on(svi);
	if (zevpn)
		kick_all_on(zevpn->binding, svi);
	if (zl3vni)
		kick_all_on(zl3vni->binding, svi);
}

/* ---- the show ---- */

void zneigh_show(struct vty *vty, struct json_object *json, const struct zevpn_binding *binding,
		 const struct ipaddr *ip)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(svi_of(binding), ip);
	const struct zneigh_obj *obj = NULL;
	struct zfdb_shown row = {
		.name = "kernelRow",
		.whose = "Kernel",
	};

	if (table && key.incarnation)
		obj = zneigh_table_find(table, &key);
	if (obj) {
		row.obj = &obj->base;
		if (obj->last.outcome != ZFDB_DEV_OUTCOME_NONE) {
			row.answer = zfdb_dev_outcome_name(obj->last.outcome);
			row.err = obj->last.err;
		}
	}
	zfdb_row_show(vty, json, &row);
}

/* ---- the messages ---- */

/* What the L2 instance makes of the row */
static void news(struct zebra_evpn *zevpn, struct interface *ifp, const struct ipaddr *ip,
		 const struct zneigh_row *row, bool local_inactive, enum zneigh_news what)
{
	switch (what) {
	case ZNEIGH_NEWS_NONE:
		break;
	case ZNEIGH_NEWS_HOST:
		zebra_evpn_local_neigh_update(zevpn, ifp, ip, &row->mac, row->router,
					      local_inactive);
		break;
	case ZNEIGH_NEWS_ANSWERED:
		zebra_evpn_local_neigh_update(zevpn, ifp, ip, &row->mac, row->router, false);
		break;
	case ZNEIGH_NEWS_NOT_ACTIVE:
		zebra_evpn_local_neigh_update(zevpn, ifp, ip, &row->mac, row->router, true);
		break;
	case ZNEIGH_NEWS_GONE:
		zebra_evpn_neigh_del_ip(zevpn, ip);
		break;
	}
}

void zneigh_row_heard(struct interface *ifp, const struct ipaddr *ip, const struct zneigh_row *row,
		      bool local_inactive)
{
	static const struct ethaddr none;
	enum zneigh_news what = ZNEIGH_NEWS_NONE;
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(ifp, ip);
	struct zneigh_facts facts = {};
	const struct zneigh_obj *obj;
	struct zebra_evpn *zevpn;

	if (!table || !key.incarnation || !place_of(ifp).br_if)
		return;
	facts_l3(&facts, ifp, ip);
	zevpn = zneigh_claim(&facts) == ZNEIGH_OWNER_L3 ? NULL : l2_on(ifp);
	if (zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug("neighbor %pIA on %s(%u), L2-VNI %u: MAC %pEA state 0x%x%s%s%s%s",
				   ip, ifp->name, ifp->ifindex, zevpn->vni, &row->mac, row->state,
				   row->whose == ZNEIGH_NOBODYS ? " gone" : "",
				   row->whose == ZNEIGH_REMOTE ? " remote" : "",
				   row->synced ? " peer_sync" : "", row->router ? " router" : "");
		/* a gateway set that is to take the address or the MAC has it first */
		if (row->whose != ZNEIGH_NOBODYS)
			zebra_evpn_adv_settle(zevpn);
		facts_l2(&facts, zevpn, ip, &none);
		/* what is known of the row matters for a synchronized one alone */
		obj = row->whose == ZNEIGH_SYNC ? zneigh_table_find(table, &key) : NULL;
		what = zneigh_news(&facts, row, obj);
		news(zevpn, ifp, ip, row, local_inactive, what);
	}
	/*
	 * The news change what the tables have, and what they change is kicked by
	 * itself. The row is compared with the wish of now all the same: compared
	 * with the one from before it would be sent for once more for nothing.
	 */
	zneigh_table_heard(table, &key, row, what == ZNEIGH_NEWS_NONE ? &facts : NULL);
}

/* ---- the ends ---- */

void zneigh_start_ends(void)
{
	struct zfdb_table *table = zneigh_table();

	rows.start_over = true;
	if (table)
		zfdb_table_kick_asleep(table);
}

void zneigh_device_ended(ifindex_t ifindex, int64_t incarnation)
{
	/* another bridge can have the number */
	looks.change++;
	if (rows.made)
		zfdb_table_device_ended(&rows.table, ifindex, incarnation);
}

void zneigh_stop(void)
{
	struct zfdb_table *table = zneigh_table();

	if (table)
		zfdb_table_stop(table);
	event_cancel(&rows.turn);
}

void zneigh_terminate(void)
{
	event_cancel(&rows.turn);
	if (rows.made)
		zfdb_table_fini(&rows.table);
	rows.made = false;
	rows.over = true;
}
