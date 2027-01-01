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
#include "zebra/zebra_evpn_addr_look.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_mh.h"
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

	if (!br_if || !br_if->info)
		return NULL;
	if (!IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info))
		return br_if;
	if (!vlan)
		return NULL;
	zebra_l2_uppers_walk(br_if->ifindex, vlan, svi_find, &walk);
	return walk.found;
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

/* The tenant whose VRF the SVI is in, if its L3 instance has the VLAN of it. Asked for each neighbor */
static struct zebra_l3vni *l3_on(const struct interface *svi)
{
	const struct svi_place place = place_of(svi);
	const struct zebra_vrf *zvrf = svi->vrf->info;
	struct zebra_l3vni *zl3vni;

	if (!place_right(&place) || !zvrf || !zvrf->l3vni)
		return NULL;
	zl3vni = zl3vni_lookup(zvrf->l3vni);
	return zl3vni && zl3vni->binding->svi_if == svi && zevpn_has_place(zl3vni->binding)
		       ? zl3vni
		       : NULL;
}

struct zebra_evpn *zneigh_l2_at(const struct interface *svi)
{
	const struct svi_place place = place_of(svi);

	return place_right(&place) ? zfdb_br_listener(place.br_if, place.vlan) : NULL;
}

/* The L2 instance that has the SVI's VLAN, if it uses this SVI. Asked for each neighbor */
static struct zebra_evpn *l2_on(const struct interface *svi)
{
	struct zebra_evpn *zevpn = zneigh_l2_at(svi);

	return zevpn && zebra_evpn_svi(zevpn) == svi ? zevpn : NULL;
}

/* A device that has no bridge domain now may have one that zebra did not look at yet */
static bool first_look_ahead(void)
{
	return !zrouter.mgmt_config_ready || (zebra_evpn_on() && zebra_evpn_full_read_ahead());
}

void zneigh_place_of(const struct interface *ifp, struct zapi_nht_place *place)
{
	const struct interface *svi = ifp;
	const struct zebra_evpn *zevpn;

	memset(place, 0, sizeof(*place));
	if (ifp->info && IS_ZEBRA_IF_MACVLAN(ifp))
		svi = ((const struct zebra_if *)ifp->info)->link;
	zevpn = svi && svi->info ? l2_on(svi) : NULL;
	if (zevpn) {
		place->kind = ZAPI_NHT_PLACE_BD;
		zebra_evpn_name(zevpn, &place->bd);
	} else if (first_look_ahead()) {
		place->kind = ZAPI_NHT_PLACE_UNKNOWN;
	}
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

/* A single VXLAN device has the next hops of all its L3 instances as neighbors */
static void facts_single(struct zneigh_facts *facts, const struct interface *vxlan,
			 const struct ipaddr *ip)
{
	const struct ethaddr *mac = zebra_vxlan_svd_nh_mac(vxlan, ip);

	facts->has_l3 = true;
	if (!mac)
		return;
	facts->next_hop = true;
	facts->next_hop_mac = *mac;
}

/* A MAC that only a peer of its segment has is local too, without a port that can have it */
static bool mac_is_here(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct zebra_mac *zmac = zebra_evpn_mac_lookup(zevpn, mac);

	return zmac && zebra_evpn_mac_place(zmac).at == ZFDB_PLACE_PORT;
}

/*
 * Whether a host with this MAC is at a segment of this node. All that asks how much
 * a host has to say to be here asks this. The answer changes with the place of the
 * MAC: zebra_evpn_process_neigh_on_local_mac_change() asks again then.
 */
static bool host_at_segment(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	struct zebra_mac *zmac = zebra_evpn_mac_lookup(zevpn, mac);

	return zmac && zebra_evpn_mac_is_es_local(zmac);
}

static void facts_l2(struct zneigh_facts *facts, struct zebra_evpn *zevpn, const struct ipaddr *ip,
		     const struct ethaddr *noted, const struct ethaddr *left)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, ip);

	facts->has_l2 = true;
	facts->starting = !rows.start_over;
	facts->service = zevpn->service;
	if (!is_zero_mac(noted)) {
		facts->refused = zebra_evpn_rcv_local_neigh_refusal(zevpn, n, ip, noted);
		facts->refused_mac = *noted;
	}
	if (!n) {
		facts->left_mac = *left;
		facts->here = !is_zero_mac(left) && mac_is_here(zevpn, left);
		return;
	}
	if (zebra_evpn_neigh_is_local(n))
		facts->kind = ZNEIGH_KIND_LOCAL;
	else if (zebra_evpn_neigh_is_remote(n))
		facts->kind = ZNEIGH_KIND_REMOTE;
	facts->gateway = n->now.who == ZADDR_GATEWAY;
	facts->frozen = zebra_evpn_neigh_frozen(n);
	facts->peer_active = n->now.peer_active;
	facts->peer_proxy = n->now.peer_proxy;
	facts->active = !zebra_evpn_neigh_is_silent(n);
	facts->router = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	facts->mac = n->emac;
	facts->before = n->heard;
	facts->here = facts->kind == ZNEIGH_KIND_REMOTE && mac_is_here(zevpn, &n->emac);
	facts->peers_mac = zebra_evpn_rcv_neigh_static(zevpn, n);
	facts->kernel_vouches = zrouter.zav.neigh_mark;
	facts->bound = zebra_evpn_rcv_neigh_bound(zevpn, n);
	facts->claimed = zebra_evpn_rcv_neigh_claimed(zevpn, n);
	facts->at_segment = n->mac && zebra_evpn_mac_is_es_local(n->mac);
	facts->asks = !zebra_evpn_neigh_is_static(n) && zaddr_host_unheard(n);
	facts->unheard = zebra_evpn_neigh_is_static(n) && zebra_evpn_neigh_is_silent(n);
	facts->in_reach = zaddr_host_in_reach(n);
	facts->elsewhere = n->host == ZADDR_HOST_ANSWERED && !zaddr_host_answers(n);
	facts->announced = n->host == ZADDR_HOST_CLAIMED || n->host == ZADDR_HOST_CONTESTS;
	facts->shared = zaddr_host_is_shared(n);
	facts->question = n->ask.state == ZASK_TURN ? n->ask.number : 0;
	facts->questioned = n->ask.state == ZASK_TURN || n->ask.state == ZASK_OUT;
}

/* ---- what the table asks for ---- */

static struct zneigh_facts call_facts(void *arg, const struct zfdb_key *key,
				      const struct ethaddr *noted, const struct ethaddr *left)
{
	const struct interface *svi = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);
	struct zneigh_facts facts = { .stopping = zebra_router_in_shutdown() };
	struct zebra_evpn *zevpn;

	/* another device can have the index by now */
	if (!svi || zevpn_dev_live_incarnation(key->ifindex) != key->incarnation)
		return facts;
	if (IS_ZEBRA_IF_VXLAN(svi)) {
		facts_single(&facts, svi, &key->ip);
		return facts;
	}
	facts_l3(&facts, svi, &key->ip);
	zevpn = zneigh_claim(&facts) == ZNEIGH_OWNER_L3 ? NULL : l2_on(svi);
	if (zevpn)
		facts_l2(&facts, zevpn, &key->ip, noted, left);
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
	uint32_t request;

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("neighbor row of %pIA on %u: %s MAC %pEA%s, refused MAC %pEA", &key->ip,
			   key->ifindex, wants[wish->want], &wish->mac,
			   wish->router ? " router" : "", &wish->refused);
	request = zevpn_req_neigh(rows.req_class, key, wish);
	if (request && wish->question)
		zaddr_question_sent(wish->question);
	return request;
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

static void call_question_over(void *arg, const struct zfdb_key *key, uint32_t question,
			       const struct zfdb_dev_result *result)
{
	const struct interface *svi = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);
	struct zebra_evpn *zevpn = svi ? l2_on(svi) : NULL;
	enum zask_event event = ZASK_EV_LEFT;

	if (!zevpn)
		return;
	if (!result || zfdb_dev_failed(result->outcome) || result->unasked)
		event = ZASK_EV_FAILED;
	else if (result->questioned)
		event = ZASK_EV_SENT;
	zaddr_question_over(zevpn, &key->ip, question, event);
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
	.question_over = call_question_over,
};

static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const struct dplane_neigh_set *op = dplane_ctx_get_neigh_set(ctx);

	if (op->wish.question)
		zaddr_question_ended(op->wish.question);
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

void zneigh_kick_on(const struct interface *svi, const struct ipaddr *ip)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(svi, ip);

	if (table && key.incarnation)
		zneigh_table_kick(table, &key);
}

void zneigh_kick(const struct zevpn_binding *binding, const struct ipaddr *ip)
{
	zneigh_kick_on(binding->svi_if, ip);
}

void zneigh_refused(const struct zevpn_binding *binding, const struct ipaddr *ip,
		    const struct ethaddr *mac)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(binding->svi_if, ip);

	if (table && key.incarnation)
		zneigh_table_note(table, &key, mac);
}

void zneigh_given_up(const struct zevpn_binding *binding, const struct ipaddr *ip,
		     const struct ethaddr *mac)
{
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(binding->svi_if, ip);

	if (table && key.incarnation)
		zneigh_table_give_up(table, &key, mac);
}

static void kick_all_on(const struct zevpn_binding *binding, const struct interface *svi)
{
	struct zebra_neigh *n;

	if (binding->kind == ZEVPN_INST_L2)
		frr_each (zebra_neigh_db, binding->inst.l2->neigh_table, n)
			zneigh_kick_on(svi, &n->ip);
	else
		frr_each (zebra_neigh_db, binding->inst.l3->nh_table, n)
			zneigh_kick_on(svi, &n->ip);
}

void zneigh_kick_instance(const struct zevpn_binding *binding)
{
	const struct interface *svi = binding->svi_if;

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
	if (!br_if)
		return;
	kick_rows_on(br_if);
	zebra_l2_uppers_walk_all(br_if->ifindex, kick_svi_of, (void *)br_if);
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
	const struct zfdb_key key = key_on(binding->svi_if, ip);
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

/* What the L2 instance makes of the row, host: what that says of the one in it */
static void news(struct zebra_evpn *zevpn, struct interface *ifp, const struct ipaddr *ip,
		 const struct zneigh_row *row, enum zneigh_news what, enum zaddr_host host)
{
	switch (what) {
	case ZNEIGH_NEWS_NONE:
		break;
	case ZNEIGH_NEWS_ANSWERED:
	case ZNEIGH_NEWS_NOT_ACTIVE:
		zebra_evpn_local_neigh_update(zevpn, ifp, ip, &row->mac, row->router, host,
					      zneigh_row_spoke(row));
		break;
	case ZNEIGH_NEWS_GONE:
		zebra_evpn_neigh_del_ip(zevpn, ip);
		break;
	case ZNEIGH_NEWS_NO_ANSWER:
		zaddr_host_answers_not(zevpn, ip, row->whose != ZNEIGH_NOBODYS);
		break;
	}
}

/* The next message is compared with it */
static void note_heard(struct zebra_evpn *zevpn, const struct ipaddr *ip,
		       const struct zneigh_row *row)
{
	struct zebra_neigh *n = zebra_evpn_neigh_lookup(zevpn, ip);

	if (n)
		n->heard = *row;
}

void zneigh_row_heard(struct interface *ifp, const struct ipaddr *ip, const struct zneigh_row *told)
{
	static const struct ethaddr none;
	static const struct zneigh_row no_row;
	/* why nobody has the address any more is news of the host, for the rest it is no row */
	const struct zneigh_row *row = told->whose == ZNEIGH_NOBODYS ? &no_row : told;
	enum zneigh_news what = ZNEIGH_NEWS_NONE;
	const struct zneigh_obj *obj;
	enum zaddr_host host;
	struct zfdb_table *table = zneigh_table();
	const struct zfdb_key key = key_on(ifp, ip);
	struct zneigh_facts facts = {};
	const struct zebra_neigh *n;
	struct zebra_evpn *zevpn;

	if (!table || !key.incarnation)
		return;
	if (IS_ZEBRA_IF_VXLAN(ifp)) {
		/* the next hops on a single device, there are no hosts */
		zneigh_table_heard(table, &key, row, NULL);
		return;
	}
	if (!place_of(ifp).br_if)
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
		zaddr_take_turn(zevpn, ip);
		facts_l2(&facts, zevpn, ip, &none, &row->mac);
		if (row->whose != ZNEIGH_NOBODYS)
			facts.at_segment = host_at_segment(zevpn, &row->mac);
		/* the bridge tells of the host's MAC before the SVI hears the host */
		if ((row->whose == ZNEIGH_REMOTE || row->whose == ZNEIGH_SYNC) &&
		    facts.kind == ZNEIGH_KIND_REMOTE && memcmp(&row->mac, &facts.mac, ETH_ALEN))
			facts.said_here = mac_is_here(zevpn, &row->mac);
		obj = zneigh_table_find(table, &key);
		if (zneigh_is_old(&facts, row, obj))
			return;
		what = zneigh_news(&facts, told, obj);
		n = zebra_evpn_neigh_lookup(zevpn, ip);
		host = zneigh_host_word(&facts, row, obj, what, n ? n->host : ZADDR_HOST_NONE);
		/* before the news, which can ask for it, and for an entry that they make */
		note_heard(zevpn, ip, row);
		news(zevpn, ifp, ip, row, what, host);
		note_heard(zevpn, ip, row);
	}
	/*
	 * The news change what the tables have, and what they change is kicked by
	 * itself. The row is compared with the wish of now all the same: compared
	 * with the one from before it would be sent for once more for nothing.
	 */
	zneigh_table_heard(table, &key, row, what == ZNEIGH_NEWS_NONE ? &facts : NULL);
}

void zneigh_svi_deleted(struct interface *svi)
{
	struct zebra_evpn *zevpn = l2_on(svi);

	/* what the table of the rows has of the device ended with its record */
	if (zevpn)
		zebra_evpn_neigh_hosts_end(zevpn, svi->ifindex);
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
	zaddr_terminate();
	event_cancel(&rows.turn);
	if (rows.made)
		zfdb_table_fini(&rows.table);
	rows.made = false;
	rows.over = true;
}
