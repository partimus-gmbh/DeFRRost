// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FDB next hops and groups of Ethernet segments, from zebra's tables to the
 * dataplane.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/linklist.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg_number.h"
#include "zebra/zebra_evpn_nhg_wire.h"
#include "zebra/zebra_router.h"

DEFINE_MTYPE_STATIC(ZEBRA, L2_NH, "L2 nexthop");

static int peer_nh_cmp(const struct zebra_evpn_l2_nh *a, const struct zebra_evpn_l2_nh *b)
{
	return ipaddr_cmp(&a->vtep_ip, &b->vtep_ip);
}

DECLARE_RBTREE_UNIQ(peer_nhs, struct zebra_evpn_l2_nh, item, peer_nh_cmp);
DECLARE_DLIST(zebra_evpn_nh_peers, struct zebra_evpn_es_vtep, nh_item);

static struct {
	struct znh_tables tables;
	bool made;
	/* zebra has ended, the last changes of its tables find nothing */
	bool over;
	uint8_t req_class;
	struct event *turn;
	/* the time turn is planned for */
	int64_t turn_at;
	/* who has which number, written here alone */
	struct znh_numbers numbers;
	bool none_left_told;
	/* the next hops that a peer has, by its address */
	struct peer_nhs_head peers;
} nhs;

static struct znh_tables *tables_get(void);

/* ---- the numbers ---- */

/* 0 if all are in use */
static uint32_t number_take(enum znh_what kind)
{
	uint32_t number = znh_number_take(&nhs.numbers, kind);

	if (!number && !nhs.none_left_told) {
		zlog_warn(
			"No number is left for a nexthop or a nexthop group of an Ethernet segment. Frames to its hosts are flooded");
		nhs.none_left_told = true;
	}
	return number;
}

/* ---- the wishes ---- */

static bool number_is_group(uint32_t number)
{
	return CHECK_FLAG(number, EVPN_NHG_ID_TYPE_BIT);
}

/* The peers that may be named, in the order of their addresses */
static void group_wish(const struct zebra_evpn_es_group *group, struct znh_wish *wish)
{
	const struct zebra_evpn_es_vtep *es_vtep;
	const struct ipaddr *to = NULL;
	const struct listnode *node;
	enum evpn_es_answer answer;

	if (group->of_fwd) {
		to = zebra_evpn_es_fwd_to(group->of_fwd, &answer);
		if (!to)
			return;
	}
	for (ALL_LIST_ELEMENTS_RO(group->of_es->es_vtep_list, node, es_vtep))
		if (es_vtep->nh && (!to || ipaddr_is_same(&es_vtep->vtep_ip, to)) &&
		    znh_named(&nhs.tables, es_vtep->nh->nh_id))
			znh_wish_member(wish, es_vtep->nh->nh_id);
}

static void call_wish(void *arg, uint32_t number, void *owner, struct znh_wish *wish)
{
	const struct zebra_evpn_l2_nh *nh = owner;

	if (zebra_router_in_shutdown())
		return;
	if (number_is_group(number)) {
		group_wish(owner, wish);
		return;
	}
	wish->what = ZNH_HOP;
	wish->gateway = nh->vtep_ip;
}

/* ---- who follows ---- */

/* hop: a next hop that is another one now, whatever the group was sent. 0: none is */
static void group_follow(struct zebra_evpn_es_group *group, uint32_t hop)
{
	struct znh_wish wish = {};

	if (group->nhg_id && !hop) {
		znh_changed(&nhs.tables, group->nhg_id);
		return;
	}
	if (!tables_get() || zebra_router_in_shutdown())
		return;
	group_wish(group, &wish);
	if (!group->nhg_id) {
		if (wish.what == ZNH_NONE)
			return;
		group->nhg_id = number_take(ZNH_GROUP);
		if (group->nhg_id)
			znh_want(&nhs.tables, ZNH_GROUP, group->nhg_id, group);
		return;
	}
	for (unsigned int i = 0; i < wish.n; i++)
		if (wish.members[i] == hop) {
			znh_kick(&nhs.tables, group->nhg_id);
			return;
		}
	znh_changed(&nhs.tables, group->nhg_id);
}

static void segment_follows(struct zebra_evpn_es *es, uint32_t hop)
{
	struct zebra_evpn_es_fwd *fwd;
	struct listnode *node;

	group_follow(&es->group, hop);
	for (ALL_LIST_ELEMENTS_RO(es->fwd_list, node, fwd))
		group_follow(&fwd->group, hop);
}

/* The port goes in front of the group's end, and the MACs' rows are due */
static void group_turned(struct zebra_evpn_es_group *group)
{
	struct zebra_mac *mac;
	struct listnode *node;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s nhg %u may %sbe named", group->of_es->esi_str, group->nhg_id,
			   zebra_evpn_group_number(group) ? "" : "not ");
	if (!group->of_fwd)
		zebra_evpn_es_port_sync(group->of_es, __func__);
	for (ALL_LIST_ELEMENTS_RO(group->of_es->mac_list, node, mac))
		if (zebra_evpn_mac_group(mac) == group)
			zebra_evpn_mac_fwd_changed(mac);
}

static void call_turned(void *arg, uint32_t number, void *owner)
{
	struct zebra_evpn_l2_nh *nh = owner;
	struct zebra_evpn_es_vtep *es_vtep;

	if (!owner)
		return;
	if (number_is_group(number)) {
		group_turned(owner);
		return;
	}
	frr_each (zebra_evpn_nh_peers, &nh->peers, es_vtep)
		segment_follows(es_vtep->es, number);
}

/* ---- what the tables ask for ---- */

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

static uint32_t call_send(void *arg, uint32_t number, const struct znh_operation *op)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("nexthop%s %u: %s, %u members, VTEP %pIA%s",
			   number_is_group(number) ? " group" : "", number,
			   op->wish.what == ZNH_NONE ? "none wished" : "wished", op->wish.n,
			   &op->wish.gateway, op->leave ? ", another thing may go" : "");
	if (op->wish.what == ZNH_NONE)
		znh_number_event(&nhs.numbers, number, ZNH_NUMBER_EV_END_SENT);
	return zevpn_req_nh_fdb(nhs.req_class, number, op);
}

static void call_forget(void *arg, uint32_t request)
{
	zevpn_req_forget(nhs.req_class, request);
}

static void take_turn(struct event *event)
{
	zfdb_table_turn(&nhs.tables.hops);
	zfdb_table_turn(&nhs.tables.groups);
}

/* Both tables have the one timer: a turn that is due is not planned anew */
static void call_wake_at(void *arg, int64_t when)
{
	int64_t now = now_usec(), left = when - now;

	if (event_is_scheduled(nhs.turn) && nhs.turn_at <= MAX(when, now))
		return;
	nhs.turn_at = when;
	event_cancel(&nhs.turn);
	event_add_timer_msec(zrouter.master, take_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &nhs.turn);
}

static void call_let_go(void *arg, uint32_t number, void *owner)
{
	struct zebra_evpn_l2_nh *nh = owner;

	if (number_is_group(number))
		((struct zebra_evpn_es_group *)owner)->nhg_id = 0;
	else
		nh->nh_id = 0;
}

static void call_is_free(void *arg, uint32_t number)
{
	znh_number_event(&nhs.numbers, number, ZNH_NUMBER_EV_ENDED);
}

static void call_refusal(void *arg, uint32_t number, const struct znh_wish *wish, int err)
{
	if (number_is_group(number))
		zlog_warn("The kernel refused the nexthop group %u of an Ethernet segment with %u nexthops: %s. It is tried again, further ones with this error are counted only",
			  number, wish->n, safe_strerror(err));
	else
		zlog_warn("The kernel refused the nexthop %u of an Ethernet segment's peer %pIA: %s. It is tried again, further ones with this error are counted only",
			  number, &wish->gateway, safe_strerror(err));
}

static const struct znh_calls calls = {
	.now = call_now,
	.forget = call_forget,
	.wake = zfdb_rows_look,
	.wake_at = call_wake_at,
	.wish = call_wish,
	.send = call_send,
	.turned = call_turned,
	.let_go = call_let_go,
	.is_free = call_is_free,
	.refusal = call_refusal,
};

static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const struct dplane_nh_fdb_set *set = dplane_ctx_get_nh_fdb_set(ctx);

	znh_answered(&nhs.tables, set->number, id, &set->op.result);
}

/* NULL once zebra has ended */
static struct znh_tables *tables_get(void)
{
	if (nhs.over)
		return NULL;
	if (!nhs.made) {
		znh_init(&nhs.tables, &calls, NULL);
		peer_nhs_init(&nhs.peers);
		nhs.req_class = zevpn_req_register(answered, NULL);
		nhs.made = true;
	}
	return &nhs.tables;
}

struct znh_tables *zebra_evpn_nh_tables(void)
{
	return tables_get();
}

/* ---- the groups ---- */

void zebra_evpn_group_follow(struct zebra_evpn_es_group *group)
{
	if (tables_get())
		group_follow(group, 0);
}

void zebra_evpn_group_end(struct zebra_evpn_es_group *group)
{
	uint32_t number = group->nhg_id;

	group->nhg_id = 0;
	if (number && tables_get())
		znh_disown(&nhs.tables, number);
}

uint32_t zebra_evpn_group_number(const struct zebra_evpn_es_group *group)
{
	return group->nhg_id && tables_get() && znh_named(&nhs.tables, group->nhg_id)
		       ? group->nhg_id
		       : 0;
}

bool zebra_evpn_group_leads_to(const struct zebra_evpn_es_group *group,
			       const struct ipaddr *vtep_ip)
{
	const struct zebra_evpn_l2_nh ref = { .vtep_ip = *vtep_ip };
	const struct zebra_evpn_l2_nh *nh;
	const struct znh_obj *obj;
	const uint32_t *hops;

	if (!group->nhg_id || !tables_get())
		return false;
	nh = peer_nhs_const_find(&nhs.peers, &ref);
	obj = znh_find(&nhs.tables, group->nhg_id);
	return nh && obj && obj->ours && znh_held_by(&nhs.tables, group->nhg_id, &hops) == 1 &&
	       hops[0] == nh->nh_id;
}

void zebra_evpn_group_named(void *arg, uint32_t now, uint32_t was)
{
	if (!tables_get())
		return;
	if (now)
		znh_hold(&nhs.tables, now);
	if (was)
		znh_release(&nhs.tables, was);
}

void zebra_evpn_group_kick(uint32_t number)
{
	if (tables_get())
		znh_kick(&nhs.tables, number);
}

/* ---- the next hops ---- */

static struct zebra_evpn_l2_nh *peer_nh_get(const struct ipaddr *vtep_ip)
{
	const struct zebra_evpn_l2_nh ref = { .vtep_ip = *vtep_ip };
	struct zebra_evpn_l2_nh *nh;
	uint32_t number;

	if (!tables_get())
		return NULL;
	nh = peer_nhs_find(&nhs.peers, &ref);
	if (nh)
		return nh;
	number = number_take(ZNH_HOP);
	if (!number)
		return NULL;
	nh = XCALLOC(MTYPE_L2_NH, sizeof(*nh));
	nh->vtep_ip = *vtep_ip;
	nh->nh_id = number;
	zebra_evpn_nh_peers_init(&nh->peers);
	peer_nhs_add(&nhs.peers, nh);
	znh_want(&nhs.tables, ZNH_HOP, number, nh);
	return nh;
}

void zebra_evpn_peer_nh_take(struct zebra_evpn_es_vtep *es_vtep)
{
	if (es_vtep->nh)
		return;
	es_vtep->nh = peer_nh_get(&es_vtep->vtep_ip);
	if (!es_vtep->nh)
		return;
	zebra_evpn_nh_peers_add_tail(&es_vtep->nh->peers, es_vtep);
	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s vtep %pIA nh %u", es_vtep->es->esi_str, &es_vtep->vtep_ip,
			   es_vtep->nh->nh_id);
	/*
	 * A new one is no member before it was asked for, and that tells the
	 * groups: a way that changes over to it keeps its old peer until then.
	 */
	if (znh_named(&nhs.tables, es_vtep->nh->nh_id))
		segment_follows(es_vtep->es, 0);
}

void zebra_evpn_peer_nh_leave(struct zebra_evpn_es_vtep *es_vtep)
{
	struct zebra_evpn_l2_nh *nh = es_vtep->nh;

	if (!nh)
		return;
	es_vtep->nh = NULL;
	zebra_evpn_nh_peers_del(&nh->peers, es_vtep);
	if (IS_ZEBRA_DEBUG_EVPN_MH_NH)
		zlog_debug("es %s vtep %pIA has left nh %u", es_vtep->es->esi_str,
			   &es_vtep->vtep_ip, nh->nh_id);
	segment_follows(es_vtep->es, 0);
	if (zebra_evpn_nh_peers_count(&nh->peers))
		return;
	/* the groups hold it for as long as the kernel's may have it */
	if (tables_get())
		znh_disown(&nhs.tables, nh->nh_id);
	peer_nhs_del(&nhs.peers, nh);
	zebra_evpn_nh_peers_fini(&nh->peers);
	XFREE(MTYPE_L2_NH, nh);
}

/* ---- the kernel's words ---- */

static void number_told(const struct dplane_nh_fdb_told *told)
{
	enum znh_number_event event = ZNH_NUMBER_EV_OTHERS;

	if (told->deleted) {
		event = ZNH_NUMBER_EV_GONE;
	} else if (told->of_zebra) {
		/* a late word of a thing that zebra has ended says nothing of another program */
		if (!told->read)
			return;
		/* what is no next hop or group for frames stays, and so does its number */
		if (znh_take_in(&nhs.tables, told->number, &told->found))
			event = ZNH_NUMBER_EV_OLD;
	}
	znh_number_event(&nhs.numbers, told->number, event);
}

void zebra_evpn_nh_told(struct zebra_dplane_ctx *ctx)
{
	const struct dplane_nh_fdb_told *told = dplane_ctx_get_nh_fdb_told(ctx);

	if (!tables_get() || !znh_number_in_range(told->number))
		return;
	number_told(told);
	if (!told->read)
		znh_heard(&nhs.tables, told->number, told->deleted);
}

void zebra_evpn_nh_sweep(void)
{
	if (!tables_get())
		return;
	/* all that the start has read is here */
	znh_read_ends(&nhs.tables);
	znh_sweep(&nhs.tables);
}

/* ---- the show ---- */

/* json: the part has this name. Else a line, if there is an object */
static struct zfdb_shown nh_shown(uint32_t number, const char *name)
{
	const struct znh_obj *obj = number && tables_get() ? znh_find(&nhs.tables, number) : NULL;

	return (struct zfdb_shown){
		.name = name,
		.obj = obj ? &obj->base : NULL,
		.answer = obj ? znh_outcome_name(obj->last) : NULL,
		.err = obj ? obj->err : 0,
	};
}

void zebra_evpn_group_show(struct vty *vty, struct json_object *json,
			   const struct zebra_evpn_es_group *group)
{
	struct zfdb_shown shown = nh_shown(group->nhg_id, "nexthopGroupState");
	char whose[sizeof("Nexthop group 4294967295")];

	if (!json && !shown.obj)
		return;
	snprintfrr(whose, sizeof(whose), "Nexthop group %u", group->nhg_id);
	shown.whose = whose;
	zfdb_row_show(vty, json, &shown);
}

static void peer_nh_show(const struct zebra_evpn_l2_nh *nh, struct vty *vty,
			 struct json_object *json_array)
{
	const struct znh_obj *obj = znh_find(&nhs.tables, nh->nh_id);
	const struct zfdb_shown shown = nh_shown(nh->nh_id, "nexthopState");
	size_t peers = zebra_evpn_nh_peers_count(&nh->peers);
	struct json_object *json;

	if (!json_array) {
		vty_out(vty, "%-39pIA %-10u %-5zu %s\n", &nh->vtep_ip, nh->nh_id, peers,
			zfdb_row_state(&shown));
		return;
	}
	json = json_object_new_object();
	json_object_string_addf(json, "vtep", "%pIA", &nh->vtep_ip);
	json_object_int_add(json, "nhId", nh->nh_id);
	json_object_int_add(json, "refCnt", peers);
	/* how many groups have it, or had it by the last answer */
	json_object_int_add(json, "namedBy", obj ? obj->held : 0);
	json_object_boolean_add(json, "installed", obj && znh_is_there(obj->last));
	zfdb_row_show(vty, json, &shown);
	json_object_array_add(json_array, json);
}

void zebra_evpn_l2_nh_show(struct vty *vty, bool uj)
{
	struct json_object *json_array = uj ? json_object_new_array() : NULL;
	const struct zebra_evpn_l2_nh *nh;

	if (!uj)
		vty_out(vty, "%-39s %-10s %-5s %s\n", "VTEP", "NH id", "#ES", "State");
	if (tables_get())
		frr_each (peer_nhs_const, &nhs.peers, nh)
			peer_nh_show(nh, vty, json_array);
	if (uj)
		vty_json(vty, json_array);
}

/* ---- the ends ---- */

void zebra_evpn_nh_stop(void)
{
	if (nhs.made)
		znh_stop(&nhs.tables);
	event_cancel(&nhs.turn);
}

void zebra_evpn_nh_terminate(void)
{
	struct zebra_evpn_es_vtep *es_vtep;
	struct zebra_evpn_l2_nh *nh;

	event_cancel(&nhs.turn);
	nhs.over = true;
	if (!nhs.made)
		return;
	nhs.made = false;
	znh_fini(&nhs.tables);
	while ((nh = peer_nhs_pop(&nhs.peers))) {
		while ((es_vtep = zebra_evpn_nh_peers_pop(&nh->peers)))
			es_vtep->nh = NULL;
		XFREE(MTYPE_L2_NH, nh);
	}
}
