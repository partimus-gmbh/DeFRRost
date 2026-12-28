// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's flood entries, from the VTEPs of the L2 instances to the dataplane.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/ipaddr.h"
#include "lib/json.h"
#include "lib/monotime.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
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
	enum zflood_start_state start;
	/* how long it takes, and its end where it began once more */
	unsigned int start_seconds;
	struct event *start_timer;
} flood;

/* The entries of which zebra cannot know whose they are, each a darr */
static struct {
	bool reads;
	/* of the read that is out, as they come, an entry can be told twice */
	struct zfdb_key *next;
	/* of the last whole one, each once, but for the devices that have ended since */
	struct zfdb_key *last;
} looked;

/* ---- the facts ---- */

/* Without an incarnation if there is no such device */
static struct zfdb_key key_on(const struct interface *ifp, vni_t vni, const struct ipaddr *vtep)
{
	if (!ifp || ifp->ifindex <= 0)
		return (struct zfdb_key){};
	return zflood_key(ifp->ifindex, zevpn_dev_live_incarnation(ifp->ifindex), vni, vtep);
}

static bool call_wish(void *arg, const struct zfdb_key *key)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(key->vni);
	const struct zebra_vtep *vtep;
	struct zflood_facts facts;

	if (!zevpn)
		return false;
	vtep = zebra_evpn_vtep_find(zevpn, &key->ip);
	facts = (struct zflood_facts){
		/* the objects of a device end with it, so the index is that of the key */
		.bound = zevpn->binding->vxlan_if &&
			 zevpn->binding->vxlan_if->ifindex == key->ifindex &&
			 !zevpn_place_refuses(zevpn_place_of(zevpn->binding)->word),
		.said = vtep && vtep->said && vtep->flood_control == VXLAN_FLOOD_HEAD_END_REPL,
		.floods = zebra_evpn_flooding_head_end(zevpn),
	};
	return zflood_wish(&facts);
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

static uint32_t call_send(void *arg, const struct zfdb_key *key, bool add)
{
	return zevpn_req_vtep(flood.req_class, key, add);
}

static void call_forget(void *arg, uint32_t request)
{
	zevpn_req_forget(flood.req_class, request);
}

static void take_turn(struct event *event)
{
	zfdb_table_turn(&flood.table);
}

/* As the device's table: a turn that is due is not planned anew */
static void call_wake_at(void *arg, int64_t when)
{
	int64_t now = call_now(NULL), left = when - now;

	if (event_is_scheduled(flood.turn) && flood.turn_at <= MAX(when, now))
		return;
	flood.turn_at = when;
	event_cancel(&flood.turn);
	event_add_timer_msec(zrouter.master, take_turn, NULL, left > 0 ? left / 1000 + 1 : 0,
			     &flood.turn);
}

static void call_refused(void *arg, const struct zfdb_key *key, bool add, int err)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex);

	zlog_warn("The kernel refused %s the flood entry of VNI %u on %s to VTEP %pIA: %s. It is tried again, further ones with this error are counted only",
		  add ? "to add" : "to delete", key->vni,
		  ifp ? ifp->name : "a device zebra does not have", &key->ip, safe_strerror(err));
}

static const struct zflood_calls calls = {
	.base = {
		.now = call_now,
		.device_lives = call_device_lives,
		.forget = call_forget,
		.wake = zfdb_rows_look,
		.wake_at = call_wake_at,
	},
	.wish = call_wish,
	.send = call_send,
	.refused = call_refused,
};

/* The number is the operation's alone: that of a device before with this index finds none */
static void answered(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg)
{
	const ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	const struct zfdb_key key = zflood_key(ifindex, zevpn_dev_live_incarnation(ifindex),
					       dplane_ctx_neigh_get_vni(ctx),
					       dplane_ctx_neigh_get_ipaddr(ctx));
	const struct zfdb_dev_result result =
		zflood_result(dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD,
			      dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS,
			      dplane_ctx_get_errno(ctx));

	zflood_table_answer(&flood.table, &key, id, &result);
}

struct zfdb_table *zflood_table(void)
{
	if (flood.over)
		return NULL;
	if (!flood.made) {
		zflood_table_init(&flood.table, &calls, NULL);
		flood.req_class = zevpn_req_register(answered, NULL);
		zevpn_req_on_room(flood.req_class, zfdb_rows_look);
		flood.made = true;
	}
	return &flood.table;
}

unsigned int zflood_out(void)
{
	return zevpn_req_held(flood.req_class);
}

/* ---- the kicks ---- */

void zflood_kick_on(const struct interface *vxlan_if, vni_t vni, const struct ipaddr *vtep)
{
	struct zfdb_table *table = zflood_table();
	const struct zfdb_key key = key_on(vxlan_if, vni, vtep);

	if (table && key.incarnation)
		zfdb_table_kick(table, &key);
}

void zflood_kick(const struct zebra_evpn *zevpn, const struct ipaddr *vtep)
{
	zflood_kick_on(zevpn->binding->vxlan_if, zevpn->vni, vtep);
}

void zflood_kick_instance(const struct zebra_evpn *zevpn)
{
	const struct zebra_vtep *vtep = NULL;

	while ((vtep = zebra_evpn_vtep_next(zevpn, vtep)))
		if (vtep->said)
			zflood_kick(zevpn, &vtep->vtep_ip);
}

/* ---- the messages ---- */

static int unknown_cmp(const void *a, const void *b)
{
	return zfdb_key_cmp(a, b);
}

/* Those that keep says stay, in their order */
static void unknown_filter(struct zfdb_key **rows,
			   bool (*keep)(const struct zfdb_key *row, const struct zfdb_key *before,
					const void *arg),
			   const void *arg)
{
	const struct zfdb_key *row;
	unsigned int kept = 0;

	darr_foreach_p (*rows, row)
		if (keep(row, kept ? &(*rows)[kept - 1] : NULL, arg))
			(*rows)[kept++] = *row;
	darr_setlen(*rows, kept);
}

static bool is_first(const struct zfdb_key *row, const struct zfdb_key *before, const void *arg)
{
	return !before || !zfdb_key_same(row, before);
}

static bool is_elsewhere(const struct zfdb_key *row, const struct zfdb_key *before, const void *arg)
{
	const struct zfdb_key *device = arg;

	return row->ifindex != device->ifindex || row->incarnation != device->incarnation;
}

void zflood_look_begins(void)
{
	darr_reset(looked.next);
	looked.reads = true;
}

void zflood_look_ends(bool whole)
{
	if (whole && looked.reads) {
		if (looked.next)
			qsort(looked.next, darr_len(looked.next), sizeof(*looked.next),
			      unknown_cmp);
		unknown_filter(&looked.next, is_first, NULL);
		darr_free(looked.last);
		looked.last = looked.next;
		looked.next = NULL;
	}
	darr_free(looked.next);
	looked.reads = false;
}

/* The flags of all entries of the VNI are those of one: whichever is wished puts them back */
static void mark_again(const struct zebra_evpn *zevpn)
{
	const struct zebra_vtep *vtep = NULL;
	struct zfdb_key key;

	while ((vtep = zebra_evpn_vtep_next(zevpn, vtep))) {
		key = key_on(zevpn->binding->vxlan_if, zevpn->vni, &vtep->vtep_ip);
		if (!call_wish(NULL, &key))
			continue;
		zflood_kick(zevpn, &vtep->vtep_ip);
		return;
	}
}

void zflood_row_heard(const struct interface *vxlan_if, vni_t vni, const struct ipaddr *vtep,
		      const struct zflood_row *row)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct zfdb_key key = key_on(vxlan_if, vni, vtep);
	struct zfdb_table *table = zflood_table();
	const struct zebra_vtep *word = NULL;
	struct zflood_heard heard = {
		.there = row,
		.like_ours = row && row->permanent,
		.marked = row && row->marked,
		.left = zfdb_device_was_left(vxlan_if, vni),
		.started = zflood_start_over(flood.start),
	};
	bool wished;

	if (!table || !key.incarnation)
		return;
	if (zevpn) {
		/* on a device that zebra may not use one without the mark is somebody else's */
		heard.serves = zevpn->binding->vxlan_if == vxlan_if &&
			       !zevpn_place_refuses(zevpn_place_of(zevpn->binding)->word);
		/* bgpd's word is about the VNI, whichever device it had before */
		word = zebra_evpn_vtep_find(zevpn, vtep);
		heard.known = word && word->said;
	}
	wished = call_wish(NULL, &key);
	switch (zflood_heard(&heard, wished)) {
	case ZFLOOD_NOTHING:
		break;
	case ZFLOOD_UNKNOWN:
		if (looked.reads && row->read)
			*darr_append(looked.next) = key;
		break;
	case ZFLOOD_KICK:
		zfdb_table_kick(table, &key);
		break;
	}
	/* one that is wished puts the mark back itself */
	if (!wished && zflood_mark_lost(&heard))
		mark_again(zevpn);
}

/* ---- the start ---- */

static void start_step(enum zflood_start_event event);

static void start_ends(struct event *event)
{
	start_step(ZFLOOD_START_EV_TIME_OVER);
}

static void start_step(enum zflood_start_event event)
{
	switch (zflood_start_step(&flood.start, event)) {
	case ZFLOOD_START_DO_NOTHING:
		break;
	case ZFLOOD_START_DO_TIME:
		event_add_timer(zrouter.master, start_ends, NULL, flood.start_seconds,
				&flood.start_timer);
		break;
	case ZFLOOD_START_DO_LOOK:
		/* the look of the MACs that is about to begin is this one */
		zfdb_look_ask();
		break;
	}
}

void zflood_start(unsigned int seconds)
{
	flood.start_seconds = seconds;
}

void zflood_start_time_over(void)
{
	start_step(ZFLOOD_START_EV_TIME_OVER);
}

void zflood_configured(void)
{
	start_step(ZFLOOD_START_EV_CONFIGURED);
}

static int device_find(struct interface *ifp, void *arg)
{
	if (!ifp->info || !IS_ZEBRA_IF_VXLAN(ifp))
		return ZNS_WALK_CONTINUE;
	*(bool *)arg = true;
	return ZNS_WALK_STOP;
}

bool zflood_look_needed(void)
{
	bool found = false;

	zebra_ns_ifp_walk_all(device_find, &found);
	return found;
}

/* ---- the show ---- */

void zflood_show(struct vty *vty, struct json_object *json, const struct zebra_evpn *zevpn,
		 const struct ipaddr *vtep)
{
	struct zfdb_table *table = zflood_table();
	const struct zfdb_key key = key_on(zevpn->binding->vxlan_if, zevpn->vni, vtep);
	const struct zflood_obj *obj = NULL;
	struct zfdb_shown row = { .name = "floodRow" };
	char whose[IPADDR_STRING_SIZE];

	if (table && key.incarnation) {
		obj = zflood_table_find(table, &key);
		/* without an object nothing is under way: the kernel has what is wished */
		row.answer = !obj && call_wish(NULL, &key) ? "stands" : NULL;
	}
	if (obj) {
		row.obj = &obj->base;
		if (obj->last.outcome != ZFDB_DEV_OUTCOME_NONE) {
			row.answer = zfdb_dev_outcome_name(obj->last.outcome);
			row.err = obj->last.err;
		}
	} else if (!json) {
		return;
	}
	snprintfrr(whose, sizeof(whose), "%pIA", vtep);
	row.whose = whose;
	zfdb_row_show(vty, json, &row);
}

unsigned int zflood_unknown_count(void)
{
	return darr_len(looked.last);
}

void zflood_unknown_show(struct vty *vty, struct json_object *json)
{
	struct json_object *json_unknown = NULL, *json_rows = NULL, *json_row;
	const struct interface *ifp;
	const struct zfdb_key *key;
	char name[IFNAMSIZ];

	if (json) {
		json_unknown = json_object_new_object();
		json_rows = json_object_new_array();
		json_object_int_add(json_unknown, "count", darr_len(looked.last));
	} else if (darr_len(looked.last)) {
		vty_out(vty, "Flood entries that no zebra is known to have written: %u\n",
			darr_len(looked.last));
	}
	darr_foreach_p (looked.last, key) {
		if (key - looked.last >= ZFLOOD_UNKNOWN_MAX)
			break;
		ifp = zevpn_dev_live_incarnation(key->ifindex) == key->incarnation
			      ? if_lookup_by_index_per_ns(zebra_ns_get(), key->ifindex)
			      : NULL;
		strlcpy(name, ifp ? ifp->name : "-", sizeof(name));
		if (!json) {
			vty_out(vty, " VNI %u on %s to %pIA\n", key->vni, name, &key->ip);
			continue;
		}
		json_row = json_object_new_object();
		json_object_string_add(json_row, "interface", name);
		json_object_int_add(json_row, "vni", key->vni);
		json_object_string_addf(json_row, "vtep", "%pIA", &key->ip);
		json_object_array_add(json_rows, json_row);
	}
	if (json) {
		json_object_object_add(json_unknown, "rows", json_rows);
		json_object_object_add(json, "floodUnknown", json_unknown);
	}
}

/* ---- the ends ---- */

void zflood_device_ended(ifindex_t ifindex, int64_t incarnation)
{
	const struct zfdb_key device = { .ifindex = ifindex, .incarnation = incarnation };

	if (flood.made)
		zfdb_table_device_ended(&flood.table, ifindex, incarnation);
	/* its entries went with it */
	unknown_filter(&looked.next, is_elsewhere, &device);
	unknown_filter(&looked.last, is_elsewhere, &device);
}

void zflood_stop(void)
{
	struct zfdb_table *table = zflood_table();

	if (table)
		zfdb_table_stop(table);
	event_cancel(&flood.turn);
	event_cancel(&flood.start_timer);
}

void zflood_terminate(void)
{
	event_cancel(&flood.turn);
	event_cancel(&flood.start_timer);
	if (flood.made)
		zfdb_table_fini(&flood.table);
	flood.made = false;
	flood.over = true;
	darr_free(looked.next);
	darr_free(looked.last);
}
