// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's flood entries on a VXLAN device, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_flood.h"

DECLARE_MGROUP(ZEBRA);
DEFINE_MTYPE_STATIC(ZEBRA, ZFLOOD_ROW, "EVPN flood entry");

/* ---- the wish ---- */

bool zflood_wish(const struct zflood_facts *facts)
{
	return facts->bound && facts->said && facts->floods;
}

/* ---- what the kernel says ---- */

enum zflood_says zflood_heard(const struct zflood_heard *heard, bool wished)
{
	/* the append makes one of another kind, or without the mark, zebra's */
	if (wished)
		return heard->there && heard->like_ours && heard->marked ? ZFLOOD_NOTHING
									 : ZFLOOD_KICK;
	if (!heard->there || !heard->like_ours || !(heard->started || heard->known))
		return ZFLOOD_NOTHING;
	return heard->marked || heard->serves || heard->left ? ZFLOOD_KICK : ZFLOOD_UNKNOWN;
}

bool zflood_mark_lost(const struct zflood_heard *heard)
{
	return heard->there && heard->serves && !(heard->like_ours && heard->marked);
}

struct zfdb_dev_result zflood_result(bool add, bool failed, int err)
{
	struct zfdb_dev_result result = { .outcome = add ? ZFDB_DEV_STANDS : ZFDB_DEV_NO_ROW };

	/* the entries of a device go with it */
	if (err == ENODEV || (!add && err == ENOENT))
		result.outcome = ZFDB_DEV_NO_ROW;
	else if (err)
		result = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_REFUSED, .err = err };
	else if (failed)
		result.outcome = ZFDB_DEV_NOT_KNOWN;
	return result;
}

/* ---- the start ---- */

enum zflood_start_do zflood_start_step(enum zflood_start_state *state,
				       enum zflood_start_event event)
{
	const bool configured = event == ZFLOOD_START_EV_CONFIGURED;

	switch (*state) {
	case ZFLOOD_START_TIME:
		*state = configured ? ZFLOOD_START_CONFIGURED : ZFLOOD_START_LATE;
		break;
	case ZFLOOD_START_CONFIGURED:
		if (configured)
			break;
		*state = ZFLOOD_START_OVER;
		return ZFLOOD_START_DO_LOOK;
	case ZFLOOD_START_LATE:
		if (!configured)
			break;
		*state = ZFLOOD_START_CONFIGURED;
		return ZFLOOD_START_DO_TIME;
	case ZFLOOD_START_OVER:
		break;
	}
	return ZFLOOD_START_DO_NOTHING;
}

/* ---- the object ---- */

struct zfdb_do zflood_step(struct zflood_obj *obj, const struct zflood_event *ev)
{
	struct zfdb_event base = ev->base;
	struct zfdb_do todo;

	if (base.kind == ZFDB_EV_SEND) {
		base.same = obj->sent_one && obj->sent == ev->wish;
	} else if (base.kind == ZFDB_EV_ANSWER) {
		base.stands = ev->result.outcome == ZFDB_DEV_STANDS;
		base.failed = zfdb_dev_failed(ev->result.outcome);
		/* the kernel has what was wished, and tells of what becomes of it */
		base.ends = true;
	}

	todo = zfdb_step(&obj->base, &base);

	if (todo.send) {
		obj->sent_one = true;
		obj->sent = ev->wish;
	}
	if (base.kind == ZFDB_EV_QUEUED && !base.request)
		obj->last = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NOT_KNOWN };
	if (todo.answered)
		obj->last = ev->result;
	return todo;
}

/* ---- the table ---- */

struct flood_entry {
	struct zfdb_entry entry;
	struct zflood_obj obj;
};

static struct zflood_obj *obj_of(struct zfdb_entry *entry)
{
	return &container_of(entry, struct flood_entry, entry)->obj;
}

static const struct zflood_calls *flood_calls(const struct zfdb_table *table)
{
	return container_of(table->calls, struct zflood_calls, base);
}

struct zfdb_key zflood_key(ifindex_t ifindex, int64_t incarnation, vni_t vni,
			   const struct ipaddr *vtep)
{
	return (struct zfdb_key){
		.ifindex = ifindex, .incarnation = incarnation, .vni = vni, .ip = *vtep
	};
}

static bool flood_is_key(const struct zfdb_key *key)
{
	return key->vni && is_zero_mac(&key->mac) && !ipaddr_is_zero(&key->ip) &&
	       !ipaddr_is_mcast(&key->ip);
}

static struct zfdb_entry *flood_make(void)
{
	struct flood_entry *flood = XCALLOC(MTYPE_ZFLOOD_ROW, sizeof(*flood));

	flood->entry.obj = &flood->obj.base;
	return &flood->entry;
}

static void flood_free(struct zfdb_entry *entry)
{
	struct flood_entry *flood = container_of(entry, struct flood_entry, entry);

	XFREE(MTYPE_ZFLOOD_ROW, flood);
}

static void flood_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct zflood_event plain = {};

	/* what the table makes itself has no wish and no result */
	if (ev->kind == ZFDB_EV_SEND || ev->kind == ZFDB_EV_STOP || ev->kind == ZFDB_EV_ANSWER) {
		*todo = zflood_step(obj_of(entry), container_of(ev, struct zflood_event, base));
		return;
	}
	plain.base = *ev;
	*todo = zflood_step(obj_of(entry), &plain);
}

static void flood_send(struct zfdb_table *table, struct zfdb_entry *entry,
		       enum zfdb_event_kind kind)
{
	struct zflood_event ev = {
		.base.kind = kind,
		.wish = flood_calls(table)->wish(table->arg, &entry->key),
	};
	struct zfdb_do todo;

	zfdb_table_step(table, entry, &ev.base, &todo);
	if (todo.send)
		zfdb_table_queued(table, entry,
				  flood_calls(table)->send(table->arg, &entry->key, ev.wish));
}

static const struct zfdb_kind flood_kind = {
	.is_key = flood_is_key,
	.make = flood_make,
	.free = flood_free,
	.step = flood_step,
	.send = flood_send,
	.waits = true,
};

void zflood_table_init(struct zfdb_table *table, const struct zflood_calls *calls, void *arg)
{
	zfdb_table_setup(table, &flood_kind, &calls->base, arg);
}

void zflood_table_answer(struct zfdb_table *table, const struct zfdb_key *key, uint32_t request,
			 const struct zfdb_dev_result *result)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	struct zflood_event ev = {
		.base = { .kind = ZFDB_EV_ANSWER, .request = request },
		.result = *result,
	};
	struct zfdb_do todo;

	if (!entry)
		return;
	if (zfdb_table_step(table, entry, &ev.base, &todo) && todo.answered &&
	    result->outcome == ZFDB_DEV_REFUSED && zfdb_table_refused(table, result->err))
		flood_calls(table)->refused(table->arg, key, obj_of(entry)->sent, result->err);
	zfdb_table_answered(table);
}

const struct zflood_obj *zflood_table_find(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	return entry ? obj_of(entry) : NULL;
}
