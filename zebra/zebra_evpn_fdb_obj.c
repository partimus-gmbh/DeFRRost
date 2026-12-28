// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The object and the table behind zebra's rows of a MAC and of a neighbor,
 * without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_obj.h"
#include "zebra/zebra_evpn_pace.h"

/* ---- the object ---- */

/* The last operation's wish did not get its row: again behind a pause */
static void obj_hold(struct zfdb_obj *obj, int64_t now)
{
	obj->pause = zevpn_pace_hold(obj->pause, ZFDB_PAUSE_MAX);
	obj->next_try = now + obj->pause;
	obj->state = ZFDB_HOLD;
}

/* The number that is out is not waited for any more */
static uint32_t obj_forget(struct zfdb_obj *obj)
{
	uint32_t request = obj->request;

	obj->request = 0;
	return request;
}

static void obj_answer(struct zfdb_obj *obj, const struct zfdb_event *ev)
{
	bool changed = obj->changed;

	obj->request = 0;
	obj->changed = false;
	obj->since = ev->now;
	obj->stands = ev->stands;

	if (ev->keeps) {
		obj->state = ZFDB_HOLD;
	} else if (ev->failed) {
		obj_hold(obj, ev->now);
	} else {
		obj->pause = 0;
		obj->state = ev->ends ? ZFDB_NONE : ZFDB_SETTLED;
	}
	/* a pause holds if the wish turns out to be the same one */
	if (changed || ev->again)
		obj->state = ZFDB_DUE;
}

static void obj_kick(struct zfdb_obj *obj, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	if (obj->state == ZFDB_STOPPED)
		return;
	if (obj->state == ZFDB_NONE) {
		if (!ev->device_lives)
			return;
		*obj = (struct zfdb_obj){};
	}
	obj->asleep = false;
	if (obj->state == ZFDB_OUT && ev->waits) {
		obj->changed = true;
		return;
	}
	todo->forget = obj_forget(obj);
	obj->changed = false;
	obj->state = ZFDB_DUE;
}

static void obj_send(struct zfdb_obj *obj, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	bool again = obj->pause && ev->same;

	if (obj->state != ZFDB_DUE)
		return;
	if (ev->asleep) {
		obj->asleep = true;
		obj->state = ZFDB_SETTLED;
		return;
	}
	if (again && ev->now < obj->next_try) {
		obj->state = ZFDB_HOLD;
		return;
	}
	if (!again && !ev->keeps)
		obj->pause = 0;
	obj->state = ZFDB_OUT;
	todo->send = true;
}

struct zfdb_do zfdb_step(struct zfdb_obj *obj, const struct zfdb_event *ev)
{
	struct zfdb_do todo = {};

	switch (ev->kind) {
	case ZFDB_EV_KICK:
		obj_kick(obj, ev, &todo);
		break;

	case ZFDB_EV_SEND:
		obj_send(obj, ev, &todo);
		break;

	case ZFDB_EV_PASS:
		if (obj->state != ZFDB_OUT || ev->asleep || ev->same)
			break;
		todo.forget = obj_forget(obj);
		todo.send = true;
		obj->changed = false;
		if (!ev->keeps)
			obj->pause = 0;
		break;

	case ZFDB_EV_QUEUED:
		if (obj->state != ZFDB_OUT || obj->request)
			break;
		obj->request = ev->request;
		if (!ev->request) {
			obj->since = ev->now;
			obj->stands = false;
			if (ev->keeps)
				obj->state = ZFDB_HOLD;
			else
				obj_hold(obj, ev->now);
		}
		break;

	case ZFDB_EV_ANSWER:
		if (obj->state != ZFDB_OUT || !ev->request || ev->request != obj->request)
			break;
		todo.answered = true;
		obj_answer(obj, ev);
		break;

	case ZFDB_EV_PAUSE_OVER:
		if (obj->state == ZFDB_HOLD && ev->now >= obj->next_try)
			obj->state = ZFDB_DUE;
		break;

	case ZFDB_EV_DEVICE_ENDED:
		todo.forget = obj_forget(obj);
		obj->state = ZFDB_NONE;
		break;

	case ZFDB_EV_STOP:
		if (obj->state == ZFDB_NONE || obj->state == ZFDB_STOPPED)
			break;
		todo.send = !ev->asleep && (obj->state != ZFDB_SETTLED || obj->asleep);
		todo.forget = obj_forget(obj);
		obj->state = ZFDB_STOPPED;
		break;
	}
	return todo;
}

/* ---- the table ---- */

int zfdb_key_cmp(const struct zfdb_key *a, const struct zfdb_key *b)
{
	int ret = numcmp(a->ifindex, b->ifindex);

	if (!ret)
		ret = numcmp(a->incarnation, b->incarnation);
	if (!ret)
		ret = numcmp(a->vni, b->vni);
	if (!ret)
		ret = memcmp(&a->mac, &b->mac, sizeof(a->mac));
	if (!ret)
		ret = ipaddr_cmp(&a->ip, &b->ip);
	return ret;
}

bool zfdb_key_same(const struct zfdb_key *a, const struct zfdb_key *b)
{
	return !zfdb_key_cmp(a, b);
}

bool zfdb_key_of_station(const struct zfdb_key *key)
{
	return !is_zero_mac(&key->mac) && !is_mcast_mac(&key->mac);
}

static int entry_cmp(const struct zfdb_entry *a, const struct zfdb_entry *b)
{
	return zfdb_key_cmp(&a->key, &b->key);
}

static int entry_held_cmp(const struct zfdb_entry *a, const struct zfdb_entry *b)
{
	int ret = numcmp(a->obj->next_try, b->obj->next_try);

	return ret ? ret : numcmp(a->order, b->order);
}

DECLARE_RBTREE_UNIQ(zfdb_rows, struct zfdb_entry, rows_item, entry_cmp);
DECLARE_DLIST(zfdb_due, struct zfdb_entry, due_item);
DECLARE_RBTREE_UNIQ(zfdb_held, struct zfdb_entry, held_item, entry_held_cmp);

void zfdb_table_setup(struct zfdb_table *table, const struct zfdb_kind *kind,
		      const struct zfdb_calls *calls, void *arg)
{
	memset(table, 0, sizeof(*table));
	table->kind = kind;
	table->calls = calls;
	table->arg = arg;
	zfdb_rows_init(&table->rows);
	zfdb_due_init(&table->due);
	zfdb_held_init(&table->held);
}

void zfdb_table_names(struct zfdb_table *table, struct zfdb_entry *entry, uint32_t group)
{
	uint32_t was = entry->group;

	if (was == group)
		return;
	entry->group = group;
	if (table->calls->names)
		table->calls->names(table->arg, group, was);
}

bool zfdb_table_step(struct zfdb_table *table, struct zfdb_entry *entry, struct zfdb_event *ev,
		     struct zfdb_do *todo)
{
	enum zfdb_state state;

	/* one that is due keeps its place */
	if (ev->kind == ZFDB_EV_KICK && entry->obj->state == ZFDB_DUE)
		return true;

	if (entry->obj->state == ZFDB_DUE)
		zfdb_due_del(&table->due, entry);
	else if (entry->obj->state == ZFDB_HOLD)
		zfdb_held_del(&table->held, entry);

	ev->now = table->calls->now(table->arg);
	table->kind->step(entry, ev, todo);
	if (table->kind->stepped)
		table->kind->stepped(table, entry);
	if (todo->forget)
		table->calls->forget(table->arg, todo->forget);

	state = entry->obj->state;
	if (state == ZFDB_NONE) {
		if (table->kind->leaves)
			table->kind->leaves(table, entry);
		zfdb_table_names(table, entry, 0);
		zfdb_rows_del(&table->rows, entry);
		table->kind->free(entry);
		return false;
	}
	if (state == ZFDB_DUE)
		zfdb_due_add_tail(&table->due, entry);
	else if (state == ZFDB_HOLD) {
		entry->order = ++table->orders;
		zfdb_held_add(&table->held, entry);
	}
	return true;
}

/* The timer is for the one that has been on hold for longest */
static void table_wake_at(struct zfdb_table *table)
{
	const struct zfdb_entry *first = zfdb_held_first(&table->held);

	if (first && !table->stopped)
		table->calls->wake_at(table->arg, MAX(first->obj->next_try, table->turn_from));
}

void zfdb_table_queued(struct zfdb_table *table, struct zfdb_entry *entry, uint32_t request)
{
	struct zfdb_event ev = { .kind = ZFDB_EV_QUEUED, .request = request };
	struct zfdb_do todo;

	zfdb_table_step(table, entry, &ev, &todo);
}

void zfdb_table_answered(struct zfdb_table *table)
{
	/* one that changed meanwhile is due */
	if (zfdb_due_count(&table->due) && !table->stopped)
		table->calls->wake(table->arg);
	table_wake_at(table);
}

struct zfdb_entry *zfdb_table_entry(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry ref = { .key = *key };

	return zfdb_rows_find(&table->rows, &ref);
}

struct zfdb_entry *zfdb_table_next(struct zfdb_table *table, struct zfdb_entry *entry)
{
	return entry ? zfdb_rows_next(&table->rows, entry) : zfdb_rows_first(&table->rows);
}

void zfdb_table_front(struct zfdb_table *table)
{
	if (!table->turns)
		return;
	/* a next hop that is sent can make its groups due, and nothing goes the other way */
	zfdb_table_send_due(table->turns->hops);
	zfdb_table_send_due(table->turns->groups);
}

/* The operation of the entry if one is due, with its wish read now */
static void table_send(struct zfdb_table *table, struct zfdb_entry *entry)
{
	table->kind->send(table, entry, ZFDB_EV_SEND);
}

static bool device_lives(const struct zfdb_table *table, const struct zfdb_key *key)
{
	return !table->calls->device_lives ||
	       table->calls->device_lives(table->arg, key->ifindex, key->incarnation);
}

/* The first entry of the device from the VNI on */
struct zfdb_entry *zfdb_table_from(struct zfdb_table *table, ifindex_t ifindex,
				   int64_t incarnation, uint32_t vni)
{
	struct zfdb_entry ref = {
		.key = { .ifindex = ifindex, .incarnation = incarnation, .vni = vni },
	};

	return zfdb_rows_find_gteq(&table->rows, &ref);
}

static bool entry_of(const struct zfdb_entry *entry, ifindex_t ifindex, int64_t incarnation)
{
	return entry && entry->key.ifindex == ifindex && entry->key.incarnation == incarnation;
}

/* entry is what the table has for the key, NULL for nothing */
static struct zfdb_entry *table_kicked(struct zfdb_table *table, const struct zfdb_key *key,
				       struct zfdb_entry *entry, bool waits)
{
	struct zfdb_event ev = { .kind = ZFDB_EV_KICK, .waits = waits };
	struct zfdb_do todo;

	if (table->stopped || !table->kind->is_key(key))
		return NULL;
	if (!entry) {
		if (!device_lives(table, key))
			return NULL;
		ev.device_lives = true;
		entry = table->kind->make();
		entry->key = *key;
		zfdb_rows_add(&table->rows, entry);
	}
	return zfdb_table_step(table, entry, &ev, &todo) ? entry : NULL;
}

struct zfdb_entry *zfdb_table_kicked(struct zfdb_table *table, const struct zfdb_key *key)
{
	return table_kicked(table, key, zfdb_table_entry(table, key), table->kind->waits);
}

struct zfdb_entry *zfdb_table_take_in(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry;

	if (table->stopped || !table->kind->is_key(key) || zfdb_table_entry(table, key) ||
	    !device_lives(table, key))
		return NULL;
	entry = table->kind->make();
	entry->key = *key;
	entry->obj->state = ZFDB_SETTLED;
	entry->obj->stands = true;
	zfdb_rows_add(&table->rows, entry);
	return entry;
}

void zfdb_table_kick_found(struct zfdb_table *table, const struct zfdb_key *key,
			   struct zfdb_entry *entry)
{
	if (table_kicked(table, key, entry, table->kind->waits))
		table->calls->wake(table->arg);
}

void zfdb_table_kick(struct zfdb_table *table, const struct zfdb_key *key)
{
	zfdb_table_kick_found(table, key, zfdb_table_entry(table, key));
}

void zfdb_table_heard(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = table_kicked(table, key, zfdb_table_entry(table, key), true);

	if (!entry)
		return;
	/* whatever its state is, one that is due is not stepped at all */
	table->kind->doubt(entry);
	table->calls->wake(table->arg);
}

void zfdb_table_write(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_kicked(table, key);

	if (!entry)
		return;
	zfdb_table_front(table);
	table_send(table, entry);
	table_wake_at(table);
}

unsigned int zfdb_table_open(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation,
			     uint32_t vni)
{
	struct zfdb_entry *entry = zfdb_table_from(table, ifindex, incarnation, vni);
	unsigned int n = 0;

	while (entry_of(entry, ifindex, incarnation) && entry->key.vni == vni) {
		if (entry->obj->state != ZFDB_SETTLED || !entry->obj->stands)
			n++;
		entry = zfdb_rows_next(&table->rows, entry);
	}
	return n;
}

void zfdb_table_kick_macs(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation,
			  bool (*wanted)(const struct ethaddr *mac, const void *arg),
			  const void *arg)
{
	struct zfdb_entry *entry;

	/* a kick frees and makes no entry here */
	for (entry = zfdb_table_from(table, ifindex, incarnation, 0);
	     entry_of(entry, ifindex, incarnation); entry = zfdb_rows_next(&table->rows, entry))
		if (!wanted || wanted(&entry->key.mac, arg))
			zfdb_table_kick_found(table, &entry->key, entry);
}

void zfdb_table_kick_device(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation)
{
	zfdb_table_kick_macs(table, ifindex, incarnation, NULL, NULL);
}

void zfdb_table_kick_vni(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation,
			 uint32_t vni)
{
	struct zfdb_entry *entry = zfdb_table_from(table, ifindex, incarnation, vni);

	/* a kick frees and makes no entry here */
	while (entry_of(entry, ifindex, incarnation) && entry->key.vni == vni) {
		zfdb_table_kick_found(table, &entry->key, entry);
		entry = zfdb_rows_next(&table->rows, entry);
	}
}

void zfdb_table_kick_asleep(struct zfdb_table *table)
{
	struct zfdb_entry *entry;

	/* a kick frees and makes no entry here */
	frr_each (zfdb_rows, &table->rows, entry)
		if (entry->obj->asleep)
			zfdb_table_kick_found(table, &entry->key, entry);
}

void zfdb_table_send_key(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	if (!entry || entry->obj->state != ZFDB_DUE)
		return;
	zfdb_table_front(table);
	table_send(table, entry);
	table_wake_at(table);
}

void zfdb_table_send_due(struct zfdb_table *table)
{
	struct zfdb_entry *entry;

	zfdb_table_front(table);
	/* one that was sent is out or on hold */
	while ((entry = zfdb_due_first(&table->due)))
		table_send(table, entry);
	table_wake_at(table);
}

void zfdb_table_turn(struct zfdb_table *table)
{
	struct zfdb_entry *entry;
	unsigned int sent = 0;
	int64_t now;

	if (table->stopped)
		return;
	now = table->calls->now(table->arg);
	while (now >= table->turn_from && sent < ZFDB_TURN) {
		struct zfdb_event ev = { .kind = ZFDB_EV_PAUSE_OVER };
		struct zfdb_do todo;

		entry = zfdb_held_first(&table->held);
		if (!entry || entry->obj->next_try > now)
			break;
		zfdb_table_step(table, entry, &ev, &todo);
		zfdb_table_front(table);
		table_send(table, entry);
		sent++;
	}
	if (sent)
		table->turn_from = now + sent * ZFDB_TURN_EACH;
	table_wake_at(table);
}

/* The table whose row goes next, NULL if nothing is due */
static struct zfdb_table *turns_next(const struct zfdb_turns *turns)
{
	if (turns->flood && zfdb_due_count(&turns->flood->due))
		return turns->flood;
	if (zfdb_due_count(&turns->bridge->due))
		return turns->bridge;
	if (zfdb_due_count(&turns->device->due))
		return turns->device;
	if (turns->neigh && zfdb_due_count(&turns->neigh->due))
		return turns->neigh;
	return NULL;
}

static bool turns_things_due(const struct zfdb_turns *turns)
{
	return turns->hops &&
	       (zfdb_table_has_due(turns->hops) || zfdb_table_has_due(turns->groups));
}

void zfdb_turns_things(struct zfdb_turns *turns, struct zfdb_table *hops, struct zfdb_table *groups)
{
	turns->hops = hops;
	turns->groups = groups;
	turns->bridge->turns = turns;
	turns->device->turns = turns;
}

static bool turns_room(const struct zfdb_turns *turns)
{
	return turns->calls->out(turns->arg) + ZFDB_OUT_EACH <= turns->out_max;
}

void zfdb_turns_look(struct zfdb_turns *turns)
{
	if (turns->planned)
		return;
	if (!turns_things_due(turns) && (!turns_next(turns) || !turns_room(turns)))
		return;
	turns->planned = true;
	turns->calls->plan(turns->arg);
}

void zfdb_turns_take(struct zfdb_turns *turns)
{
	struct zfdb_table *table;
	unsigned int n;

	turns->planned = false;
	zfdb_table_front(turns->bridge);
	/* a key that is asleep or on hold has its place in the turn too, and nothing is out for it */
	for (n = 0; n < turns->out_max && turns_room(turns); n++) {
		table = turns_next(turns);
		if (!table)
			break;
		table_send(table, zfdb_due_first(&table->due));
		/* a row that let go of a group can have made its end due */
		zfdb_table_front(table);
	}
	if (turns->flood)
		table_wake_at(turns->flood);
	table_wake_at(turns->bridge);
	table_wake_at(turns->device);
	if (turns->neigh)
		table_wake_at(turns->neigh);
	if (turns->hops) {
		table_wake_at(turns->hops);
		table_wake_at(turns->groups);
	}
	zfdb_turns_look(turns);
}

void zfdb_table_device_ended(struct zfdb_table *table, ifindex_t ifindex, int64_t incarnation)
{
	struct zfdb_event ev = { .kind = ZFDB_EV_DEVICE_ENDED };
	struct zfdb_entry *entry, *next;
	struct zfdb_do todo;

	for (entry = zfdb_table_from(table, ifindex, incarnation, 0);
	     entry_of(entry, ifindex, incarnation); entry = next) {
		next = zfdb_rows_next(&table->rows, entry);
		if (table->kind->ended)
			table->kind->ended(table, entry);
		zfdb_table_step(table, entry, &ev, &todo);
	}
}

void zfdb_table_stop(struct zfdb_table *table)
{
	struct zfdb_entry *entry;

	if (table->stopped)
		return;
	table->stopped = true;
	frr_each (zfdb_rows, &table->rows, entry)
		table->kind->send(table, entry, ZFDB_EV_STOP);
}

bool zfdb_table_refused(struct zfdb_table *table, int err)
{
	unsigned int i;

	for (i = 0; i < ZFDB_KINDS - 1; i++)
		if (!table->refusals[i].count || table->refusals[i].err == err)
			break;
	table->refusals[i].err = err;
	return !table->refusals[i].count++;
}

size_t zfdb_table_count(const struct zfdb_table *table)
{
	return zfdb_rows_count(&table->rows);
}

bool zfdb_table_has_due(const struct zfdb_table *table)
{
	return zfdb_due_count(&table->due);
}

bool zfdb_table_on_hold(const struct zfdb_table *table)
{
	return zfdb_held_count(&table->held);
}

void zfdb_table_fini(struct zfdb_table *table)
{
	struct zfdb_entry *entry;

	while ((entry = zfdb_due_pop(&table->due)))
		;
	while ((entry = zfdb_held_pop(&table->held)))
		;
	while ((entry = zfdb_rows_pop(&table->rows)))
		table->kind->free(entry);
	zfdb_rows_fini(&table->rows);
	zfdb_due_fini(&table->due);
	zfdb_held_fini(&table->held);
	memset(table, 0, sizeof(*table));
}
