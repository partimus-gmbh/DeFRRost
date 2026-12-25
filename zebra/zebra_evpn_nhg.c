// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FDB next hops and groups of Ethernet segments, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/memory.h"

#include "zebra/zebra_router.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZNH, "EVPN nexthop or group");
DEFINE_MTYPE_STATIC(ZEBRA, ZNH_NAMES, "EVPN group's nexthops");

/* ---- the wish ---- */

static bool ids_have(const uint32_t *ids, unsigned int n, uint32_t id)
{
	for (unsigned int i = 0; i < n; i++)
		if (ids[i] == id)
			return true;
	return false;
}

void znh_wish_member(struct znh_wish *wish, uint32_t hop)
{
	wish->what = ZNH_GROUP;
	if (wish->n < ZNH_MEMBERS_MAX && !ids_have(wish->members, wish->n, hop))
		wish->members[wish->n++] = hop;
}

/* Both have no number twice */
static bool ids_same(const uint32_t *a, unsigned int n_a, const uint32_t *b, unsigned int n_b)
{
	if (n_a != n_b)
		return false;
	for (unsigned int i = 0; i < n_a; i++)
		if (!ids_have(b, n_b, a[i]))
			return false;
	return true;
}

bool znh_wish_same(const struct znh_wish *a, const struct znh_wish *b)
{
	if (a->what != b->what)
		return false;
	switch (a->what) {
	case ZNH_HOP:
		return ipaddr_is_same(&a->gateway, &b->gateway);
	case ZNH_GROUP:
		return ids_same(a->members, a->n, b->members, b->n);
	case ZNH_NONE:
	case ZNH_OTHER:
		break;
	}
	return true;
}

/* ---- the operation ---- */

bool znh_failed(enum znh_outcome outcome)
{
	return outcome == ZNH_REFUSED || outcome == ZNH_IN_THE_WAY || outcome == ZNH_NOT_KNOWN;
}

const char *znh_outcome_name(enum znh_outcome outcome)
{
	switch (outcome) {
	case ZNH_OUTCOME_NONE:
	case ZNH_ENDED:
		return "none";
	case ZNH_STANDS:
	case ZNH_MADE:
	case ZNH_CHANGED:
		return "stands";
	case ZNH_KEPT:
		return "kept";
	case ZNH_REFUSED:
		return "refused";
	case ZNH_IN_THE_WAY:
		return "inTheWay";
	case ZNH_NOT_KNOWN:
		return "notKnown";
	case ZNH_NO_KERNEL:
		return "noKernel";
	}
	return "unknown";
}

bool znh_may_delete(const struct znh_operation *op)
{
	return op->leave || op->wish.what == ZNH_NONE;
}

static enum zfdb_dev_msg op_send(struct znh_operation *op, enum znh_phase phase,
				 enum zfdb_dev_msg msg)
{
	op->phase = phase;
	return msg;
}

static enum zfdb_dev_msg op_end(struct znh_operation *op, enum znh_outcome outcome, int err)
{
	op->phase = ZNH_PHASE_END;
	op->result.outcome = outcome;
	op->result.err = err;
	return ZFDB_DEV_MSG_END;
}

/* The kernel has taken what the last message wrote */
static enum zfdb_dev_msg op_written(struct znh_operation *op, enum znh_outcome outcome, int err)
{
	op->result.members = (struct znh_members){ .n = op->put.n };
	memcpy(op->result.members.ids, op->put.members, op->put.n * sizeof(op->put.members[0]));
	return op_end(op, outcome, err);
}

static bool answer_absent(const struct znh_answer *answer)
{
	return answer->kind == ZFDB_DEV_ANSWER_ERROR && answer->err == ENOENT;
}

/* A group with more members than are read is no wish of zebra, and no part of one */
static_assert(ZNH_FOUND_MAX > ZNH_MEMBERS_MAX, "a wish has to be told from a longer group");

static bool as_wished(const struct znh_found *found, const struct znh_wish *wish)
{
	if (found->what != wish->what)
		return false;
	if (found->what == ZNH_HOP)
		return ipaddr_is_same(&found->gateway, &wish->gateway);
	return !found->weights &&
	       ids_same(found->members.ids, found->members.n, wish->members, wish->n);
}

/*
 * The group's change was refused. It keeps those of its members that are still
 * wished, so that a node that has gone gets no frames because of another one.
 */
static enum zfdb_dev_msg op_part(struct znh_operation *op)
{
	const struct znh_members *found = &op->result.members;
	struct znh_wish part = {};

	for (unsigned int i = 0; i < found->n; i++)
		if (ids_have(op->wish.members, op->wish.n, found->ids[i]))
			znh_wish_member(&part, found->ids[i]);
	if (!part.n)
		return op_end(op, ZNH_REFUSED, op->refused);
	if (part.n == found->n) {
		if (op->phase == ZNH_PHASE_LOOK_REFUSED)
			return op_end(op, ZNH_KEPT, op->refused);
		/* found in front of the refusal: another writer can have come between them */
		return op_send(op, ZNH_PHASE_LOOK_REFUSED, ZFDB_DEV_MSG_LOOK);
	}
	op->put = part;
	return op_send(op, ZNH_PHASE_PUT_PART, ZFDB_DEV_MSG_PUT);
}

static enum zfdb_dev_msg op_found(struct znh_operation *op, const struct znh_found *found)
{
	op->result.members = found->what == ZNH_GROUP ? found->members : (struct znh_members){};
	if (as_wished(found, &op->wish))
		return op_end(op, ZNH_STANDS, 0);
	/* the wish itself was refused: another try brings no more */
	if (op->phase == ZNH_PHASE_LOOK_REFUSED)
		return op_part(op);
	if (found->what == op->wish.what)
		return op_send(op, ZNH_PHASE_PUT, ZFDB_DEV_MSG_PUT);
	if (!op->leave)
		return op_end(op, ZNH_IN_THE_WAY, 0);
	return op_send(op, ZNH_PHASE_DELETE_OTHER, ZFDB_DEV_MSG_DELETE);
}

/* Nothing is there, also nothing that a look has found before */
static enum zfdb_dev_msg op_create_empty(struct znh_operation *op)
{
	op->result.members = (struct znh_members){};
	return op_send(op, ZNH_PHASE_CREATE_EMPTY, ZFDB_DEV_MSG_CREATE);
}

static enum zfdb_dev_msg op_start(struct znh_operation *op)
{
	op->put = op->wish;
	op->refused = 0;
	op->result = (struct znh_result){};

	if (op->wish.what == ZNH_NONE)
		return op_send(op, ZNH_PHASE_DELETE_UNWANTED, ZFDB_DEV_MSG_DELETE);
	if (op->ours)
		return op_send(op, ZNH_PHASE_LOOK, ZFDB_DEV_MSG_LOOK);
	return op_send(op, ZNH_PHASE_CREATE_FIRST, ZFDB_DEV_MSG_CREATE);
}

enum zfdb_dev_msg znh_next(struct znh_operation *op, const struct znh_answer *answer)
{
	bool taken = answer && answer->kind == ZFDB_DEV_ANSWER_TAKEN;
	bool found = answer && answer->kind == ZFDB_DEV_ANSWER_ROW;
	bool error = answer && answer->kind == ZFDB_DEV_ANSWER_ERROR;

	switch (op->phase) {
	case ZNH_PHASE_START:
		return op_start(op);

	case ZNH_PHASE_CREATE_FIRST:
		if (taken)
			return op_written(op, ZNH_MADE, 0);
		if (!error)
			break;
		if (answer->err == EEXIST)
			return op_send(op, ZNH_PHASE_LOOK, ZFDB_DEV_MSG_LOOK);
		op->refused = answer->err;
		if (op->wish.what != ZNH_GROUP)
			return op_end(op, ZNH_REFUSED, op->refused);
		/* the kernel names what is wrong with the members before the group that is there */
		return op_send(op, ZNH_PHASE_LOOK_REFUSED, ZFDB_DEV_MSG_LOOK);

	case ZNH_PHASE_LOOK:
	case ZNH_PHASE_LOOK_REFUSED:
		if (found)
			return op_found(op, &answer->found);
		if (!answer_absent(answer))
			break;
		if (op->phase == ZNH_PHASE_LOOK)
			return op_create_empty(op);
		op->result.members = (struct znh_members){};
		return op_end(op, ZNH_REFUSED, op->refused);

	case ZNH_PHASE_PUT:
		if (taken)
			return op_written(op, ZNH_CHANGED, 0);
		if (!error)
			break;
		if (answer->err == ENOENT)
			return op_create_empty(op);
		op->refused = answer->err;
		if (op->wish.what != ZNH_GROUP)
			return op_end(op, ZNH_REFUSED, op->refused);
		return op_part(op);

	case ZNH_PHASE_PUT_PART:
		/* the part can be all that is wished: only the first try was refused then */
		if (taken && znh_wish_same(&op->put, &op->wish))
			return op_written(op, ZNH_CHANGED, 0);
		if (taken)
			return op_written(op, ZNH_KEPT, op->refused);
		if (answer_absent(answer))
			op->result.members = (struct znh_members){};
		if (error)
			return op_end(op, ZNH_REFUSED, op->refused);
		break;

	case ZNH_PHASE_DELETE_OTHER:
		if (taken || answer_absent(answer))
			return op_create_empty(op);
		break;

	case ZNH_PHASE_CREATE_EMPTY:
		if (taken)
			return op_written(op, ZNH_MADE, 0);
		/* a thing that came since then is another writer's */
		if (error && answer->err != EEXIST)
			return op_end(op, ZNH_REFUSED, answer->err);
		break;

	case ZNH_PHASE_DELETE_UNWANTED:
		if (taken || answer_absent(answer))
			return op_end(op, ZNH_ENDED, 0);
		break;

	case ZNH_PHASE_END:
		return ZFDB_DEV_MSG_END;
	}
	return op_end(op, ZNH_NOT_KNOWN, answer->err);
}

/* ---- the object ---- */

/* The thing is there, if not with all members */
bool znh_is_there(enum znh_outcome outcome)
{
	return outcome == ZNH_STANDS || outcome == ZNH_MADE || outcome == ZNH_CHANGED ||
	       outcome == ZNH_KEPT;
}

/* What the common part has to know of an answer */
static void obj_judge(const struct znh_obj *obj, enum znh_outcome outcome, struct zfdb_event *base)
{
	bool wished = obj->sent.what != ZNH_NONE;

	base->stands = znh_is_there(outcome) && outcome != ZNH_KEPT;
	switch (outcome) {
	case ZNH_ENDED:
		base->ends = true;
		break;
	case ZNH_STANDS:
	case ZNH_MADE:
	case ZNH_CHANGED:
		break;
	case ZNH_IN_THE_WAY:
		base->again = true;
		break;
	case ZNH_NO_KERNEL:
		/* that says nothing of the kernel, and it may have been asked before */
		base->ends = !wished && !obj->in_kernel;
		base->failed = !wished && obj->in_kernel;
		break;
	case ZNH_OUTCOME_NONE:
	case ZNH_KEPT:
	case ZNH_REFUSED:
	case ZNH_NOT_KNOWN:
		base->failed = true;
		break;
	}
}

static void obj_answered(struct znh_obj *obj, const struct znh_event *ev, bool changed,
			 struct znh_do *todo)
{
	bool there = znh_is_there(ev->outcome);

	obj->last = ev->outcome;
	obj->err = ev->err;
	/* what changed meanwhile may be the thing */
	obj->ours = (there && !changed) || ev->outcome == ZNH_IN_THE_WAY;
	/* for the one operation that is due by it, which uses it up */
	if (ev->outcome == ZNH_IN_THE_WAY)
		obj->leave = true;
	if (ev->outcome != ZNH_NO_KERNEL)
		obj->in_kernel = ev->outcome != ZNH_ENDED;
	if (there || ev->outcome == ZNH_REFUSED || ev->outcome == ZNH_IN_THE_WAY)
		obj->refused = !there;

	/* one whose answer was lost can have been made anew */
	todo->lost = (ev->outcome == ZNH_MADE && !obj->first) || (there && obj->unsure);
	if (there || ev->outcome == ZNH_NOT_KNOWN || ev->outcome == ZNH_OUTCOME_NONE)
		obj->unsure = !there;
	todo->ask_members = obj->kind == ZNH_GROUP &&
			    (ev->outcome == ZNH_KEPT || ev->outcome == ZNH_REFUSED);
}

struct znh_do znh_step(struct znh_obj *obj, const struct znh_event *ev)
{
	bool queued = ev->kind == ZFDB_EV_QUEUED && obj->state == ZFDB_OUT && !obj->request;
	struct zfdb_event base = ev->base;
	bool changed = obj->changed;
	struct znh_do todo = {};

	switch (ev->kind) {
	case ZFDB_EV_SEND:
		base.same = znh_wish_same(&obj->sent, &ev->wish);
		break;
	case ZFDB_EV_ANSWER:
		obj_judge(obj, ev->outcome, &base);
		break;
	case ZFDB_EV_KICK:
	case ZFDB_EV_PASS:
	case ZFDB_EV_QUEUED:
	case ZFDB_EV_PAUSE_OVER:
	case ZFDB_EV_DEVICE_ENDED:
	case ZFDB_EV_STOP:
		break;
	}

	todo.base = zfdb_step(&obj->base, &base);

	if (todo.send) {
		todo.ours = obj->ours;
		todo.leave = obj->leave && ev->wish.what != ZNH_NONE;
		obj->sent = ev->wish;
	}
	if (queued && ev->request) {
		obj->first = !obj->asked;
		obj->asked = obj->sent.what != ZNH_NONE;
		obj->ours = false;
		obj->leave = false;
	} else if (queued) {
		obj->last = ZNH_NOT_KNOWN;
		obj->err = 0;
	}
	if (todo.answered)
		obj_answered(obj, ev, changed, &todo);
	return todo;
}

bool znh_usable(const struct znh_obj *obj, const struct znh_wish *wish)
{
	return wish->what != ZNH_NONE && obj->asked && !obj->refused;
}

enum znh_holds znh_holds(const struct znh_result *result)
{
	switch (result->outcome) {
	case ZNH_ENDED:
	case ZNH_IN_THE_WAY:
		return ZNH_HOLDS_NOTHING;
	case ZNH_STANDS:
	case ZNH_MADE:
	case ZNH_CHANGED:
		return ZNH_HOLDS_SENT;
	case ZNH_KEPT:
	case ZNH_REFUSED:
		return result->members.more ? ZNH_HOLDS_MORE : ZNH_HOLDS_FOUND;
	case ZNH_OUTCOME_NONE:
	case ZNH_NOT_KNOWN:
	case ZNH_NO_KERNEL:
		break;
	}
	return ZNH_HOLDS_MORE;
}

/* ---- the tables ---- */

struct nh_entry {
	struct zfdb_entry entry;
	struct znh_obj obj;
	/* the next hops that a group holds, a dynamic array */
	uint32_t *names;
};

static struct nh_entry *nh_of(struct zfdb_entry *entry)
{
	return entry ? container_of(entry, struct nh_entry, entry) : NULL;
}

static struct zfdb_table *table_of(struct znh_tables *tables, uint32_t number)
{
	return CHECK_FLAG(number, EVPN_NHG_ID_TYPE_BIT) ? &tables->groups : &tables->hops;
}

static struct zfdb_key key_of(uint32_t number)
{
	return (struct zfdb_key){ .number = number };
}

static struct nh_entry *nh_find(struct znh_tables *tables, uint32_t number)
{
	const struct zfdb_key key = key_of(number);

	return nh_of(zfdb_table_entry(table_of(tables, number), &key));
}

static void nh_kick(struct znh_tables *tables, uint32_t number)
{
	const struct zfdb_key key = key_of(number);

	zfdb_table_kick(table_of(tables, number), &key);
}

static struct znh_wish nh_wish(struct znh_tables *tables, const struct nh_entry *nh)
{
	struct znh_wish wish = {};

	if (nh->obj.owner)
		tables->calls->wish(tables->arg, nh->entry.key.number, nh->obj.owner, &wish);
	return wish;
}

/* Tell the owner if the thing may be named now and might not before, or the other way round */
static void nh_look(struct znh_tables *tables, struct nh_entry *nh, bool lost)
{
	const struct znh_wish wish = nh_wish(tables, nh);
	bool usable = znh_usable(&nh->obj, &wish);

	if (usable == nh->obj.usable && !lost)
		return;
	nh->obj.usable = usable;
	tables->calls->turned(tables->arg, nh->entry.key.number, nh->obj.owner);
}

/* ---- holds ---- */

static void nh_release(struct znh_tables *tables, uint32_t number)
{
	struct nh_entry *nh = nh_find(tables, number);

	if (!nh || !nh->obj.held)
		return;
	/* it slept because it was held */
	if (!--nh->obj.held && nh->obj.asleep)
		nh_kick(tables, number);
}

/* A next hop whose end is out cannot be held any more: the group will lose it */
static bool hop_can_be_held(struct znh_tables *tables, uint32_t number)
{
	const struct nh_entry *hop = nh_find(tables, number);

	return hop && (hop->obj.state != ZFDB_OUT || hop->obj.sent.what != ZNH_NONE);
}

static void names_add(uint32_t **names, const uint32_t *ids, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++)
		if (!ids_have(*names, darr_len(*names), ids[i]))
			darr_push_mt(*names, ids[i], MTYPE_ZNH_NAMES);
}

/* found is NULL if there is no answer */
static void nh_holds(struct znh_tables *tables, struct nh_entry *nh, enum znh_holds what,
		     const struct znh_members *found)
{
	uint32_t *was = nh->names, *now = NULL;

	if (nh->obj.kind != ZNH_GROUP)
		return;
	if (what == ZNH_HOLDS_MORE)
		names_add(&now, was, darr_len(was));
	if (what == ZNH_HOLDS_MORE || what == ZNH_HOLDS_SENT)
		names_add(&now, nh->obj.sent.members, nh->obj.sent.n);
	if (found && (what == ZNH_HOLDS_MORE || what == ZNH_HOLDS_FOUND))
		for (unsigned int i = 0; i < found->n; i++)
			if (hop_can_be_held(tables, found->ids[i]))
				names_add(&now, &found->ids[i], 1);
	nh->names = now;

	/* the new ones first */
	for (unsigned int i = 0; i < darr_len(now); i++) {
		struct nh_entry *hop = nh_find(tables, now[i]);

		if (hop && !ids_have(was, darr_len(was), now[i]))
			hop->obj.held++;
	}
	for (unsigned int i = 0; i < darr_len(was); i++)
		if (!ids_have(now, darr_len(now), was[i]))
			nh_release(tables, was[i]);
	darr_free(was);
}

/* ---- what zebra_evpn_fdb_obj.h asks of a kind ---- */

static bool nh_is_key(const struct zfdb_key *key)
{
	return key->number;
}

static struct zfdb_entry *nh_make(void)
{
	struct nh_entry *nh = XCALLOC(MTYPE_ZNH, sizeof(*nh));

	nh->entry.obj = &nh->obj.base;
	return &nh->entry;
}

static void nh_free(struct zfdb_entry *entry)
{
	struct nh_entry *nh = nh_of(entry);

	darr_free(nh->names);
	XFREE(MTYPE_ZNH, nh);
}

static void nh_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct znh_event plain = {};

	if (ev->kind == ZFDB_EV_SEND || ev->kind == ZFDB_EV_STOP || ev->kind == ZFDB_EV_ANSWER) {
		*container_of(todo, struct znh_do, base) =
			znh_step(&nh_of(entry)->obj, container_of(ev, struct znh_event, base));
		return;
	}
	/* the table makes these: they have no wish and no result, and nothing more follows */
	plain.base = *ev;
	*todo = znh_step(&nh_of(entry)->obj, &plain).base;
}

static void nh_doubt(struct zfdb_entry *entry)
{
	nh_of(entry)->obj.ours = false;
}

static void nh_send(struct znh_tables *tables, struct zfdb_table *table, struct nh_entry *nh,
		    enum zfdb_event_kind kind)
{
	struct zfdb_event again = { .kind = ZFDB_EV_KICK };
	uint32_t number = nh->entry.key.number, request;
	struct znh_event ev = { .kind = kind };
	struct znh_obj *obj = &nh->obj;
	struct znh_operation op;
	struct zfdb_do ignored;
	struct znh_do todo;

	ev.wish = nh_wish(tables, nh);
	/* the last one that names it wakes it. The stop waits for nobody */
	ev.asleep = obj->old || (kind != ZFDB_EV_STOP && ev.wish.what == ZNH_NONE && obj->held);
	/* zebra stops: nothing of it was due, but nothing is wanted now */
	if (kind == ZFDB_EV_STOP && obj->state == ZFDB_SETTLED &&
	    !znh_wish_same(&obj->sent, &ev.wish))
		zfdb_table_step(table, &nh->entry, &again, &ignored);
	zfdb_table_step(table, &nh->entry, &ev.base, &todo.base);
	if (!todo.send) {
		if (kind != ZFDB_EV_STOP)
			nh_look(tables, nh, false);
		return;
	}

	op = (struct znh_operation){
		.kind = obj->kind,
		.wish = ev.wish,
		.ours = todo.ours,
		.leave = todo.leave,
	};
	request = tables->calls->send(tables->arg, number, &op);
	zfdb_table_queued(table, &nh->entry, request);
	if (!request || kind == ZFDB_EV_STOP)
		return;
	nh_holds(tables, nh, ZNH_HOLDS_MORE, NULL);
	if (obj->owner && ev.wish.what == ZNH_NONE) {
		tables->calls->let_go(tables->arg, number, obj->owner);
		obj->owner = NULL;
	}
	nh_look(tables, nh, false);
}

static void hop_send(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind)
{
	nh_send(container_of(table, struct znh_tables, hops), table, nh_of(entry), kind);
}

static void group_send(struct zfdb_table *table, struct zfdb_entry *entry,
		       enum zfdb_event_kind kind)
{
	nh_send(container_of(table, struct znh_tables, groups), table, nh_of(entry), kind);
}

static const struct zfdb_kind hop_kind = {
	.is_key = nh_is_key,
	.make = nh_make,
	.free = nh_free,
	.step = nh_step,
	.doubt = nh_doubt,
	.send = hop_send,
	.waits = true,
};

static const struct zfdb_kind group_kind = {
	.is_key = nh_is_key,
	.make = nh_make,
	.free = nh_free,
	.step = nh_step,
	.doubt = nh_doubt,
	.send = group_send,
	.waits = true,
};

void znh_init(struct znh_tables *tables, const struct znh_calls *calls, void *arg)
{
	tables->calls = calls;
	tables->arg = arg;
	zfdb_table_setup(&tables->hops, &hop_kind, &calls->base, arg);
	zfdb_table_setup(&tables->groups, &group_kind, &calls->base, arg);
}

void znh_fini(struct znh_tables *tables)
{
	zfdb_table_fini(&tables->groups);
	zfdb_table_fini(&tables->hops);
}

/* ---- the owners ---- */

void znh_want(struct znh_tables *tables, enum znh_what kind, uint32_t number, void *owner)
{
	struct zfdb_table *table = table_of(tables, number);
	const struct zfdb_key key = key_of(number);
	struct nh_entry *nh;

	if (zfdb_table_entry(table, &key))
		return;
	nh = nh_of(zfdb_table_kicked(table, &key));
	if (!nh)
		return;
	nh->obj.kind = kind;
	nh->obj.owner = owner;
	table->calls->wake(table->arg);
}

void znh_disown(struct znh_tables *tables, uint32_t number)
{
	struct nh_entry *nh = nh_find(tables, number);

	if (!nh)
		return;
	nh->obj.owner = NULL;
	znh_kick(tables, number);
}

void znh_changed(struct znh_tables *tables, uint32_t number)
{
	struct nh_entry *nh = nh_find(tables, number);
	struct znh_wish wish;

	if (!nh)
		return;
	wish = nh_wish(tables, nh);
	if (nh->obj.state != ZFDB_SETTLED || nh->obj.asleep || !znh_wish_same(&nh->obj.sent, &wish))
		nh_kick(tables, number);
	nh_look(tables, nh, false);
}

void znh_kick(struct znh_tables *tables, uint32_t number)
{
	struct nh_entry *nh = nh_find(tables, number);

	if (!nh)
		return;
	nh_kick(tables, number);
	nh_look(tables, nh, false);
}

bool znh_named(struct znh_tables *tables, uint32_t number)
{
	const struct nh_entry *nh = nh_find(tables, number);
	struct znh_wish wish;

	if (!nh)
		return false;
	wish = nh_wish(tables, nh);
	return znh_usable(&nh->obj, &wish);
}

void znh_hold(struct znh_tables *tables, uint32_t group)
{
	struct nh_entry *nh = nh_find(tables, group);

	if (nh)
		nh->obj.held++;
}

void znh_release(struct znh_tables *tables, uint32_t group)
{
	nh_release(tables, group);
}

/* ---- the kernel ---- */

void znh_answered(struct znh_tables *tables, uint32_t number, uint32_t request,
		  const struct znh_result *result)
{
	struct zfdb_table *table = table_of(tables, number);
	struct nh_entry *nh = nh_find(tables, number);
	struct znh_event ev = {
		.kind = ZFDB_EV_ANSWER,
		.request = request,
		.outcome = result->outcome,
		.err = result->err,
	};
	struct znh_do todo;

	if (!nh || nh->obj.state != ZFDB_OUT || !request || nh->obj.request != request)
		return;
	nh_holds(tables, nh, znh_holds(result), &result->members);
	if (!zfdb_table_step(table, &nh->entry, &ev.base, &todo.base)) {
		tables->calls->is_free(tables->arg, number);
		zfdb_table_answered(table);
		return;
	}
	if (todo.ask_members)
		for (unsigned int i = 0; i < nh->obj.sent.n; i++)
			nh_kick(tables, nh->obj.sent.members[i]);
	nh_look(tables, nh, todo.lost);
	if ((result->outcome == ZNH_REFUSED || result->outcome == ZNH_KEPT) &&
	    zfdb_table_refused(table, result->err))
		tables->calls->refusal(tables->arg, number, &nh->obj.sent, result->err);
	zfdb_table_answered(table);
}

void znh_heard(struct znh_tables *tables, uint32_t number, bool deleted)
{
	const struct zfdb_key key = key_of(number);
	struct nh_entry *nh = nh_find(tables, number);

	if (!nh)
		return;
	zfdb_table_heard(table_of(tables, number), &key);
	if (deleted)
		tables->calls->turned(tables->arg, number, nh->obj.owner);
}

/* ---- an earlier zebra's ---- */

bool znh_take_in(struct znh_tables *tables, uint32_t number, const struct znh_found *found)
{
	const struct zfdb_key key = key_of(number);
	struct nh_entry *nh;

	if (found->what != ZNH_HOP && found->what != ZNH_GROUP)
		return false;
	nh = nh_of(zfdb_table_take_in(table_of(tables, number), &key));
	if (!nh)
		return false;
	nh->obj.kind = found->what;
	nh->obj.asleep = true;
	nh->obj.old = true;
	nh->obj.ours = true;
	nh->obj.in_kernel = true;
	nh->obj.last = ZNH_STANDS;
	nh->obj.sent.what = found->what;
	nh->obj.sent.gateway = found->gateway;
	/* held once all are read: the read has no order */
	if (found->what == ZNH_GROUP)
		names_add(&nh->names, found->members.ids, found->members.n);
	return true;
}

void znh_read_ends(struct znh_tables *tables)
{
	struct zfdb_entry *entry = NULL;

	while ((entry = zfdb_table_next(&tables->groups, entry))) {
		struct nh_entry *nh = nh_of(entry);
		uint32_t *read = nh->names;

		if (!nh->obj.old)
			continue;
		nh->names = NULL;
		for (unsigned int i = 0; i < darr_len(read); i++) {
			struct nh_entry *hop = nh_find(tables, read[i]);

			if (!hop)
				continue;
			hop->obj.held++;
			names_add(&nh->names, &read[i], 1);
		}
		darr_free(read);
	}
}

static void table_sweep(struct zfdb_table *table)
{
	struct zfdb_entry *entry = NULL;

	/* a kick frees and makes no entry here */
	while ((entry = zfdb_table_next(table, entry))) {
		if (!nh_of(entry)->obj.old)
			continue;
		nh_of(entry)->obj.old = false;
		zfdb_table_kick(table, &entry->key);
	}
}

void znh_sweep(struct znh_tables *tables)
{
	table_sweep(&tables->hops);
	table_sweep(&tables->groups);
}

/* ---- all ---- */

void znh_send_due(struct znh_tables *tables)
{
	zfdb_table_send_due(&tables->hops);
	zfdb_table_send_due(&tables->groups);
}

void znh_stop(struct znh_tables *tables)
{
	zfdb_table_stop(&tables->groups);
	zfdb_table_stop(&tables->hops);
}

const struct znh_obj *znh_find(struct znh_tables *tables, uint32_t number)
{
	const struct nh_entry *nh = nh_find(tables, number);

	return nh ? &nh->obj : NULL;
}

unsigned int znh_held_by(struct znh_tables *tables, uint32_t group, const uint32_t **hops)
{
	const struct nh_entry *nh = nh_find(tables, group);

	*hops = nh ? nh->names : NULL;
	return darr_len(*hops);
}
