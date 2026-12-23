// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's row of a MAC, decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "lib/memory.h"

#include "zebra/rib.h"
#include "zebra/zebra_evpn_fdb.h"
#include "zebra/zebra_evpn_pace.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZFDB_DEV, "EVPN FDB row of a VXLAN device");

/* ---- the wish ---- */

/* The segment's group, none while the kernel does not have it */
static void claim_group(const struct zfdb_dev_claim *claim, struct zfdb_dev_wish *wish)
{
	if (!claim->group_active || !claim->group)
		return;
	wish->to = ZFDB_DEV_TO_GROUP;
	wish->group = claim->group;
}

/* The row one claim asks for, to none if it does not count */
static struct zfdb_dev_wish claim_wish(const struct zfdb_dev_claim *claim)
{
	struct zfdb_dev_wish wish = {};

	if (!claim->bound || claim->frozen)
		return wish;

	switch (claim->place) {
	case ZFDB_DEV_PLACE_NONE:
		return wish;
	case ZFDB_DEV_PLACE_REMOTE:
		if (claim->has_segment)
			claim_group(claim, &wish);
		else if (!ipaddr_is_zero(&claim->vtep)) {
			wish.to = ZFDB_DEV_TO_ADDRESS;
			wish.vtep = claim->vtep;
		}
		break;
	case ZFDB_DEV_PLACE_LOCAL:
		if (claim->peer_static && claim->has_segment && claim->segment_by_network)
			claim_group(claim, &wish);
		break;
	}
	if (wish.to != ZFDB_DEV_TO_NONE)
		wish.is_static = claim->is_static;
	return wish;
}

/* Below 0 if the claim a with its row goes in front of b */
static int claim_cmp(const struct zfdb_dev_claim *a, const struct zfdb_dev_wish *row_a,
		     const struct zfdb_dev_claim *b, const struct zfdb_dev_wish *row_b)
{
	if (a->owner != b->owner)
		return a->owner < b->owner ? -1 : 1;
	if (row_a->is_static != row_b->is_static)
		return row_a->is_static ? -1 : 1;
	if (a->sequence != b->sequence)
		return a->sequence > b->sequence ? -1 : 1;
	if (row_a->to != row_b->to)
		return row_a->to < row_b->to ? -1 : 1;
	if (row_a->to == ZFDB_DEV_TO_GROUP)
		return numcmp(row_a->group, row_b->group);
	return ipaddr_cmp(&row_a->vtep, &row_b->vtep);
}

struct zfdb_dev_wish zfdb_dev_wish(const struct zfdb_dev_claim *claims, unsigned int n)
{
	const struct zfdb_dev_claim *first = NULL;
	struct zfdb_dev_wish wish = {}, row;
	unsigned int i;

	for (i = 0; i < n; i++) {
		row = claim_wish(&claims[i]);
		if (row.to == ZFDB_DEV_TO_NONE)
			continue;
		if (first && claim_cmp(first, &wish, &claims[i], &row) <= 0)
			continue;
		first = &claims[i];
		wish = row;
	}
	return wish;
}

static bool same_destination(enum zfdb_dev_to to, const struct ipaddr *vtep_a, uint32_t group_a,
			     const struct ipaddr *vtep_b, uint32_t group_b)
{
	switch (to) {
	case ZFDB_DEV_TO_NONE:
		return true;
	case ZFDB_DEV_TO_ADDRESS:
		return ipaddr_is_same(vtep_a, vtep_b);
	case ZFDB_DEV_TO_GROUP:
		return group_a == group_b;
	}
	return false;
}

bool zfdb_dev_wish_same(const struct zfdb_dev_wish *a, const struct zfdb_dev_wish *b)
{
	if (a->to != b->to)
		return false;
	if (a->to == ZFDB_DEV_TO_NONE)
		return true;
	return a->is_static == b->is_static &&
	       same_destination(a->to, &a->vtep, a->group, &b->vtep, b->group);
}

/* ---- the operation ---- */

bool zfdb_dev_row_marked(const struct zfdb_dev_row *row)
{
	return row->extern_learn || row->sticky;
}

/* A put changes the row into the wish: same marks, same kind of destination */
static bool row_takes_put(const struct zfdb_dev_row *row, const struct zfdb_dev_wish *wish)
{
	return row->sticky == wish->is_static && row->extern_learn == !wish->is_static &&
	       row->state == (wish->is_static ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC) &&
	       row->to == wish->to;
}

bool zfdb_dev_row_as_wished(const struct zfdb_dev_row *row, const struct zfdb_dev_wish *wish)
{
	return wish->to != ZFDB_DEV_TO_NONE && row_takes_put(row, wish) && !row->own_path &&
	       same_destination(wish->to, &row->vtep, row->group, &wish->vtep, wish->group);
}

bool zfdb_dev_failed(enum zfdb_dev_outcome outcome)
{
	return outcome == ZFDB_DEV_REFUSED || outcome == ZFDB_DEV_NOT_KNOWN;
}

const char *zfdb_dev_outcome_name(enum zfdb_dev_outcome outcome)
{
	switch (outcome) {
	case ZFDB_DEV_OUTCOME_NONE:
		return "none";
	case ZFDB_DEV_STANDS:
		return "stands";
	case ZFDB_DEV_NO_ROW:
		return "noRow";
	case ZFDB_DEV_LEFT:
		return "left";
	case ZFDB_DEV_REFUSED:
		return "refused";
	case ZFDB_DEV_NOT_KNOWN:
		return "notKnown";
	case ZFDB_DEV_NO_KERNEL:
		return "noKernel";
	}
	return "unknown";
}

static enum zfdb_dev_msg op_send(struct zfdb_dev_operation *op, enum zfdb_dev_phase phase,
				 enum zfdb_dev_msg msg)
{
	op->phase = phase;
	return msg;
}

static enum zfdb_dev_msg op_end(struct zfdb_dev_operation *op, enum zfdb_dev_outcome outcome,
				int err)
{
	op->phase = ZFDB_DEV_PHASE_END;
	op->result.outcome = outcome;
	op->result.err = err;
	return ZFDB_DEV_MSG_END;
}

/* The end behind an answer that does not say what the kernel has */
static enum zfdb_dev_msg op_not_known(struct zfdb_dev_operation *op,
				      const struct zfdb_dev_answer *answer)
{
	return op_end(op, ZFDB_DEV_NOT_KNOWN,
		      answer->kind == ZFDB_DEV_ANSWER_ERROR ? answer->err : 0);
}

static bool answer_absent(const struct zfdb_dev_answer *answer)
{
	return answer->kind == ZFDB_DEV_ANSWER_ERROR && answer->err == ENOENT;
}

/* A look in front of a write found a row */
static enum zfdb_dev_msg op_found(struct zfdb_dev_operation *op, const struct zfdb_dev_row *row)
{
	if (zfdb_dev_row_as_wished(row, &op->wish))
		return op_end(op, ZFDB_DEV_STANDS, 0);
	if (row_takes_put(row, &op->wish))
		return op_send(op, ZFDB_DEV_PHASE_PUT, ZFDB_DEV_MSG_PUT);
	op->foreign = !zfdb_dev_row_marked(row);
	return op_send(op, ZFDB_DEV_PHASE_DELETE_OTHER, ZFDB_DEV_MSG_DELETE);
}

/* A look behind a refused create found a row: one of zebra must not stay */
static enum zfdb_dev_msg op_found_refused(struct zfdb_dev_operation *op,
					  const struct zfdb_dev_row *row)
{
	if (zfdb_dev_row_as_wished(row, &op->wish))
		return op_end(op, ZFDB_DEV_STANDS, 0);
	if (zfdb_dev_row_marked(row))
		return op_send(op, ZFDB_DEV_PHASE_DELETE_REFUSED, ZFDB_DEV_MSG_DELETE);
	return op_end(op, ZFDB_DEV_REFUSED, op->refused);
}

static enum zfdb_dev_msg op_start(struct zfdb_dev_operation *op)
{
	op->foreign = false;
	op->refused = 0;
	op->result = (struct zfdb_dev_result){};

	if (op->wish.to == ZFDB_DEV_TO_NONE) {
		if (op->ours)
			return op_send(op, ZFDB_DEV_PHASE_DELETE_UNWANTED, ZFDB_DEV_MSG_DELETE);
		return op_send(op, ZFDB_DEV_PHASE_LOOK_UNWANTED, ZFDB_DEV_MSG_LOOK);
	}
	if (op->ours)
		return op_send(op, ZFDB_DEV_PHASE_LOOK, ZFDB_DEV_MSG_LOOK);
	return op_send(op, ZFDB_DEV_PHASE_CREATE_FIRST, ZFDB_DEV_MSG_CREATE);
}

enum zfdb_dev_msg zfdb_dev_next(struct zfdb_dev_operation *op, const struct zfdb_dev_answer *answer)
{
	bool taken = answer && answer->kind == ZFDB_DEV_ANSWER_TAKEN;
	bool found = answer && answer->kind == ZFDB_DEV_ANSWER_ROW;
	bool error = answer && answer->kind == ZFDB_DEV_ANSWER_ERROR;

	switch (op->phase) {
	case ZFDB_DEV_PHASE_START:
		return op_start(op);

	case ZFDB_DEV_PHASE_CREATE_FIRST:
		if (taken)
			return op_end(op, ZFDB_DEV_STANDS, 0);
		if (!error)
			break;
		if (answer->err == EEXIST)
			return op_send(op, ZFDB_DEV_PHASE_LOOK, ZFDB_DEV_MSG_LOOK);
		/* the kernel may name what is wrong with the wish before the row */
		op->refused = answer->err;
		return op_send(op, ZFDB_DEV_PHASE_LOOK_REFUSED, ZFDB_DEV_MSG_LOOK);

	case ZFDB_DEV_PHASE_LOOK:
		if (found)
			return op_found(op, &answer->row);
		if (answer_absent(answer))
			return op_send(op, ZFDB_DEV_PHASE_CREATE_EMPTY, ZFDB_DEV_MSG_CREATE);
		break;

	case ZFDB_DEV_PHASE_LOOK_REFUSED:
		if (found)
			return op_found_refused(op, &answer->row);
		if (answer_absent(answer))
			return op_end(op, ZFDB_DEV_REFUSED, op->refused);
		break;

	case ZFDB_DEV_PHASE_LOOK_UNWANTED:
		if (found && zfdb_dev_row_marked(&answer->row))
			return op_send(op, ZFDB_DEV_PHASE_DELETE_UNWANTED, ZFDB_DEV_MSG_DELETE);
		if (found)
			return op_end(op, ZFDB_DEV_LEFT, 0);
		if (answer_absent(answer))
			return op_end(op, ZFDB_DEV_NO_ROW, 0);
		break;

	case ZFDB_DEV_PHASE_PUT:
		if (taken)
			return op_end(op, ZFDB_DEV_STANDS, 0);
		if (!error)
			break;
		/* the old row would still take frames to its old place */
		op->refused = answer->err;
		return op_send(op, ZFDB_DEV_PHASE_DELETE_REFUSED, ZFDB_DEV_MSG_DELETE);

	case ZFDB_DEV_PHASE_DELETE_OTHER:
		if (!taken && !answer_absent(answer))
			break;
		op->result.replaced = taken && op->foreign;
		return op_send(op, ZFDB_DEV_PHASE_CREATE_EMPTY, ZFDB_DEV_MSG_CREATE);

	case ZFDB_DEV_PHASE_DELETE_REFUSED:
		if (taken || answer_absent(answer))
			return op_end(op, ZFDB_DEV_REFUSED, op->refused);
		break;

	case ZFDB_DEV_PHASE_DELETE_UNWANTED:
		if (taken || answer_absent(answer))
			return op_end(op, ZFDB_DEV_NO_ROW, 0);
		break;

	case ZFDB_DEV_PHASE_CREATE_EMPTY:
		if (taken)
			return op_end(op, ZFDB_DEV_STANDS, 0);
		/* a row that came since then is another writer's */
		if (error && answer->err != EEXIST)
			return op_end(op, ZFDB_DEV_REFUSED, answer->err);
		break;

	case ZFDB_DEV_PHASE_END:
		return ZFDB_DEV_MSG_END;
	}
	return op_not_known(op, answer);
}

/* ---- the object ---- */

/* The last operation's wish did not get its row: again behind a pause */
static void obj_hold(struct zfdb_dev_obj *obj, int64_t now)
{
	obj->pause = zevpn_pace_hold(obj->pause, ZFDB_DEV_PAUSE_MAX);
	obj->next_try = now + obj->pause;
	obj->state = ZFDB_DEV_HOLD;
}

/* The number that is out is not waited for any more */
static uint32_t obj_forget(struct zfdb_dev_obj *obj)
{
	uint32_t request = obj->request;

	obj->request = 0;
	return request;
}

static void obj_answer(struct zfdb_dev_obj *obj, const struct zfdb_dev_event *ev)
{
	obj->request = 0;
	obj->last = ev->result;
	obj->since = ev->now;

	switch (ev->result.outcome) {
	case ZFDB_DEV_STANDS:
		obj->ours = true;
		obj->pause = 0;
		obj->state = ZFDB_DEV_SETTLED;
		return;
	case ZFDB_DEV_NO_KERNEL:
		obj->pause = 0;
		obj->state = ZFDB_DEV_SETTLED;
		return;
	case ZFDB_DEV_NO_ROW:
	case ZFDB_DEV_LEFT:
		obj->state = ZFDB_DEV_NONE;
		return;
	case ZFDB_DEV_REFUSED:
	case ZFDB_DEV_NOT_KNOWN:
	case ZFDB_DEV_OUTCOME_NONE:
		break;
	}
	obj_hold(obj, ev->now);
}

struct zfdb_dev_do zfdb_dev_step(struct zfdb_dev_obj *obj, const struct zfdb_dev_event *ev)
{
	struct zfdb_dev_do todo = {};
	bool again;

	switch (ev->kind) {
	case ZFDB_DEV_EV_KICK:
		if (obj->state == ZFDB_DEV_STOPPED)
			break;
		if (obj->state == ZFDB_DEV_NONE) {
			if (!ev->device_lives)
				break;
			*obj = (struct zfdb_dev_obj){};
		}
		todo.forget = obj_forget(obj);
		obj->state = ZFDB_DEV_DUE;
		break;

	case ZFDB_DEV_EV_SEND:
		if (obj->state != ZFDB_DEV_DUE)
			break;
		again = obj->pause && zfdb_dev_wish_same(&obj->sent, &ev->wish);
		if (again && ev->now < obj->next_try) {
			obj->state = ZFDB_DEV_HOLD;
			break;
		}
		if (!again)
			obj->pause = 0;
		obj->sent = ev->wish;
		obj->state = ZFDB_DEV_OUT;
		todo.send = true;
		todo.wish = ev->wish;
		todo.ours = obj->ours;
		break;

	case ZFDB_DEV_EV_QUEUED:
		if (obj->state != ZFDB_DEV_OUT || obj->request)
			break;
		if (!ev->request) {
			obj->last = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NOT_KNOWN };
			obj->since = ev->now;
			obj_hold(obj, ev->now);
			break;
		}
		obj->request = ev->request;
		obj->ours = false;
		break;

	case ZFDB_DEV_EV_ANSWER:
		if (obj->state != ZFDB_DEV_OUT || !ev->request || ev->request != obj->request)
			break;
		todo.answered = true;
		obj_answer(obj, ev);
		break;

	case ZFDB_DEV_EV_PAUSE_OVER:
		if (obj->state == ZFDB_DEV_HOLD && ev->now >= obj->next_try)
			obj->state = ZFDB_DEV_DUE;
		break;

	case ZFDB_DEV_EV_DEVICE_ENDED:
		todo.forget = obj_forget(obj);
		obj->state = ZFDB_DEV_NONE;
		break;

	case ZFDB_DEV_EV_STOP:
		if (obj->state == ZFDB_DEV_NONE || obj->state == ZFDB_DEV_STOPPED)
			break;
		if (obj->state != ZFDB_DEV_SETTLED) {
			todo.send = true;
			todo.wish = ev->wish;
			todo.ours = obj->ours;
		}
		todo.forget = obj_forget(obj);
		obj->state = ZFDB_DEV_STOPPED;
		break;
	}
	return todo;
}

/* ---- the table ---- */

static int key_cmp(const struct zfdb_dev_key *a, const struct zfdb_dev_key *b)
{
	int ret = numcmp(a->ifindex, b->ifindex);

	if (!ret)
		ret = numcmp(a->incarnation, b->incarnation);
	if (!ret)
		ret = numcmp(a->vni, b->vni);
	if (!ret)
		ret = memcmp(&a->mac, &b->mac, sizeof(a->mac));
	return ret;
}

bool zfdb_dev_key_same(const struct zfdb_dev_key *a, const struct zfdb_dev_key *b)
{
	return !key_cmp(a, b);
}

static int entry_cmp(const struct zfdb_dev_entry *a, const struct zfdb_dev_entry *b)
{
	return key_cmp(&a->key, &b->key);
}

static int entry_held_cmp(const struct zfdb_dev_entry *a, const struct zfdb_dev_entry *b)
{
	int ret = numcmp(a->obj.next_try, b->obj.next_try);

	return ret ? ret : numcmp(a->order, b->order);
}

DECLARE_RBTREE_UNIQ(zfdb_dev_rows, struct zfdb_dev_entry, rows_item, entry_cmp);
DECLARE_DLIST(zfdb_dev_due, struct zfdb_dev_entry, due_item);
DECLARE_RBTREE_UNIQ(zfdb_dev_held, struct zfdb_dev_entry, held_item, entry_held_cmp);

void zfdb_dev_table_init(struct zfdb_dev_table *table, const struct zfdb_dev_calls *calls,
			 void *arg)
{
	memset(table, 0, sizeof(*table));
	table->calls = calls;
	table->arg = arg;
	zfdb_dev_rows_init(&table->rows);
	zfdb_dev_due_init(&table->due);
	zfdb_dev_held_init(&table->held);
}

/*
 * One event of an entry. The lists follow its state, and an entry without
 * an object is freed: it is gone behind this if the answer is false.
 */
static bool entry_step(struct zfdb_dev_table *table, struct zfdb_dev_entry *entry,
		       struct zfdb_dev_event *ev, struct zfdb_dev_do *todo)
{
	enum zfdb_dev_state state;

	/* one that is due keeps its place */
	if (ev->kind == ZFDB_DEV_EV_KICK && entry->obj.state == ZFDB_DEV_DUE)
		return true;

	if (entry->obj.state == ZFDB_DEV_DUE)
		zfdb_dev_due_del(&table->due, entry);
	else if (entry->obj.state == ZFDB_DEV_HOLD)
		zfdb_dev_held_del(&table->held, entry);

	ev->now = table->calls->now(table->arg);
	*todo = zfdb_dev_step(&entry->obj, ev);
	if (todo->forget)
		table->calls->forget(table->arg, todo->forget);

	state = entry->obj.state;
	if (state == ZFDB_DEV_NONE) {
		zfdb_dev_rows_del(&table->rows, entry);
		XFREE(MTYPE_ZFDB_DEV, entry);
		return false;
	}
	if (state == ZFDB_DEV_DUE)
		zfdb_dev_due_add_tail(&table->due, entry);
	else if (state == ZFDB_DEV_HOLD) {
		entry->order = ++table->orders;
		zfdb_dev_held_add(&table->held, entry);
	}
	return true;
}

/* The timer is for the one that has been on hold for longest */
static void table_wake_at(struct zfdb_dev_table *table)
{
	const struct zfdb_dev_entry *first = zfdb_dev_held_first(&table->held);

	if (first && !table->stopped)
		table->calls->wake_at(table->arg, MAX(first->obj.next_try, table->turn_from));
}

/* Send what the step asked for and tell the object what came of it */
static void entry_queue(struct zfdb_dev_table *table, struct zfdb_dev_entry *entry,
			const struct zfdb_dev_do *todo)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_QUEUED };
	struct zfdb_dev_do queued;

	ev.request = table->calls->send(table->arg, &entry->key, &todo->wish, todo->ours);
	entry_step(table, entry, &ev, &queued);
}

static void entry_send(struct zfdb_dev_table *table, struct zfdb_dev_entry *entry)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_SEND };
	struct zfdb_dev_do todo;

	ev.wish = table->calls->wish(table->arg, &entry->key);
	entry_step(table, entry, &ev, &todo);
	if (todo.send)
		entry_queue(table, entry, &todo);
}

static struct zfdb_dev_entry *entry_find(struct zfdb_dev_table *table,
					 const struct zfdb_dev_key *key)
{
	struct zfdb_dev_entry ref = { .key = *key };

	return zfdb_dev_rows_find(&table->rows, &ref);
}

/* The first entry of the device from the VNI on */
static struct zfdb_dev_entry *entry_find_from(struct zfdb_dev_table *table, ifindex_t ifindex,
					      int64_t incarnation, vni_t vni)
{
	struct zfdb_dev_entry ref = {
		.key = { .ifindex = ifindex, .incarnation = incarnation, .vni = vni },
	};

	return zfdb_dev_rows_find_gteq(&table->rows, &ref);
}

static bool entry_of(const struct zfdb_dev_entry *entry, ifindex_t ifindex, int64_t incarnation)
{
	return entry && entry->key.ifindex == ifindex && entry->key.incarnation == incarnation;
}

/* The entry behind the kick, NULL if there is none */
static struct zfdb_dev_entry *table_kick(struct zfdb_dev_table *table,
					 const struct zfdb_dev_key *key)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_KICK };
	struct zfdb_dev_entry *entry;
	struct zfdb_dev_do todo;

	/* a flood entry or a group's is no row of a station */
	if (table->stopped || is_zero_mac(&key->mac) || is_mcast_mac(&key->mac))
		return NULL;
	entry = entry_find(table, key);
	if (!entry) {
		if (!table->calls->device_lives(table->arg, key->ifindex, key->incarnation))
			return NULL;
		ev.device_lives = true;
		entry = XCALLOC(MTYPE_ZFDB_DEV, sizeof(*entry));
		entry->key = *key;
		zfdb_dev_rows_add(&table->rows, entry);
	}
	return entry_step(table, entry, &ev, &todo) ? entry : NULL;
}

void zfdb_dev_table_kick(struct zfdb_dev_table *table, const struct zfdb_dev_key *key)
{
	if (table_kick(table, key))
		table->calls->wake(table->arg);
}

void zfdb_dev_table_write(struct zfdb_dev_table *table, const struct zfdb_dev_key *key)
{
	struct zfdb_dev_entry *entry = table_kick(table, key);

	if (!entry)
		return;
	entry_send(table, entry);
	table_wake_at(table);
}

unsigned int zfdb_dev_table_open(struct zfdb_dev_table *table, ifindex_t ifindex,
				 int64_t incarnation, vni_t vni)
{
	struct zfdb_dev_entry *entry = entry_find_from(table, ifindex, incarnation, vni);
	unsigned int n = 0;

	while (entry_of(entry, ifindex, incarnation) && entry->key.vni == vni) {
		if (entry->obj.state != ZFDB_DEV_SETTLED ||
		    entry->obj.last.outcome != ZFDB_DEV_STANDS)
			n++;
		entry = zfdb_dev_rows_next(&table->rows, entry);
	}
	return n;
}

void zfdb_dev_table_kick_vni(struct zfdb_dev_table *table, ifindex_t ifindex, int64_t incarnation,
			     vni_t vni)
{
	struct zfdb_dev_entry *entry = entry_find_from(table, ifindex, incarnation, vni);

	/* a kick frees and makes no entry here */
	while (entry_of(entry, ifindex, incarnation) && entry->key.vni == vni) {
		zfdb_dev_table_kick(table, &entry->key);
		entry = zfdb_dev_rows_next(&table->rows, entry);
	}
}

void zfdb_dev_table_send_due(struct zfdb_dev_table *table)
{
	struct zfdb_dev_entry *entry;

	/* one that was sent is out or on hold */
	while ((entry = zfdb_dev_due_first(&table->due)))
		entry_send(table, entry);
	table_wake_at(table);
}

void zfdb_dev_table_turn(struct zfdb_dev_table *table)
{
	struct zfdb_dev_entry *entry;
	unsigned int sent = 0;
	int64_t now;

	if (table->stopped)
		return;
	now = table->calls->now(table->arg);
	while (now >= table->turn_from && sent < ZFDB_DEV_TURN) {
		struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_PAUSE_OVER };
		struct zfdb_dev_do todo;

		entry = zfdb_dev_held_first(&table->held);
		if (!entry || entry->obj.next_try > now)
			break;
		entry_step(table, entry, &ev, &todo);
		entry_send(table, entry);
		sent++;
	}
	if (sent)
		table->turn_from = now + sent * ZFDB_DEV_TURN_EACH;
	table_wake_at(table);
}

/* Count a refusal by its errno and tell of the first one */
static void table_refused(struct zfdb_dev_table *table, const struct zfdb_dev_entry *entry)
{
	int err = entry->obj.last.err;
	unsigned int i;

	for (i = 0; i < ZFDB_DEV_KINDS - 1; i++)
		if (!table->refusals[i].count || table->refusals[i].err == err)
			break;
	table->refusals[i].err = err;
	if (!table->refusals[i].count++)
		table->calls->refused(table->arg, &entry->key, &entry->obj.sent, err);
}

void zfdb_dev_table_answer(struct zfdb_dev_table *table, const struct zfdb_dev_key *key,
			   uint32_t request, const struct zfdb_dev_result *result)
{
	struct zfdb_dev_event ev = {
		.kind = ZFDB_DEV_EV_ANSWER,
		.request = request,
		.result = *result,
	};
	struct zfdb_dev_entry *entry = entry_find(table, key);
	struct zfdb_dev_do todo;

	if (!entry || !entry_step(table, entry, &ev, &todo))
		return;
	if (todo.answered && result->outcome == ZFDB_DEV_REFUSED)
		table_refused(table, entry);
	table_wake_at(table);
}

void zfdb_dev_table_device_ended(struct zfdb_dev_table *table, ifindex_t ifindex,
				 int64_t incarnation)
{
	struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_DEVICE_ENDED };
	struct zfdb_dev_entry *entry, *next;
	struct zfdb_dev_do todo;

	for (entry = entry_find_from(table, ifindex, incarnation, 0);
	     entry_of(entry, ifindex, incarnation); entry = next) {
		next = zfdb_dev_rows_next(&table->rows, entry);
		entry_step(table, entry, &ev, &todo);
	}
}

void zfdb_dev_table_stop(struct zfdb_dev_table *table)
{
	struct zfdb_dev_entry *entry;

	if (table->stopped)
		return;
	table->stopped = true;
	frr_each (zfdb_dev_rows, &table->rows, entry) {
		struct zfdb_dev_event ev = { .kind = ZFDB_DEV_EV_STOP };
		struct zfdb_dev_do todo;

		if (entry->obj.state != ZFDB_DEV_SETTLED)
			ev.wish = table->calls->wish(table->arg, &entry->key);
		entry_step(table, entry, &ev, &todo);
		if (todo.send)
			entry_queue(table, entry, &todo);
	}
}

const struct zfdb_dev_obj *zfdb_dev_table_find(struct zfdb_dev_table *table,
					       const struct zfdb_dev_key *key)
{
	const struct zfdb_dev_entry *entry = entry_find(table, key);

	return entry ? &entry->obj : NULL;
}

size_t zfdb_dev_table_count(const struct zfdb_dev_table *table)
{
	return zfdb_dev_rows_count(&table->rows);
}

void zfdb_dev_table_fini(struct zfdb_dev_table *table)
{
	struct zfdb_dev_entry *entry;

	while ((entry = zfdb_dev_due_pop(&table->due)))
		;
	while ((entry = zfdb_dev_held_pop(&table->held)))
		;
	while ((entry = zfdb_dev_rows_pop(&table->rows)))
		XFREE(MTYPE_ZFDB_DEV, entry);
	zfdb_dev_rows_fini(&table->rows);
	zfdb_dev_due_fini(&table->due);
	zfdb_dev_held_fini(&table->held);
	memset(table, 0, sizeof(*table));
}
