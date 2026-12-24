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

/* ---- the place ---- */

struct zfdb_place zfdb_place(const struct zfdb_place_facts *facts)
{
	struct zfdb_place place = { .at = ZFDB_PLACE_NETWORK };

	if (!facts->remote) {
		if (facts->port_in_bridge && (facts->port_up || !facts->has_segment))
			place.at = ZFDB_PLACE_PORT;
		else if (!facts->has_segment)
			place.at = ZFDB_PLACE_NOWHERE;
	}
	if (place.at == ZFDB_PLACE_NETWORK && facts->has_segment && facts->group_active)
		place.group = facts->group;
	return place;
}

/* ---- the wish ---- */

/* The group of the place, no row while there is none */
static void claim_group(const struct zfdb_dev_claim *claim, struct zfdb_dev_wish *wish)
{
	if (!claim->goes.group)
		return;
	wish->to = ZFDB_DEV_TO_GROUP;
	wish->group = claim->goes.group;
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
		if (claim->peer_static && !claim->gateway && claim->goes.at == ZFDB_PLACE_NETWORK)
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
		return "none";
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
	return op_end(op, ZFDB_DEV_NOT_KNOWN, answer->err);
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

struct zfdb_dev_do zfdb_dev_step(struct zfdb_dev_obj *obj, const struct zfdb_dev_event *ev)
{
	struct zfdb_event base = ev->base;
	struct zfdb_dev_do todo = {};
	bool queued = ev->kind == ZFDB_EV_QUEUED && obj->state == ZFDB_OUT && !obj->request;
	bool changed = obj->changed;

	switch (ev->kind) {
	case ZFDB_EV_KICK:
		if (obj->state == ZFDB_NONE && ev->device_lives)
			*obj = (struct zfdb_dev_obj){};
		break;
	case ZFDB_EV_SEND:
	case ZFDB_EV_PASS:
		base.same = zfdb_dev_wish_same(&obj->sent, &ev->wish);
		break;
	case ZFDB_EV_ANSWER:
		base.stands = ev->result.outcome == ZFDB_DEV_STANDS;
		base.failed = zfdb_dev_failed(ev->result.outcome) ||
			      ev->result.outcome == ZFDB_DEV_OUTCOME_NONE;
		base.ends = ev->result.outcome == ZFDB_DEV_NO_ROW ||
			    ev->result.outcome == ZFDB_DEV_LEFT;
		break;
	case ZFDB_EV_QUEUED:
	case ZFDB_EV_PAUSE_OVER:
	case ZFDB_EV_DEVICE_ENDED:
	case ZFDB_EV_STOP:
		break;
	}

	todo.base = zfdb_step(&obj->base, &base);

	if (todo.send) {
		todo.wish = ev->wish;
		todo.ours = obj->ours;
		obj->sent = ev->wish;
	}
	if (queued && ev->request)
		obj->ours = false;
	else if (queued)
		obj->last = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NOT_KNOWN };
	if (todo.answered) {
		obj->last = ev->result;
		/* what changed meanwhile may be the row */
		if (base.stands && !changed)
			obj->ours = true;
	}
	return todo;
}

/* ---- the table ---- */

struct dev_entry {
	struct zfdb_entry entry;
	struct zfdb_dev_obj obj;
};

static struct zfdb_entry *dev_make(void)
{
	struct dev_entry *dev = XCALLOC(MTYPE_ZFDB_DEV, sizeof(*dev));

	dev->entry.obj = &dev->obj.base;
	return &dev->entry;
}

static void dev_free(struct zfdb_entry *entry)
{
	struct dev_entry *dev = container_of(entry, struct dev_entry, entry);

	XFREE(MTYPE_ZFDB_DEV, dev);
}

static void dev_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct dev_entry *dev = container_of(entry, struct dev_entry, entry);
	struct zfdb_dev_event plain = {};

	/* what the table makes itself has no wish and no result */
	if (ev->kind == ZFDB_EV_SEND || ev->kind == ZFDB_EV_STOP || ev->kind == ZFDB_EV_ANSWER) {
		*todo = zfdb_dev_step(&dev->obj, container_of(ev, struct zfdb_dev_event, base)).base;
		return;
	}
	plain.base = *ev;
	*todo = zfdb_dev_step(&dev->obj, &plain).base;
}

static void dev_doubt(struct zfdb_entry *entry)
{
	container_of(entry, struct dev_entry, entry)->obj.ours = false;
}

static void dev_send(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind)
{
	const struct zfdb_dev_calls *calls = container_of(table->calls, struct zfdb_dev_calls,
							  base);
	const struct zfdb_dev_obj *obj = &container_of(entry, struct dev_entry, entry)->obj;
	struct zfdb_dev_event ev = { .kind = kind };
	bool ours = obj->ours;
	struct zfdb_do todo;

	if (kind != ZFDB_EV_STOP || obj->state != ZFDB_SETTLED || obj->asleep)
		ev.wish = calls->wish(table->arg, &entry->key);
	zfdb_table_step(table, entry, &ev.base, &todo);
	if (todo.send)
		zfdb_table_queued(table, entry,
				  calls->send(table->arg, &entry->key, &ev.wish, ours));
}

static bool dev_to_group(const struct zfdb_entry *entry, uint32_t group)
{
	const struct zfdb_dev_wish *sent = &container_of(entry, struct dev_entry, entry)->obj.sent;

	return sent->to == ZFDB_DEV_TO_GROUP && sent->group == group;
}

static const struct zfdb_kind dev_kind = {
	.is_key = zfdb_key_of_station,
	.make = dev_make,
	.free = dev_free,
	.step = dev_step,
	.doubt = dev_doubt,
	.send = dev_send,
	.to_group = dev_to_group,
};

void zfdb_dev_table_init(struct zfdb_table *table, const struct zfdb_dev_calls *calls, void *arg)
{
	zfdb_table_setup(table, &dev_kind, &calls->base, arg);
}

void zfdb_dev_table_answer(struct zfdb_table *table, const struct zfdb_key *key, uint32_t request,
			   const struct zfdb_dev_result *result)
{
	const struct zfdb_dev_calls *calls = container_of(table->calls, struct zfdb_dev_calls,
							  base);
	struct zfdb_dev_event ev = {
		.kind = ZFDB_EV_ANSWER,
		.request = request,
		.result = *result,
	};
	struct zfdb_entry *entry = zfdb_table_entry(table, key);
	struct zfdb_do todo;
	bool refused, stays;

	if (!entry)
		return;
	refused = container_of(entry, struct dev_entry, entry)->obj.last.outcome ==
		  ZFDB_DEV_REFUSED;
	stays = zfdb_table_step(table, entry, &ev.base, &todo);
	if (todo.answered && calls->turned && refused != (result->outcome == ZFDB_DEV_REFUSED))
		calls->turned(table->arg, key);
	if (!stays)
		return;
	if (todo.answered && result->outcome == ZFDB_DEV_REFUSED &&
	    zfdb_table_refused(table, result->err))
		calls->refused(table->arg, key,
			       &container_of(entry, struct dev_entry, entry)->obj.sent,
			       result->err);
	zfdb_table_answered(table);
}

const struct zfdb_dev_obj *zfdb_dev_table_find(struct zfdb_table *table, const struct zfdb_key *key)
{
	struct zfdb_entry *entry = zfdb_table_entry(table, key);

	return entry ? &container_of(entry, struct dev_entry, entry)->obj : NULL;
}
