// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The registrations of tagged dataplane requests (zebra_evpn_req.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_req.h"

void zevpn_req_table_init(struct zevpn_req_table *table, uint8_t class_max, uint32_t id_max,
			  const struct zevpn_req_store *store)
{
	assert(class_max <= ZEVPN_REQ_CLASS_LIMIT);
	assert(id_max > 0);
	memset(table, 0, sizeof(*table));
	table->class_max = class_max;
	table->id_max = id_max;
	table->store = *store;
}

static struct zevpn_req_answer answer(enum zevpn_req_verdict verdict, uint8_t cls, uint32_t id)
{
	return (struct zevpn_req_answer){ .verdict = verdict, .cls = cls, .id = id };
}

/* The class of cls while it can take requests, else NULL */
static struct zevpn_req_class *open_class(struct zevpn_req_table *table, uint8_t cls)
{
	if (table->closed || cls == ZEVPN_REQ_CLASS_NONE || cls > table->class_max)
		return NULL;
	if (!table->cls[cls].registered)
		return NULL;
	return &table->cls[cls];
}

static enum zevpn_req_slot slot_of(struct zevpn_req_table *table, uint8_t cls, uint32_t id)
{
	if (id == 0 || id > table->id_max)
		return ZEVPN_REQ_FREE;
	return table->store.get(table->store.arg, cls, id);
}

static struct zevpn_req_answer do_register(struct zevpn_req_table *table)
{
	uint8_t cls;

	if (table->closed || table->registered >= table->class_max)
		return answer(ZEVPN_REQ_REFUSE, ZEVPN_REQ_CLASS_NONE, 0);
	cls = ++table->registered;
	table->cls[cls].registered = true;
	return answer(ZEVPN_REQ_DONE, cls, 0);
}

static struct zevpn_req_answer do_reserve(struct zevpn_req_table *table, uint8_t cls)
{
	struct zevpn_req_class *c = open_class(table, cls);
	uint32_t id;
	uint32_t tried;

	if (!c || c->held >= table->id_max)
		return answer(ZEVPN_REQ_REFUSE, cls, 0);

	id = c->cursor;
	for (tried = 0; tried < table->id_max; tried++) {
		id = id >= table->id_max ? 1 : id + 1;
		if (slot_of(table, cls, id) == ZEVPN_REQ_FREE)
			break;
	}
	/* held < id_max, so the walk met a free id */
	assert(slot_of(table, cls, id) == ZEVPN_REQ_FREE);

	c->cursor = id;
	c->held++;
	table->store.set(table->store.arg, cls, id, ZEVPN_REQ_LIVE);
	return answer(ZEVPN_REQ_DONE, cls, id);
}

static void release(struct zevpn_req_table *table, struct zevpn_req_class *c, uint8_t cls,
		    uint32_t id)
{
	table->store.set(table->store.arg, cls, id, ZEVPN_REQ_FREE);
	c->held--;
}

static struct zevpn_req_answer do_refused(struct zevpn_req_table *table, uint8_t cls, uint32_t id)
{
	struct zevpn_req_class *c = open_class(table, cls);

	if (!c || slot_of(table, cls, id) != ZEVPN_REQ_LIVE)
		return answer(ZEVPN_REQ_REFUSE, cls, id);
	/* the cursor stays where the reservation moved it */
	release(table, c, cls, id);
	return answer(ZEVPN_REQ_DONE, cls, id);
}

static struct zevpn_req_answer do_result(struct zevpn_req_table *table, uint8_t cls, uint32_t id)
{
	struct zevpn_req_class *c = open_class(table, cls);

	if (!c) {
		table->discarded++;
		return answer(ZEVPN_REQ_DISCARD, cls, id);
	}

	switch (slot_of(table, cls, id)) {
	case ZEVPN_REQ_LIVE:
		/* FREE before the result function runs: it may publish again */
		release(table, c, cls, id);
		return answer(ZEVPN_REQ_DELIVER, cls, id);
	case ZEVPN_REQ_FORGOTTEN:
		release(table, c, cls, id);
		c->discarded++;
		return answer(ZEVPN_REQ_DISCARD, cls, id);
	case ZEVPN_REQ_FREE:
		break;
	}
	c->discarded++;
	return answer(ZEVPN_REQ_DISCARD, cls, id);
}

static struct zevpn_req_answer do_forget(struct zevpn_req_table *table, uint8_t cls, uint32_t id)
{
	if (!open_class(table, cls) || slot_of(table, cls, id) != ZEVPN_REQ_LIVE)
		return answer(ZEVPN_REQ_REFUSE, cls, id);
	table->store.set(table->store.arg, cls, id, ZEVPN_REQ_FORGOTTEN);
	return answer(ZEVPN_REQ_DONE, cls, id);
}

static struct zevpn_req_answer do_terminate(struct zevpn_req_table *table)
{
	uint8_t cls;

	table->closed = true;
	for (cls = 1; cls <= table->class_max; cls++) {
		table->cls[cls].registered = false;
		table->cls[cls].held = 0;
	}
	table->store.clear(table->store.arg);
	return answer(ZEVPN_REQ_DONE, ZEVPN_REQ_CLASS_NONE, 0);
}

struct zevpn_req_answer zevpn_req_step(struct zevpn_req_table *table,
				       const struct zevpn_req_event *event)
{
	switch (event->kind) {
	case ZEVPN_REQ_REGISTER:
		return do_register(table);
	case ZEVPN_REQ_RESERVE:
		return do_reserve(table, event->cls);
	case ZEVPN_REQ_REFUSED:
		return do_refused(table, event->cls, event->id);
	case ZEVPN_REQ_RESULT:
		return do_result(table, event->cls, event->id);
	case ZEVPN_REQ_FORGET:
		return do_forget(table, event->cls, event->id);
	case ZEVPN_REQ_TERMINATE:
		return do_terminate(table);
	}
	return answer(ZEVPN_REQ_REFUSE, event->cls, event->id);
}
