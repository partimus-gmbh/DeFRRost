// SPDX-License-Identifier: GPL-2.0-or-later
/* BMP fan-out queue: one queue, read by several sessions.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_bmp_fanq.h"

void bmp_fanq_init(struct bmp_fanq *q, const struct bmp_fanq_ops *ops, void *arg)
{
	memset(q, 0, sizeof(*q));
	bmp_fanq_entries_init(&q->entries);
	bmp_fanq_cursors_init(&q->cursors);
	q->ops = ops;
	q->arg = arg;
}

void bmp_fanq_fini(struct bmp_fanq *q)
{
	assert(bmp_fanq_cursors_count(&q->cursors) == 0);
	assert(bmp_fanq_entries_count(&q->entries) == 0);
	assert(q->bytes == 0);

	bmp_fanq_entries_fini(&q->entries);
	bmp_fanq_cursors_fini(&q->cursors);
}

/* the entry left the queue: no cursor reaches it */
static void bmp_fanq_unlink(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	bmp_fanq_entries_del(&q->entries, item);
	q->bytes -= item->size;
	if (q->ops->unlinked)
		q->ops->unlinked(q, item);
}

/* a cursor that stood on item gives back its reference on item and on every
 * entry after it; returns how many entries that were
 */
static size_t bmp_fanq_release_from(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	struct bmp_fanq_item *next;
	size_t n = 0;

	for (; item; item = next) {
		next = bmp_fanq_entries_next(&q->entries, item);
		assert(item->refcount);
		n++;
		if (--item->refcount)
			continue;
		bmp_fanq_unlink(q, item);
		q->ops->free(q, item);
	}
	return n;
}

void bmp_fanq_cursor_attach(struct bmp_fanq *q, struct bmp_fanq_cursor *c)
{
	c->q = q;
	c->pos = NULL;
	bmp_fanq_cursors_add_tail(&q->cursors, c);
}

void bmp_fanq_cursor_detach(struct bmp_fanq_cursor *c)
{
	struct bmp_fanq *q = c->q;
	struct bmp_fanq_item *pos;

	if (!q)
		return;

	pos = c->pos;
	c->pos = NULL;
	bmp_fanq_cursors_del(&q->cursors, c);
	c->q = NULL;
	bmp_fanq_release_from(q, pos);
}

static void bmp_fanq_add_tail(struct bmp_fanq *q, struct bmp_fanq_item *item, size_t ncursors)
{
	struct bmp_fanq_cursor *c;

	item->refcount = ncursors;
	bmp_fanq_entries_add_tail(&q->entries, item);
	q->bytes += item->size;

	frr_each (bmp_fanq_cursors, &q->cursors, c)
		if (!c->pos)
			c->pos = item;
}

bool bmp_fanq_push(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	size_t ncursors = bmp_fanq_cursors_count(&q->cursors);

	if (!ncursors)
		return false;

	bmp_fanq_add_tail(q, item, ncursors);
	return true;
}

bool bmp_fanq_requeue(struct bmp_fanq *q, struct bmp_fanq_item *item)
{
	size_t ncursors = bmp_fanq_cursors_count(&q->cursors);
	struct bmp_fanq_item *next;
	struct bmp_fanq_cursor *c;

	assert(item->refcount);
	if (item->refcount == ncursors)
		/* nobody read it yet: each cursor reads the new state there */
		return false;

	/* a cursor on it would read it at the tail and skip what lies
	 * between: it moves to the next entry first
	 */
	next = bmp_fanq_entries_next(&q->entries, item);
	frr_each (bmp_fanq_cursors, &q->cursors, c)
		if (c->pos == item)
			c->pos = next;

	bmp_fanq_entries_del(&q->entries, item);
	q->bytes -= item->size;

	bmp_fanq_add_tail(q, item, ncursors);
	return true;
}

struct bmp_fanq_item *bmp_fanq_pull(struct bmp_fanq_cursor *c)
{
	struct bmp_fanq *q = c->q;
	struct bmp_fanq_item *item = c->pos;

	if (!item)
		return NULL;

	c->pos = bmp_fanq_entries_next(&q->entries, item);

	assert(item->refcount);
	if (!--item->refcount)
		bmp_fanq_unlink(q, item);
	return item;
}

size_t bmp_fanq_cursor_drop(struct bmp_fanq_cursor *c)
{
	struct bmp_fanq_item *pos = c->pos;

	c->pos = NULL;
	return bmp_fanq_release_from(c->q, pos);
}

size_t bmp_fanq_drop_first(struct bmp_fanq *q, void (*dropped)(struct bmp_fanq_cursor *c))
{
	struct bmp_fanq_item *first = bmp_fanq_entries_first(&q->entries);
	struct bmp_fanq_cursor *c;
	size_t n, left;

	if (!first)
		return 0;

	/* nothing lies before the first entry: every cursor that reaches it
	 * stands on it, and the last one to drop frees it
	 */
	n = left = first->refcount;
	frr_each (bmp_fanq_cursors, &q->cursors, c) {
		if (c->pos != first)
			continue;
		bmp_fanq_cursor_drop(c);
		if (dropped)
			dropped(c);
		if (!--left)
			break;
	}
	assert(!left);
	return n;
}

struct bmp_fanq_item *bmp_fanq_first(struct bmp_fanq *q)
{
	return bmp_fanq_entries_first(&q->entries);
}

size_t bmp_fanq_count(const struct bmp_fanq *q)
{
	return bmp_fanq_entries_count(&q->entries);
}

size_t bmp_fanq_bytes(const struct bmp_fanq *q)
{
	return q->bytes;
}

size_t bmp_fanq_cursor_count(const struct bmp_fanq *q)
{
	return bmp_fanq_cursors_count(&q->cursors);
}

bool bmp_fanq_left_to_sync(enum bmp_fanq_route_state state, bool walk_reaches)
{
	switch (state) {
	case BMP_FANQ_ROUTE_THERE:
		return walk_reaches;
	case BMP_FANQ_ROUTE_GONE:
		break;
	}
	return false;
}
