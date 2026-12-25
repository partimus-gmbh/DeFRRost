// SPDX-License-Identifier: GPL-2.0-or-later
/* BMP fan-out queue: one queue, read by several sessions.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BGP_BMP_FANQ_H_
#define _BGP_BMP_FANQ_H_

#include "typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A queue of entries, written once and read by every session of its owner.
 * Each reading session has a cursor: the next entry it reads, or none when
 * it has read everything. Rules:
 *
 * - An entry's refcount is the number of cursors that still reach it: the
 *   cursors that stand on it or on an entry before it. An entry whose
 *   refcount drops to 0 leaves the queue; no cursor can point at it then.
 * - A new entry goes to the tail with a refcount of all cursors. A cursor
 *   that had read everything stands on it.
 * - An entry that changes while queued (bmp_fanq_requeue()) moves to the
 *   tail, so every session reads its new state. A cursor that stands on it
 *   moves on to the entry after it first, so it skips nothing.
 * - A new cursor starts at the tail: it reads the entries queued after it
 *   came. A cursor that leaves (bmp_fanq_cursor_detach()) gives back its
 *   reference on every entry it still reaches.
 *
 * Entry types embed struct bmp_fanq_item unnamed as their first member.
 */

PREDECL_DLIST(bmp_fanq_entries);
PREDECL_DLIST(bmp_fanq_cursors);

struct bmp_fanq_item {
	struct bmp_fanq_entries_item fqi_entry;

	/* cursors that still reach the entry */
	size_t refcount;
	/* bytes the entry counts in its queue's size (bmp_fanq_bytes()) */
	size_t size;
};

struct bmp_fanq;

struct bmp_fanq_ops {
	/* optional: the entry left the queue for good (refcount 0), before it
	 * is returned by bmp_fanq_pull() or freed
	 */
	void (*unlinked)(struct bmp_fanq *q, struct bmp_fanq_item *item);
	/* frees an entry the queue drops itself (detach, drop) */
	void (*free)(struct bmp_fanq *q, struct bmp_fanq_item *item);
};

struct bmp_fanq {
	struct bmp_fanq_entries_head entries;
	struct bmp_fanq_cursors_head cursors;
	size_t bytes;

	const struct bmp_fanq_ops *ops;
	/* the owner's data for the callbacks */
	void *arg;
};

struct bmp_fanq_cursor {
	struct bmp_fanq_cursors_item fqc_item;
	struct bmp_fanq *q;
	/* the next entry to read, NULL when everything is read */
	struct bmp_fanq_item *pos;
};

DECLARE_DLIST(bmp_fanq_entries, struct bmp_fanq_item, fqi_entry);
DECLARE_DLIST(bmp_fanq_cursors, struct bmp_fanq_cursor, fqc_item);

extern void bmp_fanq_init(struct bmp_fanq *q, const struct bmp_fanq_ops *ops, void *arg);
/* the queue must have no cursor left, and so no entry */
extern void bmp_fanq_fini(struct bmp_fanq *q);

extern void bmp_fanq_cursor_attach(struct bmp_fanq *q, struct bmp_fanq_cursor *c);
/* releases what the cursor still reaches, then removes it; no-op if detached */
extern void bmp_fanq_cursor_detach(struct bmp_fanq_cursor *c);

/* appends a new entry; false (and not queued) when no cursor reads it */
extern bool bmp_fanq_push(struct bmp_fanq *q, struct bmp_fanq_item *item);
/* an entry in the queue changed: true if it moved to the tail, false if
 * every cursor still reaches it where it is
 */
extern bool bmp_fanq_requeue(struct bmp_fanq *q, struct bmp_fanq_item *item);
/* the cursor's next entry, the cursor moves past it. At refcount 0 the
 * entry has left the queue and the caller frees it.
 */
extern struct bmp_fanq_item *bmp_fanq_pull(struct bmp_fanq_cursor *c);

/* the cursor drops everything it has not read; returns how many entries */
extern size_t bmp_fanq_cursor_drop(struct bmp_fanq_cursor *c);
/* drops the backlog of every cursor that stands on the first entry, which
 * frees that entry; calls dropped() for each such cursor. Returns how many.
 */
extern size_t bmp_fanq_drop_first(struct bmp_fanq *q, void (*dropped)(struct bmp_fanq_cursor *c));

extern struct bmp_fanq_item *bmp_fanq_first(struct bmp_fanq *q);
extern size_t bmp_fanq_count(const struct bmp_fanq *q);
extern size_t bmp_fanq_bytes(const struct bmp_fanq *q);
extern size_t bmp_fanq_cursor_count(const struct bmp_fanq *q);

/*
 * A session reads a queued entry while its table sync may still be under
 * way. The entry names a route, and the session sends the route's state
 * when it reads it: the route is there (an update) or it is not (a
 * withdrawal).
 *
 * What the collector holds is everything the session sent before: every
 * earlier walk, a walk that started over (another instance asked for, a
 * monitoring added) and every message sent live. The walk's position says
 * only what the current walk will still send. The walk sends only routes
 * that are there when it reaches them, so it never withdraws anything.
 *
 * So a session leaves an entry to the sync only for a route that is there
 * where the walk still reaches it: the walk sends that state or a later
 * one, or the route goes first and its withdrawal is queued anew. A
 * withdrawal always goes out, whatever the position: only the queue can
 * take a route the collector holds away. A withdrawal of a route the
 * collector never got costs one message.
 */
enum bmp_fanq_route_state {
	BMP_FANQ_ROUTE_THERE,
	BMP_FANQ_ROUTE_GONE,
};

extern bool bmp_fanq_left_to_sync(enum bmp_fanq_route_state state, bool walk_reaches);

#ifdef __cplusplus
}
#endif

#endif /* _BGP_BMP_FANQ_H_ */
