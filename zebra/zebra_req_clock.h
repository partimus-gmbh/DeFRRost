// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the kernel has had a request of zebra's, and what its answer says.
 *
 * A request waits in the queue of the dataplane before the dplane pthread hands
 * it to the kernel. How long that takes says how much else zebra has asked, not
 * that the kernel fails. So the time of a request runs from the hand-over, and
 * whoever waits with a limit asks here, not a clock of its own.
 *
 * No limit ends a request. The pthread that has not brought its answer is the
 * one that would carry a second try, behind it. So one that is out for long is
 * told of, and its answer counts whenever it comes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_REQ_CLOCK_H
#define _ZEBRA_REQ_CLOCK_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The kernel is late with the answer to a request that it has for this long */
#define ZREQ_LATE_MS 10000

/* ---- where a request is ---- */

enum zreq_place {
	/* in zebra's own queue, the kernel has not seen it */
	ZREQ_QUEUED = 0,
	/* handed to the kernel */
	ZREQ_SENT,
	/* the dataplane has dropped it, no answer comes */
	ZREQ_DROPPED,
};

struct zreq_look {
	enum zreq_place place;
	/* monotonic ms, 0 unless it was handed to the kernel */
	int64_t sent;
};

/*
 * The one thing that the requester and the request's context in the dataplane
 * share. Each has a reference, the last one frees it. The dplane pthread writes
 * it without a lock.
 */
struct zreq_track;

/* A new one, with the requester's reference */
extern struct zreq_track *zreq_track_new(void);
/* The context's reference. NULL for NULL: nobody asks where the request is */
extern struct zreq_track *zreq_track_carry(struct zreq_track *track);
/*
 * A message of the context goes to the kernel now, in front of the system call.
 * The first one counts
 */
extern void zreq_track_sent(struct zreq_track *track);
/* The context ends. An answer was taken before, if there was one */
extern void zreq_track_dropped(struct zreq_track **track);
/* The requester waits no longer */
extern void zreq_track_leave(struct zreq_track **track);
/*
 * The same, and what was asked has no object any more: the dataplane ends the
 * request without the kernel, unless the kernel has it
 */
extern void zreq_track_withdraw(struct zreq_track **track);
/*
 * Whether it did: read by the dplane pthread before it writes a message, and
 * once more in front of the system call
 */
extern bool zreq_track_withdrawn(const struct zreq_track *track);
extern struct zreq_look zreq_track_look(const struct zreq_track *track);

extern int64_t zreq_now_ms(void);

/*
 * The number of a request, never 0. No two have the same: an answer says its number and the
 * object, and one object can go from one part of zebra to another while a request is out
 */
extern uint32_t zreq_number(void);

/* ---- the rule, without I/O ---- */

/*
 * Whether the kernel is late with a request. If not, *again is when to ask
 * the next time: early enough to say so when it becomes late.
 */
extern bool zreq_late(const struct zreq_look *look, int64_t now, int64_t *again);

struct zreq {
	/* the number of the request that is out, 0: none */
	uint32_t op;
	/* the kernel told of something else than the request asks, while it had it */
	bool contradicted;
	/* that it is late was said */
	bool late;
	/* when it was put into the queue, and when to look at it again (0: never) */
	int64_t asked;
	int64_t look_at;
};

enum zreq_event_kind {
	/* the request op is about to be put into the queue, in place of any other */
	ZREQ_EV_ASK,
	/* its time to be looked at has come, or any other */
	ZREQ_EV_LOOK,
	/* a message of the kernel says otherwise than the request will */
	ZREQ_EV_CONTRADICTS,
	/* the answer to the request op */
	ZREQ_EV_ANSWER,
};

struct zreq_event {
	enum zreq_event_kind kind;
	int64_t now;
	/* where the request that is out is: of all but an ask */
	struct zreq_look look;
	/* an ask, an answer: the number */
	uint32_t op;
	/* an answer: the errno, 0 for done */
	int error;
};

enum zreq_verdict {
	ZREQ_NOTHING = 0,
	/* it is late since now, to be said once. It stays out */
	ZREQ_IS_LATE,
	/* no answer will come and nothing is known of the object */
	ZREQ_LOST,
	/* the kernel holds what was asked */
	ZREQ_DONE,
	/* it did, and something else was told since: nothing is known */
	ZREQ_UNCLEAR,
	ZREQ_REFUSED,
};

/* No request is out behind each verdict but ZREQ_NOTHING and ZREQ_IS_LATE */
extern enum zreq_verdict zreq_step(struct zreq *req, const struct zreq_event *ev);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_REQ_CLOCK_H */
