// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the kernel has had a request of zebra's (zebra_req_clock.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frratomic.h"
#include "lib/memory.h"
#include "lib/monotime.h"

#include "zebra/rib.h"
#include "zebra/zebra_req_clock.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZREQ_TRACK, "Kernel request track");

struct zreq_track {
	_Atomic uint32_t refs;
	/* enum zreq_place, only goes forward. The context alone writes it */
	_Atomic uint32_t place;
	/* the requester alone writes it, as the last thing it does */
	_Atomic bool withdrawn;
	/* monotonic ms, written once, in front of the place */
	int64_t sent;
};

int64_t zreq_now_ms(void)
{
	struct timeval tv;

	monotime(&tv);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

uint32_t zreq_number(void)
{
	static uint32_t last;

	return ++last ?: ++last;
}

struct zreq_track *zreq_track_new(void)
{
	struct zreq_track *track = XCALLOC(MTYPE_ZREQ_TRACK, sizeof(*track));

	atomic_store_explicit(&track->refs, 1, memory_order_relaxed);
	return track;
}

struct zreq_track *zreq_track_carry(struct zreq_track *track)
{
	if (track)
		atomic_fetch_add_explicit(&track->refs, 1, memory_order_relaxed);
	return track;
}

void zreq_track_sent(struct zreq_track *track)
{
	if (atomic_load_explicit(&track->place, memory_order_relaxed) != ZREQ_QUEUED)
		return;
	/* 0 has a meaning: a clock that has just begun is at 1 */
	track->sent = MAX(zreq_now_ms(), 1);
	atomic_store_explicit(&track->place, ZREQ_SENT, memory_order_release);
}

/* What was written before is seen by whoever frees it */
static void track_unref(struct zreq_track **track)
{
	struct zreq_track *old = *track;

	*track = NULL;
	if (atomic_fetch_sub_explicit(&old->refs, 1, memory_order_acq_rel) == 1)
		XFREE(MTYPE_ZREQ_TRACK, old);
}

void zreq_track_dropped(struct zreq_track **track)
{
	if (!*track)
		return;
	atomic_store_explicit(&(*track)->place, ZREQ_DROPPED, memory_order_release);
	track_unref(track);
}

void zreq_track_leave(struct zreq_track **track)
{
	if (*track)
		track_unref(track);
}

void zreq_track_withdraw(struct zreq_track **track)
{
	if (!*track)
		return;
	atomic_store_explicit(&(*track)->withdrawn, true, memory_order_release);
	track_unref(track);
}

bool zreq_track_withdrawn(const struct zreq_track *track)
{
	return track && atomic_load_explicit(&track->withdrawn, memory_order_acquire);
}

struct zreq_look zreq_track_look(const struct zreq_track *track)
{
	struct zreq_look look = { .place = ZREQ_QUEUED };

	if (track)
		look.place = atomic_load_explicit(&track->place, memory_order_acquire);
	/* it can be written up to the time that the place says so */
	if (look.place != ZREQ_QUEUED)
		look.sent = track->sent;
	return look;
}

bool zreq_late(const struct zreq_look *look, int64_t now, int64_t *again)
{
	/* one that goes to the kernel right now is not late before the next look */
	*again = now + ZREQ_LATE_MS;
	if (look->place != ZREQ_SENT)
		return false;
	if (now - look->sent >= ZREQ_LATE_MS)
		return true;
	*again = look->sent + ZREQ_LATE_MS;
	return false;
}

static enum zreq_verdict step_look(struct zreq *req, const struct zreq_event *ev)
{
	bool late;

	if (ev->look.place == ZREQ_DROPPED) {
		*req = (struct zreq){};
		return ZREQ_LOST;
	}
	late = zreq_late(&ev->look, ev->now, &req->look_at);
	if (!late || req->late)
		return ZREQ_NOTHING;
	req->late = true;
	return ZREQ_IS_LATE;
}

enum zreq_verdict zreq_step(struct zreq *req, const struct zreq_event *ev)
{
	enum zreq_verdict verdict;

	if (ev->kind == ZREQ_EV_ASK) {
		*req = (struct zreq){
			.op = ev->op,
			.asked = ev->now,
			.look_at = ev->now + ZREQ_LATE_MS,
		};
		return ZREQ_NOTHING;
	}
	if (!req->op)
		return ZREQ_NOTHING;

	switch (ev->kind) {
	case ZREQ_EV_ASK:
		break;
	case ZREQ_EV_LOOK:
		return step_look(req, ev);
	case ZREQ_EV_CONTRADICTS:
		/* what the kernel tells before it has the request is older than its effect */
		if (ev->look.place != ZREQ_QUEUED)
			req->contradicted = true;
		return ZREQ_NOTHING;
	case ZREQ_EV_ANSWER:
		/* of a request that another one has replaced */
		if (ev->op != req->op)
			return ZREQ_NOTHING;
		verdict = ev->error ? ZREQ_REFUSED : req->contradicted ? ZREQ_UNCLEAR : ZREQ_DONE;
		*req = (struct zreq){};
		return verdict;
	}
	return ZREQ_NOTHING;
}
