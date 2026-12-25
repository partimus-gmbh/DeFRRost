// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The time of a request to the kernel, without I/O: every event in every state
 * against a table written by hand, and every order of seven events against a
 * queue and a kernel that are played here. Each planted fault has to break the
 * walk. Then what the requester and the dataplane share, in every order in
 * which they let go of it, and written by another pthread.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <pthread.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_req_clock.h"

/* the memory group of the tracks, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");

static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

/* ---- planted faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_QUEUE_COUNTS,
	FAULT_LATE_ENDS,
	FAULT_LATE_AGAIN,
	FAULT_LATE_ANSWER_DROPPED,
	FAULT_OLD_ANSWER_COUNTS,
	FAULT_OLDER_MESSAGE_CONTRADICTS,
	FAULT_CONTRADICTED_IS_DONE,
	FAULT_DROPPED_WAITS,
	FAULT_NEVER_LOOKED_AT,
	FAULT_MAX
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_QUEUE_COUNTS] = "the time in the queue counts",
	[FAULT_LATE_ENDS] = "a late request ends",
	[FAULT_LATE_AGAIN] = "that it is late is said again",
	[FAULT_LATE_ANSWER_DROPPED] = "a late answer does not count",
	[FAULT_OLD_ANSWER_COUNTS] = "the answer to an older request counts",
	[FAULT_OLDER_MESSAGE_CONTRADICTS] = "a message from before the kernel had it contradicts",
	[FAULT_CONTRADICTED_IS_DONE] = "a contradicted answer is done",
	[FAULT_DROPPED_WAITS] = "one that was dropped is waited for",
	[FAULT_NEVER_LOOKED_AT] = "one in the queue is not looked at again",
};

static enum fault fault;

static enum zreq_verdict step(struct zreq *req, const struct zreq_event *ev)
{
	struct zreq_event other = *ev;
	const struct zreq before = *req;
	enum zreq_verdict verdict;

	if (fault == FAULT_QUEUE_COUNTS && ev->look.place == ZREQ_QUEUED)
		other.look = (struct zreq_look){ ZREQ_SENT, before.asked };
	if (fault == FAULT_OLD_ANSWER_COUNTS && ev->kind == ZREQ_EV_ANSWER)
		other.op = before.op;
	if (fault == FAULT_OLDER_MESSAGE_CONTRADICTS && ev->kind == ZREQ_EV_CONTRADICTS)
		other.look.place = ZREQ_SENT;
	if (fault == FAULT_DROPPED_WAITS && ev->look.place == ZREQ_DROPPED)
		other.look.place = ZREQ_QUEUED;
	if (fault == FAULT_CONTRADICTED_IS_DONE)
		req->contradicted = false;
	verdict = zreq_step(req, &other);
	if (fault == FAULT_LATE_ENDS && verdict == ZREQ_IS_LATE)
		*req = (struct zreq){};
	if (fault == FAULT_LATE_AGAIN)
		req->late = false;
	if (fault == FAULT_LATE_ANSWER_DROPPED && before.late && ev->kind == ZREQ_EV_ANSWER)
		return ZREQ_NOTHING;
	if (fault == FAULT_NEVER_LOOKED_AT && ev->look.place == ZREQ_QUEUED && !ev->op)
		req->look_at = 0;
	return verdict;
}

/* ---- every event in every state ---- */

#define NOW  1000000
#define LATE ZREQ_LATE_MS

struct state {
	bool out, contradicted, late;
};

/* what becomes of the state */
enum next { SAME, ENDS, LATE_NOW, CONTRADICTED };

/* what is said of a request that is out */
enum says { NOTHING, LATE_ONCE, LOST, DONE_OR_UNCLEAR, REFUSED };

struct row {
	enum zreq_event_kind kind;
	enum zreq_place place;
	/* how long the kernel has had it */
	int64_t had;
	int error;
	bool older;
	enum says says;
	enum next next;
	/* when it is looked at next, from now on. -1: unchanged */
	int64_t again;
};

static const struct row table[] = {
	{ ZREQ_EV_LOOK, ZREQ_QUEUED, 0, 0, false, NOTHING, SAME, LATE },
	{ ZREQ_EV_LOOK, ZREQ_SENT, 0, 0, false, NOTHING, SAME, LATE },
	{ ZREQ_EV_LOOK, ZREQ_SENT, 1, 0, false, NOTHING, SAME, LATE - 1 },
	{ ZREQ_EV_LOOK, ZREQ_SENT, LATE - 1, 0, false, NOTHING, SAME, 1 },
	{ ZREQ_EV_LOOK, ZREQ_SENT, LATE, 0, false, LATE_ONCE, LATE_NOW, LATE },
	{ ZREQ_EV_LOOK, ZREQ_SENT, 50 * LATE, 0, false, LATE_ONCE, LATE_NOW, LATE },
	{ ZREQ_EV_LOOK, ZREQ_DROPPED, 0, 0, false, LOST, ENDS, 0 },
	{ ZREQ_EV_LOOK, ZREQ_DROPPED, 50 * LATE, 0, false, LOST, ENDS, 0 },
	{ ZREQ_EV_CONTRADICTS, ZREQ_QUEUED, 0, 0, false, NOTHING, SAME, -1 },
	{ ZREQ_EV_CONTRADICTS, ZREQ_SENT, 0, 0, false, NOTHING, CONTRADICTED, -1 },
	{ ZREQ_EV_CONTRADICTS, ZREQ_SENT, 50 * LATE, 0, false, NOTHING, CONTRADICTED, -1 },
	{ ZREQ_EV_CONTRADICTS, ZREQ_DROPPED, 1, 0, false, NOTHING, CONTRADICTED, -1 },
	/* a provider in front of the kernel can answer in its place */
	{ ZREQ_EV_ANSWER, ZREQ_QUEUED, 0, 0, false, DONE_OR_UNCLEAR, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_QUEUED, 0, EIO, false, REFUSED, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 0, 0, false, DONE_OR_UNCLEAR, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 0, EIO, false, REFUSED, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 50 * LATE, 0, false, DONE_OR_UNCLEAR, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 50 * LATE, EIO, false, REFUSED, ENDS, 0 },
	{ ZREQ_EV_ANSWER, ZREQ_QUEUED, 0, 0, true, NOTHING, SAME, -1 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 1, 0, true, NOTHING, SAME, -1 },
	{ ZREQ_EV_ANSWER, ZREQ_SENT, 1, EIO, true, NOTHING, SAME, -1 },
};

static bool same(const struct zreq *a, const struct zreq *b)
{
	return a->op == b->op && a->contradicted == b->contradicted && a->late == b->late &&
	       a->asked == b->asked && a->look_at == b->look_at;
}

static enum zreq_verdict said(enum says says, const struct state *s)
{
	switch (says) {
	case NOTHING:
		break;
	case LATE_ONCE:
		return s->late ? ZREQ_NOTHING : ZREQ_IS_LATE;
	case LOST:
		return ZREQ_LOST;
	case DONE_OR_UNCLEAR:
		return s->contradicted ? ZREQ_UNCLEAR : ZREQ_DONE;
	case REFUSED:
		return ZREQ_REFUSED;
	}
	return ZREQ_NOTHING;
}

static bool row_holds(const struct row *row, const struct state *s)
{
	const struct zreq before = {
		.op = s->out ? 7 : 0,
		.contradicted = s->contradicted,
		.late = s->late,
		.asked = NOW - 60 * LATE,
		.look_at = NOW - 5,
	};
	const struct zreq_event ev = {
		.kind = row->kind,
		.now = NOW,
		.look = { row->place, row->had || row->place == ZREQ_SENT ? NOW - row->had : 0 },
		.op = row->kind == ZREQ_EV_ANSWER ? (row->older ? 6 : 7) : 0,
		.error = row->error,
	};
	struct zreq want = before, req = before;
	enum zreq_verdict verdict = zreq_step(&req, &ev);

	if (!s->out)
		return verdict == ZREQ_NOTHING && same(&req, &before);
	if (row->next == ENDS)
		want = (struct zreq){};
	else if (row->again >= 0)
		want.look_at = NOW + row->again;
	want.late = want.late || row->next == LATE_NOW;
	want.contradicted = want.contradicted || row->next == CONTRADICTED;
	return verdict == said(row->says, s) && same(&req, &want);
}

static bool table_holds(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(table); i++)
		for (int bits = 0; bits < 8; bits++) {
			const struct state s = { bits & 1, bits & 2, bits & 4 };

			if (row_holds(&table[i], &s))
				continue;
			printf("  row %zu, out %d contradicted %d late %d\n", i, s.out,
			       s.contradicted, s.late);
			ok = false;
		}
	return ok;
}

/* A request in place of any other begins anew */
static bool ask_begins_anew(void)
{
	bool ok = true;

	for (int bits = 0; bits < 8; bits++) {
		const struct zreq_event ev = { .kind = ZREQ_EV_ASK, .now = NOW, .op = 8 };
		const struct zreq want = { .op = 8, .asked = NOW, .look_at = NOW + LATE };
		struct zreq req = {
			.op = bits & 1 ? 7 : 0,
			.contradicted = bits & 2,
			.late = bits & 4,
			.asked = 3,
			.look_at = 4,
		};

		ok = zreq_step(&req, &ev) == ZREQ_NOTHING && same(&req, &want) && ok;
	}
	return ok;
}

/* ---- every order of events ---- */

#define STEPS 7
/* half of the time after which the kernel is late */
#define TICK (LATE / 2)

enum act {
	/* time goes on, and what is due is looked at */
	ACT_TICK,
	/* a pass looks at it before it is due */
	ACT_PASS,
	ACT_ASK,
	ACT_SENT,
	ACT_DROPPED,
	ACT_MESSAGE,
	ACT_TAKEN,
	ACT_REFUSED,
	/* the answer to the request before it */
	ACT_OLD,
	ACT_MAX
};

/* The queue and the kernel, and what they mean for who asked */
struct world {
	struct zreq req;
	int64_t now;
	uint32_t op;
	bool out;
	struct zreq_look look;
	/* the kernel told of something else since it has the request */
	bool contradicted;
	bool said;
};

/* What the one who asked has to hear, by what has happened */
static enum zreq_verdict look_means(struct world *w)
{
	if (!w->out)
		return ZREQ_NOTHING;
	if (w->look.place == ZREQ_DROPPED) {
		w->out = false;
		return ZREQ_LOST;
	}
	if (w->look.place != ZREQ_SENT || w->now - w->look.sent < LATE || w->said)
		return ZREQ_NOTHING;
	w->said = true;
	return ZREQ_IS_LATE;
}

/* False: it cannot happen now */
static bool act_can(const struct world *w, enum act act)
{
	switch (act) {
	case ACT_TICK:
	case ACT_PASS:
	case ACT_MESSAGE:
	case ACT_OLD:
		return true;
	case ACT_ASK:
		return !w->out;
	case ACT_SENT:
		return w->out && w->look.place == ZREQ_QUEUED;
	case ACT_DROPPED:
	case ACT_REFUSED:
		return w->out && w->look.place != ZREQ_DROPPED;
	case ACT_TAKEN:
		return w->out && w->look.place == ZREQ_SENT;
	case ACT_MAX:
		break;
	}
	return false;
}

static bool act_do(struct world *w, enum act act)
{
	struct zreq_event ev = { .kind = ZREQ_EV_LOOK };
	enum zreq_verdict want = ZREQ_NOTHING;

	switch (act) {
	case ACT_TICK:
		w->now += TICK;
		/* late to the moment, although nobody told that it was sent */
		if (!w->req.look_at || w->req.look_at > w->now)
			return !w->out || w->look.place != ZREQ_SENT || w->said ||
			       w->now - w->look.sent < LATE;
		want = look_means(w);
		break;
	case ACT_PASS:
		want = look_means(w);
		break;
	case ACT_ASK:
		w->out = true;
		w->look = (struct zreq_look){};
		w->contradicted = w->said = false;
		ev = (struct zreq_event){ .kind = ZREQ_EV_ASK, .op = ++w->op };
		break;
	case ACT_SENT:
		w->look = (struct zreq_look){ ZREQ_SENT, w->now };
		return true;
	case ACT_DROPPED:
		w->look.place = ZREQ_DROPPED;
		return true;
	case ACT_MESSAGE:
		ev.kind = ZREQ_EV_CONTRADICTS;
		w->contradicted = w->contradicted || (w->out && w->look.place != ZREQ_QUEUED);
		break;
	case ACT_TAKEN:
	case ACT_REFUSED:
		ev = (struct zreq_event){
			.kind = ZREQ_EV_ANSWER,
			.op = w->op,
			.error = act == ACT_REFUSED ? ENOSPC : 0,
		};
		if (act == ACT_REFUSED)
			want = ZREQ_REFUSED;
		else
			want = w->contradicted ? ZREQ_UNCLEAR : ZREQ_DONE;
		w->out = false;
		break;
	case ACT_OLD:
		ev = (struct zreq_event){ .kind = ZREQ_EV_ANSWER, .op = w->op + 1000 };
		break;
	case ACT_MAX:
		return false;
	}
	ev.now = w->now;
	ev.look = w->look;
	return step(&w->req, &ev) == want && !!w->req.op == w->out &&
	       (!w->out || (w->req.op == w->op && w->req.look_at));
}

static unsigned long walks;

static bool walk(const struct world *from, int steps)
{
	if (!steps) {
		walks++;
		return true;
	}
	for (enum act act = 0; act < ACT_MAX; act++) {
		struct world w = *from;

		if (!act_can(&w, act))
			continue;
		if (!act_do(&w, act) || !walk(&w, steps - 1))
			return false;
	}
	return true;
}

static void every_order(void)
{
	const struct world begin = { .now = NOW };
	char name[128];

	walks = 0;
	check("every order of seven events", walk(&begin, STEPS));
	printf("  %lu orders\n", walks);
	for (fault = 1; fault < FAULT_MAX; fault++) {
		snprintfrr(name, sizeof(name), "fault: %s", fault_names[fault]);
		check(name, !walk(&begin, STEPS));
	}
	fault = FAULT_NONE;
}

/* ---- the shared track ---- */

/* Either lets go first. The sanitizer sees a track that stays or goes twice */
static void track_orders(void)
{
	for (int sent = 0; sent < 2; sent++) {
		struct zreq_track *mine = zreq_track_new();
		struct zreq_track *theirs = zreq_track_carry(mine);
		int64_t before = zreq_now_ms();
		struct zreq_look look = zreq_track_look(mine);

		check(sent ? "track: in the queue" : "unsent track: in the queue",
		      look.place == ZREQ_QUEUED && !look.sent);
		if (sent) {
			zreq_track_sent(theirs);
			look = zreq_track_look(mine);
			check("track: sent", look.place == ZREQ_SENT && look.sent >= before &&
						     look.sent <= zreq_now_ms());
			before = look.sent;
			usleep(2000);
			zreq_track_sent(theirs);
			check("track: the first message counts",
			      zreq_track_look(mine).sent == before);
		}
		zreq_track_dropped(&theirs);
		look = zreq_track_look(mine);
		check(sent ? "track: dropped" : "unsent track: dropped",
		      !theirs && look.place == ZREQ_DROPPED && !!look.sent == sent);
		zreq_track_leave(&mine);
		check(sent ? "track: left" : "unsent track: left", !mine);

		mine = zreq_track_new();
		theirs = zreq_track_carry(mine);
		zreq_track_leave(&mine);
		if (sent)
			zreq_track_sent(theirs);
		zreq_track_dropped(&theirs);
		check(sent ? "track: the requester left first"
			   : "unsent track: the requester left first",
		      !mine && !theirs);
	}
	for (int first = 0; first < 2; first++) {
		struct zreq_track *mine = zreq_track_new();
		struct zreq_track *theirs = zreq_track_carry(mine), *none = NULL;

		check("track: not taken back", !zreq_track_withdrawn(theirs));
		if (first) {
			zreq_track_dropped(&theirs);
			zreq_track_withdraw(&mine);
		} else {
			zreq_track_withdraw(&mine);
			check("track: taken back", zreq_track_withdrawn(theirs));
			zreq_track_dropped(&theirs);
		}
		zreq_track_withdraw(&none);
		check("track: taken back, none is left", !mine && !theirs);
	}
	check("track: none is not taken back", !zreq_track_withdrawn(NULL));
	check("track: none is in the queue", zreq_track_look(NULL).place == ZREQ_QUEUED);
	check("track: none is carried", !zreq_track_carry(NULL));
}

static void *dataplane(void *arg)
{
	struct zreq_track *track = arg;

	zreq_track_sent(track);
	zreq_track_dropped(&track);
	return NULL;
}

/* What is seen only goes forward, and with its time */
static void track_pthreads(void)
{
	bool ok = true;

	for (int i = 0; i < 2000; i++) {
		struct zreq_track *mine = zreq_track_new();
		enum zreq_place last = ZREQ_QUEUED;
		pthread_t thread;

		assert(!pthread_create(&thread, NULL, dataplane, zreq_track_carry(mine)));
		while (last != ZREQ_DROPPED && i % 2) {
			struct zreq_look look = zreq_track_look(mine);

			ok = ok && look.place >= last && !!look.sent == (look.place != ZREQ_QUEUED);
			last = look.place;
		}
		zreq_track_leave(&mine);
		pthread_join(thread, NULL);
	}
	check("track: written by another pthread", ok);
}

int main(int argc, char **argv)
{
	check("every event in every state", table_holds());
	check("a request begins anew", ask_begins_anew());
	every_order();
	track_orders();
	track_pthreads();
	return failures ? 1 : 0;
}
