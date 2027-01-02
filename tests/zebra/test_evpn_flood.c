// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A flood entry of zebra, without I/O: every order of events around one key.
 *
 * The events are bgpd's words, the instance and its device, EVPN as a whole, the
 * configuration, sessions, a start and a stop, other programs, the kernel's
 * refusals, the way to the kernel and the notices from it. The walk is breadth
 * first over all states. Its judge has an account of its own (the t_ fields) and
 * asks four things: at rest the entry is what the words want, each state comes to
 * rest by itself, no entry goes of which zebra cannot know that EVPN had it, and
 * behind a stop the kernel has the last word. Each planted fault has to break
 * the walk.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "zebra/zebra_evpn_flood.h"

/* the memory group of the entries, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");
DEFINE_MTYPE_STATIC(ZEBRA, WALK, "walk of the test");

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
	/* the wish */
	FAULT_ANY_WORD_WISHES,
	FAULT_OTHER_DEVICE_WISHES,
	FAULT_OLD_WORD_TAKEN,
	FAULT_FLOODS_ALWAYS,
	/* the operations */
	FAULT_KICK_LOST_WHILE_OUT,
	FAULT_ANSWER_FORGETS_CHANGE,
	FAULT_WISH_OF_THE_KICK,
	FAULT_REFUSAL_IS_DONE,
	FAULT_MISSING_ENTRY_IS_REFUSAL,
	FAULT_STOP_IN_FRONT,
	FAULT_STOP_SENDS_NOTHING,
	/* what is heard */
	FAULT_KIND_IGNORED,
	FAULT_MARK_ALONE_COUNTS,
	FAULT_JUDGED_IN_THE_START,
	FAULT_DELETE_NOT_HEARD,
	FAULT_ENTRY_NOT_HEARD,
	FAULT_WORD_DOES_NOT_COUNT,
	FAULT_ONLY_PLACES_OF_EVPN,
	FAULT_PLAIN_IS_ZEBRAS,
	FAULT_UNKNOWN_NOT_SHOWN,
	FAULT_OLD_ENTRY_KEEPS_NO_MARK,
	FAULT_LOST_MARK_STAYS_LOST,
	/* the kicks */
	FAULT_NO_KICK_WORD,
	FAULT_NO_KICK_WITHDRAWN,
	FAULT_NO_KICK_SWEEP,
	FAULT_NO_KICK_DOWN,
	FAULT_NO_KICK_END,
	FAULT_NO_KICK_FLOODING,
	FAULT_MAC_ROUTE_RAISES_SESSION,
	/* the start */
	FAULT_NO_LOOK,
	FAULT_NO_LOOK_WITHOUT_EVPN,
	FAULT_START_OF_THE_MACS,
	FAULT_CONFIGURATION_ENDS_START,
	FAULT_SECOND_START_NOT_TOLD,
	FAULT_MAX,
};

static const char *const fault_names[] = {
	[FAULT_NONE] = "none",
	[FAULT_ANY_WORD_WISHES] = "a route that asks for no head-end replication wishes one",
	[FAULT_OTHER_DEVICE_WISHES] = "the word of an instance on another device counts",
	[FAULT_OLD_WORD_TAKEN] = "a word from before the instance went is taken",
	[FAULT_FLOODS_ALWAYS] = "the flooding setting is not asked",
	[FAULT_KICK_LOST_WHILE_OUT] = "a kick is lost while an operation is out",
	[FAULT_ANSWER_FORGETS_CHANGE] = "the answer forgets the kick",
	[FAULT_WISH_OF_THE_KICK] = "the wish is that of the kick",
	[FAULT_REFUSAL_IS_DONE] = "a refusal is no failure",
	[FAULT_MISSING_ENTRY_IS_REFUSAL] = "a delete of nothing is a refusal",
	[FAULT_STOP_IN_FRONT] = "the last word of a stop is taken in front of what is out",
	[FAULT_STOP_SENDS_NOTHING] = "a stop sends nothing behind what is out",
	[FAULT_KIND_IGNORED] = "an entry of another kind is taken for zebra's",
	[FAULT_MARK_ALONE_COUNTS] = "the mark alone makes an entry the wished one",
	[FAULT_JUDGED_IN_THE_START] = "an entry is judged in the start",
	[FAULT_DELETE_NOT_HEARD] = "a delete is not heard",
	[FAULT_ENTRY_NOT_HEARD] = "an entry is not heard",
	[FAULT_WORD_DOES_NOT_COUNT] = "bgpd's word does not count in the start",
	[FAULT_ONLY_PLACES_OF_EVPN] = "only a VNI that EVPN has or had counts",
	[FAULT_PLAIN_IS_ZEBRAS] = "an entry without the mark is taken for zebra's",
	[FAULT_UNKNOWN_NOT_SHOWN] = "an unknown entry is not shown",
	[FAULT_OLD_ENTRY_KEEPS_NO_MARK] = "an entry of before gets no mark",
	[FAULT_LOST_MARK_STAYS_LOST] = "a lost mark is not put back",
	[FAULT_NO_KICK_WORD] = "no kick with a word",
	[FAULT_NO_KICK_WITHDRAWN] = "no kick with a withdrawal",
	[FAULT_NO_KICK_SWEEP] = "no kick in a sweep",
	[FAULT_NO_KICK_DOWN] = "no kick when the instance serves no more",
	[FAULT_NO_KICK_END] = "no kick and no look when the instance ends",
	[FAULT_NO_KICK_FLOODING] = "no kick with the flooding setting",
	[FAULT_MAC_ROUTE_RAISES_SESSION] = "a MAC route raises the session of the word",
	[FAULT_NO_LOOK] = "no look behind the start",
	[FAULT_NO_LOOK_WITHOUT_EVPN] = "no look without EVPN",
	[FAULT_START_OF_THE_MACS] = "the start of the MACs is taken for that of the entries",
	[FAULT_CONFIGURATION_ENDS_START] = "a late configuration ends the start at once",
	[FAULT_SECOND_START_NOT_TOLD] = "the look is not asked behind the second time",
};

static enum fault fault;

/* ---- the world ---- */

#define NOTICES 3

enum word { WORD_NONE, WORD_HEAD_END, WORD_OTHER };
/* with zebra's mark, as an earlier zebra or an operator writes it, of another kind, that with the mark */
enum row { ROW_NONE, ROW_MARKED, ROW_PLAIN, ROW_OTHER, ROW_OTHER_MARKED };
/* a row is there, it is gone, or another address of the VNI lost the mark */
#define NOTICE_GONE	5
#define NOTICE_STRIPPED 6
#define NOTICE_READ	8

enum op { OP_NONE, OP_ADD, OP_DELETE };

/* bytes alone, all of it is compared */
struct world {
	/* the kernel */
	uint8_t row, room, alive;
	/* zebra: EVPN is on, the configuration is read, the instance has the device, it serves */
	uint8_t evpn, config, bound, serves, floods, left;
	/* rows are read for the MACs from here on, and the gate of the entries */
	uint8_t shared, start;
	uint8_t word, old_word, old_session;
	/* the object: enum zfdb_state and what counts of it */
	uint8_t obj, changed, paused, sent_one, sent;
	/* the operations on their way, first the one that is out */
	uint8_t out, last, stopped;
	uint8_t shown;
	uint8_t n[NOTICES], nn;
	/* the judge's: the word */
	uint8_t t_word;
	/* a row of before that waits for the start and the configuration, 2: it went */
	uint8_t t_early;
	/* EVPN never had the key in this run and no mark says so, 2: its row went */
	uint8_t t_never;
	/* the look has met an unknown row */
	uint8_t t_look;
	/* a row of another kind that bgpd has not named since, 2: it went */
	uint8_t t_other;
	/* behind the stop: 1 the row is to be there, 2 none, 0 nobody knows */
	uint8_t t_last;
};

#define T_OLD_SESSION 4

static bool started(const struct world *w)
{
	return fault == FAULT_START_OF_THE_MACS ? w->shared : zflood_start_over(w->start);
}

static bool wished(const struct world *w)
{
	const struct zflood_facts facts = {
		.bound = w->bound || fault == FAULT_OTHER_DEVICE_WISHES,
		.said = w->word == WORD_HEAD_END ||
			(fault == FAULT_ANY_WORD_WISHES && w->word == WORD_OTHER),
		.floods = w->floods || fault == FAULT_FLOODS_ALWAYS,
	};

	return w->alive && zflood_wish(&facts);
}

/* False: there is no room for it, and the walk ends here */
static bool notice(struct world *w, uint8_t what)
{
	if (w->stopped)
		return true;
	if (w->nn == NOTICES)
		return false;
	w->n[w->nn++] = what;
	return true;
}

/* All rows are read, this one if it is there */
static bool look(struct world *w)
{
	if (!w->shared || !w->row || !w->alive)
		return true;
	if (fault == FAULT_NO_LOOK_WITHOUT_EVPN && !w->evpn && !w->left)
		return true;
	return notice(w, w->row | NOTICE_READ);
}

/* ---- the object ---- */

/* One event of zebra's own object. The time is 0, a next try is at 1 */
static struct zfdb_do obj_event(struct world *w, struct zflood_event *ev)
{
	struct zflood_obj obj = {
		.base = {
			.state = w->obj,
			.changed = w->changed,
			.pause = w->paused,
			.next_try = w->paused,
			.request = w->obj == ZFDB_OUT ? 1 : 0,
		},
		.sent_one = w->sent_one,
		.sent = w->sent,
	};
	struct zfdb_do todo = zflood_step(&obj, ev);

	w->obj = obj.base.state;
	w->changed = obj.base.changed;
	w->paused = !!obj.base.pause;
	w->sent_one = obj.sent_one;
	w->sent = obj.sent;
	if (w->obj == ZFDB_NONE)
		w->changed = w->paused = w->sent_one = w->sent = 0;
	return todo;
}

static void kick(struct world *w)
{
	struct zflood_event ev = {
		.base = { .kind = ZFDB_EV_KICK, .device_lives = w->alive, .waits = true },
	};

	if (fault == FAULT_KICK_LOST_WHILE_OUT && w->obj == ZFDB_OUT)
		return;
	if (fault == FAULT_WISH_OF_THE_KICK && w->obj != ZFDB_DUE)
		w->last = wished(w) ? OP_ADD : OP_DELETE;
	obj_event(w, &ev);
}

static void send_due(struct world *w, int64_t now)
{
	struct zflood_event ev = { .base = { .kind = ZFDB_EV_SEND, .now = now } };

	ev.wish = wished(w);
	if (fault == FAULT_WISH_OF_THE_KICK && w->last)
		ev.wish = w->last == OP_ADD;
	w->last = OP_NONE;
	if (obj_event(w, &ev).send)
		w->out = ev.wish ? OP_ADD : OP_DELETE;
}

static void stop(struct world *w)
{
	struct zflood_event ev = { .base.kind = ZFDB_EV_STOP, .wish = wished(w) };
	const uint8_t op = ev.wish ? OP_ADD : OP_DELETE;
	const bool under_way = w->obj != ZFDB_NONE;
	const uint8_t word = w->t_word & ~T_OLD_SESSION;

	w->stopped = 1;
	/* what zebra has not heard of is for the next start */
	if (under_way && !w->nn)
		w->t_last = w->bound && w->serves && w->floods && word == WORD_HEAD_END ? 1 : 2;
	if (under_way && obj_event(w, &ev).send && !(w->out && fault == FAULT_STOP_SENDS_NOTHING)) {
		if (w->out && fault == FAULT_STOP_IN_FRONT) {
			w->last = w->out;
			w->out = op;
		} else if (w->out) {
			w->last = op;
		} else {
			w->out = op;
		}
	}
	memset(w->n, 0, sizeof(w->n));
	w->nn = 0;
}

/* ---- the kernel ---- */

static void row_goes(struct world *w)
{
	if (w->t_early == 1)
		w->t_early = 2;
	if (w->row != ROW_MARKED && w->t_never == 1)
		w->t_never = 2;
	if (w->row >= ROW_OTHER && w->t_other == 1)
		w->t_other = 2;
	w->row = ROW_NONE;
}

/* 0, a negative errno, or 1 without room for the notice */
static int kernel_adds(struct world *w)
{
	if (!w->room && !w->row)
		return -ENOSPC;
	if (w->row == ROW_MARKED || (w->row == ROW_PLAIN && fault == FAULT_OLD_ENTRY_KEEPS_NO_MARK))
		return 0;
	w->row = ROW_MARKED;
	return notice(w, ROW_MARKED) ? 0 : 1;
}

static int kernel_deletes(struct world *w)
{
	if (!w->row)
		return -ENOENT;
	row_goes(w);
	return notice(w, NOTICE_GONE) ? 0 : 1;
}

static bool kernel_does(struct world *w)
{
	const bool add = w->out == OP_ADD;
	struct zflood_event ev = { .base = { .kind = ZFDB_EV_ANSWER, .request = 1 } };
	int ret = !w->alive ? -ENODEV : add ? kernel_adds(w) : kernel_deletes(w);
	const int err = -ret;

	if (ret > 0)
		return false;
	w->out = OP_NONE;
	if (w->stopped) {
		/* no answer is read. A refusal of the last one is for nobody */
		if (err == ENOSPC && !w->last)
			w->t_last = 0;
		w->out = w->last;
		w->last = OP_NONE;
		return true;
	}
	if (fault == FAULT_ANSWER_FORGETS_CHANGE)
		w->changed = 0;
	ev.result = zflood_result(add, !!err, fault == FAULT_REFUSAL_IS_DONE ? 0 : err);
	if (fault == FAULT_REFUSAL_IS_DONE)
		ev.result.outcome = ZFDB_DEV_NO_ROW;
	if (fault == FAULT_MISSING_ENTRY_IS_REFUSAL && err == ENOENT)
		ev.result.outcome = ZFDB_DEV_REFUSED;
	obj_event(w, &ev);
	return true;
}

static void hear(struct world *w)
{
	const uint8_t what = w->n[0] & ~NOTICE_READ;
	const bool read = w->n[0] & NOTICE_READ;
	struct zflood_heard heard = {
		.there = what != NOTICE_GONE,
		.like_ours = (what != ROW_OTHER && what != ROW_OTHER_MARKED) ||
			     fault == FAULT_KIND_IGNORED,
		.marked = what == ROW_MARKED || what == ROW_OTHER_MARKED ||
			  (fault == FAULT_PLAIN_IS_ZEBRAS && what == ROW_PLAIN),
		.serves = w->bound,
		.left = w->left,
		.started = started(w) || fault == FAULT_JUDGED_IN_THE_START,
		.known = w->bound && w->word && fault != FAULT_WORD_DOES_NOT_COUNT,
	};
	enum zflood_says says;

	memmove(w->n, w->n + 1, NOTICES - 1);
	w->n[--w->nn] = 0;
	if (!w->alive || (fault == FAULT_DELETE_NOT_HEARD && !heard.there) ||
	    (fault == FAULT_ENTRY_NOT_HEARD && heard.there))
		return;
	if (fault == FAULT_NO_LOOK_WITHOUT_EVPN && !w->evpn && !w->left)
		return;
	if (what == NOTICE_STRIPPED) {
		/* of another key, and this one is the one that is wished */
		heard.marked = false;
		if (zflood_mark_lost(&heard) && wished(w) && fault != FAULT_LOST_MARK_STAYS_LOST)
			kick(w);
		return;
	}
	says = zflood_heard(&heard, wished(w));
	if (fault == FAULT_MARK_ALONE_COUNTS && heard.marked && wished(w))
		says = ZFLOOD_NOTHING;
	if (fault == FAULT_ONLY_PLACES_OF_EVPN && !heard.serves && !heard.left)
		return;
	if (says == ZFLOOD_KICK)
		kick(w);
	else if (says == ZFLOOD_UNKNOWN && read && fault != FAULT_UNKNOWN_NOT_SHOWN)
		w->shown = 1;
}

/* ---- the events ---- */

enum event_kind {
	EV_SEND,
	EV_KERNEL,
	EV_HEAR,
	EV_RETRY,
	EV_SAID_HEAD_END,
	EV_SAID_OTHER,
	EV_WITHDRAWN,
	EV_MAC_ROUTE,
	EV_NEW_BGPD,
	EV_SWEEP,
	EV_SAID_THERE,
	EV_DOWN,
	EV_UP,
	EV_INSTANCE_GOES,
	EV_INSTANCE_COMES,
	EV_EVPN_OFF,
	EV_FLOODING_OFF,
	EV_FLOODING_ON,
	EV_TIME_OVER,
	EV_CONFIGURED,
	EV_LOOK_OVER,
	EV_READ,
	EV_FULL,
	EV_ROOM,
	EV_DELETED,
	EV_WRITTEN,
	EV_OTHER_WRITTEN,
	EV_OTHER_WITH_MARK,
	EV_STRIPPED,
	EV_DEVICE_ENDS,
	EV_STOP,
	EV_MAX,
};

static const char *const event_names[] = {
	[EV_SEND] = "send",
	[EV_KERNEL] = "kernel",
	[EV_HEAR] = "hear",
	[EV_RETRY] = "retry",
	[EV_SAID_HEAD_END] = "type-3",
	[EV_SAID_OTHER] = "type-3 without head-end",
	[EV_WITHDRAWN] = "withdrawn",
	[EV_MAC_ROUTE] = "MAC route",
	[EV_NEW_BGPD] = "new bgpd",
	[EV_SWEEP] = "sweep",
	[EV_SAID_THERE] = "type-3 at the other device",
	[EV_DOWN] = "down",
	[EV_UP] = "up",
	[EV_INSTANCE_GOES] = "the instance goes",
	[EV_INSTANCE_COMES] = "the instance comes",
	[EV_EVPN_OFF] = "EVPN off",
	[EV_FLOODING_OFF] = "flooding off",
	[EV_FLOODING_ON] = "flooding on",
	[EV_TIME_OVER] = "the time of the start is over",
	[EV_CONFIGURED] = "configuration read",
	[EV_LOOK_OVER] = "look over",
	[EV_READ] = "read",
	[EV_FULL] = "no room",
	[EV_ROOM] = "room",
	[EV_DELETED] = "entry deleted",
	[EV_WRITTEN] = "entry written by hand",
	[EV_OTHER_WRITTEN] = "entry of another kind",
	[EV_OTHER_WITH_MARK] = "entry of another kind with the mark",
	[EV_STRIPPED] = "the mark is lost by another address",
	[EV_DEVICE_ENDS] = "device ends",
	[EV_STOP] = "zebra stops",
};

static void word_ends(struct world *w)
{
	w->word = w->t_word = WORD_NONE;
	w->old_word = 0;
}

static bool instance_goes(struct world *w)
{
	if (w->word && fault != FAULT_NO_KICK_END)
		kick(w);
	word_ends(w);
	w->bound = w->serves = 0;
	w->left = fault != FAULT_NO_KICK_END;
	return !w->left || look(w);
}

static bool said(struct world *w, enum word word)
{
	if (!w->serves) {
		/* a word from before the instance went comes out of the queue */
		if (fault != FAULT_OLD_WORD_TAKEN || !w->bound || w->word)
			return false;
		w->word = word;
		kick(w);
		return true;
	}
	w->word = w->t_word = word;
	w->old_word = 0;
	w->t_early = w->t_other = 0;
	if (fault != FAULT_NO_KICK_WORD)
		kick(w);
	return true;
}

static bool time_over(struct world *w)
{
	enum zflood_start_state start = w->start;
	enum zflood_start_do todo;

	if (start != ZFLOOD_START_TIME && start != ZFLOOD_START_CONFIGURED)
		return false;
	todo = zflood_start_step(&start, ZFLOOD_START_EV_TIME_OVER);
	w->start = start;
	if (todo != ZFLOOD_START_DO_LOOK) {
		/* the rows are read for the MACs, and the entries with them */
		w->shared = 1;
		return look(w);
	}
	w->t_early = 0;
	if (fault == FAULT_NO_LOOK || (fault == FAULT_SECOND_START_NOT_TOLD && w->shared))
		return true;
	w->shared = 1;
	if (w->row == ROW_PLAIN && !w->bound && !w->left && w->alive)
		w->t_look = 1;
	return look(w);
}

static bool configured(struct world *w)
{
	enum zflood_start_state start = w->start;
	enum zflood_start_do todo;

	if (w->config)
		return false;
	todo = zflood_start_step(&start, ZFLOOD_START_EV_CONFIGURED);
	w->config = 1;
	w->start = start;
	if (todo == ZFLOOD_START_DO_TIME && fault == FAULT_CONFIGURATION_ENDS_START) {
		w->start = ZFLOOD_START_OVER;
		return look(w);
	}
	return true;
}

static bool written(struct world *w, enum row row)
{
	const bool idle = !w->nn && w->obj == ZFDB_NONE;

	/* over one of zebra too: the kernel has one state and one set of flags for the VNI */
	if ((w->row && !(row == ROW_OTHER_MARKED && w->row == ROW_MARKED)) || !w->room || !w->alive)
		return false;
	w->t_early = 0;
	w->row = row;
	/* a delete on its way takes what another program writes into its place */
	w->t_never = !w->bound && !w->left && idle;
	w->t_other = row != ROW_PLAIN && !w->word && idle;
	return notice(w, row);
}

/* False: the event cannot be now */
static bool step(struct world *w, enum event_kind kind)
{
	struct zflood_event ev = {};

	if (w->stopped)
		return kind == EV_KERNEL && w->out && kernel_does(w);

	switch (kind) {
	case EV_SEND:
		if (w->obj != ZFDB_DUE)
			return false;
		send_due(w, 0);
		return true;
	case EV_KERNEL:
		return w->out && kernel_does(w);
	case EV_HEAR:
		if (!w->nn)
			return false;
		hear(w);
		return true;
	case EV_RETRY:
		if (w->obj != ZFDB_HOLD)
			return false;
		ev.base = (struct zfdb_event){ .kind = ZFDB_EV_PAUSE_OVER, .now = 1 };
		obj_event(w, &ev);
		send_due(w, 1);
		return true;
	case EV_SAID_HEAD_END:
		return said(w, WORD_HEAD_END);
	case EV_SAID_OTHER:
		return said(w, WORD_OTHER);
	case EV_WITHDRAWN:
		if (!w->word || !w->serves)
			return false;
		word_ends(w);
		if (fault != FAULT_NO_KICK_WITHDRAWN)
			kick(w);
		return true;
	case EV_MAC_ROUTE:
		if (!w->serves || !w->old_session)
			return false;
		if (fault == FAULT_MAC_ROUTE_RAISES_SESSION)
			w->old_word = 0;
		return true;
	case EV_NEW_BGPD:
		if (w->old_session)
			return false;
		w->old_session = 1;
		w->old_word = w->word != WORD_NONE;
		if (w->old_word)
			w->t_word |= T_OLD_SESSION;
		return true;
	case EV_SWEEP:
		if (!w->old_session)
			return false;
		w->old_session = 0;
		if (w->t_word & T_OLD_SESSION)
			w->t_word = WORD_NONE;
		if (w->old_word) {
			word_ends(w);
			if (w->bound && fault != FAULT_NO_KICK_SWEEP)
				kick(w);
		}
		return true;
	case EV_SAID_THERE:
		/* to the instance on another device: its kick is of another key */
		if (w->bound || !w->alive || w->word || !w->evpn)
			return false;
		w->word = w->t_word = WORD_HEAD_END;
		return true;
	case EV_DOWN:
		if (!w->serves)
			return false;
		w->serves = 0;
		/* a walk over the words: a row of before that nobody has named waits */
		if (w->word && fault != FAULT_NO_KICK_DOWN)
			kick(w);
		word_ends(w);
		return true;
	case EV_UP:
		if (w->serves || !w->bound || !w->alive)
			return false;
		w->serves = 1;
		return true;
	case EV_INSTANCE_GOES:
		return w->bound && instance_goes(w);
	case EV_EVPN_OFF:
		if (!w->evpn || !w->config)
			return false;
		w->evpn = 0;
		if (w->bound)
			return instance_goes(w);
		word_ends(w);
		return true;
	case EV_INSTANCE_COMES:
		if (w->bound || !w->alive || !w->config)
			return false;
		word_ends(w);
		w->bound = w->evpn = 1;
		w->t_never = w->shown = w->t_look = 0;
		return look(w);
	case EV_FLOODING_OFF:
	case EV_FLOODING_ON:
		if (w->floods == (kind == EV_FLOODING_ON))
			return false;
		w->floods = kind == EV_FLOODING_ON;
		if (w->word && w->bound && fault != FAULT_NO_KICK_FLOODING)
			kick(w);
		return true;
	case EV_TIME_OVER:
		return time_over(w);
	case EV_CONFIGURED:
		return configured(w);
	case EV_LOOK_OVER:
		/* it reads until it finds nothing */
		if (!w->left || !started(w) || w->nn || w->obj != ZFDB_NONE)
			return false;
		w->left = 0;
		return true;
	case EV_READ:
		/* zebra reads all rows as it starts */
		return !w->shared && !w->nn && w->row && w->alive &&
		       notice(w, w->row | NOTICE_READ);
	case EV_FULL:
	case EV_ROOM:
		if (w->room == (kind == EV_ROOM) || !w->alive)
			return false;
		w->room = kind == EV_ROOM;
		return true;
	case EV_DELETED:
		if (!w->row)
			return false;
		w->row = ROW_NONE;
		w->t_early = 0;
		return notice(w, NOTICE_GONE);
	case EV_WRITTEN:
		return written(w, ROW_PLAIN);
	case EV_OTHER_WRITTEN:
		return written(w, ROW_OTHER);
	case EV_OTHER_WITH_MARK:
		return written(w, ROW_OTHER_MARKED);
	case EV_STRIPPED:
		if (w->row != ROW_MARKED)
			return false;
		w->row = ROW_PLAIN;
		/* zebra has heard of it with the mark, or will */
		if (!w->bound && !w->left && !w->nn && w->obj == ZFDB_NONE)
			w->t_never = 1;
		return notice(w, NOTICE_STRIPPED);
	case EV_DEVICE_ENDS:
		if (!w->alive)
			return false;
		*w = (struct world){ .evpn = w->evpn,
				     .config = w->config,
				     .shared = w->shared,
				     .start = w->start,
				     .floods = w->floods,
				     .room = w->room,
				     .nn = w->nn,
				     .old_session = w->old_session };
		memset(w->n, NOTICE_GONE, w->nn);
		return true;
	case EV_STOP:
		if (!w->alive)
			return false;
		stop(w);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

/* ---- the judge ---- */

static const char *judge(const struct world *w)
{
	const uint8_t word = w->t_word & ~T_OLD_SESSION;
	const bool want = w->alive && w->bound && w->serves && w->floods && word == WORD_HEAD_END;
	const bool ready = w->start == ZFLOOD_START_OVER;

	if (w->t_early == 2)
		return "an entry of before goes, and nobody could have named it yet";
	if (w->t_other == 2)
		return "an entry of another kind goes that zebra never wished";
	if (w->t_never == 2)
		return "an entry goes of which zebra cannot know that EVPN had it";
	if (w->stopped) {
		if (w->out || !w->t_last || (w->t_last == 1) == (w->row == ROW_MARKED))
			return NULL;
		return w->t_last == 1 ? "zebra stopped, and a wished entry is not there"
				      : "zebra stopped and left an entry that it does not wish";
	}
	if (!w->alive)
		return w->obj ? "an object without its device" : NULL;
	/* one on hold is tried again, see rests() */
	if (w->nn || w->obj != ZFDB_NONE)
		return NULL;
	if (want && w->row != ROW_MARKED)
		return w->row == ROW_PLAIN
			       ? "a wished entry has no mark, the next start does not know it"
			       : "a VTEP that wants broadcast gets none, and nothing is under way";
	if (want)
		return NULL;
	if (w->row == ROW_MARKED && ready)
		return "broadcast goes to a VTEP that nobody names, and nothing is under way";
	if (w->row == ROW_PLAIN && ready && w->bound)
		return "a VNI that is served floods to an address that nobody names";
	if ((w->row == ROW_MARKED || w->row == ROW_PLAIN) && w->bound && word == WORD_OTHER)
		return "broadcast goes to a VTEP that wants none by this way";
	if (w->row == ROW_PLAIN && w->t_look && !w->shown)
		return "an unknown entry stays, and the show does not name it";
	return NULL;
}

/* Left alone, with room, each state comes to rest as wished */
static const char *rests(struct world w)
{
	w.room = 1;
	for (int i = 0; i < 64; i++)
		if (!(step(&w, EV_KERNEL) || step(&w, EV_HEAR) || step(&w, EV_SEND) ||
		      step(&w, EV_RETRY)))
			return judge(&w);
	return "it never comes to rest";
}

/* ---- the walk ---- */

#define SLOTS (1u << 20)

static struct {
	struct world *worlds;
	uint32_t *from, *queue;
	uint8_t *by, *used;
	uint32_t n;
	unsigned long steps;
} walk;

static uint32_t slot_of(const struct world *w)
{
	uint32_t slot = jhash(w, sizeof(*w), 0x51ab) & (SLOTS - 1);

	while (walk.used[slot] && memcmp(&walk.worlds[slot], w, sizeof(*w)))
		slot = (slot + 1) & (SLOTS - 1);
	return slot;
}

static void walk_take(const struct world *w, uint32_t slot, uint32_t from, uint8_t by)
{
	assert(walk.n < SLOTS / 10 * 9);
	walk.worlds[slot] = *w;
	walk.used[slot] = 1;
	walk.from[slot] = from;
	walk.by[slot] = by;
	walk.queue[walk.n++] = slot;
}

static void way_print(uint32_t slot)
{
	uint8_t steps[64];
	int n = 0;

	while (walk.by[slot] != EV_MAX && n < 64) {
		steps[n++] = walk.by[slot];
		slot = walk.from[slot];
	}
	printf("  start with entry %u, %s:", walk.worlds[slot].row,
	       walk.worlds[slot].bound ? "an instance"
				       : (walk.worlds[slot].evpn ? "no instance" : "EVPN off"));
	while (n--)
		printf(" %s%s", event_names[steps[n]], n ? "," : "\n");
}

/* What the judge says of the first state that is wrong, NULL if none is */
static const char *walk_all(enum fault planted, bool print)
{
	const char *bad;

	fault = planted;
	memset(walk.used, 0, SLOTS);
	walk.n = 0;
	walk.steps = 0;
	/* no entry, one with the mark, one without x an instance, none, EVPN off */
	for (unsigned int i = 0; i < 9; i++) {
		struct world w = {
			.row = i % 3,
			.room = 1,
			.alive = 1,
			.floods = 1,
			.bound = i < 3,
			.evpn = i < 6,
			.config = i < 3,
			.start = i < 3 ? ZFLOOD_START_CONFIGURED : ZFLOOD_START_TIME,
			.t_early = i % 3 ? 1 : 0,
			.t_never = i >= 3 && i % 3 != ROW_MARKED,
		};

		walk_take(&w, slot_of(&w), 0, EV_MAX);
	}
	for (uint32_t head = 0; head < walk.n; head++) {
		for (enum event_kind kind = 0; kind < EV_MAX; kind++) {
			struct world w = walk.worlds[walk.queue[head]];
			uint32_t slot;

			if (!step(&w, kind))
				continue;
			walk.steps++;
			slot = slot_of(&w);
			if (walk.used[slot])
				continue;
			walk_take(&w, slot, walk.queue[head], kind);
			bad = judge(&w);
			if (!bad)
				bad = rests(w);
			if (!bad)
				continue;
			if (print) {
				printf("  %s\n", bad);
				way_print(slot);
			}
			return bad;
		}
	}
	return NULL;
}

static void walks(void)
{
	bool ok;

	walk.worlds = XCALLOC(MTYPE_WALK, SLOTS * sizeof(*walk.worlds));
	walk.from = XCALLOC(MTYPE_WALK, SLOTS * sizeof(*walk.from));
	walk.queue = XCALLOC(MTYPE_WALK, SLOTS * sizeof(*walk.queue));
	walk.by = XCALLOC(MTYPE_WALK, SLOTS);
	walk.used = XCALLOC(MTYPE_WALK, SLOTS);

	ok = !walk_all(FAULT_NONE, true);
	printf("%u states, %lu steps\n", walk.n, walk.steps);
	check("walk: every order of events", ok);

	ok = true;
	for (enum fault planted = FAULT_NONE + 1; planted < FAULT_MAX; planted++) {
		if (walk_all(planted, false))
			continue;
		printf("  not found: %s\n", fault_names[planted]);
		ok = false;
	}
	check("walk: each planted fault is found", ok);
	fault = FAULT_NONE;

	XFREE(MTYPE_WALK, walk.worlds);
	XFREE(MTYPE_WALK, walk.from);
	XFREE(MTYPE_WALK, walk.queue);
	XFREE(MTYPE_WALK, walk.by);
	XFREE(MTYPE_WALK, walk.used);
}

/* ---- the decisions by themselves ---- */

static void heard_cases(void)
{
	/* there, like_ours, marked, serves, left, started, known: by hand */
	static const struct {
		struct zflood_heard heard;
		bool wished;
		enum zflood_says says;
		bool lost;
	} cases[] = {
		{ { 0, 0, 0, 1, 0, 1, 1 }, true, ZFLOOD_KICK, false },
		{ { 0, 0, 0, 1, 0, 1, 1 }, false, ZFLOOD_NOTHING, false },
		{ { 1, 1, 1, 1, 0, 0, 1 }, true, ZFLOOD_NOTHING, false },
		{ { 1, 1, 0, 1, 0, 0, 1 }, true, ZFLOOD_KICK, true },
		{ { 1, 0, 1, 1, 0, 0, 1 }, true, ZFLOOD_KICK, true },
		{ { 1, 0, 0, 1, 0, 1, 1 }, false, ZFLOOD_NOTHING, true },
		{ { 1, 0, 1, 1, 0, 1, 1 }, false, ZFLOOD_NOTHING, true },
		{ { 1, 1, 1, 0, 0, 0, 0 }, false, ZFLOOD_NOTHING, false },
		{ { 1, 1, 1, 0, 0, 1, 0 }, false, ZFLOOD_KICK, false },
		{ { 1, 1, 0, 0, 0, 1, 0 }, false, ZFLOOD_UNKNOWN, false },
		{ { 1, 1, 0, 0, 1, 1, 0 }, false, ZFLOOD_KICK, false },
		{ { 1, 1, 0, 1, 0, 1, 0 }, false, ZFLOOD_KICK, true },
		{ { 1, 1, 0, 1, 0, 0, 0 }, false, ZFLOOD_NOTHING, true },
		{ { 1, 1, 0, 1, 0, 0, 1 }, false, ZFLOOD_KICK, true },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(cases); i++)
		if (zflood_heard(&cases[i].heard, cases[i].wished) != cases[i].says ||
		    zflood_mark_lost(&cases[i].heard) != cases[i].lost) {
			printf("  case %u\n", i);
			ok = false;
		}
	check("heard: an entry against the wish", ok);
}

static bool result_is(bool add, bool failed, int err, enum zfdb_dev_outcome outcome, int shown)
{
	const struct zfdb_dev_result result = zflood_result(add, failed, err);

	return result.outcome == outcome && result.err == shown;
}

static void result_cases(void)
{
	check("answer: what is done and what is tried again",
	      result_is(true, false, 0, ZFDB_DEV_STANDS, 0) &&
		      result_is(false, false, 0, ZFDB_DEV_NO_ROW, 0) &&
		      result_is(false, false, ENOENT, ZFDB_DEV_NO_ROW, 0) &&
		      result_is(true, true, ENOENT, ZFDB_DEV_REFUSED, ENOENT) &&
		      result_is(true, true, ENODEV, ZFDB_DEV_NO_ROW, 0) &&
		      result_is(false, true, ENODEV, ZFDB_DEV_NO_ROW, 0) &&
		      result_is(true, false, ENOSPC, ZFDB_DEV_REFUSED, ENOSPC) &&
		      result_is(false, true, EPERM, ZFDB_DEV_REFUSED, EPERM) &&
		      result_is(true, true, 0, ZFDB_DEV_NOT_KNOWN, 0));
}

static void start_cases(void)
{
	static const struct {
		enum zflood_start_event event;
		enum zflood_start_state state;
		enum zflood_start_do todo;
	} next[4][2] = {
		[ZFLOOD_START_TIME] = {
			{ ZFLOOD_START_EV_TIME_OVER, ZFLOOD_START_LATE, ZFLOOD_START_DO_NOTHING },
			{ ZFLOOD_START_EV_CONFIGURED, ZFLOOD_START_CONFIGURED,
			  ZFLOOD_START_DO_NOTHING },
		},
		[ZFLOOD_START_CONFIGURED] = {
			{ ZFLOOD_START_EV_TIME_OVER, ZFLOOD_START_OVER, ZFLOOD_START_DO_LOOK },
			{ ZFLOOD_START_EV_CONFIGURED, ZFLOOD_START_CONFIGURED,
			  ZFLOOD_START_DO_NOTHING },
		},
		[ZFLOOD_START_LATE] = {
			{ ZFLOOD_START_EV_TIME_OVER, ZFLOOD_START_LATE, ZFLOOD_START_DO_NOTHING },
			{ ZFLOOD_START_EV_CONFIGURED, ZFLOOD_START_CONFIGURED,
			  ZFLOOD_START_DO_TIME },
		},
		[ZFLOOD_START_OVER] = {
			{ ZFLOOD_START_EV_TIME_OVER, ZFLOOD_START_OVER, ZFLOOD_START_DO_NOTHING },
			{ ZFLOOD_START_EV_CONFIGURED, ZFLOOD_START_OVER, ZFLOOD_START_DO_NOTHING },
		},
	};
	bool ok = true;

	for (unsigned int from = 0; from < 4; from++)
		for (unsigned int i = 0; i < 2; i++) {
			enum zflood_start_state state = from;

			ok = zflood_start_step(&state, next[from][i].event) == next[from][i].todo &&
			     state == next[from][i].state && ok;
		}
	check("start: every event in every state", ok);
}

/* ---- the table ---- */

#define DEVICE	 5
#define SENT_MAX 8

static struct {
	struct zfdb_table table;
	int64_t now, incarnation, wake_at;
	bool wish, full;
	unsigned int n_sent, n_refused, n_forgotten;
	uint32_t request;
	struct {
		struct zfdb_key key;
		bool add;
	} sent[SENT_MAX];
} t;

static int64_t call_now(void *arg)
{
	return t.now;
}

static bool call_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return ifindex == DEVICE && incarnation == t.incarnation;
}

static void call_forget(void *arg, uint32_t request)
{
	t.n_forgotten++;
}

static void call_wake(void *arg)
{
}

static void call_wake_at(void *arg, int64_t when)
{
	t.wake_at = when;
}

static bool call_wish(void *arg, const struct zfdb_key *key)
{
	return t.wish;
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, bool add)
{
	if (t.full)
		return 0;
	assert(t.n_sent < SENT_MAX);
	t.sent[t.n_sent].key = *key;
	t.sent[t.n_sent++].add = add;
	return ++t.request;
}

static void call_refused(void *arg, const struct zfdb_key *key, bool add, int err)
{
	t.n_refused++;
}

static const struct zflood_calls table_calls = {
	.base = {
		.now = call_now,
		.device_lives = call_lives,
		.forget = call_forget,
		.wake = call_wake,
		.wake_at = call_wake_at,
	},
	.wish = call_wish,
	.send = call_send,
	.refused = call_refused,
};

static struct zfdb_key key_to(const char *vtep)
{
	struct ipaddr ip = {};

	if (vtep)
		str2ipaddr(vtep, &ip);
	return zflood_key(DEVICE, t.incarnation, 100, &ip);
}

static void table_begin(void)
{
	memset(&t, 0, sizeof(t));
	t.now = 1000;
	t.incarnation = 7;
	t.wish = true;
	zflood_table_init(&t.table, &table_calls, NULL);
}

static void answer(const struct zfdb_key *key, uint32_t request, bool add, int err)
{
	const struct zfdb_dev_result result = zflood_result(add, !!err, err);

	zflood_table_answer(&t.table, key, request, &result);
}

static void table_keys(void)
{
	struct zfdb_key good[2], bad[4];
	bool ok = true;

	table_begin();
	good[0] = key_to("192.0.2.1");
	good[1] = key_to("2001:db8::1");
	bad[0] = key_to(NULL);
	bad[1] = key_to("239.1.1.1");
	bad[2] = good[0];
	bad[2].mac.octet[5] = 1;
	bad[3] = good[0];
	bad[3].vni = 0;
	for (unsigned int i = 0; i < array_size(bad); i++)
		zfdb_table_kick(&t.table, &bad[i]);
	ok = zfdb_table_count(&t.table) == 0;
	for (unsigned int i = 0; i < array_size(good); i++)
		zfdb_table_kick(&t.table, &good[i]);
	check("keys: an address alone has an object, no group, no station and no VNI 0",
	      ok && zfdb_table_count(&t.table) == 2);
	zfdb_table_fini(&t.table);
}

static void table_rest(void)
{
	struct zfdb_key key;
	bool ok;

	table_begin();
	key = key_to("192.0.2.1");
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	ok = t.n_sent == 1 && t.sent[0].add && zflood_table_find(&t.table, &key);
	answer(&key, 1, true, 0);
	ok = ok && !zflood_table_find(&t.table, &key);
	/* and none that is not wished */
	t.wish = false;
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	answer(&key, 2, false, ENOENT);
	check("rest: a good answer ends the object",
	      ok && t.n_sent == 2 && !t.sent[1].add && zfdb_table_count(&t.table) == 0);
	zfdb_table_fini(&t.table);
}

static void table_one_out(void)
{
	struct zfdb_key key;
	bool ok;

	table_begin();
	key = key_to("192.0.2.1");
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	t.wish = false;
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	ok = t.n_sent == 1;
	answer(&key, 1, true, 0);
	zfdb_table_send_due(&t.table);
	ok = ok && t.n_sent == 2 && !t.sent[1].add;
	answer(&key, 2, false, 0);
	check("order: a withdrawal waits for the answer to the append",
	      ok && t.n_forgotten == 0 && zfdb_table_count(&t.table) == 0);
	zfdb_table_fini(&t.table);
}

static void table_refused(void)
{
	const struct zflood_obj *obj;
	struct zfdb_key key;
	bool ok;

	table_begin();
	key = key_to("192.0.2.1");
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	answer(&key, 1, true, ENOSPC);
	obj = zflood_table_find(&t.table, &key);
	ok = obj && obj->last.err == ENOSPC && obj->base.state == ZFDB_HOLD && t.n_refused == 1;
	/* not before its time, whoever kicks it */
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	ok = ok && t.n_sent == 1;
	t.now = t.wake_at;
	zfdb_table_turn(&t.table);
	ok = ok && t.n_sent == 2;
	answer(&key, 2, true, ENOSPC);
	ok = ok && t.n_refused == 1;
	/* another wish does not wait */
	t.wish = false;
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	ok = ok && t.n_sent == 3 && !t.sent[2].add;
	answer(&key, 3, false, ENOENT);
	check("refused: shown, told once for an errno, and tried again behind a pause",
	      ok && zfdb_table_count(&t.table) == 0);
	zfdb_table_fini(&t.table);
}

static void table_not_queued(void)
{
	struct zfdb_key key;
	bool ok;

	table_begin();
	key = key_to("192.0.2.1");
	t.full = true;
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	ok = zfdb_table_on_hold(&t.table);
	t.full = false;
	t.now = t.wake_at;
	zfdb_table_turn(&t.table);
	check("refused: one that is not queued is tried again too", ok && t.n_sent == 1);
	zfdb_table_fini(&t.table);
}

static void table_stop(void)
{
	struct zfdb_key out, held, due;
	bool ok;

	table_begin();
	out = key_to("192.0.2.1");
	held = key_to("192.0.2.2");
	due = key_to("192.0.2.3");
	zfdb_table_kick(&t.table, &out);
	zfdb_table_kick(&t.table, &held);
	zfdb_table_send_due(&t.table);
	answer(&held, 2, true, ENOSPC);
	t.wish = false;
	zfdb_table_kick(&t.table, &out);
	zfdb_table_kick(&t.table, &due);
	zfdb_table_stop(&t.table);
	ok = t.n_sent == 5;
	for (unsigned int i = 2; i < t.n_sent; i++)
		ok = ok && !t.sent[i].add;
	/* behind it nothing comes */
	zfdb_table_kick(&t.table, &due);
	zfdb_table_send_due(&t.table);
	check("stop: the last word goes behind what is out, and nothing behind that",
	      ok && t.n_sent == 5);
	zfdb_table_fini(&t.table);
}

static void table_device(void)
{
	struct zfdb_key key;
	bool ok;

	table_begin();
	key = key_to("192.0.2.1");
	zfdb_table_kick(&t.table, &key);
	zfdb_table_send_due(&t.table);
	zfdb_table_device_ended(&t.table, DEVICE, t.incarnation);
	ok = zfdb_table_count(&t.table) == 0;
	t.incarnation++;
	/* a late answer, and a late kick of the device before */
	answer(&key, 1, true, 0);
	zfdb_table_kick(&t.table, &key);
	check("device: its end takes the objects along, and none comes behind it",
	      ok && zfdb_table_count(&t.table) == 0);
	zfdb_table_fini(&t.table);
}

/* ---- the turns ---- */

static char order[8];

static uint32_t order_send(void *arg, const struct zfdb_key *key, bool add)
{
	strlcat(order, arg, sizeof(order));
	return ++t.request;
}

static unsigned int order_out(void *arg)
{
	return 0;
}

static const struct zflood_calls order_calls = {
	.base = {
		.now = call_now,
		.device_lives = call_lives,
		.forget = call_forget,
		.wake = call_wake,
		.wake_at = call_wake_at,
	},
	.wish = call_wish,
	.send = order_send,
	.refused = call_refused,
};

static const struct zfdb_turns_calls turns_calls = {
	.out = order_out,
	.plan = call_wake,
};

/* Tables of the same kind stand for those of the MACs */
static void turns_order(void)
{
	struct zfdb_table flood, bridge, device;
	struct zfdb_turns turns = {
		.calls = &turns_calls,
		.out_max = 10,
		.flood = &flood,
		.bridge = &bridge,
		.device = &device,
	};
	struct zfdb_key keys[2];

	table_begin();
	keys[0] = key_to("192.0.2.1");
	keys[1] = key_to("192.0.2.2");
	zflood_table_init(&device, &order_calls, (void *)"d");
	zflood_table_init(&bridge, &order_calls, (void *)"b");
	zflood_table_init(&flood, &order_calls, (void *)"f");
	for (unsigned int i = 0; i < array_size(keys); i++) {
		zfdb_table_kick(&device, &keys[i]);
		zfdb_table_kick(&bridge, &keys[i]);
		zfdb_table_kick(&flood, &keys[i]);
	}
	order[0] = '\0';
	zfdb_turns_take(&turns);
	check("turns: the flood entries go first", strmatch(order, "ffbbdd"));
	zfdb_table_fini(&flood);
	zfdb_table_fini(&bridge);
	zfdb_table_fini(&device);
	zfdb_table_fini(&t.table);
}

int main(int argc, char **argv)
{
	heard_cases();
	result_cases();
	start_cases();
	table_keys();
	table_rest();
	table_one_out();
	table_refused();
	table_not_queued();
	table_stop();
	table_device();
	turns_order();
	walks();
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
