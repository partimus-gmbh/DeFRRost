// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What tells that an earlier zebra had a port (zebra/zebra_evpn_mh_trace.c), against a second
 * account that knows who has put what there. Every order of the events up to a length is
 * tried: looks and writes, answers that fail or come late, others that take a thing away, a
 * device that ends and another one with its number, and a zebra that ends.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_trace.h"

#define DEV    7
#define LENGTH 8

enum happens {
	EV_LOOK,	/* a good look */
	EV_LOOK_NO_REC, /* the same, and zebra does not know the device yet */
	EV_PUT,		/* zebra puts it, and the kernel does */
	EV_PUT_REFUSED,
	EV_PUT_LATE, /* the kernel does it with EV_CARRIED */
	EV_CARRIED,
	EV_TAKEN,   /* zebra or somebody else takes it away */
	EV_ANOTHER, /* the device ends and another one has its number */
	EV_RESTART, /* another zebra, and the kernel goes on */
	EV_MAX,
};

enum fault {
	FAULT_NONE,
	FAULT_WRITE_NOT_TOLD,
	FAULT_REFUSED_WRITE_IS_NONE,
	FAULT_END_NOT_TOLD,
	FAULT_TAKEN_NOT_SEEN,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_WRITE_NOT_TOLD] = "fault: a write is not told",
	[FAULT_REFUSED_WRITE_IS_NONE] = "fault: a write counts with its answer alone",
	[FAULT_END_NOT_TOLD] = "fault: the record of another device is the one before",
	[FAULT_TAKEN_NOT_SEEN] = "fault: a look that shows nothing is not told",
};

static enum fault fault;
static unsigned int steps;

/* there: by which zebra, 0: nothing is there. The zebras count from 1 */
struct world {
	unsigned int there, zebra, late;
	/* the last look of the running zebra has shown what is there now, and it knew the device */
	bool looked;
	/* the last look has shown none, whether the device was known or not */
	bool shown_none;
	/* the running zebra has the device's record: it does not lose it again */
	bool known;
	int64_t record;
	struct zevpn_traces traces;
};

static void told_write(struct world *w)
{
	if (fault != FAULT_WRITE_NOT_TOLD)
		zevpn_trace_written(&w->traces, DEV, w->record, ZEVPN_TRACE_OUT_OF_SYNC);
}

/* False: it can not happen now */
static bool happens(struct world *w, enum happens ev)
{
	switch (ev) {
	case EV_LOOK:
		if (fault != FAULT_TAKEN_NOT_SEEN || w->there)
			zevpn_trace_seen(&w->traces, DEV, w->record, ZEVPN_TRACE_OUT_OF_SYNC,
					 w->there);
		w->looked = true;
		w->shown_none = !w->there;
		w->known = true;
		return true;
	case EV_LOOK_NO_REC:
		if (w->known)
			return false;
		zevpn_trace_seen(&w->traces, DEV, 0, ZEVPN_TRACE_OUT_OF_SYNC, w->there);
		w->shown_none = !w->there;
		return true;
	case EV_PUT:
	case EV_PUT_REFUSED:
	case EV_PUT_LATE:
		/* it is put where the last look has shown none, and not beside one that is out */
		if (!w->shown_none || w->there || w->late)
			return false;
		if (ev != EV_PUT_REFUSED || fault != FAULT_REFUSED_WRITE_IS_NONE)
			told_write(w);
		if (ev == EV_PUT)
			w->there = w->zebra;
		/* the answer of the kernel is an error in both, and in one it has done it */
		if (ev == EV_PUT_REFUSED)
			w->there = steps % 2 ? w->zebra : 0;
		if (ev == EV_PUT_LATE)
			w->late = w->zebra;
		return true;
	case EV_CARRIED:
		if (!w->late)
			return false;
		w->there = w->late;
		w->late = 0;
		return true;
	case EV_TAKEN:
		if (!w->there)
			return false;
		w->there = 0;
		w->looked = w->shown_none = false;
		return true;
	case EV_ANOTHER:
		w->there = w->late = 0;
		w->looked = w->shown_none = w->known = false;
		if (fault != FAULT_END_NOT_TOLD)
			w->record++;
		if (steps % 2 && fault != FAULT_END_NOT_TOLD)
			zevpn_trace_ended(&w->traces, DEV);
		return true;
	case EV_RESTART:
		/* what was on its way is carried out before the next one looks */
		if (w->late)
			w->there = w->late;
		w->late = 0;
		w->zebra++;
		w->looked = w->shown_none = w->known = false;
		zevpn_traces_fini(&w->traces);
		return true;
	case EV_MAX:
		break;
	}
	return false;
}

static bool order_right(unsigned int order)
{
	struct world w = { .zebra = 1, .record = 100 };
	bool right = true;

	for (unsigned int i = 0; i < LENGTH && right; i++, order /= EV_MAX) {
		if (!happens(&w, order % EV_MAX))
			break;
		steps++;
		/* ours is never one of an earlier one, and one of those is known by the look */
		if (w.there == w.zebra ||
		    (!w.there && (order % EV_MAX == EV_LOOK || order % EV_MAX == EV_ANOTHER)))
			right = !zevpn_trace_old(&w.traces, DEV, w.record, ZEVPN_TRACE_OUT_OF_SYNC);
		else if (w.there && w.looked)
			right = zevpn_trace_old(&w.traces, DEV, w.record, ZEVPN_TRACE_OUT_OF_SYNC);
		right &= !zevpn_trace_old(&w.traces, DEV, w.record, ZEVPN_TRACE_SERVED) &&
			 !zevpn_trace_old(&w.traces, DEV + 1, w.record, ZEVPN_TRACE_OUT_OF_SYNC);
	}
	zevpn_traces_fini(&w.traces);
	return right;
}

static bool every_order(void)
{
	unsigned int orders = 1;

	for (unsigned int i = 0; i < LENGTH; i++)
		orders *= EV_MAX;
	for (unsigned int order = 0; order < orders; order++)
		if (!order_right(order))
			return false;
	return true;
}

/* Each thing at each device is judged for itself */
static bool side_by_side(void)
{
	struct zevpn_traces t = {};
	bool right;

	zevpn_trace_seen(&t, 9, 1, ZEVPN_TRACE_SERVED, true);
	zevpn_trace_written(&t, 9, 1, ZEVPN_TRACE_HELD);
	zevpn_trace_seen(&t, 9, 1, ZEVPN_TRACE_HELD, true);
	zevpn_trace_seen(&t, 3, 1, ZEVPN_TRACE_HELD, true);
	/* written over one that is there: it stays one of the earlier zebra */
	zevpn_trace_written(&t, 3, 1, ZEVPN_TRACE_HELD);
	/* a write in front of the first record of the device is known with it */
	zevpn_trace_written(&t, 5, 0, ZEVPN_TRACE_HELD);
	zevpn_trace_seen(&t, 5, 8, ZEVPN_TRACE_HELD, true);
	right = zevpn_trace_old(&t, 9, 1, ZEVPN_TRACE_SERVED) &&
		!zevpn_trace_old(&t, 9, 1, ZEVPN_TRACE_HELD) &&
		!zevpn_trace_old(&t, 9, 2, ZEVPN_TRACE_SERVED) &&
		zevpn_trace_old(&t, 3, 1, ZEVPN_TRACE_HELD) &&
		!zevpn_trace_old(&t, 5, 8, ZEVPN_TRACE_HELD);
	zevpn_trace_ended(&t, 9);
	zevpn_trace_ended(&t, 4);
	right &= !zevpn_trace_old(&t, 9, 1, ZEVPN_TRACE_SERVED) &&
		 zevpn_trace_old(&t, 3, 1, ZEVPN_TRACE_HELD);
	zevpn_traces_fini(&t);
	return right;
}

static unsigned int report(const char *what, bool right)
{
	printf("%s: %s\n", what, right ? "OK" : "failed");
	return !right;
}

int main(int argc, char **argv)
{
	unsigned int failures = report("side by side", side_by_side());

	failures += report("every order", every_order());
	printf("  %u steps\n", steps);
	for (fault = FAULT_NONE + 1; fault < FAULT_MAX; fault++)
		failures += report(fault_names[fault], !every_order());
	return !!failures;
}
