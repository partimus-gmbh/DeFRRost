// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a backend's start and its last connection ended
 * (mgmtd/mgmt_be_start.c), after every sequence of events up to DEPTH, in
 * any order, also those that mgmtd does not make.
 *
 * An oracle apart from the function reads the whole sequence again each
 * time: it finds the connections in it and says of the last one that ended
 * what an operator is to be told, and which event gave the reason. A
 * failure is printed with the shortest sequence that shows it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "mgmtd/mgmt_be_start.h"

#define DEPTH 7

static const char *const event_names[MGMT_BE_START_EVENT_COUNT] = {
	"connected", "sent",	   "accepted", "refused", "trouble",
	"late",	     "configured", "dropped",  "gone",
};

enum check {
	C_STEP,
	C_LAST,
	C_REASON,
	C_QUIET,
	C_DOWN,
	C_COUNT,
};

static const char *const check_names[C_COUNT] = {
	"the connection is as far as the sequence says",
	"the last end is the one the sequence says",
	"the reason is the text of the event that ended the connection",
	"a backend with its configuration has nothing to report",
	"a backend that is down after a connection has an end to report",
};

static bool failed[C_COUNT];

static void hit(enum check c, const enum mgmt_be_start_event *seq, int n)
{
	if (failed[c])
		return;
	failed[c] = true;
	printf("%s:", check_names[c]);
	for (int i = 0; i < n; i++)
		printf(" %s", event_names[seq[i]]);
	printf("\n");
}

struct told {
	enum mgmt_be_start_step step;
	enum mgmt_be_end last;
	int reason; /* the event whose text is the reason of last, -1: none */
};

/* The index of the first e in seq[from, to), to when there is none */
static int find(const enum mgmt_be_start_event *seq, int from, int to, enum mgmt_be_start_event e)
{
	while (from < to && seq[from] != e)
		from++;
	return from;
}

static int min(int a, int b)
{
	return a < b ? a : b;
}

/* One connection, its events seq[from, to): how far it got, how it ends if it ends at to */
static enum mgmt_be_start_step connection(const enum mgmt_be_start_event *seq, int from, int to,
					  enum mgmt_be_end *end, int *reason)
{
	int dropped = find(seq, from, to, MGMT_BE_START_DROPPED);
	int sent = find(seq, from, to, MGMT_BE_START_SENT);
	int configured = find(seq, from, to, MGMT_BE_START_CONFIGURED);
	int accepted, refused, late, trouble, done, bad;

	/* the configuration is there: nothing of the first one happens any more */
	if (configured < sent)
		sent = to;
	accepted = find(seq, sent, to, MGMT_BE_START_ACCEPTED);
	if (accepted > configured)
		accepted = to;
	refused = find(seq, sent, min(accepted, configured), MGMT_BE_START_REFUSED);
	if (refused == min(accepted, configured))
		refused = to;
	late = find(seq, sent, configured, MGMT_BE_START_LATE);
	if (late == configured)
		late = to;
	trouble = find(seq, accepted, configured, MGMT_BE_START_TROUBLE);
	if (trouble >= configured)
		trouble = to;

	bad = min(dropped, min(refused, late));
	/* what has a reason to end does not get its configuration */
	done = bad < configured ? to : configured;
	*reason = -1;
	if (bad < to) {
		if (bad == dropped) {
			*end = MGMT_BE_END_DROPPED;
			*reason = bad;
		} else if (bad == refused) {
			*end = MGMT_BE_END_REFUSED;
			*reason = bad;
		} else {
			*end = accepted < late ? MGMT_BE_END_LATE_APPLYING
					       : MGMT_BE_END_LATE_VALIDATING;
		}
	} else if (done < to) {
		*end = trouble < to ? MGMT_BE_END_RAN_PARTLY : MGMT_BE_END_RAN;
		if (trouble < to)
			*reason = trouble;
	} else if (accepted < to)
		*end = MGMT_BE_END_LEFT_APPLYING;
	else if (sent < to)
		*end = MGMT_BE_END_LEFT_VALIDATING;
	else
		*end = MGMT_BE_END_LEFT_WAITING;

	if (done < to)
		return MGMT_BE_STEP_CONFIGURED;
	/* how far: a sent and an accepted count wherever they stand behind each other */
	sent = find(seq, from, to, MGMT_BE_START_SENT);
	if (sent == to)
		return MGMT_BE_STEP_WAITING;
	return find(seq, sent, to, MGMT_BE_START_ACCEPTED) < to ? MGMT_BE_STEP_APPLYING
								: MGMT_BE_STEP_VALIDATING;
}

static struct told oracle(const enum mgmt_be_start_event *seq, int n)
{
	struct told t = { .step = MGMT_BE_STEP_DOWN, .last = MGMT_BE_END_NONE, .reason = -1 };
	int from = -1;

	for (int i = 0; i <= n; i++) {
		enum mgmt_be_end end;
		int reason;

		if (i < n && seq[i] != MGMT_BE_START_CONNECTED && seq[i] != MGMT_BE_START_GONE)
			continue;
		if (from >= 0) {
			t.step = connection(seq, from, i, &end, &reason);
			if (t.step == MGMT_BE_STEP_CONFIGURED) {
				t.last = MGMT_BE_END_NONE;
				t.reason = -1;
			}
			if (i < n && seq[i] == MGMT_BE_START_GONE) {
				t.step = MGMT_BE_STEP_DOWN;
				/* it tried nothing: what failed before is still the news */
				if (end != MGMT_BE_END_LEFT_WAITING ||
				    t.last == MGMT_BE_END_NONE || t.last == MGMT_BE_END_RAN ||
				    t.last == MGMT_BE_END_RAN_PARTLY ||
				    t.last == MGMT_BE_END_LEFT_WAITING) {
					t.last = end;
					t.reason = reason;
				}
			}
		}
		if (i < n)
			from = seq[i] == MGMT_BE_START_CONNECTED ? i + 1 : -1;
	}
	return t;
}

/* The function with the texts as its caller keeps them: the event that gave them */
struct kept {
	struct mgmt_be_start start;
	int now;  /* of the connection */
	int last; /* of the last end */
};

static void keep(struct kept *k, enum mgmt_be_start_event e, int at)
{
	bool takes;

	if (e == MGMT_BE_START_CONNECTED)
		k->now = -1;
	takes = mgmt_be_start_step(&k->start, e);
	if (takes && e == MGMT_BE_START_GONE)
		k->last = mgmt_be_end_has_reason(k->start.last) ? k->now : -1;
	else if (takes)
		k->now = at;
	if (k->start.last == MGMT_BE_END_NONE)
		k->last = -1;
}

static unsigned long cases;

static void walk(enum mgmt_be_start_event *seq, int n, const struct kept *before, int depth)
{
	for (int e = 0; e < MGMT_BE_START_EVENT_COUNT; e++) {
		struct kept k = *before;
		struct told t;

		seq[n] = (enum mgmt_be_start_event)e;
		keep(&k, seq[n], n);
		cases++;
		if (n + 1 == depth) {
			t = oracle(seq, n + 1);
			if (k.start.step != t.step)
				hit(C_STEP, seq, n + 1);
			if (k.start.last != t.last)
				hit(C_LAST, seq, n + 1);
			if (k.last != t.reason)
				hit(C_REASON, seq, n + 1);
			if (k.start.step == MGMT_BE_STEP_CONFIGURED &&
			    k.start.last != MGMT_BE_END_NONE)
				hit(C_QUIET, seq, n + 1);
			if (k.start.step == MGMT_BE_STEP_DOWN &&
			    find(seq, 0, n + 1, MGMT_BE_START_CONNECTED) <= n &&
			    k.start.last == MGMT_BE_END_NONE)
				hit(C_DOWN, seq, n + 1);
		} else {
			walk(seq, n + 1, &k, depth);
		}
	}
}

static bool words(void)
{
	bool ok = true;

	for (int a = 0; a < MGMT_BE_END_COUNT; a++) {
		const char *name = mgmt_be_end_name((enum mgmt_be_end)a);
		const char *text = mgmt_be_end_text((enum mgmt_be_end)a);

		ok &= name && name[0] && text && text[0];
		for (int b = 0; ok && b < a; b++)
			ok &= strcmp(name, mgmt_be_end_name((enum mgmt_be_end)b)) != 0 &&
			      strcmp(text, mgmt_be_end_text((enum mgmt_be_end)b)) != 0;
	}
	return ok;
}

int main(void)
{
	enum mgmt_be_start_event seq[DEPTH];
	struct kept fresh = { .now = -1, .last = -1 };
	bool bad = false, ok;

	setvbuf(stdout, NULL, _IOLBF, 0);
	/* the shortest sequence first */
	for (int depth = 1; depth <= DEPTH; depth++)
		walk(seq, 0, &fresh, depth);
	printf("%lu events\n", cases);
	for (int c = 0; c < C_COUNT; c++) {
		printf("walk, %s: %s\n", check_names[c], failed[c] ? "failed" : "OK");
		bad |= failed[c];
	}
	ok = words();
	printf("words, every end has a name and a text of its own: %s\n", ok ? "OK" : "failed");
	return bad || !ok ? 1 : 0;
}
