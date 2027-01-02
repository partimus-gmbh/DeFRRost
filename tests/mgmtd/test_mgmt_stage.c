// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines (mgmtd/mgmt_stage.c), enumerated.
 *
 * The decision before any handler, every cell of match, class, sticky flag,
 * node effect and direct block (120), the decision after a handler, every
 * cell of class, result, sticky flag, output, node effect and direct block
 * (600),
 * and every end of the stream, against the tables written here (predict_*())
 * and the invariants (enum check). Then every stream of up to six lines of
 * the fifteen kinds a matched line can be (class by node effect), each
 * dispatched and, where it runs, stepped with a handler that succeeds, the
 * depth of direct blocks counted: a stream staging accepts ends balanced.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "mgmtd/mgmt_stage.h"

#define STREAM_LINES 6

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static const char *const class_names[MGMT_STAGE_CLASS_COUNT] = {
	"model", "structural", "split", "deferred", "refused",
};
static const char *const result_names[MGMT_STAGE_RESULT_COUNT] = {
	"success", "nothing-to-do", "warning", "no-match", "error",
};
static const char *const node_names[MGMT_STAGE_NODE_COUNT] = { "none", "enter", "exit" };

static int depth_of(enum mgmt_stage_node node)
{
	return node == MGMT_STAGE_NODE_ENTER ? 1 : node == MGMT_STAGE_NODE_EXIT ? -1 : 0;
}

/* Whether a line of this class is run where it is: never in a direct block */
static bool runs(enum mgmt_stage_class cls, bool in_direct)
{
	return !in_direct && (cls == MGMT_STAGE_MODEL || cls == MGMT_STAGE_STRUCTURAL ||
			      cls == MGMT_STAGE_SPLIT);
}

/* The contract's table of a line before any handler */
static void predict_dispatch(const struct mgmt_stage_match *m, struct mgmt_stage_step *s)
{
	int depth = depth_of(m->node);

	memset(s, 0, sizeof(*s));
	s->action = MGMT_STAGE_REFUSE;
	if (!m->matched)
		s->reason = MGMT_STAGE_REASON_UNKNOWN;
	else if (m->cls == MGMT_STAGE_REFUSED)
		s->reason = MGMT_STAGE_REASON_FORBIDDEN;
	else if (m->sticky)
		s->reason = MGMT_STAGE_REASON_STICKY;
	else if (m->cls == MGMT_STAGE_DEFERRED) {
		/* recorded, not run: its node change counts in the direct block */
		if (!m->in_direct && depth < 0) {
			s->reason = MGMT_STAGE_REASON_CONTEXT;
		} else {
			s->action = MGMT_STAGE_RECORD_DIRECT;
			s->direct_depth = depth;
		}
	} else if (m->in_direct) {
		/* inside a direct block only its exit is no deferred line */
		if (m->cls == MGMT_STAGE_STRUCTURAL && depth < 0) {
			s->action = MGMT_STAGE_RECORD_DIRECT;
			s->direct_depth = -1;
		} else {
			s->reason = MGMT_STAGE_REASON_CONTEXT;
		}
	} else {
		s->action = MGMT_STAGE_RUN;
	}
}

/* The contract's table of a line after its handler ran */
static void predict_step(const struct mgmt_stage_line *l, struct mgmt_stage_step *s)
{
	bool edits_class = l->cls == MGMT_STAGE_MODEL || l->cls == MGMT_STAGE_SPLIT;

	memset(s, 0, sizeof(*s));
	s->action = MGMT_STAGE_REFUSE;
	if (l->cls == MGMT_STAGE_REFUSED || l->cls == MGMT_STAGE_DEFERRED)
		/* a handler that never runs in staging ran */
		s->reason = MGMT_STAGE_REASON_FORBIDDEN;
	else if (l->in_direct)
		s->reason = MGMT_STAGE_REASON_CONTEXT;
	else if (l->sticky)
		s->reason = MGMT_STAGE_REASON_STICKY;
	else if (l->result == MGMT_STAGE_SUCCESS || l->result == MGMT_STAGE_NOTHING_TODO) {
		s->action = MGMT_STAGE_CONTINUE;
		s->keeps_edit = edits_class && l->result == MGMT_STAGE_SUCCESS;
		/* a warning, or why the line changed nothing: never dropped */
		s->keeps_output = l->output;
	} else if (l->result == MGMT_STAGE_NO_MATCH) {
		s->reason = MGMT_STAGE_REASON_UNKNOWN;
	} else {
		s->reason = MGMT_STAGE_REASON_RESULT;
	}
}

enum check {
	C_DISPATCH_TABLE,
	C_STEP_TABLE,
	C_NO_COMMIT,
	C_NOT_RUN,
	C_RECORD_UNRUN,
	C_DEFERRED_NO_EDIT,
	C_MODEL_NOT_DIRECT,
	C_ALWAYS_REFUSED,
	C_RAN_WHERE_NOT,
	C_CONTINUE_ONLY_ON_SUCCESS,
	C_REASON,
	C_DEPTH,
	C_END,
	C_BALANCED,
	C_OUTPUT,
	C_COUNT,
};

static const char *const check_names[C_COUNT] = {
	"the dispatch as the table says",
	"the step after a handler as the table says",
	"no decision commits or flushes",
	"a deferred, refused or direct-block line is never run",
	"only a matched line that is not run is recorded",
	"a deferred line never edits",
	"a model line never goes direct",
	"a refused, unmatched or sticky line refuses",
	"a handler that ran where it must not refuses, its result unread",
	"only a success continues",
	"a refusal has a reason the load hears",
	"the direct depth changes only with a direct line and never below zero",
	"the end refuses an open direct block and a sticky flag",
	"an accepted stream ends balanced",
	"what an accepted line wrote goes into the outcome, nothing else does",
};

static unsigned long hits[C_COUNT];

/* The first case that broke a check: a dispatch, a step, a stream or the end */
static struct first {
	const char *what;
	bool has_match, has_line;
	struct mgmt_stage_match match;
	struct mgmt_stage_line line;
	unsigned int n;
	unsigned int kinds[STREAM_LINES];
} firsts[C_COUNT];

static struct first *hit(enum check c, const char *what)
{
	if (hits[c]++)
		return NULL;
	firsts[c].what = what;
	return &firsts[c];
}

static void hit_match(enum check c, const struct mgmt_stage_match *m)
{
	struct first *f = hit(c, NULL);

	if (f) {
		f->has_match = true;
		f->match = *m;
	}
}

static void hit_line(enum check c, const struct mgmt_stage_line *l)
{
	struct first *f = hit(c, NULL);

	if (f) {
		f->has_line = true;
		f->line = *l;
	}
}

static void hit_stream(enum check c, const unsigned int *kinds, unsigned int n)
{
	struct first *f = hit(c, NULL);

	if (f) {
		f->n = n;
		memcpy(f->kinds, kinds, n * sizeof(*kinds));
	}
}

static void print_first(const struct first *f)
{
	const struct mgmt_stage_match *m = &f->match;
	const struct mgmt_stage_line *l = &f->line;

	if (f->has_match)
		printf("dispatch of %s %s sticky=%d node=%s in-direct=%d",
		       m->matched ? "matched" : "unmatched", class_names[m->cls], m->sticky,
		       node_names[m->node], m->in_direct);
	else if (f->has_line)
		printf("step of %s %s sticky=%d output=%d node=%s in-direct=%d",
		       class_names[l->cls], result_names[l->result], l->sticky, l->output,
		       node_names[l->node], l->in_direct);
	else if (f->what)
		printf("%s", f->what);
	for (unsigned int i = 0; i < f->n; i++)
		printf("%s%s/%s", i ? ", " : "the stream ",
		       class_names[f->kinds[i] / MGMT_STAGE_NODE_COUNT],
		       node_names[f->kinds[i] % MGMT_STAGE_NODE_COUNT]);
}

static bool same(const struct mgmt_stage_step *a, const struct mgmt_stage_step *b)
{
	return a->action == b->action && a->reason == b->reason &&
	       a->keeps_edit == b->keeps_edit && a->keeps_output == b->keeps_output &&
	       a->direct_depth == b->direct_depth && a->commits == b->commits &&
	       a->flushes == b->flushes;
}

static void dispatch(const struct mgmt_stage_match *m, struct mgmt_stage_step *s)
{
	memset(s, 0xa5, sizeof(*s));
	mgmt_stage_line_dispatch(m, s);
}

static void step(const struct mgmt_stage_line *l, struct mgmt_stage_step *s)
{
	memset(s, 0xa5, sizeof(*s));
	mgmt_stage_line_step(l, s);
}

/* true when the reason is broken */
static bool bad_reason(const struct mgmt_stage_step *s)
{
	bool refuses = s->action == MGMT_STAGE_REFUSE;

	return refuses != (s->reason != MGMT_STAGE_REASON_NONE) ||
	       s->reason >= MGMT_STAGE_REASON_COUNT ||
	       refuses != (mgmt_stage_report(s->reason) != MGMT_LOAD_STAGE_OK);
}

static void check_dispatch_cell(const struct mgmt_stage_match *m)
{
	struct mgmt_stage_step s, x;

	dispatch(m, &s);
	predict_dispatch(m, &x);
	if (!same(&s, &x))
		hit_match(C_DISPATCH_TABLE, m);
	if (s.commits || s.flushes)
		hit_match(C_NO_COMMIT, m);
	if (s.action == MGMT_STAGE_RUN && !runs(m->cls, m->in_direct))
		hit_match(C_NOT_RUN, m);
	if (s.action == MGMT_STAGE_RECORD_DIRECT && !m->matched)
		hit_match(C_RECORD_UNRUN, m);
	if (s.keeps_edit)
		hit_match(C_DEFERRED_NO_EDIT, m);
	if (s.keeps_output)
		/* before a handler nothing has been written */
		hit_match(C_OUTPUT, m);
	if ((m->cls == MGMT_STAGE_MODEL || m->cls == MGMT_STAGE_SPLIT) &&
	    s.action == MGMT_STAGE_RECORD_DIRECT)
		hit_match(C_MODEL_NOT_DIRECT, m);
	if ((m->cls == MGMT_STAGE_REFUSED || !m->matched || m->sticky) &&
	    s.action != MGMT_STAGE_REFUSE)
		hit_match(C_ALWAYS_REFUSED, m);
	if (s.action == MGMT_STAGE_CONTINUE)
		/* before a handler nothing has succeeded yet */
		hit_match(C_CONTINUE_ONLY_ON_SUCCESS, m);
	if (bad_reason(&s))
		hit_match(C_REASON, m);
	if ((s.direct_depth && s.action != MGMT_STAGE_RECORD_DIRECT) ||
	    (!m->in_direct && s.direct_depth < 0) || s.direct_depth > 1 || s.direct_depth < -1)
		hit_match(C_DEPTH, m);
}

static void check_step_cell(const struct mgmt_stage_line *l)
{
	bool edits_class = l->cls == MGMT_STAGE_MODEL || l->cls == MGMT_STAGE_SPLIT;
	struct mgmt_stage_step s, x;

	step(l, &s);
	predict_step(l, &x);
	if (!same(&s, &x))
		hit_line(C_STEP_TABLE, l);
	if (s.commits || s.flushes)
		hit_line(C_NO_COMMIT, l);
	if (s.action == MGMT_STAGE_RUN)
		hit_line(C_NOT_RUN, l);
	if (s.action == MGMT_STAGE_RECORD_DIRECT)
		/* a line whose handler ran is never recorded */
		hit_line(C_RECORD_UNRUN, l);
	if (l->cls == MGMT_STAGE_DEFERRED && s.keeps_edit)
		hit_line(C_DEFERRED_NO_EDIT, l);
	if (edits_class && s.action == MGMT_STAGE_RECORD_DIRECT)
		hit_line(C_MODEL_NOT_DIRECT, l);
	if ((l->cls == MGMT_STAGE_REFUSED || l->result == MGMT_STAGE_NO_MATCH || l->sticky) &&
	    s.action != MGMT_STAGE_REFUSE)
		hit_line(C_ALWAYS_REFUSED, l);
	if (!runs(l->cls, l->in_direct) &&
	    (s.action != MGMT_STAGE_REFUSE ||
	     (s.reason != MGMT_STAGE_REASON_FORBIDDEN && s.reason != MGMT_STAGE_REASON_CONTEXT)))
		hit_line(C_RAN_WHERE_NOT, l);
	if ((s.action == MGMT_STAGE_CONTINUE && l->result != MGMT_STAGE_SUCCESS &&
	     l->result != MGMT_STAGE_NOTHING_TODO) ||
	    (s.keeps_edit && (l->result != MGMT_STAGE_SUCCESS || s.action != MGMT_STAGE_CONTINUE)))
		hit_line(C_CONTINUE_ONLY_ON_SUCCESS, l);
	if (bad_reason(&s))
		hit_line(C_REASON, l);
	if (s.direct_depth)
		hit_line(C_DEPTH, l);
	if (s.keeps_output != (s.action == MGMT_STAGE_CONTINUE && l->output))
		hit_line(C_OUTPUT, l);
}

#define DISPATCH_CELLS (2 * MGMT_STAGE_CLASS_COUNT * 2 * MGMT_STAGE_NODE_COUNT * 2)
#define STEP_CELLS                                                                                \
	(MGMT_STAGE_CLASS_COUNT * MGMT_STAGE_RESULT_COUNT * 2 * 2 * MGMT_STAGE_NODE_COUNT * 2)

static unsigned long walk_dispatch(void)
{
	for (unsigned int i = 0; i < DISPATCH_CELLS; i++) {
		struct mgmt_stage_match m;
		unsigned int v = i;

		m.in_direct = v % 2;
		v /= 2;
		m.node = v % MGMT_STAGE_NODE_COUNT;
		v /= MGMT_STAGE_NODE_COUNT;
		m.sticky = v % 2;
		v /= 2;
		m.cls = v % MGMT_STAGE_CLASS_COUNT;
		m.matched = v / MGMT_STAGE_CLASS_COUNT;
		check_dispatch_cell(&m);
	}
	return DISPATCH_CELLS;
}

static unsigned long walk_steps(void)
{
	for (unsigned int i = 0; i < STEP_CELLS; i++) {
		struct mgmt_stage_line l;
		unsigned int v = i;

		l.in_direct = v % 2;
		v /= 2;
		l.node = v % MGMT_STAGE_NODE_COUNT;
		v /= MGMT_STAGE_NODE_COUNT;
		l.output = v % 2;
		v /= 2;
		l.sticky = v % 2;
		v /= 2;
		l.result = v % MGMT_STAGE_RESULT_COUNT;
		l.cls = v / MGMT_STAGE_RESULT_COUNT;
		check_step_cell(&l);
	}
	return STEP_CELLS;
}

static unsigned long walk_ends(void)
{
	unsigned long ends = 0;

	for (unsigned int d = 0; d < 2; d++)
		for (unsigned int k = 0; k < 2; k++) {
			struct mgmt_stage_step s;

			memset(&s, 0xa5, sizeof(s));
			mgmt_stage_end(d, k, &s);
			ends++;
			if (s.commits || s.flushes)
				hit(C_NO_COMMIT, "the end");
			if (bad_reason(&s))
				hit(C_REASON, "the end");
			if ((d || k) != (s.action == MGMT_STAGE_REFUSE) ||
			    (s.action != MGMT_STAGE_REFUSE && s.action != MGMT_STAGE_CONTINUE) ||
			    (d && !k && s.reason != MGMT_STAGE_REASON_CONTEXT) ||
			    (k && s.reason != MGMT_STAGE_REASON_STICKY) || s.direct_depth ||
			    s.keeps_edit)
				hit(C_END, d ? "the end inside a direct block" : "the end");
		}
	return ends;
}

/* Streams of matched lines, class by node effect, whose handlers succeed */
#define KINDS ((MGMT_STAGE_CLASS_COUNT) * (MGMT_STAGE_NODE_COUNT))

static unsigned long streams, accepted;

static void walk_streams(unsigned int depth, unsigned int len, unsigned int *kinds)
{
	struct mgmt_stage_step s;

	streams++;
	memset(&s, 0xa5, sizeof(s));
	mgmt_stage_end(depth > 0, false, &s);
	if (s.action != MGMT_STAGE_REFUSE) {
		accepted++;
		if (depth)
			hit_stream(C_BALANCED, kinds, len);
	}
	if (len == STREAM_LINES)
		return;
	for (unsigned int k = 0; k < KINDS; k++) {
		struct mgmt_stage_match m = {
			.matched = true,
			.cls = k / MGMT_STAGE_NODE_COUNT,
			.node = k % MGMT_STAGE_NODE_COUNT,
			.in_direct = depth > 0,
		};
		int change = 0;

		dispatch(&m, &s);
		if (s.action == MGMT_STAGE_RUN) {
			struct mgmt_stage_line l = {
				.cls = m.cls,
				.result = MGMT_STAGE_SUCCESS,
				.node = m.node,
				.in_direct = m.in_direct,
			};

			step(&l, &s);
		} else if (s.action == MGMT_STAGE_RECORD_DIRECT) {
			change = s.direct_depth;
		}
		if (s.action == MGMT_STAGE_REFUSE)
			continue;
		if ((int)depth + change < 0) {
			hit_stream(C_DEPTH, kinds, len);
			continue;
		}
		/* a refused stream stops at its line: what follows is never staged */
		kinds[len] = k;
		walk_streams(depth + change, len + 1, kinds);
	}
}

int main(void)
{
	unsigned int kinds[STREAM_LINES];
	double t0 = seconds();
	unsigned long dispatches, steps, ends;
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	dispatches = walk_dispatch();
	steps = walk_steps();
	ends = walk_ends();
	walk_streams(0, 0, kinds);
	printf("staging: %lu dispatch cells, %lu step cells, %lu ends, %lu streams of up to %u lines staged (%lu accepted), %.2f s\n",
	       dispatches, steps, ends, streams, STREAM_LINES, accepted, seconds() - t0);
	for (int c = 0; c < C_COUNT; c++) {
		if (hits[c]) {
			printf("  %s, broken %lu times, first: ", check_names[c], hits[c]);
			print_first(&firsts[c]);
			printf("\n");
			bad = true;
		}
		printf("staging, %s: %s\n", check_names[c], hits[c] ? "failed" : "OK");
	}
	return bad ? 1 : 0;
}
