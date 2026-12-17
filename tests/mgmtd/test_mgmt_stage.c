// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines (mgmtd/mgmt_stage.c), enumerated.
 *
 * Every cell of class, result, sticky flag, node effect and direct block
 * (300), and every end of the stream, against the table written here
 * (predict()) and the invariants (enum check). Then every stream of up to
 * six lines of the fifteen kinds a line that succeeds can be (class by
 * node effect), with the depth of direct blocks counted: a stream staging
 * accepts ends balanced.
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

/* The contract's table of a line */
static void predict(const struct mgmt_stage_line *l, struct mgmt_stage_step *s)
{
	bool edits_class = l->cls == MGMT_STAGE_MODEL || l->cls == MGMT_STAGE_SPLIT;
	int depth = l->node == MGMT_STAGE_NODE_ENTER  ? 1
		    : l->node == MGMT_STAGE_NODE_EXIT ? -1
						      : 0;

	memset(s, 0, sizeof(*s));
	s->action = MGMT_STAGE_REFUSE;
	if (l->result == MGMT_STAGE_NO_MATCH)
		s->reason = MGMT_STAGE_REASON_UNKNOWN;
	else if (l->cls == MGMT_STAGE_REFUSED)
		s->reason = MGMT_STAGE_REASON_FORBIDDEN;
	else if (l->sticky)
		s->reason = MGMT_STAGE_REASON_STICKY;
	else if (l->cls == MGMT_STAGE_DEFERRED) {
		/* recorded, not run: its node change counts in the direct block */
		if (!l->in_direct && depth < 0) {
			s->reason = MGMT_STAGE_REASON_CONTEXT;
		} else {
			s->action = MGMT_STAGE_RECORD_DIRECT;
			s->direct_depth = depth;
		}
	} else if (l->in_direct) {
		/* inside a direct block only its exit is no deferred line */
		if (l->cls == MGMT_STAGE_STRUCTURAL && depth < 0) {
			s->action = MGMT_STAGE_RECORD_DIRECT;
			s->direct_depth = -1;
		} else {
			s->reason = MGMT_STAGE_REASON_CONTEXT;
		}
	} else if (l->result == MGMT_STAGE_SUCCESS || l->result == MGMT_STAGE_NOTHING_TODO) {
		s->action = MGMT_STAGE_CONTINUE;
		s->keeps_edit = edits_class && l->result == MGMT_STAGE_SUCCESS;
	} else {
		s->reason = MGMT_STAGE_REASON_RESULT;
	}
}

enum check {
	C_TABLE,
	C_NO_COMMIT,
	C_DEFERRED_NO_EDIT,
	C_MODEL_NOT_DIRECT,
	C_ALWAYS_REFUSED,
	C_CONTINUE_ONLY_ON_SUCCESS,
	C_REASON,
	C_DEPTH,
	C_END,
	C_BALANCED,
	C_COUNT,
};

static const char *const check_names[C_COUNT] = {
	"the step as the table says",
	"no step commits or flushes",
	"a deferred line never edits",
	"a model line never goes direct",
	"a refused, unmatched or sticky line refuses",
	"only a success continues",
	"a refusal has a reason the load hears",
	"the direct depth changes only with a direct line and never below zero",
	"the end refuses an open direct block and a sticky flag",
	"an accepted stream ends balanced",
};

static unsigned long hits[C_COUNT];

/* The first case that broke a check: a line, a stream or the end */
static struct first {
	const char *what;
	bool has_line;
	struct mgmt_stage_line line;
	unsigned int n;
	unsigned int kinds[STREAM_LINES];
} firsts[C_COUNT];

static void hit(enum check c, const char *what, const struct mgmt_stage_line *l)
{
	if (hits[c]++)
		return;
	firsts[c].what = what;
	if (l) {
		firsts[c].has_line = true;
		firsts[c].line = *l;
	}
}

static void hit_stream(enum check c, const unsigned int *kinds, unsigned int n)
{
	if (hits[c]++)
		return;
	firsts[c].n = n;
	memcpy(firsts[c].kinds, kinds, n * sizeof(*kinds));
}

static void print_first(const struct first *f)
{
	const struct mgmt_stage_line *l = &f->line;

	if (f->has_line)
		printf("%s %s sticky=%d node=%s in-direct=%d", class_names[l->cls],
		       result_names[l->result], l->sticky, node_names[l->node], l->in_direct);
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
	       a->keeps_edit == b->keeps_edit && a->direct_depth == b->direct_depth &&
	       a->commits == b->commits && a->flushes == b->flushes;
}

static void step(const struct mgmt_stage_line *l, struct mgmt_stage_step *s)
{
	memset(s, 0xa5, sizeof(*s));
	mgmt_stage_line_step(l, s);
}

static void check_reason(const struct mgmt_stage_step *s, const struct mgmt_stage_line *l,
			 const char *what)
{
	bool refuses = s->action == MGMT_STAGE_REFUSE;

	if (refuses != (s->reason != MGMT_STAGE_REASON_NONE) ||
	    s->reason >= MGMT_STAGE_REASON_COUNT ||
	    refuses != (mgmt_stage_report(s->reason) != MGMT_LOAD_STAGE_OK))
		hit(C_REASON, what, l);
}

static void check_cell(const struct mgmt_stage_line *l)
{
	bool edits_class = l->cls == MGMT_STAGE_MODEL || l->cls == MGMT_STAGE_SPLIT;
	struct mgmt_stage_step s, x;

	step(l, &s);
	predict(l, &x);
	if (!same(&s, &x))
		hit(C_TABLE, NULL, l);
	if (s.commits || s.flushes)
		hit(C_NO_COMMIT, NULL, l);
	if (l->cls == MGMT_STAGE_DEFERRED && s.keeps_edit)
		hit(C_DEFERRED_NO_EDIT, NULL, l);
	if (edits_class && s.action == MGMT_STAGE_RECORD_DIRECT)
		hit(C_MODEL_NOT_DIRECT, NULL, l);
	if ((l->cls == MGMT_STAGE_REFUSED || l->result == MGMT_STAGE_NO_MATCH || l->sticky) &&
	    s.action != MGMT_STAGE_REFUSE)
		hit(C_ALWAYS_REFUSED, NULL, l);
	if ((s.action == MGMT_STAGE_CONTINUE && l->result != MGMT_STAGE_SUCCESS &&
	     l->result != MGMT_STAGE_NOTHING_TODO) ||
	    (s.keeps_edit && (l->result != MGMT_STAGE_SUCCESS || s.action != MGMT_STAGE_CONTINUE)))
		hit(C_CONTINUE_ONLY_ON_SUCCESS, NULL, l);
	check_reason(&s, l, NULL);
	if ((s.direct_depth && s.action != MGMT_STAGE_RECORD_DIRECT) ||
	    (!l->in_direct && s.direct_depth < 0) || s.direct_depth > 1 || s.direct_depth < -1)
		hit(C_DEPTH, NULL, l);
}

#define CELLS (MGMT_STAGE_CLASS_COUNT * MGMT_STAGE_RESULT_COUNT * 2 * MGMT_STAGE_NODE_COUNT * 2)

static unsigned long walk_cells(void)
{
	for (unsigned int i = 0; i < CELLS; i++) {
		struct mgmt_stage_line l;
		unsigned int v = i;

		l.in_direct = v % 2;
		v /= 2;
		l.node = v % MGMT_STAGE_NODE_COUNT;
		v /= MGMT_STAGE_NODE_COUNT;
		l.sticky = v % 2;
		v /= 2;
		l.result = v % MGMT_STAGE_RESULT_COUNT;
		l.cls = v / MGMT_STAGE_RESULT_COUNT;
		check_cell(&l);
	}
	return CELLS;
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
				hit(C_NO_COMMIT, "the end", NULL);
			check_reason(&s, NULL, "the end");
			if ((d || k) != (s.action == MGMT_STAGE_REFUSE) ||
			    (s.action != MGMT_STAGE_REFUSE && s.action != MGMT_STAGE_CONTINUE) ||
			    (d && !k && s.reason != MGMT_STAGE_REASON_CONTEXT) ||
			    (k && s.reason != MGMT_STAGE_REASON_STICKY) || s.direct_depth ||
			    s.keeps_edit)
				hit(C_END, d ? "the end inside a direct block" : "the end", NULL);
		}
	return ends;
}

/* Streams of lines that succeed: class by node effect */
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
		struct mgmt_stage_line l = {
			.cls = k / MGMT_STAGE_NODE_COUNT,
			.result = MGMT_STAGE_SUCCESS,
			.node = k % MGMT_STAGE_NODE_COUNT,
			.in_direct = depth > 0,
		};

		step(&l, &s);
		if (s.action == MGMT_STAGE_REFUSE)
			continue;
		/* a refused stream stops at its line: what follows is never staged */
		kinds[len] = k;
		walk_streams(depth + s.direct_depth, len + 1, kinds);
	}
}

int main(void)
{
	unsigned int kinds[STREAM_LINES];
	double t0 = seconds();
	unsigned long cells, ends;
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	cells = walk_cells();
	ends = walk_ends();
	walk_streams(0, 0, kinds);
	printf("staging: %lu cells, %lu ends, %lu streams of up to %u lines staged (%lu accepted), %.2f s\n",
	       cells, ends, streams, STREAM_LINES, accepted, seconds() - t0);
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
