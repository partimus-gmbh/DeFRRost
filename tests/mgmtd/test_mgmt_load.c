// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of a configuration load (mgmtd/mgmt_load.c), enumerated.
 *
 * The outcome of a load: every combination of what its stages can report,
 * each checked against the table of the answers, written here apart from
 * the code (predict()), and against the invariants (enum load_check). An
 * input of a stage the request never reached is varied over all its values
 * and must change nothing.
 *
 * The startup gate: every state with every event, then every sequence of
 * up to five events from each state at mgmtd's start, with a model of the
 * backends that wait (enum gate_check), and the two paths that drive it,
 * a load request and a load of a file, walked by name in every order.
 *
 * The first case that breaks a check is printed with its inputs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mgmtd/mgmt_load.h"
#include "mgmtd/mgmt_owner.h"

#define BOTH MGMT_OWNER_ENGINES_ALL

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* ------------------------------------------------------------------ */
/* The outcome of a load                                              */
/* ------------------------------------------------------------------ */

/* The inputs, one counter each */
enum field {
	F_MODE,
	F_RUN_DIRECT,
	F_REQUEST,
	F_ADMISSION,
	F_STAGING,
	F_SECTION,
	F_VALID,
	F_DIFF_EMPTY,
	F_PREPARE,
	F_APPLY,
	F_DIRECT,
	F_SENDER,
	F_COUNT,
};

static const char *const field_names[F_COUNT] = {
	"mode",	 "run-direct", "request", "admission", "staging", "section",
	"valid", "diff-empty", "prepare", "apply",     "direct",  "sender",
};

static const unsigned int field_sizes[F_COUNT] = {
	MGMT_LOAD_MODE_COUNT,
	2,
	MGMT_LOAD_REQ_COUNT,
	MGMT_LOAD_ADM_COUNT,
	MGMT_LOAD_STAGE_COUNT,
	MGMT_LOAD_SECTION_COUNT,
	2,
	2,
	MGMT_LOAD_PREPARE_COUNT,
	MGMT_LOAD_APPLY_COUNT,
	MGMT_LOAD_DIRECT_COUNT,
	MGMT_LOAD_SENDER_COUNT,
};

static void to_input(const unsigned int v[F_COUNT], struct mgmt_load_input *in)
{
	in->mode = v[F_MODE];
	in->run_direct = v[F_RUN_DIRECT];
	in->request = v[F_REQUEST];
	in->admission = v[F_ADMISSION];
	in->staging = v[F_STAGING];
	in->section = v[F_SECTION];
	in->valid = v[F_VALID];
	in->diff_empty = v[F_DIFF_EMPTY];
	in->prepare = v[F_PREPARE];
	in->apply = v[F_APPLY];
	in->direct = v[F_DIRECT];
	in->sender = v[F_SENDER];
}

/* What the contract says the load must give, and which inputs it reads */
struct expect {
	struct mgmt_load_outcome out;
	unsigned int used; /* bits of enum field */
};

#define USED(f) (1u << (f))

static void predict(const struct mgmt_load_input *in, struct expect *x)
{
	struct mgmt_load_outcome *o = &x->out;
	bool problems = false, accepted = false;

	memset(x, 0, sizeof(*x));
	x->used = USED(F_REQUEST);

	/* before the submit: no op, no target, the sender input means nothing */
	if (in->request != MGMT_LOAD_REQ_COMPLETE) {
		static const enum mgmt_load_reason why[MGMT_LOAD_REQ_COUNT] = {
			[MGMT_LOAD_REQ_MALFORMED] = MGMT_LOAD_REASON_MALFORMED,
			[MGMT_LOAD_REQ_IDLE] = MGMT_LOAD_REASON_IDLE,
			[MGMT_LOAD_REQ_SENDER_GONE] = MGMT_LOAD_REASON_SENDER_GONE,
			[MGMT_LOAD_REQ_WORKFLOW] = MGMT_LOAD_REASON_WORKFLOW,
		};

		o->stage = MGMT_LOAD_AT_REQUEST;
		o->answer = MGMT_LOAD_REFUSED;
		o->reason = why[in->request];
		/* refused: the sender asked and was answered; dropped: it did not ask */
		o->gate = in->request == MGMT_LOAD_REQ_MALFORMED ||
					  in->request == MGMT_LOAD_REQ_WORKFLOW
				  ? MGMT_GATE_REFUSED
				  : MGMT_GATE_DROPPED;
		o->tell = in->request == MGMT_LOAD_REQ_SENDER_GONE ? MGMT_LOAD_TELL_LOG
								   : MGMT_LOAD_TELL_REPLY;
		return;
	}
	x->used |= USED(F_SENDER) | USED(F_ADMISSION);
	o->tell = in->sender == MGMT_LOAD_SENDER_PRESENT ? MGMT_LOAD_TELL_REPLY
							 : MGMT_LOAD_TELL_LOG;

	o->stage = MGMT_LOAD_AT_ADMISSION;
	switch (in->admission) {
	case MGMT_LOAD_ADM_BUSY:
		o->answer = MGMT_LOAD_BUSY;
		o->names_holder = true;
		return;
	case MGMT_LOAD_ADM_DIRTY:
		o->answer = MGMT_LOAD_REFUSED;
		o->reason = MGMT_LOAD_REASON_DIRTY;
		o->names_engines = true;
		o->gate = MGMT_GATE_REFUSED;
		return;
	case MGMT_LOAD_ADM_TERMINATING:
		o->answer = MGMT_LOAD_REFUSED;
		o->reason = MGMT_LOAD_REASON_TERMINATING;
		o->gate = MGMT_GATE_REFUSED;
		return;
	case MGMT_LOAD_ADM_GRANTED:
	case MGMT_LOAD_ADM_COUNT:
		break;
	}

	/* the op holds both engines, a target is built from here on */
	o->engines = BOTH;
	o->answer = MGMT_LOAD_REFUSED;
	o->data = MGMT_LOAD_DATA_FREE_TARGET;
	o->gate = MGMT_GATE_REFUSED;
	x->used |= USED(F_STAGING);
	o->stage = MGMT_LOAD_AT_STAGING;
	if (in->staging != MGMT_LOAD_STAGE_OK) {
		static const enum mgmt_load_reason why[MGMT_LOAD_STAGE_COUNT] = {
			[MGMT_LOAD_STAGE_LINE_REFUSED] = MGMT_LOAD_REASON_LINE,
			[MGMT_LOAD_STAGE_STICKY] = MGMT_LOAD_REASON_STICKY,
			[MGMT_LOAD_STAGE_CONTEXT] = MGMT_LOAD_REASON_CONTEXT,
			[MGMT_LOAD_STAGE_UNKNOWN] = MGMT_LOAD_REASON_UNKNOWN,
		};

		o->reason = why[in->staging];
		o->names_line = true;
		return;
	}
	x->used |= USED(F_SECTION);
	o->stage = MGMT_LOAD_AT_SECTION;
	if (in->section == MGMT_LOAD_SECTION_PARSE || in->section == MGMT_LOAD_SECTION_ENGINE) {
		o->reason = in->section == MGMT_LOAD_SECTION_PARSE
				    ? MGMT_LOAD_REASON_SECTION_PARSE
				    : MGMT_LOAD_REASON_SECTION_ENGINE;
		return;
	}
	x->used |= USED(F_VALID);
	o->stage = MGMT_LOAD_AT_VALIDATION;
	if (!in->valid) {
		o->reason = MGMT_LOAD_REASON_VALIDATION;
		return;
	}
	x->used |= USED(F_DIFF_EMPTY);
	o->stage = MGMT_LOAD_AT_DIFF;
	if (in->diff_empty) {
		/* no backend sees a request: running over the candidate */
		o->unchanged = true;
		o->data = MGMT_LOAD_DATA_DISCARD;
		accepted = true;
	} else {
		x->used |= USED(F_PREPARE);
		o->stage = MGMT_LOAD_AT_PREPARE;
		switch (in->prepare) {
		case MGMT_LOAD_PREPARE_REFUSAL:
			o->reason = MGMT_LOAD_REASON_BACKEND_REFUSED;
			o->names_backends = true;
			return;
		case MGMT_LOAD_PREPARE_LOST_BEFORE:
			o->reason = MGMT_LOAD_REASON_BACKEND_LOST;
			o->names_backends = true;
			return;
		case MGMT_LOAD_PREPARE_TIMEOUT:
			o->reason = MGMT_LOAD_REASON_VALIDATE_TIMEOUT;
			o->names_backends = true;
			return;
		case MGMT_LOAD_PREPARE_LOST_AFTER:
			problems = true;
			o->names_backends = true;
			break;
		case MGMT_LOAD_PREPARE_OK:
		case MGMT_LOAD_PREPARE_COUNT:
			break;
		}
		/* the apply decision: running is the target from here on */
		x->used |= USED(F_APPLY);
		o->stage = MGMT_LOAD_AT_APPLY;
		o->data = MGMT_LOAD_DATA_PUBLISH;
		o->history = true;
		if (in->apply != MGMT_LOAD_APPLY_ACK) {
			problems = true;
			o->names_backends = true;
		}
		accepted = true;
	}

	if (accepted) {
		o->reason = MGMT_LOAD_REASON_NONE;
		x->used |= USED(F_RUN_DIRECT) | USED(F_MODE);
		if (in->run_direct) {
			x->used |= USED(F_DIRECT);
			o->stage = MGMT_LOAD_AT_DIRECT;
			o->run_direct = in->direct != MGMT_LOAD_DIRECT_NONE;
			if (in->direct == MGMT_LOAD_DIRECT_FAILS) {
				problems = true;
				o->names_line = true;
			}
		}
		o->answer = problems ? MGMT_LOAD_COMMITTED_WITH_PROBLEMS : MGMT_LOAD_COMMITTED;
		if (in->mode == MGMT_LOAD_MERGE)
			o->gate = MGMT_GATE_MERGE_COMMITTED;
		else if (problems)
			o->gate = MGMT_GATE_WITH_PROBLEMS;
		else if (o->unchanged)
			o->gate = MGMT_GATE_UNCHANGED;
		else
			o->gate = MGMT_GATE_REPLACE_COMMITTED;
	}
}

enum load_check {
	LC_TABLE,
	LC_UNREAD,
	LC_NO_EFFECT_BEFORE_DECISION,
	LC_CANDIDATE_IS_RUNNING,
	LC_BOTH_ENGINES,
	LC_LOSS_AFTER_VALIDATION,
	LC_SENDER_ONLY_TELL,
	LC_ONE_GATE_EVENT,
	LC_HISTORY,
	LC_DIRECT,
	LC_COUNT,
};

static const char *const load_check_names[LC_COUNT] = {
	"the answer as the table says",
	"an input the request did not reach changes nothing",
	"no data effect before the apply decision",
	"candidate equals running after every success",
	"the op's engines are both",
	"a loss after validation is with problems and named",
	"the sender changes only where the answer goes",
	"one gate event per terminal request, none for busy",
	"a history record only when running changed",
	"direct lines only after acceptance and only when asked",
};

struct first {
	unsigned long hits;
	unsigned int v[F_COUNT];
};

static struct first load_firsts[LC_COUNT];

static void load_hit(enum load_check c, const unsigned int v[F_COUNT])
{
	if (!load_firsts[c].hits++)
		memcpy(load_firsts[c].v, v, sizeof(load_firsts[c].v));
}

static bool same(const struct mgmt_load_outcome *a, const struct mgmt_load_outcome *b)
{
	return a->stage == b->stage && a->answer == b->answer && a->unchanged == b->unchanged &&
	       a->reason == b->reason && a->names_holder == b->names_holder &&
	       a->names_engines == b->names_engines && a->names_backends == b->names_backends &&
	       a->names_line == b->names_line && a->engines == b->engines && a->data == b->data &&
	       a->history == b->history && a->run_direct == b->run_direct && a->gate == b->gate &&
	       a->tell == b->tell;
}

static void decide(const unsigned int v[F_COUNT], struct mgmt_load_outcome *out)
{
	struct mgmt_load_input in;

	to_input(v, &in);
	memset(out, 0xa5, sizeof(*out));
	mgmt_load_decide(&in, out);
}

/*
 * The datastores as tokens: candidate and running start clean (admission
 * refused a dirty candidate), the target is another token.
 */
enum token { T_RUNNING, T_TARGET };

static void apply_data(enum mgmt_load_data data, enum token *cand, enum token *run)
{
	*cand = *run = T_RUNNING;
	if (data == MGMT_LOAD_DATA_PUBLISH)
		*cand = *run = T_TARGET;
	/* DISCARD: running over the candidate, FREE_TARGET and NONE: untouched */
}

static void check_load_case(const unsigned int v[F_COUNT])
{
	struct mgmt_load_input in;
	struct mgmt_load_outcome out, other;
	struct expect x;
	enum token cand, run;
	bool success;

	to_input(v, &in);
	decide(v, &out);
	predict(&in, &x);

	if (!same(&out, &x.out))
		load_hit(LC_TABLE, v);

	/* every input the request did not read, over all its values */
	for (unsigned int f = 0; f < F_COUNT; f++) {
		unsigned int w[F_COUNT];

		if (x.used & USED(f))
			continue;
		memcpy(w, v, sizeof(w));
		for (w[f] = 0; w[f] < field_sizes[f]; w[f]++) {
			decide(w, &other);
			if (!same(&out, &other)) {
				load_hit(LC_UNREAD, v);
				break;
			}
		}
	}

	success = out.answer == MGMT_LOAD_COMMITTED ||
		  out.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS;
	apply_data(out.data, &cand, &run);

	/* refused and busy leave both datastores as they were, published only after PREPARED */
	if ((!success && (cand != T_RUNNING || run != T_RUNNING)) ||
	    (out.data == MGMT_LOAD_DATA_PUBLISH &&
	     (out.stage < MGMT_LOAD_AT_APPLY || (in.prepare != MGMT_LOAD_PREPARE_OK &&
						 in.prepare != MGMT_LOAD_PREPARE_LOST_AFTER))) ||
	    (out.stage <= MGMT_LOAD_AT_ADMISSION && out.data != MGMT_LOAD_DATA_NONE) ||
	    (!success && out.stage > MGMT_LOAD_AT_ADMISSION &&
	     out.data != MGMT_LOAD_DATA_FREE_TARGET))
		load_hit(LC_NO_EFFECT_BEFORE_DECISION, v);

	if (success && (cand != run ||
			(out.data != MGMT_LOAD_DATA_PUBLISH && out.data != MGMT_LOAD_DATA_DISCARD) ||
			(out.data == MGMT_LOAD_DATA_DISCARD) != out.unchanged))
		load_hit(LC_CANDIDATE_IS_RUNNING, v);

	if (out.engines != (out.stage > MGMT_LOAD_AT_ADMISSION ? BOTH : 0u))
		load_hit(LC_BOTH_ENGINES, v);

	if (in.request == MGMT_LOAD_REQ_COMPLETE && in.admission == MGMT_LOAD_ADM_GRANTED &&
	    in.staging == MGMT_LOAD_STAGE_OK &&
	    (in.section == MGMT_LOAD_SECTION_ABSENT || in.section == MGMT_LOAD_SECTION_OK) &&
	    in.valid && !in.diff_empty &&
	    (in.prepare == MGMT_LOAD_PREPARE_LOST_AFTER ||
	     (in.prepare == MGMT_LOAD_PREPARE_OK && in.apply != MGMT_LOAD_APPLY_ACK)) &&
	    (out.answer != MGMT_LOAD_COMMITTED_WITH_PROBLEMS || !out.names_backends))
		load_hit(LC_LOSS_AFTER_VALIDATION, v);

	{
		unsigned int w[F_COUNT];
		bool gone = in.request == MGMT_LOAD_REQ_SENDER_GONE ||
			    (in.request == MGMT_LOAD_REQ_COMPLETE &&
			     in.sender != MGMT_LOAD_SENDER_PRESENT);

		memcpy(w, v, sizeof(w));
		w[F_SENDER] = MGMT_LOAD_SENDER_PRESENT;
		decide(w, &other);
		other.tell = out.tell;
		if (!same(&out, &other) || (out.tell == MGMT_LOAD_TELL_LOG) != gone)
			load_hit(LC_SENDER_ONLY_TELL, v);
	}

	if ((out.gate == MGMT_GATE_NONE) != (out.answer == MGMT_LOAD_BUSY) ||
	    out.gate > MGMT_GATE_DROPPED)
		load_hit(LC_ONE_GATE_EVENT, v);

	if (out.history != (out.data == MGMT_LOAD_DATA_PUBLISH))
		load_hit(LC_HISTORY, v);

	if (out.run_direct && (!success || !in.run_direct || in.direct == MGMT_LOAD_DIRECT_NONE))
		load_hit(LC_DIRECT, v);
}

static bool walk_load(void)
{
	unsigned int v[F_COUNT] = {};
	unsigned long cases = 0, answers[MGMT_LOAD_ANSWER_COUNT] = {};
	double t0 = seconds();
	bool bad = false;

	for (;;) {
		struct mgmt_load_outcome out;
		unsigned int f;

		check_load_case(v);
		decide(v, &out);
		if (out.answer < MGMT_LOAD_ANSWER_COUNT)
			answers[out.answer]++;
		cases++;
		for (f = 0; f < F_COUNT; f++) {
			if (++v[f] < field_sizes[f])
				break;
			v[f] = 0;
		}
		if (f == F_COUNT)
			break;
	}

	printf("load outcome: %lu cases, %lu committed, %lu with problems, %lu refused, %lu busy, %.2f s\n",
	       cases, answers[MGMT_LOAD_COMMITTED], answers[MGMT_LOAD_COMMITTED_WITH_PROBLEMS],
	       answers[MGMT_LOAD_REFUSED], answers[MGMT_LOAD_BUSY], seconds() - t0);
	for (int c = 0; c < LC_COUNT; c++) {
		if (load_firsts[c].hits) {
			printf("  %s, broken in %lu cases, first:", load_check_names[c],
			       load_firsts[c].hits);
			for (int f = 0; f < F_COUNT; f++)
				printf(" %s=%u", field_names[f], load_firsts[c].v[f]);
			printf("\n");
			bad = true;
		}
		printf("load outcome, %s: %s\n", load_check_names[c],
		       load_firsts[c].hits ? "failed" : "OK");
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* The startup gate                                                    */
/* ------------------------------------------------------------------ */

#define GATE_DEPTH  5
#define FIRST_EVENT MGMT_GATE_REPLACE_COMMITTED

static const char *const gate_event_names[MGMT_GATE_EVENT_COUNT] = {
	"none",
	"replace-committed",
	"unchanged",
	"with-problems",
	"merge-committed",
	"refused",
	"dropped",
	"busy",
	"timer",
	"fresh-backend",
	"holder",
	"terminate",
	"files-read",
	"files-read-whole",
	"file-load-ended",
	"file-load-whole",
};

enum gate_check {
	GC_NEVER_BACK,
	GC_TIMER,
	GC_BUSY,
	GC_HOLDER_BEFORE_WHOLE,
	GC_FRESH_BEFORE_COMPLETE,
	GC_ACTIONS,
	GC_FILE_UNKNOWN,
	GC_LOAD_END,
	GC_WHOLE_FROM_REPLACE,
	GC_CONF,
	GC_COMPLETE_ONCE,
	GC_WHOLE_IS_COMPLETE,
	GC_WAITERS,
	GC_READING,
	GC_FILES_READ,
	GC_TERMINATED,
	GC_ONE_GATE,
	GC_COUNT,
};

static const char *const gate_check_names[GC_COUNT] = {
	"complete and whole never go back",
	"the timer completes",
	"busy changes nothing",
	"no holder configured before whole",
	"no backend configured before complete",
	"the actions follow the changes",
	"an unknown file is treated as present",
	"every end of a load completes",
	"only a committed replace makes running whole",
	"the file at the start stays",
	"complete comes once",
	"whole only when complete",
	"every waiting backend gets its configuration once",
	"while mgmtd reads its files only the bound completes",
	"the files read count what ended meanwhile",
	"mgmtd's end freezes the gate",
	"a request and a load of a file are one gate",
};

struct gate_first {
	unsigned long hits;
	struct mgmt_gate from;
	unsigned int n;
	enum mgmt_gate_event events[GATE_DEPTH];
};

static struct gate_first gate_firsts[GC_COUNT];

static void gate_hit(enum gate_check c, const struct mgmt_gate *from,
		     const enum mgmt_gate_event *events, unsigned int n)
{
	struct gate_first *g = &gate_firsts[c];

	if (g->hits++)
		return;
	g->from = *from;
	g->n = n;
	memcpy(g->events, events, n * sizeof(*events));
}

static bool same_actions(const struct mgmt_gate_actions *a, const struct mgmt_gate_actions *b)
{
	return a->became_complete == b->became_complete && a->became_whole == b->became_whole &&
	       a->cancel_timer == b->cancel_timer && a->release_fresh == b->release_fresh &&
	       a->release_holders == b->release_holders && a->configure_now == b->configure_now;
}

static bool same_gate(const struct mgmt_gate *a, const struct mgmt_gate *b)
{
	return a->complete == b->complete && a->whole == b->whole && a->conf == b->conf &&
	       a->reading == b->reading && a->ended == b->ended && a->whole_due == b->whole_due &&
	       a->terminated == b->terminated;
}

/* The end of a load: a request's terminal outcome or a load of a file */
static bool is_load_end(enum mgmt_gate_event e)
{
	return (e >= MGMT_GATE_REPLACE_COMMITTED && e <= MGMT_GATE_DROPPED) ||
	       e == MGMT_GATE_FILE_LOAD_ENDED || e == MGMT_GATE_FILE_LOAD_WHOLE;
}

/* The end of a load that makes running whole */
static bool is_replace(enum mgmt_gate_event e)
{
	return e == MGMT_GATE_REPLACE_COMMITTED || e == MGMT_GATE_UNCHANGED ||
	       e == MGMT_GATE_WITH_PROBLEMS || e == MGMT_GATE_FILE_LOAD_WHOLE;
}

static bool is_files_read(enum mgmt_gate_event e)
{
	return e == MGMT_GATE_FILES_READ || e == MGMT_GATE_FILES_READ_WHOLE;
}

static void gate_step(struct mgmt_gate *g, enum mgmt_gate_event e, struct mgmt_gate_actions *a)
{
	memset(a, 0xa5, sizeof(*a));
	mgmt_gate_step(g, e, a);
}

/*
 * What may make running whole from pre: a whole load, the files of mgmtd
 * read whole with no integrated file, or the files read or the bound with
 * a whole load counted while mgmtd read them.
 */
static bool may_make_whole(const struct mgmt_gate *pre, enum mgmt_gate_event e)
{
	if (is_replace(e))
		return true;
	if (e == MGMT_GATE_FILES_READ_WHOLE && pre->conf == MGMT_GATE_CONF_ABSENT)
		return true;
	return (is_files_read(e) || e == MGMT_GATE_TIMER) && pre->whole_due;
}

/* One transition: every state, also one no start reaches */
static void check_transition(const struct mgmt_gate *pre, enum mgmt_gate_event e)
{
	struct mgmt_gate post = *pre;
	struct mgmt_gate_actions a;
	bool holder_now, fresh_now;

	gate_step(&post, e, &a);

	if ((pre->complete && !post.complete) || (pre->whole && !post.whole) ||
	    (pre->terminated && !post.terminated) || (!pre->reading && post.reading))
		gate_hit(GC_NEVER_BACK, pre, &e, 1);
	if (e == MGMT_GATE_TIMER && !post.complete && !pre->terminated)
		gate_hit(GC_TIMER, pre, &e, 1);
	if (e == MGMT_GATE_BUSY &&
	    (!same_gate(pre, &post) || a.became_complete || a.became_whole || a.cancel_timer ||
	     a.release_fresh || a.release_holders || a.configure_now))
		gate_hit(GC_BUSY, pre, &e, 1);

	holder_now = a.release_holders || (e == MGMT_GATE_HOLDER && a.configure_now);
	if (holder_now && !post.whole)
		gate_hit(GC_HOLDER_BEFORE_WHOLE, pre, &e, 1);
	fresh_now = a.release_fresh || (e == MGMT_GATE_FRESH_BACKEND && a.configure_now);
	if (fresh_now && !post.complete)
		gate_hit(GC_FRESH_BEFORE_COMPLETE, pre, &e, 1);

	if (a.became_complete != (!pre->complete && post.complete) ||
	    a.became_whole != (!pre->whole && post.whole) ||
	    a.release_fresh != a.became_complete || a.release_holders != a.became_whole ||
	    a.cancel_timer !=
		    (a.became_complete || (e == MGMT_GATE_TERMINATE && !pre->terminated)) ||
	    (a.configure_now && e != MGMT_GATE_FRESH_BACKEND && e != MGMT_GATE_HOLDER) ||
	    (e == MGMT_GATE_FRESH_BACKEND &&
	     a.configure_now != (post.complete && !post.terminated)) ||
	    (e == MGMT_GATE_HOLDER && a.configure_now != (post.whole && !post.terminated)))
		gate_hit(GC_ACTIONS, pre, &e, 1);

	if (pre->conf == MGMT_GATE_CONF_UNKNOWN) {
		struct mgmt_gate twin = *pre, twin_post;
		struct mgmt_gate_actions b;

		twin.conf = MGMT_GATE_CONF_PRESENT;
		twin_post = twin;
		gate_step(&twin_post, e, &b);
		twin_post.conf = MGMT_GATE_CONF_UNKNOWN;
		if (!same_gate(&twin_post, &post) || !same_actions(&a, &b))
			gate_hit(GC_FILE_UNKNOWN, pre, &e, 1);
	}
	/* while mgmtd reads its files an end counts at their end */
	if (is_load_end(e) && !pre->terminated && !(post.complete || (pre->reading && post.ended)))
		gate_hit(GC_LOAD_END, pre, &e, 1);
	if (is_load_end(e) && !pre->terminated && is_replace(e) &&
	    !(post.whole || (pre->reading && !pre->complete && post.whole_due)))
		gate_hit(GC_LOAD_END, pre, &e, 1);
	if (((post.whole && !pre->whole) || (post.whole_due && !pre->whole_due)) &&
	    !may_make_whole(pre, e))
		gate_hit(GC_WHOLE_FROM_REPLACE, pre, &e, 1);
	if (post.conf != pre->conf)
		gate_hit(GC_CONF, pre, &e, 1);

	if (pre->reading && post.reading && post.complete && !pre->complete && e != MGMT_GATE_TIMER)
		gate_hit(GC_READING, pre, &e, 1);
	if (pre->reading && !pre->terminated && is_files_read(e) &&
	    (post.reading ||
	     post.complete != (pre->complete || pre->ended || pre->conf == MGMT_GATE_CONF_ABSENT) ||
	     (post.complete && post.whole != (pre->whole || pre->whole_due ||
					      (e == MGMT_GATE_FILES_READ_WHOLE &&
					       pre->conf == MGMT_GATE_CONF_ABSENT)))))
		gate_hit(GC_FILES_READ, pre, &e, 1);
	if (pre->terminated &&
	    (!same_gate(pre, &post) || a.became_complete || a.became_whole || a.cancel_timer ||
	     a.release_fresh || a.release_holders || a.configure_now))
		gate_hit(GC_TERMINATED, pre, &e, 1);
	if (e == MGMT_GATE_TERMINATE && !post.terminated)
		gate_hit(GC_TERMINATED, pre, &e, 1);

	/* the end of a file's load acts as a request's end of the same kind */
	if (e == MGMT_GATE_FILE_LOAD_ENDED || e == MGMT_GATE_FILE_LOAD_WHOLE) {
		struct mgmt_gate twin_post = *pre;
		struct mgmt_gate_actions b;

		gate_step(&twin_post,
			  e == MGMT_GATE_FILE_LOAD_WHOLE ? MGMT_GATE_REPLACE_COMMITTED
							 : MGMT_GATE_REFUSED,
			  &b);
		if (!same_gate(&twin_post, &post) || !same_actions(&a, &b))
			gate_hit(GC_ONE_GATE, pre, &e, 1);
	}
}

/* The backends that wait, and how often each was configured */
struct waiters {
	unsigned int fresh_waiting, holders_waiting;
	unsigned int completes;
};

static unsigned long sequences;

static void walk_sequences(const struct mgmt_gate *start, const struct mgmt_gate *g,
			   const struct waiters *w, enum mgmt_gate_event *events, unsigned int n)
{
	sequences++;
	if (g->whole && !g->complete)
		gate_hit(GC_WHOLE_IS_COMPLETE, start, events, n);
	if (w->completes > 1)
		gate_hit(GC_COMPLETE_ONCE, start, events, n);
	if (!g->terminated &&
	    ((g->complete && w->fresh_waiting) || (g->whole && w->holders_waiting)))
		gate_hit(GC_WAITERS, start, events, n);
	if (n == GATE_DEPTH)
		return;

	for (unsigned int e = FIRST_EVENT; e < MGMT_GATE_EVENT_COUNT; e++) {
		struct mgmt_gate next = *g;
		struct mgmt_gate_actions a;
		struct waiters nw = *w;

		gate_step(&next, e, &a);
		events[n] = e;
		if (a.became_complete)
			nw.completes++;
		if (a.release_fresh)
			nw.fresh_waiting = 0;
		if (a.release_holders)
			nw.holders_waiting = 0;
		if (e == MGMT_GATE_FRESH_BACKEND && !a.configure_now)
			nw.fresh_waiting++;
		if (e == MGMT_GATE_HOLDER && !a.configure_now)
			nw.holders_waiting++;
		/* a release with nobody waiting is no second configuration */
		walk_sequences(start, &next, &nw, events, n + 1);
	}
}

static bool walk_gate(void)
{
	enum mgmt_gate_event events[GATE_DEPTH];
	unsigned long transitions = 0;
	double t0 = seconds();
	bool bad = false;

	for (unsigned int conf = 0; conf < MGMT_GATE_CONF_COUNT; conf++)
		for (unsigned int s = 0; s < 64; s++)
			for (unsigned int e = FIRST_EVENT; e < MGMT_GATE_EVENT_COUNT; e++) {
				struct mgmt_gate pre = { .complete = s & 1,
							 .whole = s & 2,
							 .conf = conf,
							 .reading = s & 4,
							 .ended = s & 8,
							 .whole_due = s & 16,
							 .terminated = s & 32 };

				check_transition(&pre, e);
				transitions++;
			}

	for (unsigned int conf = 0; conf < MGMT_GATE_CONF_COUNT; conf++)
		for (unsigned int reading = 0; reading < 2; reading++) {
			struct mgmt_gate start;
			struct mgmt_gate_actions a;
			struct waiters w = {};
			bool now = conf == MGMT_GATE_CONF_ABSENT && !reading;

			memset(&start, 0xa5, sizeof(start));
			memset(&a, 0xa5, sizeof(a));
			mgmt_gate_init(&start, conf, reading, &a);
			/* absent: complete at once unless mgmtd reads its files, never whole */
			if (start.conf != conf || start.whole || start.complete != now ||
			    start.reading != (bool)reading || start.ended || start.whole_due ||
			    start.terminated || a.became_complete != now ||
			    a.release_fresh != now || a.cancel_timer != now || a.became_whole ||
			    a.release_holders || a.configure_now)
				gate_hit(GC_ACTIONS, &start, events, 0);
			w.completes = a.became_complete;
			walk_sequences(&start, &start, &w, events, 0);
		}

	printf("startup gate: %lu transitions, %lu sequences of up to %u events from %u starts, %.2f s\n",
	       transitions, sequences, GATE_DEPTH, MGMT_GATE_CONF_COUNT * 2, seconds() - t0);
	for (int c = 0; c < GC_COUNT; c++) {
		struct gate_first *g = &gate_firsts[c];

		if (g->hits) {
			printf("  %s, broken %lu times, first from complete=%d whole=%d conf=%d reading=%d ended=%d whole_due=%d terminated=%d:",
			       gate_check_names[c], g->hits, g->from.complete, g->from.whole,
			       g->from.conf, g->from.reading, g->from.ended, g->from.whole_due,
			       g->from.terminated);
			for (unsigned int i = 0; i < g->n; i++)
				printf(" %s", gate_event_names[g->events[i]]);
			printf("\n");
			bad = true;
		}
		printf("startup gate, %s: %s\n", gate_check_names[c], g->hits ? "failed" : "OK");
	}
	return !bad;
}

/*
 * The workflows of a session, every one against every one asked for:
 * one at a time, the MD-CLI's lines inside its own mode, nothing beside a
 * load request that waits (its frames are no admission).
 */
static bool walk_workflows(void)
{
	static const char *const names[MGMT_WORKFLOW_COUNT] = { "none", "file-load", "md-cli",
								"request" };
	unsigned int broken = 0;

	for (unsigned int in = 0; in < MGMT_WORKFLOW_COUNT; in++)
		for (unsigned int want = MGMT_WORKFLOW_FILE_LOAD; want < MGMT_WORKFLOW_COUNT;
		     want++) {
			bool expect = in == MGMT_WORKFLOW_NONE ||
				      (in == MGMT_WORKFLOW_MDCLI && want == MGMT_WORKFLOW_MDCLI);

			if (mgmt_workflow_admit(in, want) == expect)
				continue;
			if (!broken++)
				printf("  in %s, asked %s: %s\n", names[in], names[want],
				       expect ? "refused" : "admitted");
		}
	printf("workflows, one at a time: %s\n", broken ? "failed" : "OK");
	return !broken;
}

/*
 * The two paths that drive the gate while both exist, walked by name: a
 * load of a file (vtysh -b today) and a load request, in each order, both
 * at once (the request answered busy while the file's load holds the
 * datastores), and neither before the bound. Each step names what the
 * gate is after it: complete, whole, and what it releases.
 */
struct gate_walk_step {
	enum mgmt_gate_event event;
	bool complete, whole;
	bool release_fresh, release_holders;
};

#define WALK_MAX 6

static const struct {
	const char *name;
	enum mgmt_gate_conf conf;
	unsigned int n;
	struct gate_walk_step step[WALK_MAX];
} gate_walks[] = {
	{ "a file's load, then a request",
	  MGMT_GATE_CONF_PRESENT,
	  4,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_FILE_LOAD_ENDED, true, false, true, false },
	    { MGMT_GATE_REFUSED, true, false, false, false },
	    { MGMT_GATE_UNCHANGED, true, true, false, true } } },
	{ "a whole file's load, then a request",
	  MGMT_GATE_CONF_PRESENT,
	  3,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_FILE_LOAD_WHOLE, true, true, true, true },
	    { MGMT_GATE_REPLACE_COMMITTED, true, true, false, false } } },
	{ "a request, then a file's load",
	  MGMT_GATE_CONF_PRESENT,
	  4,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_REFUSED, true, false, true, false },
	    { MGMT_GATE_FILE_LOAD_ENDED, true, false, false, false },
	    { MGMT_GATE_FILE_LOAD_WHOLE, true, true, false, true } } },
	{ "a request before mgmtd read its files, then a file's load",
	  MGMT_GATE_CONF_PRESENT,
	  3,
	  { { MGMT_GATE_WITH_PROBLEMS, false, false, false, false },
	    { MGMT_GATE_FILES_READ_WHOLE, true, true, true, true },
	    { MGMT_GATE_FILE_LOAD_ENDED, true, true, false, false } } },
	{ "both at once: the request busy while the file's load holds",
	  MGMT_GATE_CONF_PRESENT,
	  5,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_BUSY, false, false, false, false },
	    { MGMT_GATE_BUSY, false, false, false, false },
	    { MGMT_GATE_FILE_LOAD_ENDED, true, false, true, false },
	    { MGMT_GATE_REPLACE_COMMITTED, true, true, false, true } } },
	{ "neither before the bound, then both late",
	  MGMT_GATE_CONF_PRESENT,
	  5,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_BUSY, false, false, false, false },
	    { MGMT_GATE_TIMER, true, false, true, false },
	    { MGMT_GATE_MERGE_COMMITTED, true, false, false, false },
	    { MGMT_GATE_FILE_LOAD_WHOLE, true, true, false, true } } },
	{ "neither before the bound, mgmtd still reading, then a late replace",
	  MGMT_GATE_CONF_UNKNOWN,
	  3,
	  { { MGMT_GATE_TIMER, true, false, true, false },
	    { MGMT_GATE_FILES_READ_WHOLE, true, false, false, false },
	    { MGMT_GATE_REPLACE_COMMITTED, true, true, false, true } } },
	{ "no integrated file: the files read make running whole",
	  MGMT_GATE_CONF_ABSENT,
	  3,
	  { { MGMT_GATE_DROPPED, false, false, false, false },
	    { MGMT_GATE_FILES_READ_WHOLE, true, true, true, true },
	    { MGMT_GATE_REFUSED, true, true, false, false } } },
	{ "mgmtd ends before the end of a load",
	  MGMT_GATE_CONF_PRESENT,
	  3,
	  { { MGMT_GATE_FILES_READ_WHOLE, false, false, false, false },
	    { MGMT_GATE_TERMINATE, false, false, false, false },
	    { MGMT_GATE_REPLACE_COMMITTED, false, false, false, false } } },
};

static bool walk_two_paths(void)
{
	bool bad = false;

	for (unsigned int i = 0; i < sizeof(gate_walks) / sizeof(gate_walks[0]); i++) {
		struct mgmt_gate g;
		struct mgmt_gate_actions a;
		unsigned int s, broken = 0;

		mgmt_gate_init(&g, gate_walks[i].conf, true, &a);
		for (s = 0; s < gate_walks[i].n && !broken; s++) {
			const struct gate_walk_step *x = &gate_walks[i].step[s];

			mgmt_gate_step(&g, x->event, &a);
			if (g.complete != x->complete || g.whole != x->whole ||
			    a.release_fresh != x->release_fresh ||
			    a.release_holders != x->release_holders)
				broken = s + 1;
		}
		if (broken)
			printf("  after event %u (%s): complete=%d whole=%d release_fresh=%d release_holders=%d\n",
			       broken, gate_event_names[gate_walks[i].step[broken - 1].event],
			       g.complete, g.whole, a.release_fresh, a.release_holders);
		printf("two paths, %s: %s\n", gate_walks[i].name, broken ? "failed" : "OK");
		bad |= broken != 0;
	}
	return !bad;
}

/* ------------------------------------------------------------------ */
/* Named cases                                                         */
/* ------------------------------------------------------------------ */

static const struct mgmt_load_input good = {
	.mode = MGMT_LOAD_REPLACE,
	.run_direct = true,
	.request = MGMT_LOAD_REQ_COMPLETE,
	.admission = MGMT_LOAD_ADM_GRANTED,
	.staging = MGMT_LOAD_STAGE_OK,
	.section = MGMT_LOAD_SECTION_OK,
	.valid = true,
	.prepare = MGMT_LOAD_PREPARE_OK,
	.apply = MGMT_LOAD_APPLY_ACK,
	.direct = MGMT_LOAD_DIRECT_OK,
	.sender = MGMT_LOAD_SENDER_PRESENT,
};

static struct mgmt_load_outcome run(struct mgmt_load_input in)
{
	struct mgmt_load_outcome out;

	memset(&out, 0xa5, sizeof(out));
	mgmt_load_decide(&in, &out);
	return out;
}

static bool case_busy(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.admission = MGMT_LOAD_ADM_BUSY;
	o = run(in);
	return o.answer == MGMT_LOAD_BUSY && o.names_holder && o.gate == MGMT_GATE_NONE &&
	       o.data == MGMT_LOAD_DATA_NONE && !o.engines;
}

static bool case_dirty(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.admission = MGMT_LOAD_ADM_DIRTY;
	o = run(in);
	return o.answer == MGMT_LOAD_REFUSED && o.reason == MGMT_LOAD_REASON_DIRTY &&
	       o.names_engines && !o.names_holder && o.data == MGMT_LOAD_DATA_NONE &&
	       o.gate == MGMT_GATE_REFUSED;
}

static bool case_unchanged(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.diff_empty = true;
	in.prepare = MGMT_LOAD_PREPARE_TIMEOUT; /* no backend is asked */
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED && o.unchanged &&
	       o.data == MGMT_LOAD_DATA_DISCARD && !o.history && o.run_direct &&
	       o.gate == MGMT_GATE_UNCHANGED && o.engines == BOTH;
}

static bool case_lost_after_validation(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.prepare = MGMT_LOAD_PREPARE_LOST_AFTER;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS && o.names_backends &&
	       o.data == MGMT_LOAD_DATA_PUBLISH && o.history && o.gate == MGMT_GATE_WITH_PROBLEMS;
}

static bool case_validate_timeout(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.prepare = MGMT_LOAD_PREPARE_TIMEOUT;
	o = run(in);
	return o.answer == MGMT_LOAD_REFUSED && o.reason == MGMT_LOAD_REASON_VALIDATE_TIMEOUT &&
	       o.data == MGMT_LOAD_DATA_FREE_TARGET && !o.history && !o.run_direct &&
	       o.gate == MGMT_GATE_REFUSED;
}

static bool case_sender_gone_after(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.sender = MGMT_LOAD_SENDER_GONE_AFTER;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED && o.tell == MGMT_LOAD_TELL_LOG && o.run_direct &&
	       o.gate == MGMT_GATE_REPLACE_COMMITTED;
}

static bool case_direct_fails_unchanged(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.diff_empty = true;
	in.direct = MGMT_LOAD_DIRECT_FAILS;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS && o.unchanged && o.names_line &&
	       !o.names_backends && o.data == MGMT_LOAD_DATA_DISCARD &&
	       o.gate == MGMT_GATE_WITH_PROBLEMS;
}

static bool case_reload_no_direct(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.run_direct = false;
	in.direct = MGMT_LOAD_DIRECT_FAILS;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED && !o.run_direct && !o.names_line;
}

static bool case_merge_with_problems(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.mode = MGMT_LOAD_MERGE;
	in.apply = MGMT_LOAD_APPLY_TIMEOUT;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS && o.names_backends &&
	       o.gate == MGMT_GATE_MERGE_COMMITTED;
}

static bool case_apply_error(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.apply = MGMT_LOAD_APPLY_ERROR;
	o = run(in);
	return o.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS && o.names_backends &&
	       o.data == MGMT_LOAD_DATA_PUBLISH && o.history && o.gate == MGMT_GATE_WITH_PROBLEMS;
}

static bool case_malformed(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.request = MGMT_LOAD_REQ_MALFORMED;
	o = run(in);
	return o.answer == MGMT_LOAD_REFUSED && o.reason == MGMT_LOAD_REASON_MALFORMED &&
	       o.data == MGMT_LOAD_DATA_NONE && o.gate == MGMT_GATE_REFUSED && !o.engines;
}

static bool case_workflow(void)
{
	struct mgmt_load_input in = good;
	struct mgmt_load_outcome o;

	in.request = MGMT_LOAD_REQ_WORKFLOW;
	o = run(in);
	return o.answer == MGMT_LOAD_REFUSED && o.reason == MGMT_LOAD_REASON_WORKFLOW &&
	       o.data == MGMT_LOAD_DATA_NONE && o.gate == MGMT_GATE_REFUSED && !o.engines &&
	       o.tell == MGMT_LOAD_TELL_REPLY;
}

static bool gate_seq(enum mgmt_gate_conf conf, const enum mgmt_gate_event *ev, unsigned int n,
		     struct mgmt_gate *g, struct mgmt_gate_actions *last)
{
	mgmt_gate_init(g, conf, false, last);
	for (unsigned int i = 0; i < n; i++)
		mgmt_gate_step(g, ev[i], last);
	return true;
}

static bool case_refused_boot_then_replace(void)
{
	static const enum mgmt_gate_event ev[] = { MGMT_GATE_HOLDER, MGMT_GATE_REFUSED };
	struct mgmt_gate g;
	struct mgmt_gate_actions a;
	bool ok;

	gate_seq(MGMT_GATE_CONF_PRESENT, ev, 2, &g, &a);
	ok = g.complete && !g.whole && a.release_fresh && !a.release_holders;
	mgmt_gate_step(&g, MGMT_GATE_UNCHANGED, &a);
	return ok && g.whole && a.release_holders;
}

static bool case_busy_then_timer(void)
{
	static const enum mgmt_gate_event ev[] = { MGMT_GATE_BUSY, MGMT_GATE_FRESH_BACKEND };
	struct mgmt_gate g;
	struct mgmt_gate_actions a;
	bool ok;

	gate_seq(MGMT_GATE_CONF_PRESENT, ev, 2, &g, &a);
	ok = !g.complete && !a.configure_now;
	mgmt_gate_step(&g, MGMT_GATE_TIMER, &a);
	return ok && g.complete && !g.whole && a.release_fresh && a.cancel_timer;
}

static bool case_absent_file(void)
{
	struct mgmt_gate g;
	struct mgmt_gate_actions a;
	bool ok;

	mgmt_gate_init(&g, MGMT_GATE_CONF_ABSENT, false, &a);
	ok = g.complete && !g.whole && a.became_complete;
	mgmt_gate_step(&g, MGMT_GATE_HOLDER, &a);
	ok = ok && !a.configure_now;
	mgmt_gate_step(&g, MGMT_GATE_MERGE_COMMITTED, &a);
	ok = ok && !g.whole && !a.became_complete;
	mgmt_gate_step(&g, MGMT_GATE_REPLACE_COMMITTED, &a);
	return ok && g.whole && a.release_holders;
}

static const struct {
	const char *name;
	bool (*run)(void);
} examples[] = {
	{ "a busy load ends nothing", case_busy },
	{ "a dirty candidate is refused before staging", case_dirty },
	{ "an unchanged replace puts running over the candidate", case_unchanged },
	{ "a backend lost after it validated", case_lost_after_validation },
	{ "a validate timeout is refused", case_validate_timeout },
	{ "the sender goes after the apply decision", case_sender_gone_after },
	{ "a direct line fails after an unchanged load", case_direct_fails_unchanged },
	{ "a load without its direct lines", case_reload_no_direct },
	{ "a merge with a late backend", case_merge_with_problems },
	{ "an apply acknowledged with an error", case_apply_error },
	{ "a malformed request", case_malformed },
	{ "a request begun in another workflow", case_workflow },
	{ "a refused boot load, then a replace", case_refused_boot_then_replace },
	{ "busy, then the timer", case_busy_then_timer },
	{ "no file at the start", case_absent_file },
};

int main(void)
{
	bool bad = false;

	setvbuf(stdout, NULL, _IOLBF, 0);
	bad |= !walk_load();
	bad |= !walk_gate();
	bad |= !walk_two_paths();
	bad |= !walk_workflows();
	for (unsigned int i = 0; i < sizeof(examples) / sizeof(examples[0]); i++) {
		bool ok = examples[i].run();

		printf("example %s: %s\n", examples[i].name, ok ? "OK" : "failed");
		bad |= !ok;
	}
	return bad ? 1 : 0;
}
