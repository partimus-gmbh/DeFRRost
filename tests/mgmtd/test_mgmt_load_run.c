// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run of a configuration load request (mgmtd/mgmt_load_run.c),
 * enumerated.
 *
 * Every state with every event against the transitions written here
 * (spec_next()). Then every sequence of events a request can take from
 * its start, in both modes, with and without its direct lines: an event
 * the state does not wait for is checked to change nothing and not
 * followed further, chunks, busy rounds and losses after validation are
 * bounded at two each. At each end the outcome is checked against
 * mgmt_load_decide() of what the events of the sequence reported
 * (derive()), and the actions of the whole sequence against the
 * invariants (enum run_check). Then every outcome of mgmt_load_decide()
 * is mapped to its answer, encoded and decoded back. Then every balanced
 * stream of direct lines, every line that runs succeeding or failing,
 * against the blocks its lines entered.
 *
 * The first case that breaks a check is printed with its events.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <ctype.h>
#include <time.h>

#include "lib/config_load.h"
#include "lib/printfrr.h"
#include "mgmtd/mgmt_load.h"
#include "mgmtd/mgmt_load_run.h"
#include "mgmtd/mgmt_owner.h"

#define BOTH	 MGMT_OWNER_ENGINES_ALL
#define MAXDEPTH 32

static double seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static const char *const state_names[MGMT_LOAD_RUN_STATE_COUNT] = {
	"idle",	   "open",	"admitting", "busy",	   "staging", "section", "validating",
	"diffing", "preparing", "applying",  "apply-ends", "direct",  "ended",
};

static const char *const event_names[MGMT_LOAD_EV_COUNT] = {
	"begin",	 "chunk",	    "submit",
	"malformed",	 "other",	    "idle",
	"workflow",	 "granted",	    "busy",
	"dirty",	 "terminating",	    "staged",
	"staged-direct", "line-refused",    "sticky",
	"context",	 "unknown",	    "section-absent",
	"section-ok",	 "section-parse",   "section-engine",
	"valid",	 "invalid",	    "diff-empty",
	"diff-changed",	 "prepare-refusal", "lost-before",
	"lost-after",	 "prepare-timeout", "prepared",
	"apply-ack",	 "apply-lost",	    "apply-timeout",
	"apply-error",	 "direct-ok",	    "direct-fails",
	"sender-gone",	 "terminate",
};

/* ------------------------------------------------------------------ */
/* The transitions, as the contract writes them                        */
/* ------------------------------------------------------------------ */

#define IGNORED (-1)

static bool in_states(enum mgmt_load_run_state s, enum mgmt_load_run_state a,
		      enum mgmt_load_run_state b)
{
	return s >= a && s <= b;
}

/*
 * The state after event in state s, or IGNORED. gone: the sender went
 * before; direct: the request asks its direct lines to run and has some.
 */
static int spec_next(enum mgmt_load_run_state s, enum mgmt_load_run_event e, bool gone, bool direct)
{
	if (s == MGMT_LOAD_RUN_ENDED)
		return IGNORED;
	if (e == MGMT_LOAD_EV_TERMINATE) {
		if (s == MGMT_LOAD_RUN_IDLE || s == MGMT_LOAD_RUN_APPLY_ENDS)
			return IGNORED;
		/* after PREPARED the apply ends at once, the load is accepted */
		return s == MGMT_LOAD_RUN_APPLYING ? MGMT_LOAD_RUN_APPLY_ENDS : MGMT_LOAD_RUN_ENDED;
	}
	if (e == MGMT_LOAD_EV_SENDER_GONE) {
		if (s == MGMT_LOAD_RUN_IDLE)
			return IGNORED;
		if (s == MGMT_LOAD_RUN_OPEN || s == MGMT_LOAD_RUN_BUSY)
			return MGMT_LOAD_RUN_ENDED;
		return gone ? IGNORED : (int)s;
	}
	switch (s) {
	case MGMT_LOAD_RUN_IDLE:
		if (e == MGMT_LOAD_EV_BEGIN)
			return MGMT_LOAD_RUN_OPEN;
		/* refused at the begin word: its session is in another workflow */
		if (e == MGMT_LOAD_EV_MALFORMED || e == MGMT_LOAD_EV_WORKFLOW)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_OPEN:
		if (e == MGMT_LOAD_EV_CHUNK)
			return MGMT_LOAD_RUN_OPEN;
		if (e == MGMT_LOAD_EV_SUBMIT)
			return MGMT_LOAD_RUN_ADMITTING;
		if (e == MGMT_LOAD_EV_MALFORMED || e == MGMT_LOAD_EV_OTHER ||
		    e == MGMT_LOAD_EV_IDLE)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_ADMITTING:
		if (e == MGMT_LOAD_EV_GRANTED)
			return MGMT_LOAD_RUN_STAGING;
		if (e == MGMT_LOAD_EV_BUSY)
			return gone ? MGMT_LOAD_RUN_ENDED : MGMT_LOAD_RUN_BUSY;
		if (e == MGMT_LOAD_EV_DIRTY || e == MGMT_LOAD_EV_TERMINATING)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_BUSY:
		if (e == MGMT_LOAD_EV_SUBMIT)
			return MGMT_LOAD_RUN_ADMITTING;
		if (e == MGMT_LOAD_EV_MALFORMED || e == MGMT_LOAD_EV_OTHER ||
		    e == MGMT_LOAD_EV_IDLE)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_STAGING:
		if (e == MGMT_LOAD_EV_STAGED || e == MGMT_LOAD_EV_STAGED_DIRECT)
			return MGMT_LOAD_RUN_SECTION;
		if (e >= MGMT_LOAD_EV_LINE_REFUSED && e <= MGMT_LOAD_EV_UNKNOWN)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_SECTION:
		if (e == MGMT_LOAD_EV_SECTION_ABSENT || e == MGMT_LOAD_EV_SECTION_OK)
			return MGMT_LOAD_RUN_VALIDATING;
		if (e == MGMT_LOAD_EV_SECTION_PARSE || e == MGMT_LOAD_EV_SECTION_ENGINE)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_VALIDATING:
		if (e == MGMT_LOAD_EV_VALID)
			return MGMT_LOAD_RUN_DIFFING;
		if (e == MGMT_LOAD_EV_INVALID)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_DIFFING:
		if (e == MGMT_LOAD_EV_DIFF_CHANGED)
			return MGMT_LOAD_RUN_PREPARING;
		if (e == MGMT_LOAD_EV_DIFF_EMPTY)
			return direct ? MGMT_LOAD_RUN_DIRECT : MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_PREPARING:
		if (e == MGMT_LOAD_EV_PREPARE_LOST_AFTER)
			return MGMT_LOAD_RUN_PREPARING;
		if (e == MGMT_LOAD_EV_PREPARED)
			return MGMT_LOAD_RUN_APPLYING;
		if (e >= MGMT_LOAD_EV_PREPARE_REFUSAL && e <= MGMT_LOAD_EV_PREPARE_TIMEOUT)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_APPLYING:
	case MGMT_LOAD_RUN_APPLY_ENDS:
		if (e >= MGMT_LOAD_EV_APPLY_ACK && e <= MGMT_LOAD_EV_APPLY_ERROR)
			return direct ? MGMT_LOAD_RUN_DIRECT : MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_DIRECT:
		if (e == MGMT_LOAD_EV_DIRECT_OK || e == MGMT_LOAD_EV_DIRECT_FAILS)
			return MGMT_LOAD_RUN_ENDED;
		return IGNORED;
	case MGMT_LOAD_RUN_ENDED:
	case MGMT_LOAD_RUN_STATE_COUNT:
		break;
	}
	return IGNORED;
}

/* ------------------------------------------------------------------ */
/* What the events reported, as function 1's input                     */
/* ------------------------------------------------------------------ */

struct path {
	enum mgmt_load_mode mode;
	bool run_direct;
	int n;
	enum mgmt_load_run_event ev[MAXDEPTH];
	enum mgmt_load_run_state at[MAXDEPTH]; /* the state each event came in */
	struct mgmt_load_run_actions act[MAXDEPTH];
};

static enum mgmt_load_stage stage_at(enum mgmt_load_run_state s)
{
	switch (s) {
	case MGMT_LOAD_RUN_STAGING:
		return MGMT_LOAD_AT_STAGING;
	case MGMT_LOAD_RUN_SECTION:
		return MGMT_LOAD_AT_SECTION;
	case MGMT_LOAD_RUN_VALIDATING:
		return MGMT_LOAD_AT_VALIDATION;
	case MGMT_LOAD_RUN_DIFFING:
		return MGMT_LOAD_AT_DIFF;
	case MGMT_LOAD_RUN_PREPARING:
		return MGMT_LOAD_AT_PREPARE;
	case MGMT_LOAD_RUN_APPLYING:
	case MGMT_LOAD_RUN_APPLY_ENDS:
		return MGMT_LOAD_AT_APPLY;
	case MGMT_LOAD_RUN_IDLE:
	case MGMT_LOAD_RUN_OPEN:
	case MGMT_LOAD_RUN_ADMITTING:
	case MGMT_LOAD_RUN_BUSY:
	case MGMT_LOAD_RUN_DIRECT:
	case MGMT_LOAD_RUN_ENDED:
	case MGMT_LOAD_RUN_STATE_COUNT:
		break;
	}
	return MGMT_LOAD_AT_ADMISSION;
}

/*
 * The outcome the sequence must have: mgmt_load_decide() of what its
 * events reported, the last report of a stage counting. mgmtd's end
 * before the admission is the admission's TERMINATING. After it, up to
 * PREPARED, the load is refused as terminating with the target freed and
 * no data, in the stage it was in. After PREPARED it changes nothing the
 * load reports: the apply's end comes as its event. In the direct lines,
 * the lines left do not run.
 */
static void derive(const struct path *p, struct mgmt_load_outcome *want, bool *after_admission)
{
	struct mgmt_load_input in = {
		.mode = p->mode,
		.run_direct = p->run_direct,
		.request = MGMT_LOAD_REQ_COMPLETE,
		.admission = MGMT_LOAD_ADM_GRANTED,
		.staging = MGMT_LOAD_STAGE_OK,
		.section = MGMT_LOAD_SECTION_ABSENT,
		.valid = true,
		.prepare = MGMT_LOAD_PREPARE_OK,
		.apply = MGMT_LOAD_APPLY_ACK,
		.direct = MGMT_LOAD_DIRECT_NONE,
		.sender = MGMT_LOAD_SENDER_PRESENT,
	};
	enum mgmt_load_run_state term = MGMT_LOAD_RUN_IDLE;

	*after_admission = false;
	for (int i = 0; i < p->n; i++) {
		enum mgmt_load_run_state s = p->at[i];

		switch (p->ev[i]) {
		case MGMT_LOAD_EV_MALFORMED:
			in.request = MGMT_LOAD_REQ_MALFORMED;
			break;
		case MGMT_LOAD_EV_OTHER:
		case MGMT_LOAD_EV_IDLE:
			in.request = MGMT_LOAD_REQ_IDLE;
			break;
		case MGMT_LOAD_EV_WORKFLOW:
			in.request = MGMT_LOAD_REQ_WORKFLOW;
			break;
		case MGMT_LOAD_EV_SENDER_GONE:
			if (s == MGMT_LOAD_RUN_OPEN || s == MGMT_LOAD_RUN_BUSY)
				in.request = MGMT_LOAD_REQ_SENDER_GONE;
			else if (in_states(s, MGMT_LOAD_RUN_ADMITTING, MGMT_LOAD_RUN_ADMITTING) ||
				 in_states(s, MGMT_LOAD_RUN_STAGING, MGMT_LOAD_RUN_SECTION))
				in.sender = MGMT_LOAD_SENDER_GONE_AT_SUBMIT;
			else if (in_states(s, MGMT_LOAD_RUN_VALIDATING, MGMT_LOAD_RUN_PREPARING))
				in.sender = MGMT_LOAD_SENDER_GONE_BEFORE_PREPARED;
			else
				in.sender = MGMT_LOAD_SENDER_GONE_AFTER;
			break;
		case MGMT_LOAD_EV_GRANTED:
			in.admission = MGMT_LOAD_ADM_GRANTED;
			break;
		case MGMT_LOAD_EV_BUSY:
			in.admission = MGMT_LOAD_ADM_BUSY;
			/* nobody is there to submit again */
			if (in.sender != MGMT_LOAD_SENDER_PRESENT)
				in.request = MGMT_LOAD_REQ_SENDER_GONE;
			break;
		case MGMT_LOAD_EV_DIRTY:
			in.admission = MGMT_LOAD_ADM_DIRTY;
			break;
		case MGMT_LOAD_EV_TERMINATING:
			in.admission = MGMT_LOAD_ADM_TERMINATING;
			break;
		case MGMT_LOAD_EV_STAGED:
		case MGMT_LOAD_EV_STAGED_DIRECT:
			in.staging = MGMT_LOAD_STAGE_OK;
			break;
		case MGMT_LOAD_EV_LINE_REFUSED:
			in.staging = MGMT_LOAD_STAGE_LINE_REFUSED;
			break;
		case MGMT_LOAD_EV_STICKY:
			in.staging = MGMT_LOAD_STAGE_STICKY;
			break;
		case MGMT_LOAD_EV_CONTEXT:
			in.staging = MGMT_LOAD_STAGE_CONTEXT;
			break;
		case MGMT_LOAD_EV_UNKNOWN:
			in.staging = MGMT_LOAD_STAGE_UNKNOWN;
			break;
		case MGMT_LOAD_EV_SECTION_ABSENT:
			in.section = MGMT_LOAD_SECTION_ABSENT;
			break;
		case MGMT_LOAD_EV_SECTION_OK:
			in.section = MGMT_LOAD_SECTION_OK;
			break;
		case MGMT_LOAD_EV_SECTION_PARSE:
			in.section = MGMT_LOAD_SECTION_PARSE;
			break;
		case MGMT_LOAD_EV_SECTION_ENGINE:
			in.section = MGMT_LOAD_SECTION_ENGINE;
			break;
		case MGMT_LOAD_EV_VALID:
			in.valid = true;
			break;
		case MGMT_LOAD_EV_INVALID:
			in.valid = false;
			break;
		case MGMT_LOAD_EV_DIFF_EMPTY:
			in.diff_empty = true;
			break;
		case MGMT_LOAD_EV_DIFF_CHANGED:
			in.diff_empty = false;
			break;
		case MGMT_LOAD_EV_PREPARE_REFUSAL:
			in.prepare = MGMT_LOAD_PREPARE_REFUSAL;
			break;
		case MGMT_LOAD_EV_PREPARE_LOST_BEFORE:
			in.prepare = MGMT_LOAD_PREPARE_LOST_BEFORE;
			break;
		case MGMT_LOAD_EV_PREPARE_LOST_AFTER:
			in.prepare = MGMT_LOAD_PREPARE_LOST_AFTER;
			break;
		case MGMT_LOAD_EV_PREPARE_TIMEOUT:
			in.prepare = MGMT_LOAD_PREPARE_TIMEOUT;
			break;
		case MGMT_LOAD_EV_APPLY_ACK:
			in.apply = MGMT_LOAD_APPLY_ACK;
			break;
		case MGMT_LOAD_EV_APPLY_LOST:
			in.apply = MGMT_LOAD_APPLY_LOST;
			break;
		case MGMT_LOAD_EV_APPLY_TIMEOUT:
			in.apply = MGMT_LOAD_APPLY_TIMEOUT;
			break;
		case MGMT_LOAD_EV_APPLY_ERROR:
			in.apply = MGMT_LOAD_APPLY_ERROR;
			break;
		case MGMT_LOAD_EV_DIRECT_OK:
			in.direct = MGMT_LOAD_DIRECT_OK;
			break;
		case MGMT_LOAD_EV_DIRECT_FAILS:
			in.direct = MGMT_LOAD_DIRECT_FAILS;
			break;
		case MGMT_LOAD_EV_TERMINATE:
			if (in_states(s, MGMT_LOAD_RUN_OPEN, MGMT_LOAD_RUN_BUSY))
				in.admission = MGMT_LOAD_ADM_TERMINATING;
			else if (s == MGMT_LOAD_RUN_APPLYING)
				break;
			else if (s == MGMT_LOAD_RUN_DIRECT)
				in.direct = MGMT_LOAD_DIRECT_FAILS;
			else {
				*after_admission = true;
				term = s;
			}
			break;
		case MGMT_LOAD_EV_BEGIN:
		case MGMT_LOAD_EV_CHUNK:
		case MGMT_LOAD_EV_SUBMIT:
		case MGMT_LOAD_EV_PREPARED:
		case MGMT_LOAD_EV_COUNT:
			break;
		}
	}
	if (!*after_admission) {
		mgmt_load_decide(&in, want);
		return;
	}
	in.admission = MGMT_LOAD_ADM_TERMINATING;
	mgmt_load_decide(&in, want);
	want->stage = stage_at(term);
	want->engines = BOTH;
	want->data = MGMT_LOAD_DATA_FREE_TARGET;
}

/* ------------------------------------------------------------------ */
/* The checks                                                          */
/* ------------------------------------------------------------------ */

enum run_check {
	RC_TRANSITION,
	RC_IGNORED,
	RC_ORACLE,
	RC_ONE_END,
	RC_BUSY_ANSWER,
	RC_GATE,
	RC_TARGET,
	RC_DATA,
	RC_DIRECT,
	RC_SENDER,
	RC_IDLE,
	RC_TERMINATE,
	RC_DECISION,
	RC_ANSWER,
	RC_COUNT,
};

static const char *const run_check_names[RC_COUNT] = {
	"every state takes exactly its events, to the state the contract names",
	"an event a state does not wait for changes nothing",
	"the outcome is the load outcome of what the stages reported",
	"one end per request, nothing after it",
	"busy is answered only when admission says busy, the end never is busy",
	"one gate event per ended request, none for busy",
	"every target and op is released exactly once, by the run or the commit",
	"no data effect before PREPARED",
	"direct lines only after acceptance, when asked, once",
	"from the submit on, the sender changes only where the answer goes",
	"the idle bound runs only while the request is open or busy",
	"mgmtd's end ends every request, after admission refused with the target freed",
	"after PREPARED no end is a refusal, mgmtd's end included: the apply ends at once",
	"every end has an answer that encodes and decodes back",
};

static unsigned long run_hits[RC_COUNT];
static char run_first[RC_COUNT][1024];

static void path_text(const struct path *p, int n, char *buf, size_t size)
{
	size_t w = snprintfrr(buf, size, "%s%s:", p->mode == MGMT_LOAD_MERGE ? "merge" : "replace",
			      p->run_direct ? " direct-run" : " direct-skip");

	for (int i = 0; i < n && w < size; i++)
		w += snprintfrr(buf + w, size - w, " %s(%s)", event_names[p->ev[i]],
				state_names[p->at[i]]);
}

static void run_hit(enum run_check c, const struct path *p, int n)
{
	if (!run_hits[c]++)
		path_text(p, n, run_first[c], sizeof(run_first[c]));
}

static bool any_action(const struct mgmt_load_run_actions *a)
{
	return a->cancel_idle || a->arm_idle || a->admit || a->answer_busy || a->stage ||
	       a->section || a->commit || a->free_target || a->end_op || a->end_apply ||
	       a->run_direct || a->finish;
}

static bool same_outcome(const struct mgmt_load_outcome *a, const struct mgmt_load_outcome *b,
			 bool tell)
{
	return a->stage == b->stage && a->answer == b->answer && a->unchanged == b->unchanged &&
	       a->reason == b->reason && a->names_holder == b->names_holder &&
	       a->names_engines == b->names_engines && a->names_backends == b->names_backends &&
	       a->names_line == b->names_line && a->engines == b->engines && a->data == b->data &&
	       a->history == b->history && a->run_direct == b->run_direct && a->gate == b->gate &&
	       (!tell || a->tell == b->tell);
}

static const char *const backends[] = { "bgpd", "zebra" };
static const char *const engines[] = { "legacy-cli", "md-cli" };

/* The answer the table gives for an outcome, with the facts of facts_for() */
static bool table_answer(const struct mgmt_load_outcome *o, struct config_load_answer *a)
{
	static const enum config_load_reason reasons[MGMT_LOAD_REASON_COUNT] = {
		[MGMT_LOAD_REASON_MALFORMED] = CONFIG_LOAD_REASON_REQUEST,
		[MGMT_LOAD_REASON_IDLE] = CONFIG_LOAD_REASON_REQUEST,
		[MGMT_LOAD_REASON_SENDER_GONE] = CONFIG_LOAD_REASON_REQUEST,
		[MGMT_LOAD_REASON_WORKFLOW] = CONFIG_LOAD_REASON_REQUEST,
		[MGMT_LOAD_REASON_DIRTY] = CONFIG_LOAD_REASON_DIRTY,
		[MGMT_LOAD_REASON_TERMINATING] = CONFIG_LOAD_REASON_TERMINATING,
		[MGMT_LOAD_REASON_LINE] = CONFIG_LOAD_REASON_CLASSIC_LINE,
		[MGMT_LOAD_REASON_STICKY] = CONFIG_LOAD_REASON_CLASSIC_LINE,
		[MGMT_LOAD_REASON_CONTEXT] = CONFIG_LOAD_REASON_CLASSIC_LINE,
		[MGMT_LOAD_REASON_UNKNOWN] = CONFIG_LOAD_REASON_CLASSIC_LINE,
		[MGMT_LOAD_REASON_SECTION_PARSE] = CONFIG_LOAD_REASON_SECTION,
		[MGMT_LOAD_REASON_SECTION_ENGINE] = CONFIG_LOAD_REASON_SECTION,
		[MGMT_LOAD_REASON_VALIDATION] = CONFIG_LOAD_REASON_VALIDATION,
		[MGMT_LOAD_REASON_BACKEND_REFUSED] = CONFIG_LOAD_REASON_BACKEND,
		[MGMT_LOAD_REASON_BACKEND_LOST] = CONFIG_LOAD_REASON_BACKEND,
		[MGMT_LOAD_REASON_VALIDATE_TIMEOUT] = CONFIG_LOAD_REASON_BACKEND,
	};
	const char *const *names = NULL;

	memset(a, 0, sizeof(*a));
	switch (o->answer) {
	case MGMT_LOAD_COMMITTED:
		a->kind = CONFIG_LOAD_ANSWER_COMMITTED;
		a->unchanged = o->unchanged;
		return true;
	case MGMT_LOAD_COMMITTED_WITH_PROBLEMS:
		a->kind = CONFIG_LOAD_ANSWER_WITH_PROBLEMS;
		a->unchanged = o->unchanged;
		break;
	case MGMT_LOAD_REFUSED:
		a->kind = CONFIG_LOAD_ANSWER_REFUSED;
		if (o->reason == MGMT_LOAD_REASON_NONE || o->reason >= MGMT_LOAD_REASON_COUNT)
			return false;
		a->reason = reasons[o->reason];
		break;
	case MGMT_LOAD_BUSY:
		a->kind = CONFIG_LOAD_ANSWER_BUSY;
		strlcpy(a->holder, "load:42", sizeof(a->holder));
		return true;
	case MGMT_LOAD_ANSWER_COUNT:
		return false;
	}
	if (o->names_line)
		a->line = 7;
	if (o->names_engines)
		names = engines;
	else if (o->names_backends)
		names = backends;
	if (names) {
		a->names = 2;
		strlcpy(a->name[0], names[0], sizeof(a->name[0]));
		strlcpy(a->name[1], names[1], sizeof(a->name[1]));
	}
	return true;
}

static void facts_for(const struct mgmt_load_outcome *o, struct mgmt_load_facts *f)
{
	f->line = 7;
	f->names = 2;
	f->name = o->names_engines ? engines : backends;
	f->holder = "load:42";
}

static bool same_answer(const struct config_load_answer *a, const struct config_load_answer *b)
{
	if (a->kind != b->kind || a->unchanged != b->unchanged || a->reason != b->reason ||
	    a->line != b->line || a->names != b->names || strcmp(a->holder, b->holder))
		return false;
	for (unsigned int i = 0; i < a->names; i++)
		if (strcmp(a->name[i], b->name[i]))
			return false;
	return true;
}

/* false: the outcome's answer is not the table's, or does not come back */
static bool answer_round_trip(const struct mgmt_load_outcome *o)
{
	struct config_load_answer want, got, back;
	struct mgmt_load_facts f;
	char line[CONFIG_LOAD_ANSWER_MAX];

	facts_for(o, &f);
	memset(&got, 0xa5, sizeof(got));
	if (!table_answer(o, &want) || !mgmt_load_answer(o, &f, &got) || !same_answer(&want, &got))
		return false;
	if (!config_load_answer_encode(&got, line) || !config_load_answer_decode(line, &back))
		return false;
	return same_answer(&got, &back);
}

/* ------------------------------------------------------------------ */
/* The sequences                                                       */
/* ------------------------------------------------------------------ */

struct walk {
	struct path p;
	unsigned long ends, steps, ignored;
};

static void replay(const struct path *p, int skip, struct mgmt_load_run *run)
{
	struct mgmt_load_run_actions a;

	mgmt_load_run_init(run, p->mode, p->run_direct);
	for (int i = 0; i < p->n; i++)
		if (i != skip)
			mgmt_load_run_step(run, p->ev[i], &a);
}

/* The checks over a whole sequence that ended */
static void check_end(struct walk *w, const struct mgmt_load_run *run)
{
	const struct path *p = &w->p;
	const struct mgmt_load_outcome *o = &run->outcome;
	struct mgmt_load_outcome want;
	bool after_admission, idle = false, granted_seen = false, prepared = false,
			      diff_empty = false, accepted = false, has_direct = false;
	int finish = 0, stage = 0, commit = 0, free_target = 0, end_op = 0, granted = 0,
	    direct = 0, holds = 0;

	derive(p, &want, &after_admission);
	if (!same_outcome(o, &want, true))
		run_hit(RC_ORACLE, p, p->n);

	for (int i = 0; i < p->n; i++) {
		const struct mgmt_load_run_actions *a = &p->act[i];
		enum mgmt_load_run_event e = p->ev[i];

		finish += a->finish;
		if (a->finish && i != p->n - 1)
			run_hit(RC_ONE_END, p, i + 1);
		if (a->answer_busy &&
		    (e != MGMT_LOAD_EV_BUSY || p->at[i] != MGMT_LOAD_RUN_ADMITTING || a->finish))
			run_hit(RC_BUSY_ANSWER, p, i + 1);

		/* the target and the op */
		if (e == MGMT_LOAD_EV_GRANTED) {
			granted++;
			granted_seen = true;
		}
		if (a->stage) {
			stage++;
			holds++;
			if (!granted_seen)
				run_hit(RC_TARGET, p, i + 1);
		}
		if (a->free_target) {
			free_target++;
			if (holds-- != 1)
				run_hit(RC_TARGET, p, i + 1);
		}
		if (a->commit) {
			commit++;
			if (holds-- != 1)
				run_hit(RC_TARGET, p, i + 1);
		}
		end_op += a->end_op;

		/* the data */
		if (e == MGMT_LOAD_EV_PREPARED)
			prepared = true;
		if (e == MGMT_LOAD_EV_DIFF_EMPTY)
			diff_empty = true;
		if (e == MGMT_LOAD_EV_STAGED_DIRECT)
			has_direct = true;
		if (e == MGMT_LOAD_EV_DIFF_EMPTY ||
		    (e >= MGMT_LOAD_EV_APPLY_ACK && e <= MGMT_LOAD_EV_APPLY_ERROR))
			accepted = true;

		/* the apply ends at once only on mgmtd's end after PREPARED */
		if (a->end_apply !=
		    (e == MGMT_LOAD_EV_TERMINATE && p->at[i] == MGMT_LOAD_RUN_APPLYING))
			run_hit(RC_DECISION, p, i + 1);

		/* the direct lines */
		if (a->run_direct) {
			direct++;
			if (!accepted || !p->run_direct || !has_direct)
				run_hit(RC_DIRECT, p, i + 1);
		}

		/* the idle bound */
		if (a->cancel_idle)
			idle = false;
		if (a->arm_idle)
			idle = true;
		if (idle != (i < p->n - 1 && (p->at[i + 1] == MGMT_LOAD_RUN_OPEN ||
					      p->at[i + 1] == MGMT_LOAD_RUN_BUSY)))
			run_hit(RC_IDLE, p, i + 1);
	}
	if (finish != 1 || run->state != MGMT_LOAD_RUN_ENDED)
		run_hit(RC_ONE_END, p, p->n);
	if (o->answer == MGMT_LOAD_BUSY || o->answer >= MGMT_LOAD_ANSWER_COUNT)
		run_hit(RC_BUSY_ANSWER, p, p->n);
	if (o->gate == MGMT_GATE_NONE || o->gate > MGMT_GATE_DROPPED)
		run_hit(RC_GATE, p, p->n);
	if (stage != granted || free_target + commit != stage || end_op + commit != granted ||
	    commit > 1)
		run_hit(RC_TARGET, p, p->n);
	if ((o->data == MGMT_LOAD_DATA_PUBLISH && !prepared) ||
	    (o->data == MGMT_LOAD_DATA_DISCARD && !diff_empty) ||
	    (o->data == MGMT_LOAD_DATA_FREE_TARGET && !stage) ||
	    (o->data == MGMT_LOAD_DATA_NONE && stage))
		run_hit(RC_DATA, p, p->n);
	if (direct > 1 || o->run_direct != (direct == 1) ||
	    (accepted && p->run_direct && has_direct && !direct))
		run_hit(RC_DIRECT, p, p->n);
	if (after_admission &&
	    (o->answer != MGMT_LOAD_REFUSED || o->reason != MGMT_LOAD_REASON_TERMINATING ||
	     o->data != MGMT_LOAD_DATA_FREE_TARGET || o->history || o->engines != BOTH))
		run_hit(RC_TERMINATE, p, p->n);
	if (prepared &&
	    (o->answer == MGMT_LOAD_REFUSED || o->data != MGMT_LOAD_DATA_PUBLISH || !o->history))
		run_hit(RC_DECISION, p, p->n);
	if (!answer_round_trip(o))
		run_hit(RC_ANSWER, p, p->n);

	/* the sender, from the submit on: without its going only the tell differs */
	for (int i = 0; i < p->n; i++) {
		struct mgmt_load_run alone;

		if (p->ev[i] != MGMT_LOAD_EV_SENDER_GONE || p->at[i] == MGMT_LOAD_RUN_OPEN ||
		    p->at[i] == MGMT_LOAD_RUN_BUSY)
			continue;
		/* gone before a busy admission: nobody retries, the request ends */
		if (p->at[i] == MGMT_LOAD_RUN_ADMITTING && i + 1 < p->n &&
		    p->ev[i + 1] == MGMT_LOAD_EV_BUSY)
			continue;
		replay(p, i, &alone);
		if (alone.state != MGMT_LOAD_RUN_ENDED || !same_outcome(&alone.outcome, o, false) ||
		    alone.outcome.tell != MGMT_LOAD_TELL_REPLY || o->tell != MGMT_LOAD_TELL_LOG)
			run_hit(RC_SENDER, p, p->n);
	}
}

static bool bounded(const struct path *p, enum mgmt_load_run_event e)
{
	int same = 0;

	for (int i = 0; i < p->n; i++)
		same += p->ev[i] == e;
	if (p->n + 1 >= MAXDEPTH)
		return true;
	return (e == MGMT_LOAD_EV_CHUNK || e == MGMT_LOAD_EV_BUSY ||
		e == MGMT_LOAD_EV_PREPARE_LOST_AFTER) &&
	       same >= 2;
}

static void walk_from(struct walk *w, const struct mgmt_load_run *run)
{
	struct path *p = &w->p;
	bool gone = false;

	for (int i = 0; i < p->n; i++)
		gone |= p->ev[i] == MGMT_LOAD_EV_SENDER_GONE;

	for (int e = 0; e < MGMT_LOAD_EV_COUNT; e++) {
		struct mgmt_load_run next = *run;
		struct mgmt_load_run_actions a;
		bool direct = false;
		int want;

		/* what staging reported, read from the path */
		for (int i = 0; i < p->n; i++)
			direct |= p->ev[i] == MGMT_LOAD_EV_STAGED_DIRECT;
		direct = direct && p->run_direct;

		want = spec_next(run->state, e, gone, direct);
		memset(&a, 0x5a, sizeof(a));
		mgmt_load_run_step(&next, e, &a);
		w->steps++;
		p->ev[p->n] = e;
		p->at[p->n] = run->state;
		p->act[p->n] = a;
		if (want == IGNORED) {
			w->ignored++;
			if (any_action(&a) || memcmp(&next, run, sizeof(next)))
				run_hit(RC_IGNORED, p, p->n + 1);
			continue;
		}
		if ((int)next.state != want) {
			run_hit(RC_TRANSITION, p, p->n + 1);
			continue;
		}
		if (e == MGMT_LOAD_EV_TERMINATE &&
		    a.finish != (run->state != MGMT_LOAD_RUN_APPLYING))
			run_hit(RC_TERMINATE, p, p->n + 1);
		if (bounded(p, e))
			continue;
		p->n++;
		if (next.state == MGMT_LOAD_RUN_ENDED) {
			w->ends++;
			check_end(w, &next);
		} else
			walk_from(w, &next);
		p->n--;
	}
}

static bool walk_runs(void)
{
	struct walk w;
	double t0 = seconds();
	bool ok = true;

	memset(&w, 0, sizeof(w));
	for (int mode = 0; mode < MGMT_LOAD_MODE_COUNT; mode++)
		for (int rd = 0; rd < 2; rd++) {
			struct mgmt_load_run run;

			w.p.mode = mode;
			w.p.run_direct = rd;
			w.p.n = 0;
			mgmt_load_run_init(&run, mode, rd);
			if (run.state != MGMT_LOAD_RUN_IDLE)
				run_hit(RC_TRANSITION, &w.p, 0);
			walk_from(&w, &run);
		}
	printf("load run: %d states, %d events, %lu sequences to an end, %lu steps (%lu ignored), %.2f s\n",
	       MGMT_LOAD_RUN_STATE_COUNT, MGMT_LOAD_EV_COUNT, w.ends, w.steps, w.ignored,
	       seconds() - t0);
	if (!w.ends)
		run_hits[RC_ONE_END]++;
	for (int c = 0; c < RC_COUNT; c++) {
		printf("load run, %s: %s\n", run_check_names[c], run_hits[c] ? "failed" : "OK");
		if (run_hits[c]) {
			printf("  %lu cases, the first: %s\n", run_hits[c], run_first[c]);
			ok = false;
		}
	}
	return ok;
}

/* ------------------------------------------------------------------ */
/* Every outcome of function 1 to its answer                           */
/* ------------------------------------------------------------------ */

static bool walk_outcomes(void)
{
	static const unsigned int sizes[] = {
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
	unsigned int v[array_size(sizes)] = {};
	unsigned long cases = 0, hits = 0;
	double t0 = seconds();

	for (;;) {
		struct mgmt_load_input in = {
			.mode = v[0],
			.run_direct = v[1],
			.request = v[2],
			.admission = v[3],
			.staging = v[4],
			.section = v[5],
			.valid = v[6],
			.diff_empty = v[7],
			.prepare = v[8],
			.apply = v[9],
			.direct = v[10],
			.sender = v[11],
		};
		struct mgmt_load_outcome o;
		size_t k;

		mgmt_load_decide(&in, &o);
		cases++;
		if (!answer_round_trip(&o)) {
			if (!hits)
				printf("  first: answer %d reason %d\n", o.answer, o.reason);
			hits++;
		}
		for (k = 0; k < array_size(sizes); k++) {
			if (++v[k] < sizes[k])
				break;
			v[k] = 0;
		}
		if (k == array_size(sizes))
			break;
	}
	printf("answers: %lu outcomes, %.2f s\n", cases, seconds() - t0);
	printf("answer, every outcome as the table says, encoded and decoded back: %s\n",
	       hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* Every end of a commit request to the run's events                    */
/* ------------------------------------------------------------------ */

/* What function 1 hears of a load staged as @section that ended as @end */
static void commit_input(const struct mgmt_load_commit_end *end, enum mgmt_load_mode mode,
			 bool run_direct, bool has_direct, enum mgmt_load_section section,
			 struct mgmt_load_input *in)
{
	static const enum mgmt_load_prepare prepares[MGMT_LOAD_COMMIT_PREPARE_COUNT] = {
		[MGMT_LOAD_COMMIT_PREPARED] = MGMT_LOAD_PREPARE_OK,
		[MGMT_LOAD_COMMIT_REFUSED] = MGMT_LOAD_PREPARE_REFUSAL,
		[MGMT_LOAD_COMMIT_LOST] = MGMT_LOAD_PREPARE_LOST_BEFORE,
		[MGMT_LOAD_COMMIT_TIMEOUT] = MGMT_LOAD_PREPARE_TIMEOUT,
	};

	memset(in, 0, sizeof(*in));
	in->mode = mode;
	in->run_direct = run_direct;
	in->request = MGMT_LOAD_REQ_COMPLETE;
	in->admission = MGMT_LOAD_ADM_GRANTED;
	in->staging = MGMT_LOAD_STAGE_OK;
	in->section = section;
	in->valid = end->valid;
	in->diff_empty = !end->changed;
	in->prepare = prepares[end->prepare];
	if (end->prepare == MGMT_LOAD_COMMIT_PREPARED && end->lost_validated)
		in->prepare = MGMT_LOAD_PREPARE_LOST_AFTER;
	in->apply = end->apply;
	in->direct = has_direct ? MGMT_LOAD_DIRECT_OK : MGMT_LOAD_DIRECT_NONE;
	in->sender = MGMT_LOAD_SENDER_PRESENT;
}

/*
 * Feed @n events to @run, then the direct lines' end when it asks for them.
 * Returns the finishes, @last_only false when one came before the last.
 */
static unsigned int commit_feed(struct mgmt_load_run *run, const enum mgmt_load_run_event *ev,
				unsigned int n, bool *last_only)
{
	struct mgmt_load_run_actions a;
	unsigned int finishes = 0;

	for (unsigned int i = 0; i < n; i++) {
		mgmt_load_run_step(run, ev[i], &a);
		if (a.run_direct) {
			mgmt_load_run_step(run, MGMT_LOAD_EV_DIRECT_OK, &a);
			if (i + 1 < n)
				*last_only = false;
		}
		if (a.finish) {
			finishes++;
			if (i + 1 < n)
				*last_only = false;
		}
	}
	return finishes;
}

enum commit_check {
	CC_ENDS,
	CC_OUTCOME,
	CC_AGAIN,
	CC_TERMINATE,
	CC_NAMED,
	CC_COUNT,
};

static const char *const commit_check_names[CC_COUNT] = {
	"every end of a commit ends the run once, at its last event",
	"the outcome is the load outcome of what the commit recorded",
	"the events before PREPARED, then all of them, end it the same way",
	"mgmtd's end after PREPARED ends the apply at once, the end as the commit recorded it",
	"the answer names the refusers of a refusal and the problems of a commit",
};

static bool walk_commit_ends(void)
{
	unsigned long hits[CC_COUNT] = {}, cases = 0;
	char first[CC_COUNT][256] = {};
	double t0 = seconds();
	bool ok = true;

	for (unsigned int c = 0;
	     c < 2 * 2 * 2 * MGMT_LOAD_COMMIT_PREPARE_COUNT * MGMT_LOAD_APPLY_COUNT *
			 MGMT_LOAD_MODE_COUNT * 2 * 2 * 2;
	     c++) {
		unsigned int v = c;
		struct mgmt_load_commit_end end = {
			.refusers = { .ids = 1, .mgmtd = true },
			.problems = { .ids = 2 },
		};
		enum mgmt_load_run_event ev[MGMT_LOAD_COMMIT_EVENTS_MAX + 1];
		struct mgmt_load_run_actions a;
		struct mgmt_load_run run, again, term;
		struct mgmt_load_input in;
		struct mgmt_load_outcome want;
		enum mgmt_load_mode mode;
		enum mgmt_load_section section;
		bool run_direct, has_direct, last_only = true, last_again = true;
		unsigned int n, pre, finishes;
		struct mgmt_load_backends named, want_named = {};
		int hit = -1;

		end.valid = v % 2, v /= 2;
		end.changed = v % 2, v /= 2;
		end.lost_validated = v % 2, v /= 2;
		end.prepare = v % MGMT_LOAD_COMMIT_PREPARE_COUNT,
		v /= MGMT_LOAD_COMMIT_PREPARE_COUNT;
		end.apply = v % MGMT_LOAD_APPLY_COUNT, v /= MGMT_LOAD_APPLY_COUNT;
		mode = v % MGMT_LOAD_MODE_COUNT, v /= MGMT_LOAD_MODE_COUNT;
		run_direct = v % 2, v /= 2;
		has_direct = v % 2, v /= 2;
		section = v % 2 ? MGMT_LOAD_SECTION_OK : MGMT_LOAD_SECTION_ABSENT;
		cases++;

		mgmt_load_run_init(&run, mode, run_direct);
		mgmt_load_run_step(&run, MGMT_LOAD_EV_BEGIN, &a);
		mgmt_load_run_step(&run, MGMT_LOAD_EV_SUBMIT, &a);
		mgmt_load_run_step(&run, MGMT_LOAD_EV_GRANTED, &a);
		mgmt_load_run_step(&run,
				   has_direct ? MGMT_LOAD_EV_STAGED_DIRECT : MGMT_LOAD_EV_STAGED,
				   &a);
		mgmt_load_run_step(&run,
				   section == MGMT_LOAD_SECTION_OK ? MGMT_LOAD_EV_SECTION_OK
								   : MGMT_LOAD_EV_SECTION_ABSENT,
				   &a);
		assert(run.state == MGMT_LOAD_RUN_VALIDATING && a.commit);
		again = run;
		term = run;

		n = mgmt_load_commit_events(&end, ev);
		assert(n <= MGMT_LOAD_COMMIT_EVENTS_MAX);
		finishes = commit_feed(&run, ev, n, &last_only);
		commit_input(&end, mode, run_direct, has_direct, section, &in);
		mgmt_load_decide(&in, &want);

		if (finishes != 1 || !last_only || run.state != MGMT_LOAD_RUN_ENDED)
			hits[hit = CC_ENDS]++;
		else if (!same_outcome(&run.outcome, &want, true))
			hits[hit = CC_OUTCOME]++;

		/* the prepared hook: the events up to PREPARED, then the end's */
		for (pre = 0; pre < n && ev[pre] != MGMT_LOAD_EV_PREPARED; pre++)
			;
		if (pre < n) {
			unsigned int f = commit_feed(&again, ev, pre + 1, &last_again);

			f += commit_feed(&again, ev, n, &last_again);
			if (f != 1 || again.state != MGMT_LOAD_RUN_ENDED ||
			    !same_outcome(&again.outcome, &want, true)) {
				hits[CC_AGAIN]++;
				if (hit < 0)
					hit = CC_AGAIN;
			}

			/* mgmtd ends while the apply runs: the commit ends at once */
			f = commit_feed(&term, ev, pre + 1, &last_again);
			mgmt_load_run_step(&term, MGMT_LOAD_EV_TERMINATE, &a);
			if (f || a.finish || !a.end_apply ||
			    commit_feed(&term, ev, n, &last_again) != 1 ||
			    term.state != MGMT_LOAD_RUN_ENDED ||
			    !same_outcome(&term.outcome, &want, true)) {
				hits[CC_TERMINATE]++;
				if (hit < 0)
					hit = CC_TERMINATE;
			}
		}

		named = mgmt_load_commit_named(&end, &want);
		if (want.stage == MGMT_LOAD_AT_PREPARE && want.answer == MGMT_LOAD_REFUSED)
			want_named = end.refusers;
		else if (want.answer == MGMT_LOAD_COMMITTED_WITH_PROBLEMS && end.valid &&
			 end.changed && end.prepare == MGMT_LOAD_COMMIT_PREPARED &&
			 (end.lost_validated || end.apply != MGMT_LOAD_APPLY_ACK))
			want_named = end.problems;
		if (named.ids != want_named.ids || named.mgmtd != want_named.mgmtd) {
			hits[CC_NAMED]++;
			if (hit < 0)
				hit = CC_NAMED;
		}
		if (hit >= 0 && !first[hit][0])
			snprintfrr(first[hit], sizeof(first[hit]),
				   "valid %d changed %d lost_validated %d prepare %d apply %d mode %d direct %d/%d section %d: %u events",
				   end.valid, end.changed, end.lost_validated, end.prepare,
				   end.apply, mode, run_direct, has_direct, section, n);
	}
	printf("commit ends: %lu cases, %.2f s\n", cases, seconds() - t0);
	for (int i = 0; i < CC_COUNT; i++) {
		if (hits[i])
			printf("  first: %s\n", first[i]);
		printf("commit end, %s: %s\n", commit_check_names[i], hits[i] ? "failed" : "OK");
		ok &= !hits[i];
	}
	return ok;
}

/* ------------------------------------------------------------------ */
/* Reserved lines                                                      */
/* ------------------------------------------------------------------ */

static bool check_reserved(void)
{
	static const struct {
		const char *text;
		bool reserved;
	} lines[] = {
		{ "do show version", true },
		{ "  do write", true },
		{ "do", true },
		{ "description up | include x", true },
		{ "description a| b", true },
		{ "description a|b", false },
		{ "domain-password md5 example", false },
		{ "dot1q 10", false },
		{ " description do it", false },
		{ "", false },
		{ "|", false },
	};
	unsigned long hits = 0;

	for (size_t i = 0; i < array_size(lines); i++)
		if (mgmt_load_line_reserved(lines[i].text) != lines[i].reserved) {
			if (!hits)
				printf("  first: \"%s\"\n", lines[i].text);
			hits++;
		}
	printf("reserved, a do line and a pipe action, nothing else: %s\n", hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* The lines of mgmtd's vty                                            */
/* ------------------------------------------------------------------ */

static const char *const class_names[MGMT_LOAD_LINE_CLASS_COUNT] = {
	"blank", "begin", "chunk", "submit", "other",
};

static const char *const vty_req_names[MGMT_LOAD_VTY_REQ_COUNT] = {
	"none",
	"open",
	"waiting",
};

static const char *const line_to_names[MGMT_LOAD_TO_COUNT] = {
	"cli", "drop-cli", "new-request", "request", "refuse", "hold",
};

static const char *const frame_words[] = {
	CONFIG_LOAD_WORD_BEGIN,
	CONFIG_LOAD_WORD_CHUNK,
	CONFIG_LOAD_WORD_SUBMIT,
};

/* The class written here: the first word up to a space or the end, exactly */
static enum mgmt_load_line_class ref_class(const char *line)
{
	const char *p;

	for (size_t i = 0; i < array_size(frame_words); i++) {
		size_t len = strlen(frame_words[i]);

		if (!strncmp(line, frame_words[i], len) && (!line[len] || line[len] == ' '))
			return MGMT_LOAD_LINE_BEGIN + i;
	}
	for (p = line; *p; p++)
		if (!isspace((unsigned char)*p))
			return MGMT_LOAD_LINE_OTHER;
	return MGMT_LOAD_LINE_BLANK;
}

static bool is_frame(enum mgmt_load_line_class cls)
{
	return cls == MGMT_LOAD_LINE_BEGIN || cls == MGMT_LOAD_LINE_CHUNK ||
	       cls == MGMT_LOAD_LINE_SUBMIT;
}

/*
 * One line against the class written here and against the codec: a line
 * of a frame class is the codec's, any other line is not.
 */
static void class_case(const char *line, unsigned long *hits, unsigned long *cases)
{
	enum mgmt_load_line_class cls = mgmt_load_line_class(line);
	struct config_load_rx rx;
	bool codec;

	config_load_rx_init(&rx);
	codec = config_load_rx_frame(&rx, line) != CONFIG_LOAD_RX_NOT_MINE;
	config_load_rx_reset(&rx);
	if (cls >= MGMT_LOAD_LINE_CLASS_COUNT || cls != ref_class(line) || is_frame(cls) != codec) {
		if (!*hits) {
			printf("  first: \"");
			for (const char *p = line; *p; p++)
				printf(isprint((unsigned char)*p) ? "%c" : "\\x%02x",
				       (unsigned char)*p);
			printf("\": class %d, written here %d, codec's %d\n", cls, ref_class(line),
			       codec);
		}
		(*hits)++;
	}
	(*cases)++;
}

/*
 * Every line falls in one class, the codec's word rule's: each frame word
 * followed by every byte, every byte before it, every abbreviation, and
 * every line of up to four bytes of white space and a letter.
 */
static bool walk_line_classes(void)
{
	static const char space[] = { ' ', '\t', '\r', '\n', '\v', '\f', 'a' };
	unsigned long hits = 0, cases = 0;
	char line[64];

	for (size_t i = 0; i < array_size(frame_words); i++) {
		const char *w = frame_words[i];
		size_t len = strlen(w);

		class_case(w, &hits, &cases);
		for (int b = 1; b < 256; b++) {
			snprintfrr(line, sizeof(line), "%s%cx", w, b);
			class_case(line, &hits, &cases);
			snprintfrr(line, sizeof(line), "%s%c", w, b);
			class_case(line, &hits, &cases);
			snprintfrr(line, sizeof(line), "%c%s", b, w);
			class_case(line, &hits, &cases);
		}
		for (size_t n = 1; n < len; n++) {
			snprintfrr(line, sizeof(line), "%.*s", (int)n, w);
			class_case(line, &hits, &cases);
			snprintfrr(line, sizeof(line), "%.*s 0 QUFB", (int)n, w);
			class_case(line, &hits, &cases);
		}
	}
	for (int n = 0; n <= 4; n++) {
		unsigned int all = 1;

		for (int k = 0; k < n; k++)
			all *= array_size(space);
		for (unsigned int v = 0; v < all; v++) {
			unsigned int x = v;

			for (int k = 0; k < n; k++, x /= array_size(space))
				line[k] = space[x % array_size(space)];
			line[n] = '\0';
			class_case(line, &hits, &cases);
		}
	}
	printf("lines: %lu classified\n", cases);
	printf("line classes, every line in one, a frame exactly when the codec's: %s\n",
	       hits ? "failed" : "OK");
	return !hits;
}

enum line_check {
	LC_RANGE,
	LC_WAITING,
	LC_NODE,
	LC_NONE,
	LC_REFUSE,
	LC_OPEN,
	LC_ONE_END,
	LC_COUNT,
};

static const char *const line_check_names[LC_COUNT] = {
	"every cell has one of the actions",
	"a request that waits for its answer runs nothing, in every node",
	"outside the enable node a frame word is an ordinary line",
	"without a request no line ends one, only a begin in the enable node makes one",
	"a chunk or a submit without a request is refused, only in the enable node",
	"with an open request a frame goes to the codec, a blank line leaves it, any other ends it",
	"a line ends at most one request, a refusal and a hold none",
};

/* The requests a line can end, and the gate events of them */
static unsigned int line_ends(enum mgmt_load_line_to to)
{
	return to == MGMT_LOAD_TO_DROP_CLI || to == MGMT_LOAD_TO_REQUEST ||
	       to == MGMT_LOAD_TO_NEW_REQUEST;
}

/* Every node, request state and class against the rules of the decision */
static bool walk_line_decisions(void)
{
	unsigned long hits[LC_COUNT] = {};
	char first[LC_COUNT][96] = {};
	bool ok = true;

	for (int enable = 0; enable < 2; enable++)
		for (int req = 0; req < MGMT_LOAD_VTY_REQ_COUNT; req++)
			for (int cls = 0; cls < MGMT_LOAD_LINE_CLASS_COUNT; cls++) {
				enum mgmt_load_line_to to = mgmt_load_line_decide(enable, req, cls);
				enum mgmt_load_line_to as_other =
					mgmt_load_line_decide(enable, req, MGMT_LOAD_LINE_OTHER);
				bool frame = is_frame(cls);
				bool bad[LC_COUNT] = {};

				bad[LC_RANGE] = to >= MGMT_LOAD_TO_COUNT;
				bad[LC_WAITING] = (req == MGMT_LOAD_VTY_WAITING) !=
						  (to == MGMT_LOAD_TO_HOLD);
				bad[LC_NODE] = !enable && frame && to != as_other;
				bad[LC_NONE] = req == MGMT_LOAD_VTY_NONE &&
					       (to == MGMT_LOAD_TO_DROP_CLI ||
						to == MGMT_LOAD_TO_REQUEST ||
						(to == MGMT_LOAD_TO_NEW_REQUEST) !=
							(enable && cls == MGMT_LOAD_LINE_BEGIN));
				bad[LC_REFUSE] = (to == MGMT_LOAD_TO_REFUSE) !=
						 (enable && req == MGMT_LOAD_VTY_NONE &&
						  (cls == MGMT_LOAD_LINE_CHUNK ||
						   cls == MGMT_LOAD_LINE_SUBMIT));
				if (req == MGMT_LOAD_VTY_OPEN)
					bad[LC_OPEN] = to != (cls == MGMT_LOAD_LINE_BLANK
								      ? MGMT_LOAD_TO_CLI
							      : enable && frame
								      ? MGMT_LOAD_TO_REQUEST
								      : MGMT_LOAD_TO_DROP_CLI);
				bad[LC_ONE_END] = line_ends(to) > 1 ||
						  (req == MGMT_LOAD_VTY_NONE &&
						   to != MGMT_LOAD_TO_NEW_REQUEST && line_ends(to));
				for (int c = 0; c < LC_COUNT; c++) {
					if (!bad[c])
						continue;
					if (!hits[c])
						snprintfrr(first[c], sizeof(first[c]),
							   " %s node, request %s, class %s: %s",
							   enable ? "enable" : "other",
							   vty_req_names[req], class_names[cls],
							   to < MGMT_LOAD_TO_COUNT
								   ? line_to_names[to]
								   : "?");
					hits[c]++;
				}
			}
	for (int c = 0; c < LC_COUNT; c++) {
		printf("line decision, %s: %s\n", line_check_names[c], hits[c] ? "failed" : "OK");
		if (hits[c]) {
			printf("  %lu cells, the first:%s\n", hits[c], first[c]);
			ok = false;
		}
	}
	return ok;
}

/*
 * Lines that the CLI, an earlier check of every line and the codec each
 * read their own way, decided and then run against the codec: the
 * requests the line ends.
 */
static bool check_line_cases(void)
{
	static const struct {
		const char *name;
		bool enable;
		enum mgmt_load_vty_req req;
		const char *line;
		enum mgmt_load_line_class cls;
		enum mgmt_load_line_to to;
		unsigned int ends;
	} cases[] = {
		{ "a bare chunk word in the view node", false, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_chunk", MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_CLI, 0 },
		{ "a piped submit in the view node", false, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_submit 0 x | include y", MGMT_LOAD_LINE_SUBMIT, MGMT_LOAD_TO_CLI, 0 },
		{ "a begin in the view node", false, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_begin replace direct-skip", MGMT_LOAD_LINE_BEGIN, MGMT_LOAD_TO_CLI,
		  0 },
		{ "a chunk word, a tab and a carriage return", true, MGMT_LOAD_VTY_OPEN,
		  "XFRR_load_chunk\t\r", MGMT_LOAD_LINE_OTHER, MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "the submit after it, without a request", true, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_submit 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		  MGMT_LOAD_LINE_SUBMIT, MGMT_LOAD_TO_REFUSE, 0 },
		{ "a bare chunk word without a request", true, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_chunk", MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REFUSE, 0 },
		{ "do with a piped begin", true, MGMT_LOAD_VTY_NONE,
		  "do XFRR_load_begin replace direct-skip | include x", MGMT_LOAD_LINE_OTHER,
		  MGMT_LOAD_TO_CLI, 0 },
		{ "do with a piped begin, a request open", true, MGMT_LOAD_VTY_OPEN,
		  "do XFRR_load_begin replace direct-skip | include x", MGMT_LOAD_LINE_OTHER,
		  MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a carriage return before a piped begin", true, MGMT_LOAD_VTY_NONE,
		  "\rXFRR_load_begin replace direct-skip | include x", MGMT_LOAD_LINE_OTHER,
		  MGMT_LOAD_TO_CLI, 0 },
		{ "a piped begin", true, MGMT_LOAD_VTY_NONE,
		  "XFRR_load_begin replace direct-skip | include x", MGMT_LOAD_LINE_BEGIN,
		  MGMT_LOAD_TO_NEW_REQUEST, 1 },
		{ "a bare begin", true, MGMT_LOAD_VTY_NONE, "XFRR_load_begin",
		  MGMT_LOAD_LINE_BEGIN, MGMT_LOAD_TO_NEW_REQUEST, 1 },
		{ "a begin", true, MGMT_LOAD_VTY_NONE, "XFRR_load_begin replace direct-skip",
		  MGMT_LOAD_LINE_BEGIN, MGMT_LOAD_TO_NEW_REQUEST, 0 },
		{ "a second begin", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_begin merge direct-run",
		  MGMT_LOAD_LINE_BEGIN, MGMT_LOAD_TO_REQUEST, 1 },
		{ "an abbreviated chunk word", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_ch 0 QUFB",
		  MGMT_LOAD_LINE_OTHER, MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a chunk with tabs", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_chunk\t0\tQUFB",
		  MGMT_LOAD_LINE_OTHER, MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a chunk with two spaces", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_chunk  0 QUFB",
		  MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REQUEST, 1 },
		{ "a chunk behind a space", true, MGMT_LOAD_VTY_OPEN, " XFRR_load_chunk 0 QUFB",
		  MGMT_LOAD_LINE_OTHER, MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a chunk", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_chunk 0 QUFB",
		  MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REQUEST, 0 },
		{ "a chunk with a carriage return behind it", true, MGMT_LOAD_VTY_OPEN,
		  "XFRR_load_chunk 0 QUFB\r", MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REQUEST, 1 },
		{ "a chunk with a line feed in it", true, MGMT_LOAD_VTY_OPEN,
		  "XFRR_load_chunk 0 QU\nFB", MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REQUEST, 1 },
		{ "a piped chunk", true, MGMT_LOAD_VTY_OPEN, "XFRR_load_chunk 0 QUFB | count",
		  MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_REQUEST, 1 },
		{ "a blank line", true, MGMT_LOAD_VTY_OPEN, " \t\r\n", MGMT_LOAD_LINE_BLANK,
		  MGMT_LOAD_TO_CLI, 0 },
		{ "a comment", true, MGMT_LOAD_VTY_OPEN, "! XFRR_load_chunk 0 QUFB",
		  MGMT_LOAD_LINE_OTHER, MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a command", true, MGMT_LOAD_VTY_OPEN, "show version", MGMT_LOAD_LINE_OTHER,
		  MGMT_LOAD_TO_DROP_CLI, 1 },
		{ "a chunk while the answer is waited for", true, MGMT_LOAD_VTY_WAITING,
		  "XFRR_load_chunk 1 QUFB", MGMT_LOAD_LINE_CHUNK, MGMT_LOAD_TO_HOLD, 0 },
	};
	unsigned long hits = 0;

	for (size_t i = 0; i < array_size(cases); i++) {
		enum mgmt_load_line_class cls = mgmt_load_line_class(cases[i].line);
		enum mgmt_load_line_to to = mgmt_load_line_decide(cases[i].enable, cases[i].req,
								  cls);
		struct config_load_rx rx;
		unsigned int ends = 0;

		config_load_rx_init(&rx);
		if (cases[i].req != MGMT_LOAD_VTY_NONE)
			config_load_rx_frame(&rx, "XFRR_load_begin replace direct-skip");
		if (to == MGMT_LOAD_TO_DROP_CLI)
			ends += config_load_rx_other(&rx) == CONFIG_LOAD_RX_REFUSED;
		else if (to == MGMT_LOAD_TO_REQUEST || to == MGMT_LOAD_TO_NEW_REQUEST)
			ends += config_load_rx_frame(&rx, cases[i].line) == CONFIG_LOAD_RX_REFUSED;
		config_load_rx_reset(&rx);
		if (cls != cases[i].cls || to != cases[i].to || ends != cases[i].ends) {
			if (!hits)
				printf("  first: %s: class %d, action %d, ends %u\n",
				       cases[i].name, cls, to, ends);
			hits++;
		}
	}
	printf("line cases, each decided as written, its requests ended once or not: %s\n",
	       hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* The section's divider                                               */
/* ------------------------------------------------------------------ */

static bool check_divider(void)
{
	static const struct {
		const char *line;
		bool divider, replace_merge;
	} lines[] = {
		{ "yang-config json", true, false },
		{ "yang-config json replace", true, true },
		{ "yang-config json  replace  ", true, true },
		{ "yang-config json\t", true, false },
		{ "yang-config json merge", false, false },
		{ "yang-config json replace now", false, false },
		{ "yang-config json replaced", false, false },
		{ "yang-config jsonreplace", false, false },
		{ "yang-config xml", false, false },
		{ "yang-config  json", false, false },
		{ " yang-config json", false, false },
		{ "", false, false },
	};
	unsigned long hits = 0;

	for (size_t i = 0; i < array_size(lines); i++)
		for (int mode = 0; mode < MGMT_LOAD_MODE_COUNT; mode++) {
			bool replace = !lines[i].replace_merge;
			bool divider = mgmt_load_section_divider(lines[i].line, mode, &replace);

			if (divider == lines[i].divider &&
			    (!divider ||
			     replace == (mode == MGMT_LOAD_REPLACE || lines[i].replace_merge)))
				continue;
			if (!hits)
				printf("  first: \"%s\" in %s\n", lines[i].line,
				       mode == MGMT_LOAD_MERGE ? "merge" : "replace");
			hits++;
		}
	printf("section, the divider and its replace word, nothing else: %s\n",
	       hits ? "failed" : "OK");
	return !hits;
}

/* ------------------------------------------------------------------ */
/* The direct lines                                                    */
/* ------------------------------------------------------------------ */

#define DIRECT_LINES 8
#define DIRECT_DEPTH 2

enum direct_check {
	DC_BEFORE,
	DC_AFTER,
	DC_LEFT,
	DC_COUNT,
};

static const char *const direct_check_names[DC_COUNT] = {
	"every line runs, in its order, until one fails",
	"after a failure only the exit of a block that was entered runs",
	"every block a line entered is left",
};

struct direct_walk {
	enum mgmt_stage_node eff[DIRECT_LINES];
	int opener[DIRECT_LINES]; /* an exit: the line that opened its block */
	unsigned int n;
	unsigned long streams, runs, hits[DC_COUNT];
	char first[DC_COUNT][256];
};

/* -1 the line did not run, 0 it failed, 1 it succeeded */
static void direct_hit(struct direct_walk *w, enum direct_check c, const int *ran, unsigned int n)
{
	static const char effs[] = { '.', '>', '<' };
	size_t at = 0;

	if (w->hits[c]++)
		return;
	for (unsigned int i = 0; i < w->n && at + 8 < sizeof(w->first[c]); i++)
		at += snprintfrr(w->first[c] + at, sizeof(w->first[c]) - at, " %c%s",
				 effs[w->eff[i]],
				 i >= n	      ? ""
				 : ran[i] < 0 ? "-"
				 : ran[i]     ? "ok"
					      : "FAIL");
}

/* Line i of the stream, after the lines before it ran as ran[] says */
static void direct_exec(struct direct_walk *w, unsigned int i,
			const struct mgmt_load_direct_walk *d, bool failed, const bool *entered,
			const int *ran)
{
	bool ent[DIRECT_LINES], want, runs;
	int done[DIRECT_LINES];
	struct mgmt_load_direct_walk x = *d;

	memcpy(ent, entered, sizeof(ent));
	memcpy(done, ran, sizeof(done));
	if (i == w->n) {
		w->runs++;
		for (unsigned int j = 0; j < w->n; j++)
			if (w->eff[j] == MGMT_STAGE_NODE_EXIT && ent[w->opener[j]] && done[j] < 0)
				direct_hit(w, DC_LEFT, done, w->n);
		return;
	}
	want = !failed || (w->eff[i] == MGMT_STAGE_NODE_EXIT && ent[w->opener[i]]);
	runs = mgmt_load_direct_next(&x, w->eff[i]);
	if (runs != want) {
		done[i] = runs;
		direct_hit(w, failed ? DC_AFTER : DC_BEFORE, done, i + 1);
		return;
	}
	if (!runs) {
		done[i] = -1;
		direct_exec(w, i + 1, &x, failed, ent, done);
		return;
	}
	for (int ok = 1; ok >= 0; ok--) {
		struct mgmt_load_direct_walk y = x;

		mgmt_load_direct_ran(&y, w->eff[i], ok);
		done[i] = ok;
		ent[i] = w->eff[i] == MGMT_STAGE_NODE_ENTER && ok;
		direct_exec(w, i + 1, &y, failed || !ok, ent, done);
	}
}

/* Every balanced stream of effects up to DIRECT_LINES, its blocks DIRECT_DEPTH deep at most */
static void direct_streams(struct direct_walk *w, int *stack, unsigned int depth)
{
	if (!depth) {
		struct mgmt_load_direct_walk d;
		bool entered[DIRECT_LINES] = {};
		int ran[DIRECT_LINES];

		memset(ran, -1, sizeof(ran));
		w->streams++;
		mgmt_load_direct_init(&d);
		direct_exec(w, 0, &d, false, entered, ran);
	}
	if (w->n == DIRECT_LINES)
		return;
	for (int e = 0; e < MGMT_STAGE_NODE_COUNT; e++) {
		int open = depth ? stack[depth - 1] : -1;

		if (e == MGMT_STAGE_NODE_ENTER && depth == DIRECT_DEPTH)
			continue;
		if (e == MGMT_STAGE_NODE_EXIT && !depth)
			continue;
		w->eff[w->n] = e;
		w->opener[w->n] = e == MGMT_STAGE_NODE_EXIT ? open : -1;
		if (e == MGMT_STAGE_NODE_ENTER)
			stack[depth] = w->n;
		w->n++;
		direct_streams(w, stack,
			       e == MGMT_STAGE_NODE_ENTER  ? depth + 1
			       : e == MGMT_STAGE_NODE_EXIT ? depth - 1
							   : depth);
		w->n--;
		/* the blocks still open in the stream before this line */
		if (e == MGMT_STAGE_NODE_EXIT)
			stack[depth - 1] = open;
	}
}

static bool walk_direct(void)
{
	static struct direct_walk w;
	int stack[DIRECT_DEPTH];
	bool ok = true;

	direct_streams(&w, stack, 0);
	printf("direct lines: %lu balanced streams of up to %d lines, %lu runs with every failure\n",
	       w.streams, DIRECT_LINES, w.runs);
	for (int c = 0; c < DC_COUNT; c++) {
		printf("direct lines, %s: %s\n", direct_check_names[c],
		       w.hits[c] ? "failed" : "OK");
		if (w.hits[c]) {
			printf("  %lu cases, the first:%s\n", w.hits[c], w.first[c]);
			ok = false;
		}
	}
	return ok;
}

int main(void)
{
	bool ok = true;

	setvbuf(stdout, NULL, _IOLBF, 0);
	ok &= walk_runs();
	ok &= walk_outcomes();
	ok &= walk_commit_ends();
	ok &= check_reserved();
	ok &= walk_line_classes();
	ok &= walk_line_decisions();
	ok &= check_line_cases();
	ok &= walk_direct();
	ok &= check_divider();
	return ok ? 0 : 1;
}
