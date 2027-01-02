// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run of one configuration load request in mgmtd, without I/O
 * (mgmtd/mgmt_load_run.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "lib/model_driven.h"
#include "mgmtd/mgmt_load_run.h"
#include "mgmtd/mgmt_owner.h"

void mgmt_load_run_init(struct mgmt_load_run *run, enum mgmt_load_mode mode, bool run_direct)
{
	memset(run, 0, sizeof(*run));
	run->state = MGMT_LOAD_RUN_IDLE;
	run->in.mode = mode;
	run->in.run_direct = run_direct;
	run->in.request = MGMT_LOAD_REQ_COMPLETE;
	run->in.admission = MGMT_LOAD_ADM_GRANTED;
	run->in.staging = MGMT_LOAD_STAGE_OK;
	run->in.section = MGMT_LOAD_SECTION_ABSENT;
	run->in.valid = true;
	run->in.diff_empty = false;
	run->in.prepare = MGMT_LOAD_PREPARE_OK;
	run->in.apply = MGMT_LOAD_APPLY_ACK;
	run->in.direct = MGMT_LOAD_DIRECT_NONE;
	run->in.sender = MGMT_LOAD_SENDER_PRESENT;
}

static enum mgmt_load_stage stage_of(enum mgmt_load_run_state state)
{
	switch (state) {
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

static void finish(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	enum mgmt_load_run_state at = run->state;

	if (run->terminated) {
		/*
		 * mgmtd ends an admitted load: the op ends without its commit, the
		 * owner changes no data, the target is freed (by the run before
		 * its commit request, by the commit's cleanup after it).
		 */
		run->in.admission = MGMT_LOAD_ADM_TERMINATING;
		mgmt_load_decide(&run->in, &run->outcome);
		run->outcome.stage = stage_of(at);
		run->outcome.engines = MGMT_OWNER_ENGINES_ALL;
		run->outcome.data = MGMT_LOAD_DATA_FREE_TARGET;
	} else
		mgmt_load_decide(&run->in, &run->outcome);
	run->state = MGMT_LOAD_RUN_ENDED;
	act->finish = true;
}

/* Before the admission: only a buffer is held, the request ends at once */
static void end_unadmitted(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	act->cancel_idle = run->state == MGMT_LOAD_RUN_OPEN || run->state == MGMT_LOAD_RUN_BUSY;
	finish(run, act);
}

/* The run holds the target and the op: both go before the end */
static void end_staged(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	act->free_target = true;
	act->end_op = true;
	finish(run, act);
}

/* A commit ended accepted: the direct lines run, when asked and present */
static void accepted(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	if (run->in.run_direct && run->has_direct) {
		run->state = MGMT_LOAD_RUN_DIRECT;
		act->run_direct = true;
		return;
	}
	finish(run, act);
}

static void sender_gone(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	switch (run->state) {
	case MGMT_LOAD_RUN_IDLE:
	case MGMT_LOAD_RUN_ENDED:
	case MGMT_LOAD_RUN_STATE_COUNT:
		return;
	case MGMT_LOAD_RUN_OPEN:
	case MGMT_LOAD_RUN_BUSY:
		run->in.request = MGMT_LOAD_REQ_SENDER_GONE;
		end_unadmitted(run, act);
		return;
	case MGMT_LOAD_RUN_ADMITTING:
	case MGMT_LOAD_RUN_STAGING:
	case MGMT_LOAD_RUN_SECTION:
		if (!run->sender_gone)
			run->in.sender = MGMT_LOAD_SENDER_GONE_AT_SUBMIT;
		break;
	case MGMT_LOAD_RUN_VALIDATING:
	case MGMT_LOAD_RUN_DIFFING:
	case MGMT_LOAD_RUN_PREPARING:
		if (!run->sender_gone)
			run->in.sender = MGMT_LOAD_SENDER_GONE_BEFORE_PREPARED;
		break;
	case MGMT_LOAD_RUN_APPLYING:
	case MGMT_LOAD_RUN_APPLY_ENDS:
	case MGMT_LOAD_RUN_DIRECT:
		if (!run->sender_gone)
			run->in.sender = MGMT_LOAD_SENDER_GONE_AFTER;
		break;
	}
	/* from the submit on, the answer goes to the log: nothing else changes */
	run->sender_gone = true;
}

static void terminate(struct mgmt_load_run *run, struct mgmt_load_run_actions *act)
{
	switch (run->state) {
	case MGMT_LOAD_RUN_IDLE:
	case MGMT_LOAD_RUN_ENDED:
	case MGMT_LOAD_RUN_STATE_COUNT:
		return;
	case MGMT_LOAD_RUN_OPEN:
	case MGMT_LOAD_RUN_ADMITTING:
	case MGMT_LOAD_RUN_BUSY:
		run->in.admission = MGMT_LOAD_ADM_TERMINATING;
		end_unadmitted(run, act);
		return;
	case MGMT_LOAD_RUN_STAGING:
	case MGMT_LOAD_RUN_SECTION:
		run->terminated = true;
		end_staged(run, act);
		return;
	case MGMT_LOAD_RUN_VALIDATING:
	case MGMT_LOAD_RUN_DIFFING:
	case MGMT_LOAD_RUN_PREPARING:
		/* the commit's cleanup frees the target and ends the op */
		run->terminated = true;
		finish(run, act);
		return;
	case MGMT_LOAD_RUN_APPLYING:
		/*
		 * PREPARED decided: running takes the target. The apply ends at
		 * once, as at its bound, and its end comes as an apply event: the
		 * load is accepted, whoever did not acknowledge is a problem.
		 */
		run->state = MGMT_LOAD_RUN_APPLY_ENDS;
		act->end_apply = true;
		return;
	case MGMT_LOAD_RUN_APPLY_ENDS:
		return;
	case MGMT_LOAD_RUN_DIRECT:
		/* the lines left do not run */
		run->in.direct = MGMT_LOAD_DIRECT_FAILS;
		finish(run, act);
		return;
	}
}

/* Up to the submit, and after a busy answer: only a buffer is held */
static void step_request(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			 struct mgmt_load_run_actions *act)
{
	bool idle = run->state == MGMT_LOAD_RUN_IDLE, open = run->state == MGMT_LOAD_RUN_OPEN;

	if (event == MGMT_LOAD_EV_BEGIN && idle) {
		run->state = MGMT_LOAD_RUN_OPEN;
		act->arm_idle = true;
	} else if (event == MGMT_LOAD_EV_CHUNK && open) {
		act->cancel_idle = true;
		act->arm_idle = true;
	} else if (event == MGMT_LOAD_EV_SUBMIT && !idle) {
		run->in.request = MGMT_LOAD_REQ_COMPLETE;
		run->state = MGMT_LOAD_RUN_ADMITTING;
		act->cancel_idle = true;
		act->admit = true;
	} else if (event == MGMT_LOAD_EV_WORKFLOW && idle) {
		run->in.request = MGMT_LOAD_REQ_WORKFLOW;
		end_unadmitted(run, act);
	} else if (event == MGMT_LOAD_EV_MALFORMED) {
		/* also a frame without a begin: a request that is malformed */
		run->in.request = MGMT_LOAD_REQ_MALFORMED;
		end_unadmitted(run, act);
	} else if ((event == MGMT_LOAD_EV_OTHER || event == MGMT_LOAD_EV_IDLE) && !idle) {
		run->in.request = MGMT_LOAD_REQ_IDLE;
		end_unadmitted(run, act);
	}
}

static void step_admission(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			   struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_GRANTED) {
		run->in.admission = MGMT_LOAD_ADM_GRANTED;
		run->state = MGMT_LOAD_RUN_STAGING;
		act->stage = true;
	} else if (event == MGMT_LOAD_EV_BUSY) {
		run->in.admission = MGMT_LOAD_ADM_BUSY;
		if (run->sender_gone) {
			/* nobody is there to submit again */
			run->in.request = MGMT_LOAD_REQ_SENDER_GONE;
			finish(run, act);
			return;
		}
		run->state = MGMT_LOAD_RUN_BUSY;
		act->answer_busy = true;
		act->arm_idle = true;
	} else if (event == MGMT_LOAD_EV_DIRTY || event == MGMT_LOAD_EV_TERMINATING) {
		run->in.admission = event == MGMT_LOAD_EV_DIRTY ? MGMT_LOAD_ADM_DIRTY
								: MGMT_LOAD_ADM_TERMINATING;
		finish(run, act);
	}
}

static void step_staging(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			 struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_STAGED || event == MGMT_LOAD_EV_STAGED_DIRECT) {
		run->in.staging = MGMT_LOAD_STAGE_OK;
		run->has_direct = event == MGMT_LOAD_EV_STAGED_DIRECT;
		run->state = MGMT_LOAD_RUN_SECTION;
		act->section = true;
		return;
	}
	if (event == MGMT_LOAD_EV_LINE_REFUSED)
		run->in.staging = MGMT_LOAD_STAGE_LINE_REFUSED;
	else if (event == MGMT_LOAD_EV_STICKY)
		run->in.staging = MGMT_LOAD_STAGE_STICKY;
	else if (event == MGMT_LOAD_EV_CONTEXT)
		run->in.staging = MGMT_LOAD_STAGE_CONTEXT;
	else if (event == MGMT_LOAD_EV_UNKNOWN)
		run->in.staging = MGMT_LOAD_STAGE_UNKNOWN;
	else
		return;
	end_staged(run, act);
}

static void step_section(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			 struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_SECTION_ABSENT || event == MGMT_LOAD_EV_SECTION_OK) {
		run->in.section = event == MGMT_LOAD_EV_SECTION_OK ? MGMT_LOAD_SECTION_OK
								   : MGMT_LOAD_SECTION_ABSENT;
		run->state = MGMT_LOAD_RUN_VALIDATING;
		act->commit = true;
	} else if (event == MGMT_LOAD_EV_SECTION_PARSE || event == MGMT_LOAD_EV_SECTION_ENGINE) {
		run->in.section = event == MGMT_LOAD_EV_SECTION_PARSE ? MGMT_LOAD_SECTION_PARSE
								      : MGMT_LOAD_SECTION_ENGINE;
		end_staged(run, act);
	}
}

/* The commit request's reports: from here on it holds the target and the op */
static void step_validating(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			    struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_VALID)
		run->state = MGMT_LOAD_RUN_DIFFING;
	else if (event == MGMT_LOAD_EV_INVALID) {
		run->in.valid = false;
		finish(run, act);
	}
}

static void step_diffing(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			 struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_DIFF_CHANGED)
		run->state = MGMT_LOAD_RUN_PREPARING;
	else if (event == MGMT_LOAD_EV_DIFF_EMPTY) {
		/* the commit ended without a backend: running goes over the candidate */
		run->in.diff_empty = true;
		accepted(run, act);
	}
}

static void step_preparing(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			   struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_PREPARED) {
		run->state = MGMT_LOAD_RUN_APPLYING;
		return;
	}
	if (event == MGMT_LOAD_EV_PREPARE_LOST_AFTER) {
		/* a problem, named at the end: the others still validate */
		run->in.prepare = MGMT_LOAD_PREPARE_LOST_AFTER;
		return;
	}
	if (event == MGMT_LOAD_EV_PREPARE_REFUSAL)
		run->in.prepare = MGMT_LOAD_PREPARE_REFUSAL;
	else if (event == MGMT_LOAD_EV_PREPARE_LOST_BEFORE)
		run->in.prepare = MGMT_LOAD_PREPARE_LOST_BEFORE;
	else if (event == MGMT_LOAD_EV_PREPARE_TIMEOUT)
		run->in.prepare = MGMT_LOAD_PREPARE_TIMEOUT;
	else
		return;
	finish(run, act);
}

static void step_applying(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			  struct mgmt_load_run_actions *act)
{
	if (event == MGMT_LOAD_EV_APPLY_ACK)
		run->in.apply = MGMT_LOAD_APPLY_ACK;
	else if (event == MGMT_LOAD_EV_APPLY_LOST)
		run->in.apply = MGMT_LOAD_APPLY_LOST;
	else if (event == MGMT_LOAD_EV_APPLY_TIMEOUT)
		run->in.apply = MGMT_LOAD_APPLY_TIMEOUT;
	else if (event == MGMT_LOAD_EV_APPLY_ERROR)
		run->in.apply = MGMT_LOAD_APPLY_ERROR;
	else
		return;
	accepted(run, act);
}

static void step_direct(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			struct mgmt_load_run_actions *act)
{
	if (event != MGMT_LOAD_EV_DIRECT_OK && event != MGMT_LOAD_EV_DIRECT_FAILS)
		return;
	run->in.direct = event == MGMT_LOAD_EV_DIRECT_OK ? MGMT_LOAD_DIRECT_OK
							 : MGMT_LOAD_DIRECT_FAILS;
	finish(run, act);
}

void mgmt_load_run_step(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			struct mgmt_load_run_actions *act)
{
	memset(act, 0, sizeof(*act));
	if (event == MGMT_LOAD_EV_SENDER_GONE) {
		sender_gone(run, act);
		return;
	}
	if (event == MGMT_LOAD_EV_TERMINATE) {
		terminate(run, act);
		return;
	}
	switch (run->state) {
	case MGMT_LOAD_RUN_IDLE:
	case MGMT_LOAD_RUN_OPEN:
	case MGMT_LOAD_RUN_BUSY:
		step_request(run, event, act);
		return;
	case MGMT_LOAD_RUN_ADMITTING:
		step_admission(run, event, act);
		return;
	case MGMT_LOAD_RUN_STAGING:
		step_staging(run, event, act);
		return;
	case MGMT_LOAD_RUN_SECTION:
		step_section(run, event, act);
		return;
	case MGMT_LOAD_RUN_VALIDATING:
		step_validating(run, event, act);
		return;
	case MGMT_LOAD_RUN_DIFFING:
		step_diffing(run, event, act);
		return;
	case MGMT_LOAD_RUN_PREPARING:
		step_preparing(run, event, act);
		return;
	case MGMT_LOAD_RUN_APPLYING:
	case MGMT_LOAD_RUN_APPLY_ENDS:
		step_applying(run, event, act);
		return;
	case MGMT_LOAD_RUN_DIRECT:
		step_direct(run, event, act);
		return;
	case MGMT_LOAD_RUN_ENDED:
	case MGMT_LOAD_RUN_STATE_COUNT:
		return;
	}
}

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

static const enum config_load_reason answer_reasons[MGMT_LOAD_REASON_COUNT] = {
	[MGMT_LOAD_REASON_NONE] = CONFIG_LOAD_REASON_NONE,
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

/* The answer's form of a name: [A-Za-z0-9._:-], 1 to CONFIG_LOAD_NAME_MAX */
static bool answer_name(const char *s, char *buf)
{
	size_t n = s ? strlen(s) : 0;

	if (!n || n > CONFIG_LOAD_NAME_MAX)
		return false;
	for (size_t i = 0; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && !strchr("._:-", s[i]))
			return false;
	memcpy(buf, s, n + 1);
	return true;
}

bool mgmt_load_answer(const struct mgmt_load_outcome *out, const struct mgmt_load_facts *facts,
		      struct config_load_answer *a)
{
	memset(a, 0, sizeof(*a));
	switch (out->answer) {
	case MGMT_LOAD_COMMITTED:
		a->kind = CONFIG_LOAD_ANSWER_COMMITTED;
		a->unchanged = out->unchanged;
		return true;
	case MGMT_LOAD_COMMITTED_WITH_PROBLEMS:
		a->kind = CONFIG_LOAD_ANSWER_WITH_PROBLEMS;
		a->unchanged = out->unchanged;
		break;
	case MGMT_LOAD_REFUSED:
		if (out->reason == MGMT_LOAD_REASON_NONE || out->reason >= MGMT_LOAD_REASON_COUNT)
			return false;
		a->kind = CONFIG_LOAD_ANSWER_REFUSED;
		a->reason = answer_reasons[out->reason];
		break;
	case MGMT_LOAD_BUSY:
		a->kind = CONFIG_LOAD_ANSWER_BUSY;
		/* the holder is required: one that does not fit is "unknown" */
		if (!answer_name(facts->holder, a->holder))
			memcpy(a->holder, "unknown", sizeof("unknown"));
		return true;
	case MGMT_LOAD_ANSWER_COUNT:
		return false;
	}
	if (out->names_line && facts->line <= CONFIG_LOAD_NUMBER_MAX)
		a->line = facts->line;
	if (out->names_engines || out->names_backends)
		for (unsigned int i = 0; i < facts->names && a->names < CONFIG_LOAD_NAMES_MAX; i++)
			if (answer_name(facts->name[i], a->name[a->names]))
				a->names++;
	return true;
}

bool mgmt_load_line_reserved(const char *text)
{
	const char *p = text;

	while (*p == ' ' || *p == '\t')
		p++;
	/* the classic executor runs `do LINE` in the enable node */
	if (!strncmp(p, "do", 2) && (p[2] == '\0' || p[2] == ' ' || p[2] == '\t'))
		return true;
	/* and takes "| " as a pipe action (lib/command.c, handle_pipe_action()) */
	return strstr(text, "| ") != NULL;
}

enum mgmt_load_line_class mgmt_load_line_class(const char *line)
{
	switch (config_load_frame_kind(line)) {
	case CONFIG_LOAD_KIND_BEGIN:
		return MGMT_LOAD_LINE_BEGIN;
	case CONFIG_LOAD_KIND_CHUNK:
		return MGMT_LOAD_LINE_CHUNK;
	case CONFIG_LOAD_KIND_SUBMIT:
		return MGMT_LOAD_LINE_SUBMIT;
	case CONFIG_LOAD_KIND_NONE:
		break;
	}
	for (const char *p = line; *p; p++)
		if (!isspace((unsigned char)*p))
			return MGMT_LOAD_LINE_OTHER;
	return MGMT_LOAD_LINE_BLANK;
}

enum mgmt_load_line_to mgmt_load_line_decide(bool enable, enum mgmt_load_vty_req req,
					     enum mgmt_load_line_class cls)
{
	bool frame = cls == MGMT_LOAD_LINE_BEGIN || cls == MGMT_LOAD_LINE_CHUNK ||
		     cls == MGMT_LOAD_LINE_SUBMIT;

	if (req == MGMT_LOAD_VTY_WAITING)
		return MGMT_LOAD_TO_HOLD;
	if (cls == MGMT_LOAD_LINE_BLANK)
		return MGMT_LOAD_TO_CLI;
	if (req == MGMT_LOAD_VTY_OPEN)
		return enable && frame ? MGMT_LOAD_TO_REQUEST : MGMT_LOAD_TO_DROP_CLI;
	if (!enable || !frame)
		return MGMT_LOAD_TO_CLI;
	return cls == MGMT_LOAD_LINE_BEGIN ? MGMT_LOAD_TO_NEW_REQUEST : MGMT_LOAD_TO_REFUSE;
}

bool mgmt_load_section_divider(const char *line, enum mgmt_load_mode mode, bool *replace)
{
	bool word;

	if (!yang_config_section_is_divider(line, &word))
		return false;
	*replace = word || mode == MGMT_LOAD_REPLACE;
	return true;
}

unsigned int mgmt_load_commit_events(const struct mgmt_load_commit_end *end,
				     enum mgmt_load_run_event *ev)
{
	static const enum mgmt_load_run_event prepare_ends[MGMT_LOAD_COMMIT_PREPARE_COUNT] = {
		[MGMT_LOAD_COMMIT_PREPARED] = MGMT_LOAD_EV_PREPARED,
		[MGMT_LOAD_COMMIT_REFUSED] = MGMT_LOAD_EV_PREPARE_REFUSAL,
		[MGMT_LOAD_COMMIT_LOST] = MGMT_LOAD_EV_PREPARE_LOST_BEFORE,
		[MGMT_LOAD_COMMIT_TIMEOUT] = MGMT_LOAD_EV_PREPARE_TIMEOUT,
	};
	static const enum mgmt_load_run_event apply_ends[MGMT_LOAD_APPLY_COUNT] = {
		[MGMT_LOAD_APPLY_ACK] = MGMT_LOAD_EV_APPLY_ACK,
		[MGMT_LOAD_APPLY_LOST] = MGMT_LOAD_EV_APPLY_LOST,
		[MGMT_LOAD_APPLY_TIMEOUT] = MGMT_LOAD_EV_APPLY_TIMEOUT,
		[MGMT_LOAD_APPLY_ERROR] = MGMT_LOAD_EV_APPLY_ERROR,
	};
	unsigned int n = 0;

	if (!end->valid) {
		ev[n++] = MGMT_LOAD_EV_INVALID;
		return n;
	}
	ev[n++] = MGMT_LOAD_EV_VALID;
	if (!end->changed) {
		ev[n++] = MGMT_LOAD_EV_DIFF_EMPTY;
		return n;
	}
	ev[n++] = MGMT_LOAD_EV_DIFF_CHANGED;
	if (end->lost_validated)
		ev[n++] = MGMT_LOAD_EV_PREPARE_LOST_AFTER;
	ev[n++] = prepare_ends[end->prepare];
	if (end->prepare == MGMT_LOAD_COMMIT_PREPARED)
		ev[n++] = apply_ends[end->apply];
	return n;
}

struct mgmt_load_backends mgmt_load_commit_named(const struct mgmt_load_commit_end *end,
						 const struct mgmt_load_outcome *out)
{
	if (!out->names_backends)
		return (struct mgmt_load_backends){};
	return out->answer == MGMT_LOAD_REFUSED ? end->refusers : end->problems;
}

/* ------------------------------------------------------------------ */
/* The direct lines                                                    */
/* ------------------------------------------------------------------ */

void mgmt_load_direct_init(struct mgmt_load_direct_walk *d)
{
	memset(d, 0, sizeof(*d));
}

bool mgmt_load_direct_next(struct mgmt_load_direct_walk *d, enum mgmt_stage_node effect)
{
	if (!d->failed)
		return true;
	switch (effect) {
	case MGMT_STAGE_NODE_ENTER:
		/* a block that was not entered: its lines and its exit do not run */
		d->skipped++;
		return false;
	case MGMT_STAGE_NODE_EXIT:
		if (d->skipped) {
			d->skipped--;
			return false;
		}
		/* the exit of a block that was entered */
		return d->open > 0;
	case MGMT_STAGE_NODE_NONE:
	case MGMT_STAGE_NODE_COUNT:
		break;
	}
	return false;
}

void mgmt_load_direct_ran(struct mgmt_load_direct_walk *d, enum mgmt_stage_node effect, bool ok)
{
	switch (effect) {
	case MGMT_STAGE_NODE_ENTER:
		/* an opening line that failed entered nothing: its exit is not owed */
		if (ok)
			d->open++;
		else
			d->skipped++;
		break;
	case MGMT_STAGE_NODE_EXIT:
		/* an exit leaves its block, whatever it said */
		if (d->open)
			d->open--;
		break;
	case MGMT_STAGE_NODE_NONE:
	case MGMT_STAGE_NODE_COUNT:
		break;
	}
	if (!ok)
		d->failed = true;
}
