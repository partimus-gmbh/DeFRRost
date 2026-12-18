// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The receiver of configuration load requests on mgmtd's vty
 * (mgmtd/mgmt_load_rx.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "lib/config_load.h"
#include "model_driven.h"
#include "northbound.h"
#include "typesafe.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_fe_adapter.h"
#include "mgmtd/mgmt_load_run.h"
#include "mgmtd/mgmt_load_rx.h"
#include "mgmtd/mgmt_memory.h"
#include "mgmtd/mgmt_owner.h"
#include "mgmtd/mgmt_stage_lines.h"
#include "mgmtd/mgmt_startup.h"
#include "mgmtd/mgmt_txn.h"

DEFINE_MTYPE_STATIC(MGMTD, MGMTD_LOAD, "configuration load request");

#define LOAD_QUEUE (MGMT_LOAD_COMMIT_EVENTS_MAX + 4)

PREDECL_DLIST(load_reqs);

struct mgmt_load_req {
	struct load_reqs_item link;
	struct vty *vty; /* the sender's, NULL once it went */
	uint64_t session_id;
	uint64_t txn_id; /* the op's transaction, once admitted */

	struct config_load_rx rx;
	struct mgmt_load_run run;
	struct event *t_idle;

	/* the events still to step, in their order */
	enum mgmt_load_run_event queue[LOAD_QUEUE];
	unsigned int first, count;
	bool driving;

	/* a frame of the sender runs: the answer is its output, its code here */
	int *frame_code;
	bool suspended; /* the sender waits for the answer of its submit */

	struct nb_config *target; /* the run's, until a commit request takes it */
	const uint8_t *section;	  /* in rx.payload */
	size_t section_len;
	bool section_divider; /* its divider is one */
	bool section_replace; /* it replaces the model-driven engine */
	struct mgmt_stage_outcome staged;
	struct mgmt_load_commit_end end;

	/* what the answer names and tells */
	unsigned long line;
	char *why;	    /* why the load was refused or had problems */
	unsigned int dirty; /* the engines of the candidate that differ */
	char holder[CONFIG_LOAD_NAME_MAX + 1];
};

DECLARE_DLIST(load_reqs, struct mgmt_load_req, link);

static struct load_reqs_head load_reqs = INIT_DLIST(load_reqs);

static void req_drive(struct mgmt_load_req *req);

static void req_push(struct mgmt_load_req *req, enum mgmt_load_run_event event)
{
	assert(req->count < LOAD_QUEUE);
	req->queue[(req->first + req->count++) % LOAD_QUEUE] = event;
}

static struct mgmt_load_req *req_by_txn(uint64_t txn_id)
{
	struct mgmt_load_req *req;

	frr_each (load_reqs, &load_reqs, req)
		if (req->txn_id == txn_id)
			return req;
	return NULL;
}

static void req_why(struct mgmt_load_req *req, const char *text)
{
	XFREE(MTYPE_MGMTD_LOAD, req->why);
	if (text && *text)
		req->why = XSTRDUP(MTYPE_MGMTD_LOAD, text);
}

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

/* Who keeps the load out, as a token of the answer */
static void holder_token(const struct mgmt_owner_answer *answer, char *buf, size_t size)
{
	switch (answer->holder) {
	case MGMT_OWNER_HOLDER_SESSION:
		snprintfrr(buf, size, "session:%" PRIu64, answer->holder_id);
		return;
	case MGMT_OWNER_HOLDER_OP:
		snprintfrr(buf, size, "%s:%" PRIu64,
			   answer->holder_origin == MGMT_OWNER_LOAD ? "load" : "commit",
			   answer->holder_id);
		return;
	case MGMT_OWNER_HOLDER_INIT:
		strlcpy(buf, "init", size);
		return;
	case MGMT_OWNER_HOLDER_READ:
		strlcpy(buf, "read", size);
		return;
	case MGMT_OWNER_HOLDER_NONE:
		break;
	}
	strlcpy(buf, "mgmtd", size);
}

/* Text of several lines, each behind @prefix, to the sender or the log */
static void tell_text(struct vty *vty, const char *prefix, const char *text)
{
	const char *p = text, *nl;
	int len;

	while (p && *p) {
		nl = strchr(p, '\n');
		len = nl ? (int)(nl - p) : (int)strlen(p);
		if (vty)
			vty_out(vty, "%% %s%.*s\n", prefix, len, p);
		else
			zlog_notice("Configuration load: %s%.*s", prefix, len, p);
		p = nl ? nl + 1 : NULL;
	}
}

static int answer_code(const struct config_load_answer *a)
{
	switch (a->kind) {
	case CONFIG_LOAD_ANSWER_COMMITTED:
		return CMD_SUCCESS;
	case CONFIG_LOAD_ANSWER_WITH_PROBLEMS:
	case CONFIG_LOAD_ANSWER_BUSY:
		return CMD_WARNING;
	case CONFIG_LOAD_ANSWER_REFUSED:
	case CONFIG_LOAD_ANSWER_KIND_COUNT:
		break;
	}
	return CMD_WARNING_CONFIG_FAILED;
}

static void answer_busy(struct mgmt_load_req *req)
{
	struct config_load_answer a = { .kind = CONFIG_LOAD_ANSWER_BUSY };
	char line[CONFIG_LOAD_ANSWER_MAX];

	strlcpy(a.holder, req->holder, sizeof(a.holder));
	if (!config_load_answer_encode(&a, line))
		strlcpy(line, CONFIG_LOAD_WORD_ANSWER " busy holder=mgmtd", sizeof(line));
	/* only the submit of a sender is answered busy */
	assert(req->vty && req->frame_code);
	vty_out(req->vty, "%s\n", line);
	*req->frame_code = CMD_WARNING;
}

/*
 * The end of a request, from every path that ends it: the run's outcome is
 * final, the target and the op are released (by the run's actions or the
 * commit's end before this). The session's hold of the op's transaction
 * goes, the startup gate hears the outcome, then the answer: the notes and
 * the answer line to the sender, or to the log. The record goes last.
 */
static void req_finish(struct mgmt_load_req *req)
{
	const struct mgmt_load_outcome *out = &req->run.outcome;
	const char *names[CONFIG_LOAD_NAMES_MAX];
	char name_buf[CONFIG_LOAD_NAMES_MAX][CONFIG_LOAD_NAME_MAX + 1];
	struct mgmt_load_facts facts = { .line = req->line, .name = names, .holder = req->holder };
	struct vty *vty = (req->frame_code || req->suspended) ? req->vty : NULL;
	struct mgmt_stage_note *note;
	struct config_load_answer a;
	char line[CONFIG_LOAD_ANSWER_MAX];
	char prefix[32];
	int code;

	if (out->tell != MGMT_LOAD_TELL_REPLY)
		vty = NULL;

	if (out->names_engines) {
		enum cli_engine engine;

		FOREACH_CLI_ENGINE (engine)
			if ((req->dirty & CLI_ENGINE_BIT(engine)) &&
			    facts.names < CONFIG_LOAD_NAMES_MAX)
				names[facts.names++] = cli_engine_name(engine);
	} else if (out->names_backends) {
		struct mgmt_load_backends b = mgmt_load_commit_named(&req->end, out);

		for (mgmt_be_client_id_t id = 0; id < 64 && facts.names < CONFIG_LOAD_NAMES_MAX;
		     id++) {
			if (!(b.ids & (1ull << id)))
				continue;
			snprintfrr(name_buf[facts.names], sizeof(name_buf[0]), "%pMBI", &id);
			names[facts.names] = name_buf[facts.names];
			facts.names++;
		}
		if (b.mgmtd && facts.names < CONFIG_LOAD_NAMES_MAX)
			names[facts.names++] = "mgmtd";
	}

	if (req->txn_id)
		mgmt_fe_vty_op_done(req->session_id, req->txn_id);

	/* the vty may close in the resume below: it no longer leads here */
	if (req->vty)
		req->vty->mgmt_load_req = NULL;

	/* the gate hears the request's end before the sender: it may look at once */
	mgmt_startup_load_ended(out->gate);

	darr_foreach_p (req->staged.notes, note) {
		snprintfrr(prefix, sizeof(prefix), "line %u: ", note->number);
		tell_text(vty, prefix, note->text);
	}
	if (out->answer != MGMT_LOAD_COMMITTED || req->line) {
		if (req->line)
			snprintfrr(prefix, sizeof(prefix), "line %lu: ", req->line);
		tell_text(vty, req->line ? prefix : "", req->why);
	}

	if (!mgmt_load_answer(out, &facts, &a) || !config_load_answer_encode(&a, line)) {
		a.kind = CONFIG_LOAD_ANSWER_REFUSED;
		strlcpy(line, CONFIG_LOAD_WORD_ANSWER " refused reason=request", sizeof(line));
	}
	code = answer_code(&a);
	/*
	 * The log first, for every request: a sender whose connection closes
	 * before the answer cannot tell whether the load committed, it looks
	 * here. Nothing is undone for an answer that is lost.
	 */
	zlog_notice("Configuration load of session-id %" PRIu64 " txn-id %" PRIu64 " ended: %s",
		    req->session_id, req->txn_id, line);
	if (vty) {
		vty_out(vty, "%s\n", line);
		if (req->frame_code)
			*req->frame_code = code;
		else
			vty_resume_response(vty, code);
	}

	event_cancel(&req->t_idle);
	if (req->target)
		nb_config_free(req->target);
	mgmt_stage_outcome_fini(&req->staged);
	config_load_rx_reset(&req->rx);
	XFREE(MTYPE_MGMTD_LOAD, req->why);
	load_reqs_del(&load_reqs, req);
	XFREE(MTYPE_MGMTD_LOAD, req);
}

/* ------------------------------------------------------------------ */
/* The actions                                                         */
/* ------------------------------------------------------------------ */

static void load_idle(struct event *event)
{
	struct mgmt_load_req *req = EVENT_ARG(event);

	req_push(req, MGMT_LOAD_EV_IDLE);
	req_drive(req);
}

static void act_admit(struct mgmt_load_req *req)
{
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_COMMIT,
		.session = req->session_id,
		.origin = MGMT_OWNER_LOAD,
		/* the load commits both engines: changes not committed would be lost */
		.dirty = mgmt_ds_candidate_differs(MGMT_OWNER_ENGINES_ALL),
	};
	struct mgmt_owner_effects effects = {};
	struct mgmt_owner_answer answer;

	mgmt_fe_vty_op_step(req->session_id, &event, &answer, &effects);
	/* origin LOAD puts nothing back */
	mgmt_ds_owner_apply(&effects, NULL, false, NULL);
	if (answer.verdict == MGMT_OWNER_ADMIT) {
		req->txn_id = event.txn;
		req_push(req, MGMT_LOAD_EV_GRANTED);
	} else if (answer.verdict == MGMT_OWNER_REFUSED && answer.reason == MGMT_OWNER_DIRTY) {
		req->dirty = answer.engines;
		req_push(req, MGMT_LOAD_EV_DIRTY);
	} else if (answer.verdict == MGMT_OWNER_REFUSED && answer.reason == MGMT_OWNER_TERMINATING) {
		req_push(req, MGMT_LOAD_EV_TERMINATING);
	} else {
		/* contention, or the session's own commit: the sender retries */
		holder_token(&answer, req->holder, sizeof(req->holder));
		req_push(req, MGMT_LOAD_EV_BUSY);
	}
}

static enum mgmt_load_run_event staged_event(const struct mgmt_stage_outcome *o)
{
	switch (o->staging) {
	case MGMT_LOAD_STAGE_OK:
		return darr_len(o->direct) ? MGMT_LOAD_EV_STAGED_DIRECT : MGMT_LOAD_EV_STAGED;
	case MGMT_LOAD_STAGE_LINE_REFUSED:
		return MGMT_LOAD_EV_LINE_REFUSED;
	case MGMT_LOAD_STAGE_STICKY:
		return MGMT_LOAD_EV_STICKY;
	case MGMT_LOAD_STAGE_CONTEXT:
		return MGMT_LOAD_EV_CONTEXT;
	case MGMT_LOAD_STAGE_UNKNOWN:
	case MGMT_LOAD_STAGE_COUNT:
		break;
	}
	return MGMT_LOAD_EV_UNKNOWN;
}

/*
 * The classic lines of the payload into a new target: empty on replace, a
 * copy of running on merge. A line the classic executor does not take as
 * configuration refuses the load before staging.
 */
static void act_stage(struct mgmt_load_req *req)
{
	struct mgmt_stage_input *lines = NULL, *in;
	struct config_load_record rec;
	struct config_load_iter it;
	unsigned long reserved = 0;

	req->target = req->run.in.mode == MGMT_LOAD_REPLACE
			      ? nb_config_new(NULL)
			      : nb_config_dup(mgmt_ds_get_nb_config(
					mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_RUNNING)));

	config_load_iter_init(&it, req->rx.payload, req->rx.len);
	while (config_load_iter_next(&it, &rec) == 1) {
		if (rec.kind == CONFIG_LOAD_RECORD_SECTION) {
			char *divider = asprintfrr(MTYPE_MGMTD_LOAD, "%.*s", (int)rec.text_len,
						   rec.text);

			req->section = rec.section;
			req->section_len = rec.section_len;
			req->section_divider = mgmt_load_section_divider(divider, req->run.in.mode,
									 &req->section_replace);
			XFREE(MTYPE_MGMTD_LOAD, divider);
			break;
		}
		in = darr_append(lines);
		in->number = rec.number;
		in->text = asprintfrr(MTYPE_MGMTD_LOAD, "%.*s", (int)rec.text_len, rec.text);
		in->written_exit = rec.kind == CONFIG_LOAD_RECORD_EXIT;
		if (!reserved && !in->written_exit && mgmt_load_line_reserved(in->text)) {
			reserved = rec.number;
			req_why(req, "a do line or a pipe action is no configuration");
		}
	}

	if (reserved) {
		req->line = reserved;
		req_push(req, MGMT_LOAD_EV_LINE_REFUSED);
	} else {
		mgmt_stage_lines(req->target, lines, darr_len(lines), &req->staged);
		if (req->staged.staging != MGMT_LOAD_STAGE_OK) {
			req->line = req->staged.refused_line;
			req_why(req, req->staged.refused_text);
		}
		req_push(req, staged_event(&req->staged));
	}
	darr_foreach_p (lines, in)
		XFREE(MTYPE_MGMTD_LOAD, *(char **)&in->text);
	darr_free(lines);
}

/*
 * The YANG section into the model-driven engine of the target: it replaces
 * the engine when its divider or the load's mode says replace, else it
 * merges into it. The classic engine stays as the lines made it.
 */
static void act_section(struct mgmt_load_req *req)
{
	const enum cli_engine md = CLI_ENGINE_MD;
	struct lyd_node *tree, *merged;
	char errmsg[BUFSIZ];
	char *text;
	int ret;

	if (!req->section) {
		req_push(req, MGMT_LOAD_EV_SECTION_ABSENT);
		return;
	}
	if (!req->section_divider) {
		req_why(req, "The YANG section's divider is not \"" YANG_CONFIG_SECTION_DIVIDER
			     "\" or \"" YANG_CONFIG_SECTION_DIVIDER " " YANG_CONFIG_SECTION_REPLACE
			     "\"");
		req_push(req, MGMT_LOAD_EV_SECTION_PARSE);
		return;
	}
	/* the parser reads up to a NUL */
	text = asprintfrr(MTYPE_MGMTD_LOAD, "%.*s", (int)req->section_len,
			  (const char *)req->section);
	ret = mgmt_md_config_parse(text, req->section_len, "The YANG section", &tree, errmsg,
				   sizeof(errmsg));
	XFREE(MTYPE_MGMTD_LOAD, text);
	if (ret) {
		req_why(req, errmsg);
		req_push(req, MGMT_LOAD_EV_SECTION_PARSE);
		return;
	}
	if (req->section_replace) {
		yang_dnode_replace_engine(&req->target->dnode, tree, md);
		req_push(req, MGMT_LOAD_EV_SECTION_OK);
		return;
	}
	merged = yang_dnode_dup_engine(req->target->dnode, md);
	if (tree && yang_config_merge(&merged, yang_dnode_dup(tree), LYD_MERGE_DESTRUCT)) {
		lyd_free_all(tree);
		lyd_free_all(merged);
		req_why(req, "The YANG section does not merge into the configuration");
		req_push(req, MGMT_LOAD_EV_SECTION_ENGINE);
		return;
	}
	lyd_free_all(tree);
	yang_dnode_replace_engine(&req->target->dnode, merged, md);
	req_push(req, MGMT_LOAD_EV_SECTION_OK);
}

static const struct mgmt_txn_load_hooks load_hooks;

/* The commit request takes the target and the op: its end comes by the hooks */
static void act_commit(struct mgmt_load_req *req)
{
	struct nb_config *target = req->target;
	uint64_t txn_id = mgmt_fe_vty_op_take(req->session_id);

	assert(txn_id == req->txn_id);
	req->target = NULL;
	mgmt_txn_send_load_commit(txn_id, 0, target, mgmt_ds_owner()->op.engines, &load_hooks);
}

/*
 * The direct lines, in their order, on a vty of their own: process state
 * only. After a line fails only the exits of the blocks that were entered
 * run (mgmt_load_direct_next()): the answer tells the first failure.
 */
static void act_direct(struct mgmt_load_req *req)
{
	struct nb_config *scratch = nb_config_new(NULL);
	struct vty *vty = vty_stage_new(scratch);
	struct mgmt_load_direct_walk walk;
	struct mgmt_stage_direct *direct;
	char *said;
	int ret;

	mgmt_load_direct_init(&walk);
	darr_foreach_p (req->staged.direct, direct) {
		if (!mgmt_load_direct_next(&walk, direct->effect))
			continue;
		vty->node = direct->node;
		ret = cmd_execute(vty, direct->text, NULL, 0);
		said = buffer_getstr(vty->obuf);
		buffer_reset(vty->obuf);
		mgmt_load_direct_ran(&walk, direct->effect, ret == CMD_SUCCESS);
		if (ret != CMD_SUCCESS && !req->line) {
			req->line = direct->number;
			req_why(req, said && *said ? said : "the line failed");
		}
		XFREE(MTYPE_TMP, said);
	}
	vty_stage_free(&vty);
	nb_config_free(scratch);
	req_push(req, walk.failed ? MGMT_LOAD_EV_DIRECT_FAILS : MGMT_LOAD_EV_DIRECT_OK);
}

/* Do what a step says, in its order. false: the request ended and is gone. */
static bool req_act(struct mgmt_load_req *req, const struct mgmt_load_run_actions *a)
{
	if (a->cancel_idle)
		event_cancel(&req->t_idle);
	if (a->arm_idle)
		event_add_timer(mm->master, load_idle, req, MGMT_LOAD_IDLE_SEC, &req->t_idle);
	if (a->admit)
		act_admit(req);
	if (a->answer_busy)
		answer_busy(req);
	if (a->stage)
		act_stage(req);
	if (a->section)
		act_section(req);
	if (a->commit)
		act_commit(req);
	if (a->free_target && req->target) {
		nb_config_free(req->target);
		req->target = NULL;
	}
	if (a->end_op)
		mgmt_fe_vty_op_unsent(req->session_id);
	if (a->end_apply) {
		/* the commit's end comes by its hook, into the queue */
		bool ended = mgmt_txn_end_apply(req->txn_id);

		assert(ended);
	}
	if (a->run_direct)
		act_direct(req);
	if (a->finish) {
		req_finish(req);
		return false;
	}
	return true;
}

/*
 * Step the run through the queued events. A commit may end within the
 * action that starts it: its hooks queue its events, this loop takes them.
 */
static void req_drive(struct mgmt_load_req *req)
{
	struct mgmt_load_run_actions a;
	enum mgmt_load_run_event event;

	if (req->driving)
		return;
	req->driving = true;
	while (req->count) {
		event = req->queue[req->first];
		req->first = (req->first + 1) % LOAD_QUEUE;
		req->count--;
		mgmt_load_run_step(&req->run, event, &a);
		if (!req_act(req, &a))
			return;
	}
	req->driving = false;
}

/* ------------------------------------------------------------------ */
/* The commit's hooks                                                  */
/* ------------------------------------------------------------------ */

static void load_prepared(uint64_t txn_id, const struct mgmt_load_commit_end *sofar)
{
	struct mgmt_load_req *req = req_by_txn(txn_id);
	enum mgmt_load_run_event ev[MGMT_LOAD_COMMIT_EVENTS_MAX];
	unsigned int n, i;

	if (!req)
		return;
	/* the events up to PREPARED: from here a sender that goes, goes after it */
	n = mgmt_load_commit_events(sofar, ev);
	for (i = 0; i < n; i++) {
		req_push(req, ev[i]);
		if (ev[i] == MGMT_LOAD_EV_PREPARED)
			break;
	}
	req_drive(req);
}

static void load_ended(uint64_t txn_id, const struct mgmt_load_commit_end *end, const char *text)
{
	struct mgmt_load_req *req = req_by_txn(txn_id);
	enum mgmt_load_run_event ev[MGMT_LOAD_COMMIT_EVENTS_MAX];
	unsigned int n, i;

	/* mgmtd ended the load before: nothing waits for this commit */
	if (!req)
		return;
	req->end = *end;
	if (!end->valid || end->prepare != MGMT_LOAD_COMMIT_PREPARED ||
	    end->apply != MGMT_LOAD_APPLY_ACK || end->lost_validated)
		req_why(req, text);
	n = mgmt_load_commit_events(end, ev);
	for (i = 0; i < n; i++)
		req_push(req, ev[i]);
	req_drive(req);
}

static const struct mgmt_txn_load_hooks load_hooks = {
	.prepared = load_prepared,
	.ended = load_ended,
};

/* ------------------------------------------------------------------ */
/* The sender's vty                                                    */
/* ------------------------------------------------------------------ */

static struct mgmt_load_req *req_new(struct vty *vty, enum mgmt_load_mode mode, bool run_direct)
{
	struct mgmt_load_req *req = XCALLOC(MTYPE_MGMTD_LOAD, sizeof(*req));

	req->vty = vty;
	req->session_id = vty->mgmt_session_id;
	config_load_rx_init(&req->rx);
	mgmt_load_run_init(&req->run, mode, run_direct);
	load_reqs_add_tail(&load_reqs, req);
	vty->mgmt_load_req = req;
	return req;
}

/* A frame: the codec takes it, the run steps. The answer is its output. */
static int load_frame(struct vty *vty, enum mgmt_load_run_event taken, int argc,
		      struct cmd_token *argv[])
{
	struct mgmt_load_req *req = vty->mgmt_load_req;
	enum config_load_rx_event rx;
	int code = CMD_SUCCESS;
	char *rest = argv_concat(argv, argc, 1);
	char *line = asprintfrr(MTYPE_TMP, "%s %s", argv[0]->arg, rest);

	XFREE(MTYPE_TMP, rest);
	if (!req)
		/* the mode is the begin's: the run reads it at staging */
		req = req_new(vty, MGMT_LOAD_REPLACE, false);
	rx = config_load_rx_frame(&req->rx, line);
	XFREE(MTYPE_TMP, line);
	/* the session's workflow admits the request at its begin word */
	if (rx == CONFIG_LOAD_RX_TAKEN && taken == MGMT_LOAD_EV_BEGIN) {
		const char *why = vty_mgmt_workflow_refusal(vty, MGMT_WORKFLOW_REQUEST);

		if (why) {
			req_why(req, why);
			taken = MGMT_LOAD_EV_WORKFLOW;
		}
	}
	if (rx == CONFIG_LOAD_RX_TAKEN && taken == MGMT_LOAD_EV_BEGIN)
		mgmt_load_run_init(&req->run,
				   req->rx.mode == CONFIG_LOAD_MERGE ? MGMT_LOAD_MERGE
								     : MGMT_LOAD_REPLACE,
				   req->rx.direct == CONFIG_LOAD_DIRECT_RUN);
	req_push(req, rx == CONFIG_LOAD_RX_TAKEN      ? taken
		      : rx == CONFIG_LOAD_RX_COMPLETE ? MGMT_LOAD_EV_SUBMIT
						      : MGMT_LOAD_EV_MALFORMED);
	req->frame_code = &code;
	req_drive(req);
	if (vty->mgmt_load_req != req)
		return code;
	req->frame_code = NULL;
	if (req->run.state >= MGMT_LOAD_RUN_ADMITTING && req->run.state != MGMT_LOAD_RUN_BUSY) {
		/* the commit runs: its end answers */
		req->suspended = true;
		return CMD_SUSPEND;
	}
	return code;
}

DEFUN_HIDDEN(load_begin, load_begin_cmd, CONFIG_LOAD_WORD_BEGIN " LINE...",
	     "Begin a configuration load request\n"
	     "The mode and whether its direct lines run\n")
{
	return load_frame(vty, MGMT_LOAD_EV_BEGIN, argc, argv);
}

DEFUN_HIDDEN(load_chunk, load_chunk_cmd, CONFIG_LOAD_WORD_CHUNK " LINE...",
	     "A chunk of a configuration load request\n"
	     "Its number and its data\n")
{
	return load_frame(vty, MGMT_LOAD_EV_CHUNK, argc, argv);
}

DEFUN_HIDDEN(load_submit, load_submit_cmd, CONFIG_LOAD_WORD_SUBMIT " LINE...",
	     "Submit a configuration load request\n"
	     "Its length and digest\n")
{
	return load_frame(vty, MGMT_LOAD_EV_SUBMIT, argc, argv);
}

/*
 * A frame the CLI would not hand over as sent (mgmt_load_frame_line()):
 * the request, or a new one, ends refused as malformed, answered here.
 */
static void load_frame_refused(struct vty *vty)
{
	struct mgmt_load_req *req = vty->mgmt_load_req;
	int code = CMD_SUCCESS;

	if (!req)
		req = req_new(vty, MGMT_LOAD_REPLACE, false);
	req_why(req, "a frame of a load request is sent whole, without a pipe action");
	req_push(req, MGMT_LOAD_EV_MALFORMED);
	req->frame_code = &code;
	req_drive(req);
	assert(vty->mgmt_load_req != req);
}

/*
 * Every line of mgmtd's vty. A frame that is not whole refuses its
 * request and does not run. With a request: a frame goes to its word,
 * another command drops a request that is not submitted and runs. While
 * the sender waits for the answer nothing runs.
 */
static bool load_line(struct vty *vty, const char *line)
{
	struct mgmt_load_req *req = vty->mgmt_load_req;
	bool frame, whole;

	if (req && req->suspended) {
		vty_out(vty,
			"%% A configuration load waits for its answer: this command did not run\n");
		return false;
	}
	frame = mgmt_load_frame_line(line, &whole);
	if (frame && !whole) {
		load_frame_refused(vty);
		return false;
	}
	if (!req)
		return true;
	while (isspace((unsigned char)*line))
		line++;
	if (!*line || frame)
		return true;
	config_load_rx_other(&req->rx);
	req_push(req, MGMT_LOAD_EV_OTHER);
	req_drive(req);
	return true;
}

void mgmt_load_rx_vty_gone(struct vty *vty)
{
	struct mgmt_load_req *req = vty->mgmt_load_req;

	if (!req)
		return;
	vty->mgmt_load_req = NULL;
	req->vty = NULL;
	req->suspended = false;
	req_push(req, MGMT_LOAD_EV_SENDER_GONE);
	req_drive(req);
}

void mgmt_load_rx_terminate(void)
{
	struct mgmt_load_req *req;

	frr_each_safe (load_reqs, &load_reqs, req) {
		req_push(req, MGMT_LOAD_EV_TERMINATE);
		req_drive(req);
	}
}

void mgmt_load_rx_init(void)
{
	install_element(ENABLE_NODE, &load_begin_cmd);
	install_element(ENABLE_NODE, &load_chunk_cmd);
	install_element(ENABLE_NODE, &load_submit_cmd);
	vty_load_line_mgmt_cb = load_line;
}
