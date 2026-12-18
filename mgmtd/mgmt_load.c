// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of a configuration load in mgmtd, without I/O
 * (mgmtd/mgmt_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_load.h"
#include "mgmtd/mgmt_owner.h"

static void refuse(struct mgmt_load_outcome *out, enum mgmt_load_stage stage,
		   enum mgmt_load_reason reason)
{
	out->stage = stage;
	out->answer = MGMT_LOAD_REFUSED;
	out->reason = reason;
	out->gate = MGMT_GATE_REFUSED;
}

/* Before the submit: no op, no target, nobody was asked */
static void decide_request(const struct mgmt_load_input *in, struct mgmt_load_outcome *out)
{
	switch (in->request) {
	case MGMT_LOAD_REQ_MALFORMED:
		refuse(out, MGMT_LOAD_AT_REQUEST, MGMT_LOAD_REASON_MALFORMED);
		break;
	case MGMT_LOAD_REQ_IDLE:
		refuse(out, MGMT_LOAD_AT_REQUEST, MGMT_LOAD_REASON_IDLE);
		out->gate = MGMT_GATE_DROPPED;
		break;
	case MGMT_LOAD_REQ_WORKFLOW:
		refuse(out, MGMT_LOAD_AT_REQUEST, MGMT_LOAD_REASON_WORKFLOW);
		break;
	case MGMT_LOAD_REQ_SENDER_GONE:
	case MGMT_LOAD_REQ_COMPLETE:
	case MGMT_LOAD_REQ_COUNT:
		refuse(out, MGMT_LOAD_AT_REQUEST, MGMT_LOAD_REASON_SENDER_GONE);
		out->gate = MGMT_GATE_DROPPED;
		out->tell = MGMT_LOAD_TELL_LOG;
		break;
	}
}

/* false: mgmt_owner did not admit the load's op */
static bool decide_admission(const struct mgmt_load_input *in, struct mgmt_load_outcome *out)
{
	switch (in->admission) {
	case MGMT_LOAD_ADM_GRANTED:
		return true;
	case MGMT_LOAD_ADM_BUSY:
		/* the sender retries: the request has not ended, the gate hears nothing */
		out->stage = MGMT_LOAD_AT_ADMISSION;
		out->answer = MGMT_LOAD_BUSY;
		out->names_holder = true;
		break;
	case MGMT_LOAD_ADM_DIRTY:
		refuse(out, MGMT_LOAD_AT_ADMISSION, MGMT_LOAD_REASON_DIRTY);
		out->names_engines = true;
		break;
	case MGMT_LOAD_ADM_TERMINATING:
	case MGMT_LOAD_ADM_COUNT:
		refuse(out, MGMT_LOAD_AT_ADMISSION, MGMT_LOAD_REASON_TERMINATING);
		break;
	}
	return false;
}

/* false: the target is refused before the apply decision, it is freed */
static bool decide_target(const struct mgmt_load_input *in, struct mgmt_load_outcome *out)
{
	static const enum mgmt_load_reason staging[MGMT_LOAD_STAGE_COUNT] = {
		[MGMT_LOAD_STAGE_LINE_REFUSED] = MGMT_LOAD_REASON_LINE,
		[MGMT_LOAD_STAGE_STICKY] = MGMT_LOAD_REASON_STICKY,
		[MGMT_LOAD_STAGE_CONTEXT] = MGMT_LOAD_REASON_CONTEXT,
		[MGMT_LOAD_STAGE_UNKNOWN] = MGMT_LOAD_REASON_UNKNOWN,
	};

	out->data = MGMT_LOAD_DATA_FREE_TARGET;
	if (in->staging != MGMT_LOAD_STAGE_OK) {
		refuse(out, MGMT_LOAD_AT_STAGING,
		       in->staging < MGMT_LOAD_STAGE_COUNT ? staging[in->staging]
							   : MGMT_LOAD_REASON_LINE);
		out->names_line = true;
		return false;
	}
	if (in->section == MGMT_LOAD_SECTION_PARSE) {
		refuse(out, MGMT_LOAD_AT_SECTION, MGMT_LOAD_REASON_SECTION_PARSE);
		return false;
	}
	if (in->section != MGMT_LOAD_SECTION_ABSENT && in->section != MGMT_LOAD_SECTION_OK) {
		refuse(out, MGMT_LOAD_AT_SECTION, MGMT_LOAD_REASON_SECTION_ENGINE);
		return false;
	}
	if (!in->valid) {
		refuse(out, MGMT_LOAD_AT_VALIDATION, MGMT_LOAD_REASON_VALIDATION);
		return false;
	}
	return true;
}

/*
 * The transaction of a target that differs from running. false: refused
 * before PREPARED. Once PREPARED, the target is running: a backend that
 * went after it validated, or misses the apply's bound, is a problem named
 * in the answer, no refusal.
 */
static bool decide_commit(const struct mgmt_load_input *in, struct mgmt_load_outcome *out,
			  bool *problems)
{
	switch (in->prepare) {
	case MGMT_LOAD_PREPARE_OK:
		break;
	case MGMT_LOAD_PREPARE_LOST_AFTER:
		*problems = true;
		break;
	case MGMT_LOAD_PREPARE_REFUSAL:
		refuse(out, MGMT_LOAD_AT_PREPARE, MGMT_LOAD_REASON_BACKEND_REFUSED);
		out->names_backends = true;
		return false;
	case MGMT_LOAD_PREPARE_LOST_BEFORE:
		refuse(out, MGMT_LOAD_AT_PREPARE, MGMT_LOAD_REASON_BACKEND_LOST);
		out->names_backends = true;
		return false;
	case MGMT_LOAD_PREPARE_TIMEOUT:
	case MGMT_LOAD_PREPARE_COUNT:
		refuse(out, MGMT_LOAD_AT_PREPARE, MGMT_LOAD_REASON_VALIDATE_TIMEOUT);
		out->names_backends = true;
		return false;
	}
	out->stage = MGMT_LOAD_AT_APPLY;
	out->data = MGMT_LOAD_DATA_PUBLISH;
	out->history = true;
	if (in->apply != MGMT_LOAD_APPLY_ACK)
		*problems = true;
	out->names_backends = *problems;
	return true;
}

void mgmt_load_decide(const struct mgmt_load_input *in, struct mgmt_load_outcome *out)
{
	bool problems = false;

	memset(out, 0, sizeof(*out));
	out->stage = MGMT_LOAD_AT_REQUEST;
	out->tell = MGMT_LOAD_TELL_REPLY;
	out->gate = MGMT_GATE_NONE;
	out->data = MGMT_LOAD_DATA_NONE;

	if (in->request != MGMT_LOAD_REQ_COMPLETE) {
		decide_request(in, out);
		return;
	}
	/* from the submit on, a sender that goes changes only where the answer goes */
	if (in->sender != MGMT_LOAD_SENDER_PRESENT)
		out->tell = MGMT_LOAD_TELL_LOG;
	if (!decide_admission(in, out))
		return;

	/* mgmt_owner's origin LOAD: one op of both engines */
	out->engines = MGMT_OWNER_ENGINES_ALL;
	if (!decide_target(in, out))
		return;
	if (in->diff_empty) {
		/* no backend sees a request, running goes over the candidate */
		out->stage = MGMT_LOAD_AT_DIFF;
		out->unchanged = true;
		out->data = MGMT_LOAD_DATA_DISCARD;
	} else if (!decide_commit(in, out, &problems)) {
		return;
	}

	/* accepted: the direct lines run once, when the request asks for it */
	if (in->run_direct) {
		out->stage = MGMT_LOAD_AT_DIRECT;
		out->run_direct = in->direct != MGMT_LOAD_DIRECT_NONE;
		if (in->direct == MGMT_LOAD_DIRECT_FAILS) {
			problems = true;
			out->names_line = true;
		}
	}
	out->answer = problems ? MGMT_LOAD_COMMITTED_WITH_PROBLEMS : MGMT_LOAD_COMMITTED;
	if (in->mode == MGMT_LOAD_MERGE)
		out->gate = MGMT_GATE_MERGE_COMMITTED;
	else if (problems)
		out->gate = MGMT_GATE_WITH_PROBLEMS;
	else if (out->unchanged)
		out->gate = MGMT_GATE_UNCHANGED;
	else
		out->gate = MGMT_GATE_REPLACE_COMMITTED;
}

void mgmt_gate_init(struct mgmt_gate *gate, enum mgmt_gate_conf conf, bool reading,
		    struct mgmt_gate_actions *actions)
{
	memset(actions, 0, sizeof(*actions));
	memset(gate, 0, sizeof(*gate));
	gate->conf = conf;
	gate->reading = reading;
	/* no file proven: nothing will load, the backends that hold nothing go */
	gate->complete = conf == MGMT_GATE_CONF_ABSENT && !reading;
	actions->became_complete = gate->complete;
	actions->release_fresh = gate->complete;
	actions->cancel_timer = gate->complete;
}

/* The end of a load: one that makes running whole is a replace or a whole file */
static void gate_load_end(struct mgmt_gate *gate, bool whole)
{
	/* while mgmtd reads its own files the end counts once they are read */
	if (gate->reading && !gate->complete) {
		gate->ended = true;
		gate->whole_due = gate->whole_due || whole;
		return;
	}
	/* running is what a whole file says: also a late one */
	gate->complete = true;
	gate->whole = gate->whole || whole;
}

static void gate_files_read(struct mgmt_gate *gate, bool all)
{
	bool absent = gate->conf == MGMT_GATE_CONF_ABSENT;

	if (gate->reading) {
		gate->reading = false;
		gate->complete = gate->complete || absent || gate->ended;
		gate->whole = gate->whole || (gate->complete && gate->whole_due);
		gate->ended = false;
		gate->whole_due = false;
	}
	/* with no integrated file, mgmtd's own files read whole are running: also late */
	if (absent && all) {
		gate->complete = true;
		gate->whole = true;
	}
}

void mgmt_gate_step(struct mgmt_gate *gate, enum mgmt_gate_event event,
		    struct mgmt_gate_actions *actions)
{
	bool was_complete = gate->complete, was_whole = gate->whole;

	memset(actions, 0, sizeof(*actions));
	/* mgmtd ends: what ends now neither completes nor configures anything */
	if (gate->terminated)
		return;
	switch (event) {
	case MGMT_GATE_REPLACE_COMMITTED:
	case MGMT_GATE_UNCHANGED:
	case MGMT_GATE_WITH_PROBLEMS:
	case MGMT_GATE_FILE_LOAD_WHOLE:
		gate_load_end(gate, true);
		break;
	case MGMT_GATE_MERGE_COMMITTED:
	case MGMT_GATE_REFUSED:
	case MGMT_GATE_DROPPED:
	case MGMT_GATE_FILE_LOAD_ENDED:
		gate_load_end(gate, false);
		break;
	case MGMT_GATE_TIMER:
		gate->complete = true;
		gate->whole = gate->whole || gate->whole_due;
		break;
	case MGMT_GATE_FILES_READ:
	case MGMT_GATE_FILES_READ_WHOLE:
		gate_files_read(gate, event == MGMT_GATE_FILES_READ_WHOLE);
		break;
	case MGMT_GATE_FRESH_BACKEND:
		actions->configure_now = gate->complete;
		break;
	case MGMT_GATE_HOLDER:
		actions->configure_now = gate->whole;
		break;
	case MGMT_GATE_TERMINATE:
		gate->terminated = true;
		actions->cancel_timer = true;
		return;
	case MGMT_GATE_NONE:
	case MGMT_GATE_BUSY:
	case MGMT_GATE_EVENT_COUNT:
		break;
	}
	actions->became_complete = gate->complete && !was_complete;
	actions->became_whole = gate->whole && !was_whole;
	actions->release_fresh = actions->became_complete;
	actions->release_holders = actions->became_whole;
	if (actions->became_complete)
		actions->cancel_timer = true;
}

bool mgmt_workflow_admit(enum mgmt_workflow in, enum mgmt_workflow want)
{
	/* one at a time; the MD-CLI's lines run inside its own mode */
	return in == MGMT_WORKFLOW_NONE ||
	       (in == MGMT_WORKFLOW_MDCLI && want == MGMT_WORKFLOW_MDCLI);
}
