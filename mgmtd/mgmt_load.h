// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The decisions of a configuration load in mgmtd, without I/O.
 *
 * A load is one request of a sender: its classic lines and its YANG
 * section, staged into a target of its own and committed as one
 * transaction of both engines (mgmt_owner's origin LOAD). mgmt_load_decide()
 * tells, from what each stage of the request reported, what the load
 * answers, what it does to the datastores, whether it writes the commit
 * history, whether its direct lines run, which event the startup gate hears
 * and where the answer goes. The first stage that ends the request decides,
 * the later stages are not looked at.
 *
 * The startup gate (struct mgmt_gate) decides when backends get their first
 * configuration: one that holds nothing once the startup configuration is
 * complete, one that holds configuration only once running is whole.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_LOAD_H_
#define _FRR_MGMT_LOAD_H_

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* The outcome of a load                                              */
/* ------------------------------------------------------------------ */

enum mgmt_load_mode {
	MGMT_LOAD_REPLACE, /* the target starts empty */
	MGMT_LOAD_MERGE,   /* the target starts as a copy of running */
	MGMT_LOAD_MODE_COUNT,
};

/* The request up to its submit */
enum mgmt_load_request {
	MGMT_LOAD_REQ_COMPLETE,	   /* submitted with the right length and digest */
	MGMT_LOAD_REQ_MALFORMED,   /* framing, length or digest wrong */
	MGMT_LOAD_REQ_IDLE,	   /* the idle bound or another command dropped it */
	MGMT_LOAD_REQ_SENDER_GONE, /* the sender went before its submit */
	MGMT_LOAD_REQ_WORKFLOW,	   /* its session was in another workflow at its begin word */
	MGMT_LOAD_REQ_COUNT,
};

/* mgmt_owner's answer to the load's op */
enum mgmt_load_admission {
	MGMT_LOAD_ADM_GRANTED,
	MGMT_LOAD_ADM_BUSY,	   /* another holds a cell or runs an op */
	MGMT_LOAD_ADM_DIRTY,	   /* the shared candidate differs from running */
	MGMT_LOAD_ADM_TERMINATING, /* mgmtd ends */
	MGMT_LOAD_ADM_COUNT,
};

/* The classic lines staged into the target */
enum mgmt_load_staging {
	MGMT_LOAD_STAGE_OK,
	MGMT_LOAD_STAGE_LINE_REFUSED, /* a forbidden line, or one whose result refuses */
	MGMT_LOAD_STAGE_STICKY,	      /* an edit primitive failed during a line */
	MGMT_LOAD_STAGE_CONTEXT,      /* the direct lines do not end balanced */
	MGMT_LOAD_STAGE_UNKNOWN,      /* a line does not match in its node */
	MGMT_LOAD_STAGE_COUNT,
};

enum mgmt_load_section {
	MGMT_LOAD_SECTION_ABSENT, /* on replace its engine ends empty */
	MGMT_LOAD_SECTION_OK,
	MGMT_LOAD_SECTION_PARSE,  /* it does not parse */
	MGMT_LOAD_SECTION_ENGINE, /* it does not go into its engine of the target */
	MGMT_LOAD_SECTION_COUNT,
};

/* The prepare of the transaction: every backend's validation */
enum mgmt_load_prepare {
	MGMT_LOAD_PREPARE_OK,
	MGMT_LOAD_PREPARE_REFUSAL,     /* a backend refused the configuration */
	MGMT_LOAD_PREPARE_LOST_BEFORE, /* a backend went before it validated */
	MGMT_LOAD_PREPARE_LOST_AFTER,  /* a backend went after it validated */
	MGMT_LOAD_PREPARE_TIMEOUT,     /* a backend did not validate in time */
	MGMT_LOAD_PREPARE_COUNT,
};

/* The apply, after the decision */
enum mgmt_load_apply {
	MGMT_LOAD_APPLY_ACK,
	MGMT_LOAD_APPLY_LOST,	 /* a backend went during the apply */
	MGMT_LOAD_APPLY_TIMEOUT, /* a backend did not acknowledge in time */
	MGMT_LOAD_APPLY_ERROR,	 /* a backend acknowledged with an error */
	MGMT_LOAD_APPLY_COUNT,
};

/* mgmtd's own direct lines, run after an accepted load */
enum mgmt_load_direct {
	MGMT_LOAD_DIRECT_NONE, /* the request has none */
	MGMT_LOAD_DIRECT_OK,
	MGMT_LOAD_DIRECT_FAILS, /* a direct line failed */
	MGMT_LOAD_DIRECT_COUNT,
};

enum mgmt_load_sender {
	MGMT_LOAD_SENDER_PRESENT,
	MGMT_LOAD_SENDER_GONE_AT_SUBMIT,
	MGMT_LOAD_SENDER_GONE_BEFORE_PREPARED,
	MGMT_LOAD_SENDER_GONE_AFTER,
	MGMT_LOAD_SENDER_COUNT,
};

struct mgmt_load_input {
	enum mgmt_load_mode mode;
	bool run_direct; /* the request asks for its direct lines to run */
	enum mgmt_load_request request;
	enum mgmt_load_admission admission;
	enum mgmt_load_staging staging;
	enum mgmt_load_section section;
	bool valid;	 /* the target validates */
	bool diff_empty; /* the target equals running */
	enum mgmt_load_prepare prepare;
	enum mgmt_load_apply apply;
	enum mgmt_load_direct direct;
	enum mgmt_load_sender sender;
};

/* The stage that ended the request, in their order */
enum mgmt_load_stage {
	MGMT_LOAD_AT_REQUEST,
	MGMT_LOAD_AT_ADMISSION,
	MGMT_LOAD_AT_STAGING,
	MGMT_LOAD_AT_SECTION,
	MGMT_LOAD_AT_VALIDATION,
	MGMT_LOAD_AT_DIFF,
	MGMT_LOAD_AT_PREPARE,
	MGMT_LOAD_AT_APPLY,
	MGMT_LOAD_AT_DIRECT,
	MGMT_LOAD_AT_COUNT,
};

enum mgmt_load_answer {
	MGMT_LOAD_COMMITTED,
	MGMT_LOAD_COMMITTED_WITH_PROBLEMS,
	MGMT_LOAD_REFUSED,
	MGMT_LOAD_BUSY,
	MGMT_LOAD_ANSWER_COUNT,
};

enum mgmt_load_reason {
	MGMT_LOAD_REASON_NONE,
	MGMT_LOAD_REASON_MALFORMED,
	MGMT_LOAD_REASON_IDLE,
	MGMT_LOAD_REASON_SENDER_GONE,
	MGMT_LOAD_REASON_WORKFLOW,
	MGMT_LOAD_REASON_DIRTY,
	MGMT_LOAD_REASON_TERMINATING,
	MGMT_LOAD_REASON_LINE,
	MGMT_LOAD_REASON_STICKY,
	MGMT_LOAD_REASON_CONTEXT,
	MGMT_LOAD_REASON_UNKNOWN,
	MGMT_LOAD_REASON_SECTION_PARSE,
	MGMT_LOAD_REASON_SECTION_ENGINE,
	MGMT_LOAD_REASON_VALIDATION,
	MGMT_LOAD_REASON_BACKEND_REFUSED,
	MGMT_LOAD_REASON_BACKEND_LOST,
	MGMT_LOAD_REASON_VALIDATE_TIMEOUT,
	MGMT_LOAD_REASON_COUNT,
};

/* What the load does to the datastores, at its end */
enum mgmt_load_data {
	MGMT_LOAD_DATA_NONE,	    /* nothing: no target was built */
	MGMT_LOAD_DATA_FREE_TARGET, /* the target is freed, candidate and running untouched */
	MGMT_LOAD_DATA_PUBLISH,	    /* the target becomes the candidate and running, once */
	MGMT_LOAD_DATA_DISCARD,	    /* running over the candidate's engines, the target freed */
	MGMT_LOAD_DATA_COUNT,
};

/*
 * What the startup gate hears of the load, once per request that ended. A
 * busy request has not ended: the sender retries.
 */
enum mgmt_gate_event {
	MGMT_GATE_NONE,
	MGMT_GATE_REPLACE_COMMITTED,
	MGMT_GATE_UNCHANGED,	 /* a replace that changed nothing */
	MGMT_GATE_WITH_PROBLEMS, /* a replace committed with problems */
	MGMT_GATE_MERGE_COMMITTED,
	MGMT_GATE_REFUSED,
	MGMT_GATE_DROPPED, /* the request ended before its submit */
	/* not of a load */
	MGMT_GATE_BUSY,		 /* a load was busy: no end */
	MGMT_GATE_TIMER,	 /* the bound of the startup configuration */
	MGMT_GATE_FRESH_BACKEND, /* a backend that holds nothing connected */
	MGMT_GATE_HOLDER,	 /* a backend that holds configuration connected */
	MGMT_GATE_TERMINATE,
	/*
	 * mgmtd's own reading of its files at its start, and the end of a load
	 * of a file by a session (configure terminal file-lock): the path that
	 * drives the gate beside the load requests while it exists.
	 */
	MGMT_GATE_FILES_READ,	    /* not every file was read and committed */
	MGMT_GATE_FILES_READ_WHOLE, /* every file was read and committed */
	MGMT_GATE_FILE_LOAD_ENDED,  /* a load of a file ended, not declared complete */
	MGMT_GATE_FILE_LOAD_WHOLE,  /* its loader declared it complete */
	MGMT_GATE_EVENT_COUNT,
};

enum mgmt_load_tell {
	MGMT_LOAD_TELL_REPLY, /* the answer to the sender */
	MGMT_LOAD_TELL_LOG,   /* the sender is gone: the answer to the log */
	MGMT_LOAD_TELL_COUNT,
};

struct mgmt_load_outcome {
	enum mgmt_load_stage stage;
	enum mgmt_load_answer answer;
	bool unchanged;		      /* COMMITTED: the load changed nothing */
	enum mgmt_load_reason reason; /* REFUSED */
	/* what the answer names */
	bool names_holder;    /* BUSY: who holds what the load needs */
	bool names_engines;   /* the engines of the candidate that differ from running */
	bool names_backends;  /* the backends that refused, went or missed a bound */
	bool names_line;      /* the line of the request that failed */
	unsigned int engines; /* the op's engines (mgmt_owner's bits): both, once admitted */
	enum mgmt_load_data data;
	bool history;	 /* a record in the commit history: running changed */
	bool run_direct; /* the direct lines run */
	enum mgmt_gate_event gate;
	enum mgmt_load_tell tell;
};

extern void mgmt_load_decide(const struct mgmt_load_input *in, struct mgmt_load_outcome *out);

/* ------------------------------------------------------------------ */
/* The workflows of a session                                         */
/* ------------------------------------------------------------------ */

/*
 * What a vty's session does, one at a time: the load of a file (configure
 * terminal file-lock to the exit of the configuration mode), a mode of the
 * MD-CLI, a load request from its begin word to its answer.
 */
enum mgmt_workflow {
	MGMT_WORKFLOW_NONE,
	MGMT_WORKFLOW_FILE_LOAD,
	MGMT_WORKFLOW_MDCLI,
	MGMT_WORKFLOW_REQUEST,
	MGMT_WORKFLOW_COUNT,
};

/* Whether a session in workflow @in may start or use @want */
extern bool mgmt_workflow_admit(enum mgmt_workflow in, enum mgmt_workflow want);

/* ------------------------------------------------------------------ */
/* The startup gate                                                    */
/* ------------------------------------------------------------------ */

/* The integrated configuration file at mgmtd's start */
enum mgmt_gate_conf {
	MGMT_GATE_CONF_ABSENT, /* proven absent */
	MGMT_GATE_CONF_PRESENT,
	MGMT_GATE_CONF_UNKNOWN, /* its stat() failed for another cause */
	MGMT_GATE_CONF_COUNT,
};

struct mgmt_gate {
	bool complete; /* the startup configuration is complete: backends that hold nothing go */
	bool whole;    /* running is whole: backends that hold configuration go */
	enum mgmt_gate_conf conf;
	/*
	 * mgmtd still reads its own files: only the bound completes. What a load
	 * ended meanwhile counts once they are read.
	 */
	bool reading;
	bool ended;	 /* reading: a load ended */
	bool whole_due;	 /* reading: a load made running whole */
	bool terminated; /* mgmtd ends: nothing changes, no backend is configured */
};

/* What the caller does after a step, in this order */
struct mgmt_gate_actions {
	bool became_complete;
	bool became_whole;
	bool cancel_timer;
	bool release_fresh; /* the backends that hold nothing and wait get their first configuration */
	bool release_holders; /* the backends that hold configuration and wait get theirs */
	bool configure_now; /* FRESH_BACKEND, HOLDER: this backend gets its first configuration */
};

/* reading: mgmtd reads its own files and tells their end (FILES_READ...) */
extern void mgmt_gate_init(struct mgmt_gate *gate, enum mgmt_gate_conf conf, bool reading,
			   struct mgmt_gate_actions *actions);
extern void mgmt_gate_step(struct mgmt_gate *gate, enum mgmt_gate_event event,
			   struct mgmt_gate_actions *actions);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_LOAD_H_ */
