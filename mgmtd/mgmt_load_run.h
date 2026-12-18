// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run of one configuration load request in mgmtd, without I/O.
 *
 * A request is begun, its chunks arrive, it is submitted, admitted as
 * mgmt_owner's op of origin LOAD, staged into a private target, handed to
 * a commit request with that target, prepared by the backends, applied,
 * and its direct lines run. mgmt_load_run_step() takes what happened next
 * (an event) and says what the caller does now (struct
 * mgmt_load_run_actions); the caller does only that and reports the
 * result as the next event. The run collects what each stage reported in
 * a struct mgmt_load_input, and its end's outcome is mgmt_load_decide() of
 * it (mgmtd/mgmt_load.h).
 *
 * An event a state does not wait for changes nothing. A frame or another
 * command cannot arrive after the submit: the sender waits for the answer.
 *
 * mgmtd's end refuses a load up to PREPARED. After it the commit's apply
 * ends at once, as at its bound: the load is accepted, the backends that
 * did not acknowledge the apply are its problems.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_LOAD_RUN_H_
#define _FRR_MGMT_LOAD_RUN_H_

#include <stdbool.h>
#include <stdint.h>

#include "lib/config_load.h"
#include "mgmtd/mgmt_load.h"
#include "mgmtd/mgmt_stage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The longest pause between two frames of a request, and after busy */
#define MGMT_LOAD_IDLE_SEC 60

enum mgmt_load_run_state {
	MGMT_LOAD_RUN_IDLE,	  /* no frame yet */
	MGMT_LOAD_RUN_OPEN,	  /* begun: only a buffer is held */
	MGMT_LOAD_RUN_ADMITTING,  /* submitted: mgmt_owner is asked */
	MGMT_LOAD_RUN_BUSY,	  /* answered busy: the sender submits again */
	MGMT_LOAD_RUN_STAGING,	  /* the op is admitted: the classic lines go into the target */
	MGMT_LOAD_RUN_SECTION,	  /* the YANG section goes into the target */
	MGMT_LOAD_RUN_VALIDATING, /* a commit request holds the target */
	MGMT_LOAD_RUN_DIFFING,	  /* the target validated: is it running? */
	MGMT_LOAD_RUN_PREPARING,  /* the backends validate it */
	MGMT_LOAD_RUN_APPLYING,	  /* PREPARED: the decision is made */
	MGMT_LOAD_RUN_APPLY_ENDS, /* mgmtd ends after PREPARED: the apply ends at once */
	MGMT_LOAD_RUN_DIRECT,	  /* accepted: mgmtd's direct lines run */
	MGMT_LOAD_RUN_ENDED,
	MGMT_LOAD_RUN_STATE_COUNT,
};

enum mgmt_load_run_event {
	/* the receiver's codec took a frame, or refused one */
	MGMT_LOAD_EV_BEGIN,
	MGMT_LOAD_EV_CHUNK,
	MGMT_LOAD_EV_SUBMIT, /* complete: length and digest match */
	MGMT_LOAD_EV_MALFORMED,
	MGMT_LOAD_EV_OTHER, /* another command on the sender's vty */
	MGMT_LOAD_EV_IDLE,  /* MGMT_LOAD_IDLE_SEC passed */
	/* the begin word came while its session is in another workflow */
	MGMT_LOAD_EV_WORKFLOW,
	/* mgmt_owner's answer to the op */
	MGMT_LOAD_EV_GRANTED,
	MGMT_LOAD_EV_BUSY,
	MGMT_LOAD_EV_DIRTY,
	MGMT_LOAD_EV_TERMINATING,
	/* the classic lines in the target */
	MGMT_LOAD_EV_STAGED,	    /* no direct line */
	MGMT_LOAD_EV_STAGED_DIRECT, /* with direct lines */
	MGMT_LOAD_EV_LINE_REFUSED,
	MGMT_LOAD_EV_STICKY,
	MGMT_LOAD_EV_CONTEXT,
	MGMT_LOAD_EV_UNKNOWN,
	/* the section in the target */
	MGMT_LOAD_EV_SECTION_ABSENT,
	MGMT_LOAD_EV_SECTION_OK,
	MGMT_LOAD_EV_SECTION_PARSE,
	MGMT_LOAD_EV_SECTION_ENGINE,
	/* the commit request */
	MGMT_LOAD_EV_VALID,
	MGMT_LOAD_EV_INVALID,
	MGMT_LOAD_EV_DIFF_EMPTY, /* the commit ended: nothing to apply */
	MGMT_LOAD_EV_DIFF_CHANGED,
	MGMT_LOAD_EV_PREPARE_REFUSAL,
	MGMT_LOAD_EV_PREPARE_LOST_BEFORE,
	MGMT_LOAD_EV_PREPARE_LOST_AFTER, /* a backend went after it validated: the commit goes on */
	MGMT_LOAD_EV_PREPARE_TIMEOUT,
	MGMT_LOAD_EV_PREPARED,
	MGMT_LOAD_EV_APPLY_ACK, /* the commit ended after its apply */
	MGMT_LOAD_EV_APPLY_LOST,
	MGMT_LOAD_EV_APPLY_TIMEOUT,
	MGMT_LOAD_EV_APPLY_ERROR,
	/* the direct lines */
	MGMT_LOAD_EV_DIRECT_OK,
	MGMT_LOAD_EV_DIRECT_FAILS,
	/* at any time */
	MGMT_LOAD_EV_SENDER_GONE,
	MGMT_LOAD_EV_TERMINATE, /* mgmtd ends */
	MGMT_LOAD_EV_COUNT,
};

struct mgmt_load_run {
	enum mgmt_load_run_state state;
	struct mgmt_load_input in; /* what the stages reported so far */
	bool has_direct;	   /* staging recorded direct lines */
	bool sender_gone;
	bool terminated;		  /* mgmtd ended the request */
	struct mgmt_load_outcome outcome; /* MGMT_LOAD_RUN_ENDED */
};

/* What the caller does after a step, in this order */
struct mgmt_load_run_actions {
	bool cancel_idle;
	bool arm_idle;	  /* (re)start the bound of MGMT_LOAD_IDLE_SEC */
	bool admit;	  /* ask mgmt_owner for the op: one of the admission events */
	bool answer_busy; /* answer busy with the holder: the buffer stays */
	bool stage;	  /* build the target, stage the lines: a staging event */
	bool section;	  /* the section into the target: a section event */
	bool commit;	  /* a commit request takes the target and the op: VALID or INVALID */
	bool free_target; /* the target is still the run's: it goes */
	bool end_op;	  /* mgmt_owner's END of the op, which no commit request took */
	bool end_apply;	  /* the commit's apply ends now, as at its bound: an apply event */
	bool run_direct;  /* run the direct lines: DIRECT_OK or DIRECT_FAILS */
	bool finish;	  /* run->outcome is final: the gate hears it, the answer goes */
};

/* A request of this mode, whose direct lines run when run_direct */
extern void mgmt_load_run_init(struct mgmt_load_run *run, enum mgmt_load_mode mode,
			       bool run_direct);
extern void mgmt_load_run_step(struct mgmt_load_run *run, enum mgmt_load_run_event event,
			       struct mgmt_load_run_actions *actions);

/* ------------------------------------------------------------------ */
/* The end of the commit request that held a load's target            */
/* ------------------------------------------------------------------ */

/* Where the backends' validation of the target ended */
enum mgmt_load_commit_prepare {
	MGMT_LOAD_COMMIT_PREPARED, /* every backend validated: running takes the target */
	MGMT_LOAD_COMMIT_REFUSED,  /* a backend refused it */
	MGMT_LOAD_COMMIT_LOST,	   /* a backend went before it validated */
	MGMT_LOAD_COMMIT_TIMEOUT,  /* a backend did not validate in time */
	MGMT_LOAD_COMMIT_PREPARE_COUNT,
};

/* Backends by their id bits, and mgmtd itself for its own part of a commit */
struct mgmt_load_backends {
	uint64_t ids;
	bool mgmtd;
};

/* What the transaction saw of a load's commit, recorded where it happened */
struct mgmt_load_commit_end {
	bool valid;	     /* the target validates: YANG and the modules' cross-tree checks */
	bool changed;	     /* it differs from running: the backends see it */
	bool lost_validated; /* a backend went after it validated, before PREPARED */
	enum mgmt_load_commit_prepare prepare;
	enum mgmt_load_apply apply; /* once PREPARED */
	/* refused, went or missed the bound before PREPARED */
	struct mgmt_load_backends refusers;
	/* went after they validated, failed or missed the apply */
	struct mgmt_load_backends problems;
};

#define MGMT_LOAD_COMMIT_EVENTS_MAX 5

/*
 * The run's events of a commit's end, in their order, into @ev: from
 * VALIDATING to the end of the commit. A run that heard a first part of them
 * already (PREPARED, while the apply ran) takes all of them again with the
 * same result. Returns their number.
 */
extern unsigned int mgmt_load_commit_events(const struct mgmt_load_commit_end *end,
					    enum mgmt_load_run_event *ev);

/* The backends the answer of @out names, of the commit's @end */
extern struct mgmt_load_backends mgmt_load_commit_named(const struct mgmt_load_commit_end *end,
							const struct mgmt_load_outcome *out);

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

/* What the answer names, where the outcome says it names something */
struct mgmt_load_facts {
	unsigned long line; /* the line that failed, 0 for none */
	unsigned int names;
	const char *const *name; /* the backends, or the engines of a dirty candidate */
	const char *holder;	 /* busy: who holds what the load needs */
};

/*
 * The answer line's content for an outcome. Names and a holder that do not
 * fit the answer's form are left out. false: the outcome has no answer.
 */
extern bool mgmt_load_answer(const struct mgmt_load_outcome *out,
			     const struct mgmt_load_facts *facts, struct config_load_answer *a);

/*
 * The divider of a load's YANG section, its line as the file had it: false
 * when it is no divider (lib/model_driven.h), which refuses the load. Else
 * *replace: the section replaces the model-driven engine of the target, as
 * the divider's replace word or a load of mode replace asks. Else it merges
 * into it.
 */
extern bool mgmt_load_section_divider(const char *line, enum mgmt_load_mode mode, bool *replace);

/*
 * A line the classic executor does not take as configuration: the first
 * word `do`, or a pipe action ("| "). A load refuses it before staging.
 */
extern bool mgmt_load_line_reserved(const char *text);
/*
 * A line of the sender's vty that is a frame of a request, one of the three
 * words: true. *whole: false when the classic executor would not hand it to
 * its frame as sent: the word bare (it answers "incomplete" and the frame is
 * lost) or with a pipe action (it filters the answer). A request refuses
 * such a frame as malformed.
 */
extern bool mgmt_load_frame_line(const char *line, bool *whole);

/* ------------------------------------------------------------------ */
/* The lines of mgmtd's vty                                            */
/* ------------------------------------------------------------------ */

/*
 * A line of mgmtd's vty, its bytes as they arrived up to the NUL that ends
 * it, is of exactly one class. The codec's rule decides a frame
 * (config_load_frame_kind()): the bytes up to the first space, or up to
 * the end when there is none, are exactly one of the three words. All
 * that follows that space is the frame's arguments, the codec's to judge:
 * a second space, a tab, a carriage return, a line feed or a pipe action
 * among them is a malformed frame. Every other line is no frame:
 *
 * - BLANK: no byte, or white space only (isspace()): the CLI runs nothing.
 * - OTHER: the rest. Among them a frame word behind white space, a frame
 *   word followed right away by a tab, a carriage return or a line feed,
 *   `do` before a frame word, an abbreviation of a frame word and a word
 *   that starts with one.
 */
enum mgmt_load_line_class {
	MGMT_LOAD_LINE_BLANK,
	MGMT_LOAD_LINE_BEGIN,
	MGMT_LOAD_LINE_CHUNK,
	MGMT_LOAD_LINE_SUBMIT,
	MGMT_LOAD_LINE_OTHER,
	MGMT_LOAD_LINE_CLASS_COUNT,
};

extern enum mgmt_load_line_class mgmt_load_line_class(const char *line);

/* The load request of the line's vty */
enum mgmt_load_vty_req {
	MGMT_LOAD_VTY_NONE,
	MGMT_LOAD_VTY_OPEN,    /* begun and not submitted, or answered busy */
	MGMT_LOAD_VTY_WAITING, /* submitted: the sender waits for its answer */
	MGMT_LOAD_VTY_REQ_COUNT,
};

/* What happens to the line */
enum mgmt_load_line_to {
	MGMT_LOAD_TO_CLI,	  /* the CLI runs it, a request stays as it is */
	MGMT_LOAD_TO_DROP_CLI,	  /* the request ends, then the CLI runs the line */
	MGMT_LOAD_TO_NEW_REQUEST, /* a new request, the codec reads the frame */
	MGMT_LOAD_TO_REQUEST,	  /* the codec reads the frame for the request */
	MGMT_LOAD_TO_REFUSE,	  /* refused: no request, no gate event */
	MGMT_LOAD_TO_HOLD,	  /* nothing runs */
	MGMT_LOAD_TO_COUNT,
};

/*
 * The receiver is the only reader of a frame: the CLI has no command of a
 * frame word. enable: the vty is in the enable node, the only node that
 * knows frames. Elsewhere every line is an ordinary line for the CLI, a
 * frame word too, and makes no request.
 *
 * - A request that waits for its answer: nothing runs, in any node.
 * - No request: a begin makes a new request whatever follows its word, a
 *   chunk or a submit is refused without a request, every other line goes
 *   to the CLI.
 * - An open request: a frame goes to the codec, which takes it or ends the
 *   request refused once. A blank line goes to the CLI and leaves the
 *   request. Every other line ends the request once and then goes to the
 *   CLI, which knows no frame word and cannot end it again. A request is
 *   open only in the enable node, as a line that leaves the node ends it
 *   first; in another node every line but a blank one ends it as well.
 */
extern enum mgmt_load_line_to mgmt_load_line_decide(bool enable, enum mgmt_load_vty_req req,
						    enum mgmt_load_line_class cls);

/* ------------------------------------------------------------------ */
/* The direct lines                                                    */
/* ------------------------------------------------------------------ */

/*
 * The run of a load's direct lines, one by one in their order. Every line
 * runs until one fails. After a failure only the exits of the blocks that
 * were entered and are not left run: the exit of a block settles what its
 * lines left pending, so every block a line entered is left. A block whose
 * opening line failed or did not run was not entered: its exit does not
 * run. A line's effect is the node change staging recorded for it.
 */
struct mgmt_load_direct_walk {
	unsigned int open;    /* blocks entered and not left */
	unsigned int skipped; /* blocks not entered whose exit is still to come */
	bool failed;
};

extern void mgmt_load_direct_init(struct mgmt_load_direct_walk *d);
/* The next line, of this effect: true when it runs */
extern bool mgmt_load_direct_next(struct mgmt_load_direct_walk *d, enum mgmt_stage_node effect);
/* The line that ran, of this effect, succeeded or failed */
extern void mgmt_load_direct_ran(struct mgmt_load_direct_walk *d, enum mgmt_stage_node effect,
				 bool ok);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_LOAD_RUN_H_ */
