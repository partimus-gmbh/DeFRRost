// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vtysh's side of a configuration load, without I/O: mgmtd's share of the
 * file captured into the load's payload, and what vtysh does with the
 * answer.
 *
 * The capture takes the lines mgmtd takes, in file order, each with its
 * line number, and writes before each the exits that bring mgmtd into the
 * node the line matched in (vtysh_deliver_context()); at the end the exits
 * back to CONFIG_NODE, then the YANG section. An exit carries the number
 * of the last line before the line that made it, at the end the text's
 * last line.
 *
 * vtysh_load_exit(): vtysh ends with 0 when the load committed, 2 when it
 * committed with problems, 1 when it was refused, not submitted or busy
 * past the bound, 3 when the outcome is unknown (no answer, or one that
 * does not parse). Busy is retried every VTYSH_LOAD_BUSY_RETRY_MS, at most
 * VTYSH_LOAD_BUSY_BOUND times. A load whose outcome is unknown is never
 * sent again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_VTYSH_LOAD_H_
#define _FRR_VTYSH_LOAD_H_

#include <stdbool.h>
#include <stddef.h>

#include "command.h"
#include "vtysh/vtysh_deliver.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 60 s, as long as reload waits for every backend in sync (VTY_NB_WAIT_SEC) */
#define VTYSH_LOAD_BUSY_RETRY_MS 100
#define VTYSH_LOAD_BUSY_BOUND	 600

/* ------------------------------------------------------------------ */
/* The capture of mgmtd's share                                        */
/* ------------------------------------------------------------------ */

struct vtysh_load_capture {
	char *buf; /* the payload */
	size_t len, cap;
	enum node_type at;   /* the node mgmtd is in */
	unsigned long last;  /* the number of the last line read */
	bool refused;	     /* a line could not be captured: the load is not sent */
	bool ended, section; /* the end's exits, the section are in */
	char *text;	     /* a line of the file reader without its LF */
	size_t text_cap;
};

extern void vtysh_load_capture_init(struct vtysh_load_capture *c);
extern void vtysh_load_capture_free(struct vtysh_load_capture *c);

/*
 * A line of the file was read (every line, mgmtd's or not, so the numbers
 * of the exits are right).
 */
extern void vtysh_load_capture_read(struct vtysh_load_capture *c, unsigned long number);

/*
 * Line number, which mgmtd takes, matched in node match with the effect
 * given. false: refused (its node context, its number or its text), the
 * capture is refused for good.
 */
extern bool vtysh_load_capture_line(struct vtysh_load_capture *c, const enum node_type *parent,
				    unsigned long number, const char *text, enum node_type match,
				    enum vtysh_node_effect effect, enum node_type entered);

/* The end of the text: the exits back to CONFIG_NODE */
extern bool vtysh_load_capture_end(struct vtysh_load_capture *c, const enum node_type *parent);

/* The section's divider line, number its line, and the section's bytes */
extern bool vtysh_load_capture_section(struct vtysh_load_capture *c, unsigned long number,
				       const char *divider, const char *section, size_t len);

/* ------------------------------------------------------------------ */
/* The capture fed by the file reader                                  */
/* ------------------------------------------------------------------ */

/* How the file reader took a line */
enum vtysh_load_line {
	VTYSH_LOAD_LINE_OTHER,	   /* not mgmtd's: another daemon's, vtysh's alone, a comment */
	VTYSH_LOAD_LINE_MGMTD,	   /* it matched, mgmtd takes it */
	VTYSH_LOAD_LINE_UNMATCHED, /* no command matched it: the load is not submitted */
	VTYSH_LOAD_LINE_FAILED, /* vtysh's own handler of it failed: the load is not submitted */
};

/*
 * Line number of the file, as read (one LF at its end is not the line's),
 * taken as kind says. A line of mgmtd's matched in node match and left
 * vtysh in node after: mgmtd follows vtysh there (vtysh_node_effect()).
 * Every line read comes here, also those that are no command. false: the
 * capture is refused.
 */
extern bool vtysh_load_capture_file_line(struct vtysh_load_capture *c,
					 const enum node_type *parent, unsigned long number,
					 const char *line, enum vtysh_load_line kind,
					 enum node_type match, enum node_type after);

/* The divider line as read, number its line, and the section's bytes */
extern bool vtysh_load_capture_file_section(struct vtysh_load_capture *c, unsigned long number,
					    const char *line, const char *section, size_t len);

/* The read stopped before the end of the input: the load is not submitted */
extern void vtysh_load_capture_incomplete(struct vtysh_load_capture *c);

/*
 * The capture is mgmtd's whole share: its end was taken and nothing
 * refused it. A capture that never got to its end is not.
 */
extern bool vtysh_load_capture_complete(const struct vtysh_load_capture *c);

/* ------------------------------------------------------------------ */
/* The commands the file reader writes before the file's lines         */
/* ------------------------------------------------------------------ */

/*
 * In this order, the markers left out of a dry run. After each the
 * reader asks whether the load stopped: a stopped load writes nothing
 * more, neither a marker nor configure, and none of the file's lines.
 */
enum vtysh_load_pre {
	VTYSH_LOAD_PRE_ENABLE,
	VTYSH_LOAD_PRE_AWAIT, /* the marker a daemon waiting for mgmtd's configuration takes */
	VTYSH_LOAD_PRE_CONFIGURE,
	VTYSH_LOAD_PRE_START,	  /* the start marker */
	VTYSH_LOAD_PRE_LINES,	  /* the file's lines come now */
	VTYSH_LOAD_PRE_NOT_BEGUN, /* the load stopped, or configure was not taken */
	VTYSH_LOAD_PRE_COUNT,
};

/*
 * The command after pre was written: stopped, whether the load stopped
 * by then, status the command's status. LINES and NOT_BEGUN are the ends.
 */
extern enum vtysh_load_pre vtysh_load_pre_next(enum vtysh_load_pre pre, bool dry_run, bool stopped,
					       int status);

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

enum vtysh_load_result {
	VTYSH_LOAD_NOT_SUBMITTED, /* vtysh refused, a frame was not written whole or not taken */
	VTYSH_LOAD_COMMITTED,
	VTYSH_LOAD_WITH_PROBLEMS,
	VTYSH_LOAD_REFUSED,
	VTYSH_LOAD_BUSY,
	VTYSH_LOAD_UNKNOWN, /* no answer after the submit, or none that parses */
	VTYSH_LOAD_RESULT_COUNT,
};

/* The result of the answer line (NULL: none arrived) to a written submit */
extern enum vtysh_load_result vtysh_load_result(bool submitted, const char *answer);

struct vtysh_load_next {
	bool retry; /* send the submit again after VTYSH_LOAD_BUSY_RETRY_MS */
	int exit;   /* else vtysh's exit status */
};

/* After result, with retries the busy answers retried so far */
extern struct vtysh_load_next vtysh_load_exit(enum vtysh_load_result result, unsigned int retries);

/* ------------------------------------------------------------------ */
/* The run of a load                                                   */
/* ------------------------------------------------------------------ */

/*
 * One order for every entry: the input is read once, mgmtd's share is
 * captured by a parse that sends nothing, the request is written on
 * mgmtd's connection and answered, and only then do the other daemons get
 * their lines, mgmtd left out, whatever the answer was. A run without a
 * request (mgmtd left out of this vtysh) is the other half alone, a run
 * without another half (--load-mgmtd-replace) the request alone.
 *
 * A capture that is refused (a line, the read, the cap) is never
 * submitted, yet its request still ends at mgmtd: vtysh begins it, so that
 * mgmtd sees one end of the load without a commit (a boot does not wait
 * for its bound). Every request ends by closing mgmtd's connection, after
 * its last frame and before the other daemons' lines or the exit: mgmtd
 * holds nothing of it then, also after the last busy answer. A frame
 * mgmtd did not take is followed by no other. An input that was not read
 * gives nothing to the other daemons, the run exits with the read's
 * status.
 *
 * The caller does what each action says and steps the run with what came
 * of it. An event the run does not wait for changes nothing.
 */
enum vtysh_load_state {
	VTYSH_LOAD_S_CAPTURE, /* the parse that sends nothing */
	VTYSH_LOAD_S_CONNECT, /* mgmtd's connection, held for the request */
	VTYSH_LOAD_S_BEGIN,
	VTYSH_LOAD_S_CHUNK,
	VTYSH_LOAD_S_SUBMIT, /* the submit written, its answer read */
	VTYSH_LOAD_S_BUSY,   /* waiting VTYSH_LOAD_BUSY_RETRY_MS to submit again */
	VTYSH_LOAD_S_CLOSE,  /* the request ends: mgmtd's connection is closed */
	VTYSH_LOAD_S_LINES,  /* the other daemons' lines */
	VTYSH_LOAD_S_DONE,
	VTYSH_LOAD_S_COUNT,
};

enum vtysh_load_action {
	VTYSH_LOAD_DO_NONE, /* the event was not waited for */
	VTYSH_LOAD_DO_CAPTURE,
	VTYSH_LOAD_DO_CONNECT,
	VTYSH_LOAD_DO_BEGIN,
	VTYSH_LOAD_DO_CHUNK, /* the chunk numbered run->sent */
	VTYSH_LOAD_DO_SUBMIT,
	VTYSH_LOAD_DO_WAIT,
	VTYSH_LOAD_DO_CLOSE, /* close mgmtd's held connection: mgmtd holds nothing of the request */
	VTYSH_LOAD_DO_LINES,
	VTYSH_LOAD_DO_EXIT, /* run->exit is vtysh's exit status */
	VTYSH_LOAD_DO_COUNT,
};

enum vtysh_load_ev_kind {
	VTYSH_LOAD_EV_CAPTURED,	       /* complete, len the payload's bytes */
	VTYSH_LOAD_EV_CAPTURE_REFUSED, /* a line or the read refused it; status: the read's */
	VTYSH_LOAD_EV_CONNECTED,
	VTYSH_LOAD_EV_UNSENT,  /* no connection, or not all of the frame was written */
	VTYSH_LOAD_EV_TAKEN,   /* the frame was taken, no answer came with it */
	VTYSH_LOAD_EV_REFUSED, /* mgmtd did not take the frame and gave no answer line */
	VTYSH_LOAD_EV_ANSWER,  /* an answer came, result its result */
	VTYSH_LOAD_EV_GONE,    /* the frame was written, the connection went before its reply */
	VTYSH_LOAD_EV_WAITED,
	VTYSH_LOAD_EV_CLOSED,	 /* mgmtd's connection was closed */
	VTYSH_LOAD_EV_DELIVERED, /* the other half ended with status */
	VTYSH_LOAD_EV_COUNT,
};

struct vtysh_load_ev {
	enum vtysh_load_ev_kind kind;
	size_t len;
	enum vtysh_load_result result;
	int status;
};

struct vtysh_load_run {
	enum vtysh_load_state state;
	bool request, other;	       /* the run's two halves */
	size_t chunks, sent;	       /* the payload's chunks, those written */
	unsigned int retries;	       /* busy answers retried */
	bool tell;		       /* at VTYSH_LOAD_DO_WAIT: the first busy answer, shown */
	bool drop;		       /* the capture was refused: begun, never submitted */
	int unread;		       /* not 0: the input was not read, the run's exit */
	enum vtysh_load_result result; /* the request's, once it ended */
	int other_status;	       /* the other half's */
	int exit;		       /* at VTYSH_LOAD_S_DONE */
};

/*
 * What came of a frame written on mgmtd's connection: sent, how the write
 * went and mgmtd's status (vtysh_send_result), answer whether an answer
 * line came. A frame not written whole is unsent, one written whole whose
 * answer broke off is gone, a status other than success without an
 * answer line is a refusal of the frame, never taken.
 */
extern enum vtysh_load_ev_kind vtysh_load_frame_event(enum vtysh_send_result sent, bool answer);

/* A run with the halves given, and its first action */
extern enum vtysh_load_action vtysh_load_run_init(struct vtysh_load_run *run, bool request,
						  bool other);

/* What came of the last action, and the next one */
extern enum vtysh_load_action vtysh_load_step(struct vtysh_load_run *run,
					      const struct vtysh_load_ev *ev);

/*
 * The exit status of a run: the request's (vtysh_load_exit()) when it is
 * not 0, else the other half's status (CMD_*). A half the run does not
 * have gives nothing.
 */
extern int vtysh_load_status(bool request, int request_exit, bool other, int other_status);

/*
 * Whether an input, len bytes read whole, can be loaded. A NUL byte in a
 * line ends it early for every reader that takes the line as a C string,
 * while the reader of the input goes on behind the whole line: an input
 * that holds one is not loaded at all, as one that cannot be read whole.
 */
extern bool vtysh_load_input_whole(const char *data, size_t len);

/* The exit status of vtysh --check-format. */
enum vtysh_input_answer {
	/* nothing speaks against loading it */
	VTYSH_INPUT_TAKEN = 0,
	/* its routing policy has the format before /policy */
	VTYSH_INPUT_OLD_FORMAT = 1,
	/* it is not there, can not be read whole or holds a NUL byte */
	VTYSH_INPUT_NOT_READ = 2,
};

/*
 * What speaks against the input of the file at path, and why, without a line
 * end. Nothing of an input that is not taken is loaded, by mgmtd or by any
 * other daemon.
 */
extern enum vtysh_input_answer vtysh_load_input_ask(const char *path, const char *data, size_t len,
						    char *why, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VTYSH_LOAD_H_ */
