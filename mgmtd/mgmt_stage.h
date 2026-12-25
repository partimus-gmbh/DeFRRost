// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines into its target, one line at a
 * time, without I/O.
 *
 * Every command mgmtd installs has a class in its node: a model line edits
 * the target, a structural line only moves between nodes, a split line
 * enters a node in its positive form and edits in its negative one, a
 * deferred line is one of mgmtd's direct lines (vty, password, debug), run
 * after an accepted load, and a refused line has no place in a load.
 *
 * A line is decided twice. mgmt_stage_line_dispatch() decides before any
 * handler, from whether the line matched in the current node, its class,
 * the sticky flag of the edit primitives, the node change its class gives
 * and whether it is inside a block of direct lines: run its handler, record
 * it as a direct line (never run in staging, its node change simulated), or
 * refuse it. mgmt_stage_line_step() decides after a handler ran, from what
 * it returned, the sticky flag and whether it wrote to its vty: a line it
 * accepts keeps what it wrote for the outcome, so nothing a handler says
 * about a line staging takes is lost. A handler that does not make an edit
 * its line asks for fails (lib/northbound_cli.h), a no-op it means returns
 * CMD_ERR_NOTHING_TODO. mgmt_stage_end() decides at the end of
 * the stream. Staging never commits and never flushes: the load commits its
 * target once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMT_STAGE_H_
#define _FRR_MGMT_STAGE_H_

#include <stdbool.h>

#include "mgmtd/mgmt_load.h"

#ifdef __cplusplus
extern "C" {
#endif

enum mgmt_stage_class {
	MGMT_STAGE_MODEL,
	MGMT_STAGE_STRUCTURAL,
	MGMT_STAGE_SPLIT,
	MGMT_STAGE_DEFERRED,
	MGMT_STAGE_REFUSED,
	MGMT_STAGE_CLASS_COUNT,
};

/* What the line's handler returned */
enum mgmt_stage_result {
	MGMT_STAGE_SUCCESS,
	MGMT_STAGE_NOTHING_TODO, /* a success without an edit */
	MGMT_STAGE_WARNING,
	MGMT_STAGE_NO_MATCH, /* it does not match in the current node */
	MGMT_STAGE_ERROR,    /* any other result */
	MGMT_STAGE_RESULT_COUNT,
};

enum mgmt_stage_node {
	MGMT_STAGE_NODE_NONE,
	MGMT_STAGE_NODE_ENTER,
	MGMT_STAGE_NODE_EXIT,
	MGMT_STAGE_NODE_COUNT,
};

/*
 * A line as staging matched it in the current node, before any handler
 * runs. node: for a line staging does not run, the node change its class
 * entry gives (a deferred line that opens a block of direct lines enters,
 * an exit leaves).
 */
struct mgmt_stage_match {
	bool matched; /* it matched one element in the current node */
	enum mgmt_stage_class cls;
	bool sticky; /* an edit primitive failed before this line */
	enum mgmt_stage_node node;
	bool in_direct; /* inside a block of direct lines (line vty) */
};

/* A line whose handler ran */
struct mgmt_stage_line {
	enum mgmt_stage_class cls;
	enum mgmt_stage_result result;
	bool sticky;		   /* an edit primitive failed, during this line or before */
	enum mgmt_stage_node node; /* the node change the handler made */
	bool in_direct;
	bool output; /* the handler wrote to its vty */
};

enum mgmt_stage_action {
	MGMT_STAGE_CONTINUE,	  /* the next line */
	MGMT_STAGE_RUN,		  /* run the handler, then mgmt_stage_line_step() */
	MGMT_STAGE_RECORD_DIRECT, /* into the stream of direct lines, with its node and number */
	MGMT_STAGE_REFUSE,	  /* the load is refused, naming the line */
	MGMT_STAGE_ACTION_COUNT,
};

enum mgmt_stage_reason {
	MGMT_STAGE_REASON_NONE,
	MGMT_STAGE_REASON_UNKNOWN,   /* no match in the current node */
	MGMT_STAGE_REASON_FORBIDDEN, /* a line of the refused class */
	MGMT_STAGE_REASON_STICKY,    /* an edit primitive failed */
	MGMT_STAGE_REASON_RESULT,    /* the handler's result refuses */
	/* the direct lines are not balanced, or a line is in the wrong block */
	MGMT_STAGE_REASON_CONTEXT,
	MGMT_STAGE_REASON_COUNT,
};

struct mgmt_stage_step {
	enum mgmt_stage_action action;
	enum mgmt_stage_reason reason;
	bool keeps_edit;   /* what the line edited stays in the target */
	bool keeps_output; /* what the line wrote goes into the outcome's notes */
	int direct_depth;  /* the change of the depth of direct blocks: -1, 0 or 1 */
	bool commits;	   /* never: the load commits its target once */
	bool flushes;	   /* never: no batch, no pending commit */
};

/* Before any handler: run, record or refuse the line */
extern void mgmt_stage_line_dispatch(const struct mgmt_stage_match *match,
				     struct mgmt_stage_step *step);

/* After the handler of a line that dispatch said to run */
extern void mgmt_stage_line_step(const struct mgmt_stage_line *line, struct mgmt_stage_step *step);

/* The end of the classic lines */
extern void mgmt_stage_end(bool in_direct, bool sticky, struct mgmt_stage_step *step);

/* What the load's outcome hears of a step that refused (mgmt_load_decide()) */
extern enum mgmt_load_staging mgmt_stage_report(enum mgmt_stage_reason reason);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMT_STAGE_H_ */
