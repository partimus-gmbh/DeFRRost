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
/* The answer                                                          */
/* ------------------------------------------------------------------ */

enum vtysh_load_result {
	VTYSH_LOAD_NOT_SUBMITTED, /* vtysh refused, or the submit was not written */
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

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VTYSH_LOAD_H_ */
