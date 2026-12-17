// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line, and the node context of the
 * recipient that takes it, without I/O.
 *
 * vtysh_deliver_decide(): a line goes to the recipients its command's mask
 * names, less those the stage excludes (reload's text stage leaves out
 * mgmtd, whose share it replaced already). A recipient whose lines are
 * captured (mgmtd's share of a load) gets them into the capture instead of
 * its connection. A recipient that was not connected at the stage's start
 * is skipped and named, one that was and is gone, or whose write is
 * refused, fails the line. The file reader and `-c` decide alike, and the mask the
 * command matched with never changes.
 *
 * vtysh_deliver_context(): vtysh walks up to a parent node for a line that
 * matches there and leaves the nodes it walks out of, but a recipient that
 * does not take the line stays where it was. vtysh tracks the nodes a
 * recipient entered and, before each of its lines, writes it an `exit` per
 * node until it is in the node the line matched in; at the end until
 * CONFIG_NODE. A match node off that path refuses the input.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_VTYSH_DELIVER_H_
#define _FRR_VTYSH_DELIVER_H_

#include <stdbool.h>

#include "command.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Delivery of a line                                                  */
/* ------------------------------------------------------------------ */

enum vtysh_deliver_executor {
	VTYSH_DELIVER_FILE,    /* the file reader (-b, -f, reload's text stage) */
	VTYSH_DELIVER_COMMAND, /* -c */
	VTYSH_DELIVER_EXECUTOR_COUNT,
};

enum vtysh_deliver_kind {
	VTYSH_DELIVER_HEADER, /* enters a node others share (interface, vrf) */
	VTYSH_DELIVER_CHILD,  /* a line inside a node */
	VTYSH_DELIVER_EXIT,
	VTYSH_DELIVER_PLAIN,
	VTYSH_DELIVER_KIND_COUNT,
};

/* Sets of recipients are bits, as the daemon masks of vtysh's commands */
struct vtysh_deliver_in {
	unsigned int mask;     /* the recipients the command names */
	unsigned int excluded; /* the recipients the stage leaves out */
	unsigned int capture;  /* the recipients whose lines go into the load */
	unsigned int at_start; /* connected at the stage's start */
	unsigned int now;      /* still connected, a write to it succeeds */
	enum vtysh_deliver_executor executor;
	enum vtysh_deliver_kind kind;
};

struct vtysh_deliver_out {
	unsigned int deliver;	    /* written to its connection */
	unsigned int capture;	    /* written into the load */
	unsigned int skip_excluded; /* left out by the stage: no line, no marker */
	unsigned int skip_absent;   /* not connected at the stage's start: skipped, named */
	unsigned int fail;	    /* gone since the stage's start: the line fails */
	unsigned int match_mask;    /* the mask the command matched with */
	bool ok;		    /* the line succeeded */
	bool local_handler;	    /* vtysh's own handler runs: its node follows the line */
};

extern void vtysh_deliver_decide(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *out);

/* The recipients that get the stage's configure fan-out and markers */
extern unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded);

/* ------------------------------------------------------------------ */
/* The node context of a recipient                                     */
/* ------------------------------------------------------------------ */

#define VTYSH_NODE_PATH_MAX 8

/* The nodes a recipient entered below CONFIG_NODE, outermost first */
struct vtysh_node_path {
	unsigned int depth;
	enum node_type node[VTYSH_NODE_PATH_MAX];
};

enum vtysh_node_effect {
	VTYSH_NODE_STAYS,
	VTYSH_NODE_ENTERS, /* the line enters a node */
	VTYSH_NODE_LEAVES, /* the line leaves its node (exit) */
	VTYSH_NODE_EFFECT_COUNT,
};

/*
 * Before a line of the recipient that matched in node match: the exits to
 * write first, and the recipient's path after the line. false: the input
 * is refused (match is not on the path, the line leaves CONFIG_NODE, or it
 * enters a node that is no configuration node or one too deep).
 */
extern bool vtysh_deliver_context(const struct vtysh_node_path *path, enum node_type match,
				  enum vtysh_node_effect effect, enum node_type entered,
				  unsigned int *exits, struct vtysh_node_path *after);

/* At the end of the input: the exits back to CONFIG_NODE */
extern unsigned int vtysh_deliver_context_end(const struct vtysh_node_path *path);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VTYSH_DELIVER_H_ */
