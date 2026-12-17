// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where vtysh sends a configuration line, and the node context of the
 * recipient that takes it, without I/O.
 *
 * vtysh_deliver_decide(): a line goes to the recipients its command's mask
 * names, less those the stage excludes (reload's text stage leaves out
 * mgmtd, whose share it replaced already, a forked child the daemons of its
 * siblings). A recipient whose lines are captured (mgmtd's share of a load)
 * gets them into the capture instead of its connection. A recipient that
 * was not connected at the stage's start is skipped and named. One that
 * was and is gone, was replaced by a new connection (a reconnect starts a
 * new vty, in another node) or refused the write fails the line. A line
 * that no recipient can take, since all it names are not running, fails.
 * The file reader and `-c` decide alike, and the mask the command matched
 * with never changes.
 *
 * vtysh_deliver_context(): vtysh walks up to a parent node for a line that
 * matches there and leaves the nodes it walks out of, but a recipient that
 * does not take the line stays where it was. vtysh tracks the node each
 * recipient is in and, before each of its lines, writes it an `exit` per
 * node until it is in the node the line matched in; at the end until
 * CONFIG_NODE. An `exit` takes a recipient to the registered parent of its
 * node (cmd_exit()), wherever the node was entered from: a node entered
 * inside another one replaces the context. A match node the recipient's
 * node does not lie in refuses the input.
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

/*
 * Sets of recipients are bits, as the daemon masks of vtysh's commands. A
 * daemon with several connections (instances) is replaced or gone when one
 * of the connections it had at the stage's start is.
 */
struct vtysh_deliver_in {
	unsigned int mask;     /* the recipients the command names */
	unsigned int excluded; /* the recipients the stage leaves out */
	unsigned int capture;  /* the recipients whose lines go into the load */
	unsigned int at_start; /* connected at the stage's start */
	unsigned int replaced; /* reconnected since: not the recipient of the start */
	unsigned int now;      /* still connected, its write succeeded */
	enum vtysh_deliver_executor executor;
	enum vtysh_deliver_kind kind;
};

struct vtysh_deliver_out {
	unsigned int deliver;	    /* written to its connection */
	unsigned int capture;	    /* written into the load */
	unsigned int skip_excluded; /* left out by the stage: no line, no marker */
	unsigned int skip_absent;   /* not connected at the stage's start: skipped, named */
	unsigned int fail;	    /* gone or replaced since the stage's start: the line fails */
	unsigned int match_mask;    /* the mask the command matched with */
	bool no_recipient;	    /* all it names are not running: the line fails */
	bool ok;		    /* the line succeeded */
	bool local_handler;	    /* vtysh's own handler runs: its node follows the line */
};

/*
 * One connection of a daemon: its generation (counted at each connect, 0
 * for none) at the stage's start and now, and whether the line's write to
 * it succeeded.
 */
struct vtysh_deliver_conn {
	unsigned int gen_start;
	unsigned int gen_now;
	bool written;
};

/* The line is written to the connection: the very one of the stage's start */
extern bool vtysh_deliver_conn_target(const struct vtysh_deliver_conn *conn);

/* A daemon's n connections folded into its bit of at_start, replaced and now */
extern void vtysh_deliver_connections(const struct vtysh_deliver_conn *conn, unsigned int n,
				      unsigned int bit, struct vtysh_deliver_in *in);

/* The recipients to write the line to, before the outcome is known */
extern unsigned int vtysh_deliver_targets(const struct vtysh_deliver_in *in);

/* The outcome, with now holding the writes' results */
extern void vtysh_deliver_decide(const struct vtysh_deliver_in *in, struct vtysh_deliver_out *out);

/* The recipients that get the stage's configure fan-out and markers */
extern unsigned int vtysh_deliver_stage_recipients(unsigned int at_start, unsigned int excluded);

/* ------------------------------------------------------------------ */
/* The node context of a recipient                                     */
/* ------------------------------------------------------------------ */

enum vtysh_node_effect {
	VTYSH_NODE_STAYS,
	VTYSH_NODE_ENTERS, /* the line enters a node */
	VTYSH_NODE_LEAVES, /* the line leaves its node (exit) */
	VTYSH_NODE_EFFECT_COUNT,
};

/*
 * parent: the registered parent of each node (node_parent()), indexed by
 * node type, NODE_TYPE_MAX entries; a node's chain of parents ends in
 * CONFIG_NODE.
 *
 * Before a line of the recipient in node at that matched in node match:
 * the exits to write first, and the recipient's node after the line.
 * false: the input is refused (match is not at or above at, the line
 * leaves CONFIG_NODE, or it enters a node that is no configuration node or
 * whose parents do not end in CONFIG_NODE).
 */
extern bool vtysh_deliver_context(const enum node_type *parent, enum node_type at,
				  enum node_type match, enum vtysh_node_effect effect,
				  enum node_type entered, unsigned int *exits,
				  enum node_type *after);

/* At the end of the input: the exits from at back to CONFIG_NODE */
extern bool vtysh_deliver_context_end(const enum node_type *parent, enum node_type at,
				      unsigned int *exits);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VTYSH_DELIVER_H_ */
