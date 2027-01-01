// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vtysh writes to each connection of a daemon, what follows from the
 * answer, and how a load or a configuration stops, without I/O.
 *
 * A line goes to the connections of the daemons its command names, as it
 * is: vtysh writes no `exit` of its own, each daemon walks up from its own
 * node to the node the line matches in (cmd_execute_command()). Nothing is
 * written to a daemon this vtysh leaves out.
 *
 * A load (the file reader, from its first marker to its end) and a
 * configuration (configure to end) fix their recipients: the connections
 * open when the load began, and those that took configure. A recipient
 * that is lost, or connected again (a new vty, in another node, outside
 * the configuration), stops the load and the configuration: nothing more
 * of them is written. A connection that was not open then is absent: it
 * gets nothing, and vtysh never connects it inside them.
 *
 * Outside them a lost connection is made again quietly, and a command is
 * written once more only when nothing of it had been written: an answer
 * that breaks off is the failure of that command, never asked again.
 *
 * The stop: a connection that got a marker of the load holds state the
 * load armed (ospfd sends no Hello, bgpd holds its configuration) that
 * only the end marker takes back, which also asks for the commit, or the
 * close of the connection: it is closed. A recipient of the configuration
 * gets end, and is closed when it does not take it.
 *
 * vtysh_deliver_context(): the node context of mgmtd's share of the text
 * as vtysh's parser follows it: the exits of the text before a line that
 * matched in a parent node, the node after it, and the exits at its end.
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

enum vtysh_deliver_executor {
	VTYSH_DELIVER_FILE,    /* the file reader (-b, -f, copy) */
	VTYSH_DELIVER_COMMAND, /* -c and the interactive shell */
	VTYSH_DELIVER_EXECUTOR_COUNT,
};

enum vtysh_send_kind {
	VTYSH_SEND_LINE,       /* a line of the input or a command */
	VTYSH_SEND_CONFIGURE,  /* enters the configuration */
	VTYSH_SEND_END,	       /* leaves it */
	VTYSH_SEND_MARKER,     /* a marker of a load that arms state in the daemon */
	VTYSH_SEND_MARKER_END, /* the end marker: takes that state back, asks for the commit */
	VTYSH_SEND_QUERY,      /* asks for output (show running-config, the section) */
	VTYSH_SEND_KIND_COUNT,
};

/* Where vtysh is when it writes. */
struct vtysh_scope {
	bool load;   /* a load runs */
	bool config; /* a configuration is open */
};

/* A connection as a write finds it. */
struct vtysh_conn {
	bool excluded;	    /* this vtysh leaves the daemon out: nothing is written to it */
	bool load_member;   /* open when the running load began */
	bool cfg_member;    /* took the open configuration's configure */
	bool remade;	    /* open, but connected again since it became a member */
	bool armed;	    /* got a marker of the running load, not its end marker */
	bool open;	    /* the connection is open */
	bool can_reconnect; /* closed after it was open: made again unless held */
	bool held;	    /* a session's or a request's own: never made again or written again */
};

/* One of the load's or the configuration's recipients: bound to it. */
extern bool vtysh_conn_member(const struct vtysh_scope *scope, const struct vtysh_conn *c);

enum vtysh_send_action {
	VTYSH_SEND_SKIP_EXCLUDED,
	VTYSH_SEND_SKIP_ABSENT, /* not open, or not one of the running load's or configuration's */
	VTYSH_SEND_WRITE,
	VTYSH_SEND_STOP, /* a recipient is lost or remade: the load and the configuration stop */
	VTYSH_SEND_ACTION_COUNT,
};

struct vtysh_send_plan {
	enum vtysh_send_action action;
	bool connect; /* WRITE: make the lost connection again first */
	bool retry; /* WRITE: when nothing of it was written, connect again and write once more */
};

extern void vtysh_send_plan(const struct vtysh_scope *scope, const struct vtysh_conn *c,
			    enum vtysh_send_kind kind, struct vtysh_send_plan *plan);

enum vtysh_send_result {
	VTYSH_SENT_TAKEN,	   /* CMD_SUCCESS */
	VTYSH_SENT_WARNING,	   /* CMD_WARNING */
	VTYSH_SENT_REFUSED,	   /* an error */
	VTYSH_SENT_OTHER_INSTANCE, /* CMD_NOT_MY_INSTANCE */
	VTYSH_SENT_NOTHING,	   /* nothing of it reached the socket: the connection is closed */
	VTYSH_SENT_PART,	   /* only a part reached it: the connection is closed */
	VTYSH_SENT_ANSWER_LOST,	   /* written, the answer broke off: the connection is closed */
	VTYSH_SENT_RESULT_COUNT,
};

enum vtysh_send_outcome {
	VTYSH_SENT_TOOK,
	VTYSH_SENT_DID_NOT_TAKE, /* it answered, not with success */
	VTYSH_SENT_NOT_ITS,	 /* another instance's line */
	VTYSH_SENT_GONE,	 /* outside a load and a configuration, nothing written: absent */
	VTYSH_SENT_BROKE,	 /* outside them, the command was written: it fails, never again */
	VTYSH_SENT_ENDS,	 /* a recipient lost: the load and the configuration stop */
	VTYSH_SENT_OUTCOME_COUNT,
};

/* What a write leaves behind. retried: the write was the plan's retry. */
struct vtysh_send_done {
	enum vtysh_send_outcome outcome;
	bool retry;	 /* connect again and write once more (the plan allowed it) */
	bool cfg_member; /* the connection is a recipient of the configuration now */
	bool armed;	 /* it holds state of the load now */
};

extern void vtysh_send_done(const struct vtysh_scope *scope, const struct vtysh_conn *c,
			    enum vtysh_send_kind kind, const struct vtysh_send_plan *plan,
			    bool retried, enum vtysh_send_result result,
			    struct vtysh_send_done *done);

/* Whether the line goes on to the next connection after this outcome */
extern bool vtysh_send_next(enum vtysh_deliver_executor executor, enum vtysh_send_kind kind,
			    enum vtysh_send_outcome outcome, enum vtysh_send_result result);

/* A line's sends to the daemons of its mask, one bit per daemon. */
struct vtysh_line_in {
	enum vtysh_deliver_executor executor;
	enum vtysh_send_kind kind;
	bool leaves; /* LINE: vtysh itself leaves its node by it, with a daemon or without */
	bool last_answered; /* the last daemon written to answered other than CMD_SUCCESS */
	unsigned int mask;  /* the daemons the command names */
	unsigned int excluded;
	unsigned int absent;  /* a connection was absent, or gone outside a load */
	unsigned int written; /* a connection answered */
	unsigned int took;
	unsigned int refused;
	unsigned int warned;
	unsigned int other; /* another instance's */
	unsigned int broke;
	unsigned int ends;
};

extern void vtysh_line_add(struct vtysh_line_in *in, unsigned int bit,
			   const struct vtysh_send_plan *plan, enum vtysh_send_outcome outcome,
			   enum vtysh_send_result result);

enum vtysh_line_verdict {
	VTYSH_LINE_OK,
	VTYSH_LINE_WARNING,	/* a daemon answered CMD_WARNING */
	VTYSH_LINE_REFUSED,	/* a daemon answered an error */
	VTYSH_LINE_NO_INSTANCE, /* a daemon's instances all answered another instance's */
	VTYSH_LINE_BROKE,	/* a daemon's answer broke off */
	/* -c: none of the daemons it is for has a connection, and none is left out */
	VTYSH_LINE_NO_DAEMON,
	VTYSH_LINE_ENDS, /* a recipient lost: the load and the configuration stop */
	VTYSH_LINE_VERDICT_COUNT,
};

struct vtysh_line_out {
	enum vtysh_line_verdict verdict;
	bool failed;		  /* the line fails the input */
	bool handler;		  /* vtysh's own handler runs */
	bool undo;		  /* configure: those that took it get end */
	unsigned int absent;	  /* daemons not running: skipped, named by the file reader */
	unsigned int no_instance; /* daemons none of whose instances took it, named */
};

extern void vtysh_line_decide(const struct vtysh_line_in *in, struct vtysh_line_out *out);

/*
 * The stop of a configuration, and of a load when load_ends: what a
 * connection gets. The end marker is never sent after a stop: it asks for
 * the commit.
 */
enum vtysh_stop_action {
	VTYSH_STOP_KEEP, /* nothing of the stop is its */
	VTYSH_STOP_END,	 /* a recipient of the configuration: end */
	VTYSH_STOP_ABANDON, /* close the connection: the daemon drops the load and the configuration */
	VTYSH_STOP_ACTION_COUNT,
};

extern enum vtysh_stop_action vtysh_stop_conn(const struct vtysh_conn *c, bool load_ends);

/* After the end of a stop: a recipient that did not take it is closed */
extern enum vtysh_stop_action vtysh_stop_end_done(enum vtysh_send_result result);

/*
 * The executor after a command whose sends stopped the configuration: its
 * status is CMD_WARNING_CONFIG_FAILED, whatever a handler that collected
 * answers returned, and vtysh's node is left for ENABLE_NODE, also where a
 * `do` would put the configuration node back. node: vtysh's node after the
 * command.
 */
extern int vtysh_command_stopped(int status, bool stopped, int *node);

/*
 * An integrated save writes the configuration of every daemon: a vtysh
 * that leaves daemons out (excluded) or reaches only some or none of
 * them (unreachable: outside -d, a dry run) does not save. A display may
 * be partial.
 */
extern bool vtysh_save_whole(unsigned int excluded, unsigned int unreachable);

/*
 * The daemons whose configuration is not whole in a save or a display:
 * asked, a connection was open or the daemon has to run, and gave, all of
 * its connections answered to the end. What a daemon had that went away
 * while it answered is in no file, so a save ends for it whatever the file
 * holds.
 */
extern unsigned int vtysh_save_broke(unsigned int asked, unsigned int gave);

/*
 * The daemons that a line of the file is lost for when a save replaces the
 * file: those that take it (mask) when none of them gave its configuration.
 * None for a line that a daemon takes that gave its own, and for one that no
 * daemon takes.
 */
extern unsigned int vtysh_save_line_lost(unsigned int mask, unsigned int gave);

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
 * Before a line in node at of the text that matched in node match: the
 * exits the text needs first, and the node after the line. false: the
 * input is refused (match is not at or above at, the line leaves
 * CONFIG_NODE, or it enters a node that is no configuration node or whose
 * parents do not end in CONFIG_NODE).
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
