// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018  NetDEF, Inc.
 *                     Renato Westphal
 */

#ifndef _FRR_NORTHBOUND_CLI_H_
#define _FRR_NORTHBOUND_CLI_H_

#include "northbound.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Possible formats in which a configuration can be displayed. */
enum nb_cfg_format {
	NB_CFG_FMT_CMDS = 0,
	NB_CFG_FMT_JSON,
	NB_CFG_FMT_XML,
};

/* Maximum config commands in a batch*/
#define NB_CMD_BATCH_SIZE 5000

/* Mem type for nb vty buffer */
DECLARE_MTYPE(NB_CMDS);

extern struct nb_config *vty_shared_candidate_config;

/*
 * Enqueue change to be applied in the candidate configuration.
 *
 * vty
 *    The vty context.
 *
 * xpath
 *    XPath (absolute or relative) of the configuration option being edited.
 *
 * operation
 *    Operation to apply (either NB_OP_CREATE, NB_OP_MODIFY or NB_OP_DESTROY).
 *
 * value
 *    New value of the configuration option. Should be NULL for typeless YANG
 *    data (e.g. presence-containers). For convenience, NULL can also be used
 *    to restore a leaf to its default value.
 */
extern void nb_cli_enqueue_change(struct vty *vty, const char *xpath,
				  enum nb_operation operation,
				  const char *value);

/*
 * Apply enqueued changes to the candidate configuration, do not batch,
 * and apply any pending commits along with the currently enqueued.
 *
 * vty
 *    The vty context.
 *
 * xpath_base_fmt
 *    Prepend the given XPath (absolute or relative) to all enqueued
 *    configuration changes. This is an optional parameter.
 *
 * Returns:
 *    CMD_SUCCESS on success, CMD_WARNING_CONFIG_FAILED otherwise.
 */
extern int nb_cli_apply_changes_clear_pending(struct vty *vty,
					      const char *xpath_base_fmt, ...)
	PRINTFRR(2, 3);

/*
 * Apply enqueued changes to the candidate configuration, this function
 * may not immediately apply the changes, instead adding them to a pending
 * queue.
 *
 * vty
 *    The vty context.
 *
 * xpath_base_fmt
 *    Prepend the given XPath (absolute or relative) to all enqueued
 *    configuration changes. This is an optional parameter.
 *
 * Returns:
 *    CMD_SUCCESS on success, CMD_WARNING_CONFIG_FAILED otherwise.
 */
extern int nb_cli_apply_changes(struct vty *vty, const char *xpath_base_fmt,
				...) PRINTFRR(2, 3);

/*
 * Apply the changes of a command that computes them from what the candidate
 * holds: compute(vty, arg) reads vty->candidate_config, enqueues the changes
 * (nb_cli_enqueue_change()) and returns CMD_SUCCESS. A no-op the command
 * means (what it removes is not there) returns CMD_ERR_NOTHING_TODO, which is
 * no failure. An edit compute does not make although the line asks for it
 * is a failure: it prints why and returns CMD_WARNING_CONFIG_FAILED, never
 * CMD_SUCCESS. Where mgmtd admits edits (mgmtd's vty), compute is
 * called only after mgmtd admitted the command's edit, so it reads a
 * candidate that no other writer holds, and a command that is not admitted
 * is refused, also one that would change nothing. The values the changes
 * point to must live until this returns.
 *
 * xpath_base
 *    As for nb_cli_apply_changes(), NULL for none.
 *
 * Returns:
 *    CMD_SUCCESS on success, compute's code or CMD_WARNING_CONFIG_FAILED
 *    otherwise. On a staging vty every code but CMD_SUCCESS and
 *    CMD_ERR_NOTHING_TODO sets its sticky flag.
 */
typedef int (*nb_cli_compute_cb)(struct vty *vty, void *arg);
extern int nb_cli_apply_computed_changes(struct vty *vty, const char *xpath_base,
					 nb_cli_compute_cb compute, void *arg);

/*
 * Whether a change the command enqueued reaches what mgmtd owns, which the
 * legacy CLI never writes: the command is refused whole, with a line why.
 */
extern bool nb_cli_refuse_mgmtd_owned(struct vty *vty, const char *xpath_base_abs);

/*
 * Add an input child node for an RPC or an action.
 *
 * vty
 *    The vty context.
 *
 * xpath
 *    XPath of the child being added, relative to the input container.
 *
 * value
 *    Value of the child being added. Can be NULL for containers and leafs of
 *    type 'empty'.
 */
extern int nb_cli_rpc_enqueue(struct vty *vty, const char *xpath,
			      const char *value);

/*
 * Execute a YANG RPC or Action using the enqueued input parameters.
 *
 * vty
 *    The vty terminal to dump any error.
 *
 * xpath
 *    XPath of the YANG RPC or Action node.
 *
 * output_p
 *    A pointer to the libyang data node that will hold the output data tree.
 *    It can be set to NULL if the caller is not interested in processing the
 *    output. The caller is responsible for freeing the output data tree.
 *
 * Returns:
 *    CMD_SUCCESS on success, CMD_WARNING otherwise.
 */
extern int nb_cli_rpc(struct vty *vty, const char *xpath,
		      struct lyd_node **output_p);

/*
 * Show CLI commands associated to the given YANG data node.
 *
 * vty
 *    The vty terminal to dump the configuration to.
 *
 * dnode
 *    libyang data node that should be shown in the form of CLI commands.
 *
 * show_defaults
 *    Specify whether to display default configuration values or not.
 */
extern void nb_cli_show_dnode_cmds(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults);

/*
 * Perform pending commit, if any. A failure is kept in
 * vty->pending_commit_failed, whichever caller committed the batch: the
 * command that ends the batch mode (XFRR_end_configuration, or one that
 * leaves the configuration node) fails with it, see
 * cmd_execute_command_real().
 *
 * vty
 *    The vty context.
 *
 * Returns
 *    CMD_SUCCESS on success (or no pending), CMD_WARNING_CONFIG_FAILED
 *    otherwise.
 */
extern int nb_cli_pending_commit_check(struct vty *vty);

/*
 * Perform pending commit, if any, for a caller that has no status of its own
 * to return for it: the dispatcher before a command that is no YANG command,
 * the exit of the configuration node. A failure is logged and kept as
 * nb_cli_pending_commit_check() keeps it.
 *
 * vty
 *    The vty context.
 */
extern void nb_cli_pending_commit_flush(struct vty *vty);

/* Prototypes of internal functions. */
extern void nb_cli_show_config_prepare(struct nb_config *config, bool with_defaults);
extern void nb_cli_install_default(int node);
extern void nb_cli_init(struct event_loop *tm);
extern void nb_cli_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_NORTHBOUND_CLI_H_ */
