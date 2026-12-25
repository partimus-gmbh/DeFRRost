// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018  NetDEF, Inc.
 *                     Renato Westphal
 */

#include <zebra.h>
#include <sys/stat.h>

#include "libfrr.h"
#include "lib/version.h"
#include "darr.h"
#include "printfrr.h"
#include "log.h"
#include "lib_errors.h"
#include "command.h"
#include "termtable.h"
#include "debug.h"
#include "defaults_show.h"
#include "yang_translator.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "mgmt_be_client.h"
#include "model_driven.h"
#include "lib/northbound_cli_clippy.c"

DEFINE_MTYPE(LIB, NB_CMDS, "NB vty commands");

struct debug nb_dbg_cbs_config = { 0, "debug northbound callbacks configuration",
				   "Northbound callbacks: configuration" };
struct debug nb_dbg_cbs_state = { 0, "debug northbound callbacks state",
				  "Northbound callbacks: state" };
struct debug nb_dbg_cbs_rpc = { 0, "debug northbound callbacks rpc",
				"Northbound callbacks: RPCs" };
struct debug nb_dbg_cbs_notify = { 0, "debug northbound callbacks notify",
				   "Northbound callbacks: notifications" };
struct debug nb_dbg_notif = { 0, "debug northbound notifications",
			      "Northbound notifications" };
struct debug nb_dbg_events = { 0, "debug northbound events",
			       "Northbound events" };
struct debug nb_dbg_libyang = { 0, "debug northbound libyang", "libyang" };

struct nb_config *vty_shared_candidate_config;

static void vty_show_nb_errors(struct vty *vty, int error, const char *errmsg)
{
	vty_out(vty, "Error type: %s\n", nb_err_name(error));
	if (strlen(errmsg) > 0)
		vty_out(vty, "Error description: %s\n", errmsg);
}

static int nb_cli_classic_commit(struct vty *vty)
{
	struct nb_context context = {};
	char errmsg[BUFSIZ] = {0};
	int ret;

	/* staging edits its target only: the load commits it once */
	assert(vty->type != VTY_STAGE);
	context.client = NB_CLIENT_CLI;
	ret = nb_candidate_commit(context, vty->candidate_config, errmsg, sizeof(errmsg));
	switch (ret) {
	case NB_OK:
		/* Successful commit. Print warnings (if any). */
		if (strlen(errmsg) > 0)
			vty_out(vty, "%s\n", errmsg);
		break;
	case NB_ERR_NO_CHANGES:
		break;
	default:
		vty_out(vty, "%% Configuration failed.\n\n");
		vty_show_nb_errors(vty, ret, errmsg);
		if (vty->pending_commit)
			vty_out(vty,
				"The following commands were dynamically grouped into the same transaction and rejected:\n%s",
				vty->pending_cmds_buf);

		/* Regenerate candidate for consistency. */
		nb_config_replace(vty->candidate_config, running_config, true);
		return CMD_WARNING_CONFIG_FAILED;
	}

	return CMD_SUCCESS;
}

static void nb_cli_pending_commit_clear(struct vty *vty)
{
	vty->pending_commit = 0;
	vty->buffer_cmd_count = 0;
	XFREE(MTYPE_NB_CMDS, vty->pending_cmds_buf);
	vty->pending_cmds_buflen = 0;
	vty->pending_cmds_bufpos = 0;
}

/*
 * The commit of the commands that wait for it. The candidate they are in
 * must still be in step with running: one that is older holds, outside these
 * commands, what running held before another writer committed (a commit of
 * mgmtd whose synchronisation of the shared candidate failed, a private
 * candidate), and its commit would take that back. Such a
 * batch is refused and the candidate made running, not committed and not
 * dropped without a word.
 */
int nb_cli_pending_commit_check(struct vty *vty)
{
	int ret = CMD_SUCCESS;

	if (!vty->pending_commit)
		return ret;

	if (nb_candidate_needs_update(vty->candidate_config)) {
		vty_out(vty,
			"%% Configuration failed.\n\nError description: the running configuration changed while these commands waited for their commit\nThe following commands were dynamically grouped into the same transaction and rejected:\n%s",
			vty->pending_cmds_buf ? vty->pending_cmds_buf : "");
		nb_config_replace(vty->candidate_config, running_config, true);
		ret = CMD_WARNING_CONFIG_FAILED;
	} else
		ret = nb_cli_classic_commit(vty);
	nb_cli_pending_commit_clear(vty);

	/*
	 * A failed batch fails the command that ends the batch mode as well,
	 * whichever command committed it (cmd_execute_command_real()). The
	 * first failure stays until that command reports it: a later commit
	 * that works does not take it back.
	 */
	if (ret != CMD_SUCCESS)
		vty->pending_commit_failed = true;

	return ret;
}

void nb_cli_pending_commit_flush(struct vty *vty)
{
	if (nb_cli_pending_commit_check(vty) != CMD_SUCCESS)
		zlog_err("%s: the commit of a batch of pending configuration commands failed",
			 __func__);
}

static int nb_cli_schedule_command(struct vty *vty)
{
	/* Append command to dynamically sized buffer of scheduled commands.
	 * vty->buf -Incoming config
	 * vty->pending_cmds_buf - Pending buffer where incoming configs are
	 *                         accumulated for later processing
	 * vty->pending_cmds_bufpos - length of the pending buffer
	 *
	 */
	if (!vty->pending_cmds_buf) {
		vty->pending_cmds_buflen = 4096;
		vty->pending_cmds_buf =
			XCALLOC(MTYPE_NB_CMDS, vty->pending_cmds_buflen);
	}

	if ((strlen(vty->buf) + 3)
	    > (vty->pending_cmds_buflen - vty->pending_cmds_bufpos)) {
		vty->pending_cmds_buflen *= 2;
		vty->pending_cmds_buf =
			XREALLOC(MTYPE_NB_CMDS, vty->pending_cmds_buf,
				 vty->pending_cmds_buflen);
	}
	strlcat(vty->pending_cmds_buf, "- ", vty->pending_cmds_buflen);
	vty->pending_cmds_bufpos = strlcat(vty->pending_cmds_buf, vty->buf,
					   vty->pending_cmds_buflen);

	/* Schedule the commit operation. */
	vty->pending_commit = 1;
	vty->buffer_cmd_count++;
	/* the batch is full: its commit is this command's too */
	if (vty->buffer_cmd_count == NB_CMD_BATCH_SIZE)
		return nb_cli_pending_commit_check(vty);

	return CMD_SUCCESS;
}

void nb_cli_enqueue_change(struct vty *vty, const char *xpath,
			   enum nb_operation operation, const char *value)
{
	struct nb_cfg_change *change = darr_append(vty->cfg_changes);

	strlcpy(change->xpath, xpath, sizeof(change->xpath));
	change->operation = operation;
	change->value = value;
}

/*
 * A failed edit primitive on a staging vty sets its sticky flag: the load
 * refuses whatever the command's handler makes of the failure.
 */
static int nb_cli_stage_failed(struct vty *vty, int ret)
{
	if (vty->type == VTY_STAGE)
		vty->stage_sticky = true;
	return ret;
}

/*
 * Staging: the command's changes go into the target the vty borrows, and
 * that is all. No commit, no schedule, no batch.
 */
static int nb_cli_stage_edit(struct vty *vty, const char *xpath_base)
{
	bool error = false;
	char buf[BUFSIZ];

	if (vty->xpath_index > 0 &&
	    !yang_dnode_exists(vty->candidate_config->dnode, VTY_CURR_XPATH)) {
		vty_out(vty, "%% The object of this node is not in the configuration\n");
		return nb_cli_stage_failed(vty, CMD_WARNING_CONFIG_FAILED);
	}
	nb_candidate_edit_config_changes(vty->candidate_config, vty->cfg_changes,
					 darr_len(vty->cfg_changes), xpath_base, false, buf,
					 sizeof(buf), &error);
	if (error) {
		vty_out(vty, "%s", buf);
		return nb_cli_stage_failed(vty, CMD_WARNING_CONFIG_FAILED);
	}
	return CMD_SUCCESS;
}

static int nb_cli_apply_changes_internal(struct vty *vty,
					 const char *xpath_base,
					 bool clear_pending)
{
	bool error = false;
	char buf[BUFSIZ];

	VTY_CHECK_XPATH;

	nb_candidate_edit_config_changes(vty->candidate_config, vty->cfg_changes,
					 darr_len(vty->cfg_changes), xpath_base, false, buf,
					 sizeof(buf), &error);
	if (error) {
		/*
		 * None of the command's changes is in the candidate (the edit
		 * is all or none), so the command failed and has no commit of
		 * its own. Commands that wait for their commit are valid and
		 * stay: they are committed with the next command or at the
		 * end of their batch, as without this one.
		 */
		vty_out(vty, "%s", buf);
		return CMD_WARNING_CONFIG_FAILED;
	}

	/*
	 * Do an implicit commit.
	 *
	 * NOTE: the implicit commit might be scheduled to run later when
	 * too many commands are being sent at the same time. This is a
	 * protection mechanism where multiple commands are grouped into the
	 * same configuration transaction, allowing them to be processed much
	 * faster.
	 */
	if (clear_pending) {
		if (vty->pending_commit)
			return nb_cli_pending_commit_check(vty);
	} else if (vty->pending_allowed)
		return nb_cli_schedule_command(vty);
	assert(!vty->pending_commit);
	return nb_cli_classic_commit(vty);
}

static void create_xpath_base_abs(struct vty *vty, char *xpath_base_abs,
				  size_t xpath_base_abs_size,
				  const char *xpath_base)
{
	memset(xpath_base_abs, 0, xpath_base_abs_size);

	if (xpath_base[0] == 0)
		xpath_base = ".";

	/* If base xpath is relative, prepend current vty xpath. */
	if (vty->xpath_index > 0 && xpath_base[0] == '.') {
		strlcpy(xpath_base_abs, VTY_CURR_XPATH, xpath_base_abs_size);
		xpath_base++; /* skip '.' */
	}
	strlcat(xpath_base_abs, xpath_base, xpath_base_abs_size);
}

/*
 * The legacy CLI never writes what mgmtd owns: a model-driven module
 * (lib/model_driven.h), in every daemon, and in a backend of mgmtd what the
 * backend takes from mgmtd (mgmt_be_client_owns_xpath()). A command with a
 * change that reaches one is refused whole, on every vty, files included.
 * True when it was refused.
 */
bool nb_cli_refuse_mgmtd_owned(struct vty *vty, const char *xpath_base)
{
	char xpath[XPATH_MAXLEN];
	enum cli_engine engine;
	const char *name, *colon;

	for (uint32_t i = 0; i < darr_len(vty->cfg_changes); i++) {
		const char *change = vty->cfg_changes[i].xpath;

		if (change[0] == '.') {
			strlcpy(xpath, xpath_base, sizeof(xpath));
			strlcat(xpath, change + 1, sizeof(xpath));
		} else {
			strlcpy(xpath, change, sizeof(xpath));
		}
		if (mgmt_be_client_owns_xpath(xpath)) {
			vty_out(vty, "%% %s is configured through mgmtd, not in this daemon\n",
				xpath);
			return true;
		}
		if (!yang_xpath_engine(xpath, &engine) || engine != CLI_ENGINE_MD)
			continue;
		for (name = xpath; *name == '/'; name++)
			;
		colon = strchr(name, ':');
		vty_out(vty, "%% %.*s is model-driven, the MD-CLI configures it\n",
			(int)(colon - name), name);
		return true;
	}
	return false;
}

static int _nb_cli_apply_changes(struct vty *vty, const char *xpath_base, bool clear_pending)
{
	char xpath_base_abs[XPATH_MAXLEN] = {};

	create_xpath_base_abs(vty, xpath_base_abs, sizeof(xpath_base_abs),
			      xpath_base);

	if (nb_cli_refuse_mgmtd_owned(vty, xpath_base_abs))
		return nb_cli_stage_failed(vty, CMD_WARNING_CONFIG_FAILED);

	if (vty->type == VTY_STAGE)
		return nb_cli_stage_edit(vty, xpath_base_abs);

	if (vty->type != VTY_FILE && nb_cli_apply_changes_mgmt_cb)
		return nb_cli_apply_changes_mgmt_cb(vty, xpath_base_abs);

	return nb_cli_apply_changes_internal(vty, xpath_base_abs, clear_pending);
}

int nb_cli_apply_computed_changes(struct vty *vty, const char *xpath_base,
				  nb_cli_compute_cb compute, void *arg)
{
	char xpath_base_abs[XPATH_MAXLEN] = {};
	int ret;

	create_xpath_base_abs(vty, xpath_base_abs, sizeof(xpath_base_abs),
			      xpath_base ? xpath_base : "");

	if (vty->type != VTY_FILE && vty->type != VTY_STAGE && nb_cli_apply_computed_mgmt_cb)
		return nb_cli_apply_computed_mgmt_cb(vty, xpath_base_abs, compute, arg);

	/* no other writer shares this candidate while the command runs */
	ret = compute(vty, arg);
	/* a no-op the command means is no failed edit */
	if (ret == CMD_ERR_NOTHING_TODO)
		return ret;
	if (ret != CMD_SUCCESS)
		return nb_cli_stage_failed(vty, ret);
	if (nb_cli_refuse_mgmtd_owned(vty, xpath_base_abs))
		return nb_cli_stage_failed(vty, CMD_WARNING_CONFIG_FAILED);
	if (vty->type == VTY_STAGE)
		return nb_cli_stage_edit(vty, xpath_base_abs);
	return nb_cli_apply_changes_internal(vty, xpath_base_abs, false);
}

int nb_cli_apply_changes(struct vty *vty, const char *xpath_base_fmt, ...)
{
	char xpath_base[XPATH_MAXLEN] = {};

	/* Parse the base XPath format string. */
	if (xpath_base_fmt) {
		va_list ap;

		va_start(ap, xpath_base_fmt);
		vsnprintfrr(xpath_base, sizeof(xpath_base), xpath_base_fmt, ap);
		va_end(ap);
	}

	return _nb_cli_apply_changes(vty, xpath_base, false);
}

int nb_cli_apply_changes_clear_pending(struct vty *vty, const char *xpath_base_fmt, ...)
{
	char xpath_base[XPATH_MAXLEN] = {};

	/* Parse the base XPath format string. */
	if (xpath_base_fmt) {
		va_list ap;

		va_start(ap, xpath_base_fmt);
		vsnprintfrr(xpath_base, sizeof(xpath_base), xpath_base_fmt, ap);
		va_end(ap);
	}

	return _nb_cli_apply_changes(vty, xpath_base, true);
}

int nb_cli_rpc_enqueue(struct vty *vty, const char *xpath, const char *value)
{
	struct nb_cfg_change *param;

	if (vty->num_rpc_params == VTY_MAXRPCPARAMS) {
		/* Not expected to happen. */
		vty_out(vty,
			"%% Exceeded the maximum number of params (%u) for a single command\n\n",
			VTY_MAXRPCPARAMS);
		return CMD_WARNING;
	}

	param = &vty->rpc_params[vty->num_rpc_params++];
	strlcpy(param->xpath, xpath, sizeof(param->xpath));
	param->value = value;

	return CMD_SUCCESS;
}

int nb_cli_rpc(struct vty *vty, const char *xpath, struct lyd_node **output_p)
{
	struct nb_node *nb_node;
	struct lyd_node *input = NULL;
	struct lyd_node *output = NULL;
	LY_ERR err;
	int ret;
	char errmsg[BUFSIZ] = {0};

	/* an RPC acts at once: no line of a load does */
	if (vty->type == VTY_STAGE) {
		vty_out(vty, "%% An RPC has no place in a configuration load\n");
		return nb_cli_stage_failed(vty, CMD_WARNING_CONFIG_FAILED);
	}

	nb_node = nb_node_find(xpath);
	if (!nb_node) {
		flog_warn(EC_LIB_YANG_UNKNOWN_DATA_PATH,
			  "%s: unknown data path: %s", __func__, xpath);
		return CMD_WARNING;
	}

	/* create input tree */
	err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, NULL, &input);
	assert(err == LY_SUCCESS);

	for (size_t i = 0; i < vty->num_rpc_params; i++) {
		err = lyd_new_path(input, ly_native_ctx,
				   vty->rpc_params[i].xpath,
				   vty->rpc_params[i].value, 0, NULL);
		assert(err == LY_SUCCESS);
	}

	if (nb_cli_rpc_mgmt_cb) {
		ret = nb_cli_rpc_mgmt_cb(vty, xpath, input);
		lyd_free_all(input);
		return ret;
	}

	/* validate input tree to create implicit defaults */
	err = lyd_validate_op(input, NULL, LYD_TYPE_RPC_YANG, NULL);
	assert(err == LY_SUCCESS);

	/* create output tree root for population in the callback */
	err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, NULL, &output);
	assert(err == LY_SUCCESS);

	ret = nb_callback_rpc(nb_node, xpath, input, output, errmsg,
			      sizeof(errmsg));

	/* validate output tree to create implicit defaults */
	err = lyd_validate_op(output, NULL, LYD_TYPE_REPLY_YANG, NULL);
	assert(err == LY_SUCCESS);

	lyd_free_all(input);
	vty->num_rpc_params = 0;

	switch (ret) {
	case NB_OK:
		if (output_p)
			*output_p = output;
		else
			lyd_free_all(output);
		return CMD_SUCCESS;
	default:
		lyd_free_all(output);
		if (strlen(errmsg))
			vty_show_nb_errors(vty, ret, errmsg);
		return CMD_WARNING;
	}
}

/* Prepare the configuration for display. */
void nb_cli_show_config_prepare(struct nb_config *config, bool with_defaults)
{
	/* Nothing to do for daemons that don't implement any YANG module. */
	if (config->dnode == NULL)
		return;

	/*
	 * Call lyd_validate() only to create default child nodes, ignoring
	 * any possible validation error. This doesn't need to be done when
	 * displaying the running configuration since it's always fully
	 * validated.
	 */
	if (config != running_config)
		(void)lyd_validate_all(&config->dnode, ly_native_ctx,
				       LYD_VALIDATE_NO_STATE, NULL);
}

static int lyd_node_cmp(const struct lyd_node **dnode1,
			const struct lyd_node **dnode2)
{
	struct nb_node *nb_node = (*dnode1)->schema->priv;

	return nb_node->cbs.cli_cmp(*dnode1, *dnode2);
}

static void show_dnode_children_cmds(struct vty *vty,
				     const struct lyd_node *root,
				     bool with_defaults)
{
	struct nb_node *nb_node, *sort_node = NULL;
	struct listnode *listnode;
	struct lyd_node *child;
	struct list *sort_list;
	void *data;

	LY_LIST_FOR (lyd_child(root), child) {
		nb_node = child->schema->priv;

		/*
		 * We finished processing current list,
		 * it's time to print the config.
		 */
		if (sort_node && nb_node != sort_node) {
			list_sort(sort_list,
				  (int (*)(const void **,
					   const void **))lyd_node_cmp);

			for (ALL_LIST_ELEMENTS_RO(sort_list, listnode, data))
				nb_cli_show_dnode_cmds(vty, data,
						       with_defaults);

			list_delete(&sort_list);
			sort_node = NULL;
		}

		/*
		 * If the config needs to be sorted,
		 * then add the dnode to the sorting
		 * list for later processing.
		 */
		if (nb_node && nb_node->cbs.cli_cmp) {
			if (!sort_node) {
				sort_node = nb_node;
				sort_list = list_new();
			}

			listnode_add(sort_list, child);
			continue;
		}

		nb_cli_show_dnode_cmds(vty, child, with_defaults);
	}

	if (sort_node) {
		list_sort(sort_list,
			  (int (*)(const void **, const void **))lyd_node_cmp);

		for (ALL_LIST_ELEMENTS_RO(sort_list, listnode, data))
			nb_cli_show_dnode_cmds(vty, data, with_defaults);

		list_delete(&sort_list);
		sort_node = NULL;
	}
}

void nb_cli_show_dnode_cmds(struct vty *vty, const struct lyd_node *root,
			    bool with_defaults)
{
	struct nb_node *nb_node;

	if (!with_defaults && yang_dnode_is_default_recursive(root))
		return;

	nb_node = root->schema->priv;

	if (nb_node && nb_node->cbs.cli_show)
		(*nb_node->cbs.cli_show)(vty, root, with_defaults);

	if (!(root->schema->nodetype & (LYS_LEAF | LYS_LEAFLIST | LYS_ANYDATA)))
		show_dnode_children_cmds(vty, root, with_defaults);

	if (nb_node && nb_node->cbs.cli_show_end)
		(*nb_node->cbs.cli_show_end)(vty, root);
}

static void nb_cli_show_config_cmds(struct vty *vty, const struct lyd_node *tree,
				    bool with_defaults)
{
	const struct lyd_node *root;

	vty_out(vty, "Configuration:\n");
	vty_out(vty, "!\n");

	LY_LIST_FOR (tree, root) {
		nb_cli_show_dnode_cmds(vty, root, with_defaults);
	}

	vty_out(vty, "!\n");
	vty_out(vty, "end\n");
}

static int nb_cli_show_config_libyang(struct vty *vty, LYD_FORMAT format,
				      const struct lyd_node *tree,
				      struct yang_translator *translator, bool with_defaults)
{
	struct lyd_node *dnode;
	char *strp;
	int options = 0;

	/* no configuration at all is no tree, yang_dnode_dup() takes none */
	dnode = tree ? yang_dnode_dup(tree) : NULL;
	if (translator && dnode &&
	    yang_translate_dnode(translator, YANG_TRANSLATE_FROM_NATIVE, &dnode) !=
		    YANG_TRANSLATE_SUCCESS) {
		vty_out(vty, "%% Failed to translate configuration\n");
		yang_dnode_free(dnode);
		return CMD_WARNING;
	}

	SET_FLAG(options, LYD_PRINT_SIBLINGS);
	if (with_defaults)
		SET_FLAG(options, LYD_PRINT_WD_ALL);
	else
		/*
		 * "As configured": keep leaves explicitly set to their default
		 * value, drop only implicit defaults. WD_TRIM would drop by
		 * value comparison, losing the explicitly configured ones.
		 */
		SET_FLAG(options, LYD_PRINT_WD_EXPLICIT);

	strp = NULL;
	if (dnode && lyd_print_mem(&strp, dnode, format, options)) {
		vty_out(vty, "%% Failed to print the configuration: %s\n",
			ly_errmsg(ly_native_ctx));
		yang_dnode_free(dnode);
		return CMD_WARNING;
	}

	/* an empty configuration is an empty object, not an empty answer */
	if (strp && *strp)
		vty_out(vty, "%s", strp);
	else if (format == LYD_JSON)
		vty_out(vty, "{}\n");
	free(strp);

	if (dnode)
		yang_dnode_free(dnode);

	return CMD_SUCCESS;
}

static int nb_cli_show_config(struct vty *vty, struct nb_config *config,
			      enum nb_cfg_format format,
			      struct yang_translator *translator,
			      bool with_defaults)
{
	struct lyd_node *shown = NULL;
	const struct lyd_node *tree;
	int ret = CMD_SUCCESS;

	nb_cli_show_config_prepare(config, with_defaults);

	/* with the defaults, the unset profile leaves in the profile it holds */
	tree = config->dnode;
	if (with_defaults && tree) {
		shown = frr_profile_defaults_dup(tree, frr_profile_of_config(tree));
		tree = shown;
	}

	switch (format) {
	case NB_CFG_FMT_CMDS:
		nb_cli_show_config_cmds(vty, tree, with_defaults);
		break;
	case NB_CFG_FMT_JSON:
		ret = nb_cli_show_config_libyang(vty, LYD_JSON, tree, translator, with_defaults);
		break;
	case NB_CFG_FMT_XML:
		ret = nb_cli_show_config_libyang(vty, LYD_XML, tree, translator, with_defaults);
		break;
	}

	lyd_free_all(shown);
	return ret;
}

DEFPY (show_config_running,
       show_config_running_cmd,
       "show configuration running\
          [<json$json|xml$xml> [translate WORD$translator_family]]\
	  [with-defaults$with_defaults]",
       SHOW_STR
       "Configuration information\n"
       "Running configuration\n"
       "Change output format to JSON\n"
       "Change output format to XML\n"
       "Translate output\n"
       "YANG module translator\n"
       "Show default values\n")

{
	enum nb_cfg_format format;
	struct yang_translator *translator = NULL;

	if (json)
		format = NB_CFG_FMT_JSON;
	else if (xml)
		format = NB_CFG_FMT_XML;
	else
		format = NB_CFG_FMT_CMDS;

	if (translator_family) {
		translator = yang_translator_find(translator_family);
		if (!translator) {
			vty_out(vty, "%% Module translator \"%s\" not found\n",
				translator_family);
			return CMD_WARNING;
		}
	}

	return nb_cli_show_config(vty, running_config, format, translator, !!with_defaults);
}

DEFPY (show_config_candidate_section,
       show_config_candidate_section_cmd,
       "show",
       SHOW_STR)
{
	struct lyd_node *dnode;

	/* Top-level configuration node, display everything. */
	if (vty->xpath_index == 0)
		return nb_cli_show_config(vty, vty->candidate_config,
					  NB_CFG_FMT_CMDS, NULL, false);

	/* Display only the current section of the candidate configuration. */
	dnode = yang_dnode_get(vty->candidate_config->dnode, VTY_CURR_XPATH);
	if (!dnode)
		/* Shouldn't happen. */
		return CMD_WARNING;

	nb_cli_show_dnode_cmds(vty, dnode, 0);
	vty_out(vty, "!\n");

	return CMD_SUCCESS;
}

DEFPY (yang_module_translator_load,
       yang_module_translator_load_cmd,
       "yang module-translator load FILENAME$filename",
       "YANG related settings\n"
       "YANG module translator\n"
       "Load YANG module translator\n"
       "File name (full path)\n")
{
	struct yang_translator *translator;

	translator = yang_translator_load(filename);
	if (!translator) {
		vty_out(vty, "%% Failed to load \"%s\"\n\n", filename);
		vty_out(vty, "Please check the logs for more details.\n");
		return CMD_WARNING;
	}

	vty_out(vty, "%% Module translator \"%s\" loaded successfully.\n\n",
		translator->family);

	return CMD_SUCCESS;
}

DEFPY (yang_module_translator_unload_family,
       yang_module_translator_unload_cmd,
       "yang module-translator unload WORD$translator_family",
       "YANG related settings\n"
       "YANG module translator\n"
       "Unload YANG module translator\n"
       "Name of the module translator\n")
{
	struct yang_translator *translator;

	translator = yang_translator_find(translator_family);
	if (!translator) {
		vty_out(vty, "%% Module translator \"%s\" not found\n",
			translator_family);
		return CMD_WARNING;
	}

	yang_translator_unload(translator);

	return CMD_SUCCESS;
}

static int nb_cli_oper_data_cb(const struct lysc_node *snode,
			       struct yang_translator *translator,
			       struct yang_data *data, void *arg)
{
	struct lyd_node *dnode = arg;
	struct ly_ctx *ly_ctx;

	if (translator) {
		int ret;

		ret = yang_translate_xpath(translator,
					   YANG_TRANSLATE_FROM_NATIVE,
					   data->xpath, sizeof(data->xpath));
		switch (ret) {
		case YANG_TRANSLATE_SUCCESS:
			break;
		case YANG_TRANSLATE_NOTFOUND:
			goto exit;
		case YANG_TRANSLATE_FAILURE:
			goto error;
		}

		ly_ctx = translator->ly_ctx;
	} else
		ly_ctx = ly_native_ctx;

	LY_ERR err =
		lyd_new_path(dnode, ly_ctx, data->xpath, (void *)data->value,
			     LYD_NEW_PATH_UPDATE, &dnode);
	if (err) {
		flog_warn(EC_LIB_LIBYANG, "%s: lyd_new_path(%s) failed: %s",
			  __func__, data->xpath, ly_errmsg(ly_native_ctx));
		goto error;
	}

exit:
	return NB_OK;

error:
	return NB_ERR;
}

DEFPY (show_yang_operational_data,
       show_yang_operational_data_cmd,
       "show yang operational-data XPATH$xpath\
         [{\
	   format <json$json|xml$xml>\
	   |translate WORD$translator_family\
	   |with-config$with_config\
	 }]",
       SHOW_STR
       "YANG information\n"
       "Show YANG operational data\n"
       "XPath expression specifying the YANG data path\n"
       "Set the output format\n"
       "JavaScript Object Notation\n"
       "Extensible Markup Language\n"
       "Translate operational data\n"
       "YANG module translator\n"
       "Merge configuration data\n")
{
	LYD_FORMAT format;
	struct yang_translator *translator = NULL;
	struct ly_ctx *ly_ctx;
	struct lyd_node *dnode;
	char *strp;
	uint32_t print_options = LYD_PRINT_SIBLINGS;
	int ret;

	if (xml)
		format = LYD_XML;
	else
		format = LYD_JSON;

	if (translator_family) {
		translator = yang_translator_find(translator_family);
		if (!translator) {
			vty_out(vty, "%% Module translator \"%s\" not found\n",
				translator_family);
			return CMD_WARNING;
		}

		ly_ctx = translator->ly_ctx;
	} else
		ly_ctx = ly_native_ctx;

	/* Obtain data. */
	if (translator) {
		dnode = yang_dnode_new(ly_ctx, false);
		ret = nb_oper_iterate_legacy(xpath, translator, 0,
					   nb_cli_oper_data_cb, dnode, NULL);
	} else {
		dnode = NULL;
		ret = nb_oper_iterate_legacy(xpath, NULL, 0, NULL, NULL, &dnode);
	}
	if (ret != NB_OK) {
		if (format == LYD_JSON)
			vty_out(vty, "{}\n");
		else {
			/* embed ly_last_errmsg() when we get newer libyang */
			vty_out(vty, "<!-- Not found -->\n");
		}
		if (dnode)
			yang_dnode_free(dnode);
		return CMD_WARNING;
	}

	if (with_config && yang_dnode_exists(running_config->dnode, xpath)) {
		struct lyd_node *config_dnode =
			yang_dnode_get(running_config->dnode, xpath);
		if (config_dnode != NULL) {
			lyd_merge_tree(&dnode, yang_dnode_dup(config_dnode),
				       LYD_MERGE_DESTRUCT);
			print_options |= LYD_PRINT_WD_ALL;
		}
	}

	(void)lyd_validate_all(&dnode, ly_ctx, 0, NULL);

	/* where the defaults of the configuration show, its profile leaves too */
	if (CHECK_FLAG(print_options, LYD_PRINT_WD_ALL))
		frr_profile_defaults_add(&dnode, frr_profile_of_config(running_config->dnode));

	/* Display the data. */
	if (lyd_print_mem(&strp, dnode, format, print_options) != 0 || !strp) {
		vty_out(vty, "%% Failed to display operational data.\n");
		yang_dnode_free(dnode);
		return CMD_WARNING;
	}
	vty_out(vty, "%s", strp);
	free(strp);
	yang_dnode_free(dnode);

	return CMD_SUCCESS;
}

DEFPY (show_yang_module,
       show_yang_module_cmd,
       "show yang module [module-translator WORD$translator_family]",
       SHOW_STR
       "YANG information\n"
       "Show loaded modules\n"
       "YANG module translator\n"
       "YANG module translator\n")
{
	struct ly_ctx *ly_ctx;
	struct yang_translator *translator = NULL;
	const struct lys_module *module;
	struct ttable *tt;
	uint32_t idx = 0;

	if (translator_family) {
		translator = yang_translator_find(translator_family);
		if (!translator) {
			vty_out(vty, "%% Module translator \"%s\" not found\n",
				translator_family);
			return CMD_WARNING;
		}
		ly_ctx = translator->ly_ctx;
	} else
		ly_ctx = ly_native_ctx;

	/* Prepare table. */
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "Module|Version|Revision|Flags|Namespace");
	tt->style.cell.rpad = 2;
	tt->style.corner = '+';
	ttable_restyle(tt);
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	while ((module = ly_ctx_get_module_iter(ly_ctx, &idx))) {
		char flags[8];

		snprintf(flags, sizeof(flags), "%c%c", module->implemented ? 'I' : ' ',
			 LYA_COUNT(module->deviated_by) ? 'D' : ' ');

		ttable_add_row(tt, "%s|%s|%s|%s|%s", module->name,
			       (module->parsed->version == 2) ? "1.1" : "1.0",
			       module->revision ? module->revision : "-", flags,
			       module->ns);
	}

	/* Dump the generated table. */
	if (tt->nrows > 1) {
		char *table;

		vty_out(vty, " Flags: I - Implemented, D - Deviated\n\n");

		table = ttable_dump(tt, "\n");
		vty_out(vty, "%s\n", table);
		XFREE(MTYPE_TMP_TTABLE, table);
	} else
		vty_out(vty, "No YANG modules to display.\n\n");

	ttable_del(tt);

	return CMD_SUCCESS;
}

DEFPY(show_yang_module_detail, show_yang_module_detail_cmd,
      "show yang module\
          [module-translator WORD$translator_family]\
          WORD$module_name <compiled$compiled|summary|tree$tree|yang$yang|yin$yin>",
      SHOW_STR
      "YANG information\n"
      "Show loaded modules\n"
      "YANG module translator\n"
      "YANG module translator\n"
      "Module name\n"
      "Display compiled module in YANG format\n"
      "Display summary information about the module\n"
      "Display module in the tree (RFC 8340) format\n"
      "Display module in the YANG format\n"
      "Display module in the YIN format\n")
{
	struct ly_ctx *ly_ctx;
	struct yang_translator *translator = NULL;
	const struct lys_module *module;
	LYS_OUTFORMAT format;
	char *strp;

	if (translator_family) {
		translator = yang_translator_find(translator_family);
		if (!translator) {
			vty_out(vty, "%% Module translator \"%s\" not found\n",
				translator_family);
			return CMD_WARNING;
		}
		ly_ctx = translator->ly_ctx;
	} else
		ly_ctx = ly_native_ctx;

	module = ly_ctx_get_module_latest(ly_ctx, module_name);
	if (!module) {
		vty_out(vty, "%% Module \"%s\" not found\n", module_name);
		return CMD_WARNING;
	}

	if (yang)
		format = LYS_OUT_YANG;
	else if (yin)
		format = LYS_OUT_YIN;
	else if (compiled)
		format = LYS_OUT_YANG_COMPILED;
	else if (tree)
		format = LYS_OUT_TREE;
	else {
		vty_out(vty,
			"%% libyang v2 does not currently support summary\n");
		return CMD_WARNING;
	}

	if (lys_print_mem(&strp, module, format, 0) == 0) {
		vty_out(vty, "%s\n", strp);
		free(strp);
	} else {
		/* Unexpected. */
		vty_out(vty, "%% Error generating module information\n");
		return CMD_WARNING;
	}

	return CMD_SUCCESS;
}

DEFPY (show_yang_module_translator,
       show_yang_module_translator_cmd,
       "show yang module-translator",
       SHOW_STR
       "YANG information\n"
       "Show loaded YANG module translators\n")
{
	struct yang_translator *translator;
	struct ttable *tt;

	/* Prepare table. */
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "Family|Module|Deviations|Coverage (%%)");
	tt->style.cell.rpad = 2;
	tt->style.corner = '+';
	ttable_restyle(tt);
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	RB_FOREACH (translator, yang_translators, &yang_translators) {
		struct yang_tmodule *tmodule;
		struct listnode *ln;

		for (ALL_LIST_ELEMENTS_RO(translator->modules, ln, tmodule)) {
			ttable_add_row(tt, "%s|%s|%s|%.2f", translator->family,
				       tmodule->module->name,
				       tmodule->deviations->name,
				       tmodule->coverage);
		}
	}

	/* Dump the generated table. */
	if (tt->nrows > 1) {
		char *table;

		table = ttable_dump(tt, "\n");
		vty_out(vty, "%s\n", table);
		XFREE(MTYPE_TMP_TTABLE, table);
	} else
		vty_out(vty, "No YANG module translators to display.\n\n");

	ttable_del(tt);

	return CMD_SUCCESS;
}

DEFPY (debug_nb,
       debug_nb_cmd,
       "[no] debug northbound\
          [<\
	    callbacks$cbs [{configuration$cbs_cfg|state$cbs_state|rpc$cbs_rpc|notify$cbs_notify}]\
	    |notifications$notifications\
	    |events$events\
	    |libyang$libyang\
          >]",
       NO_STR
       DEBUG_STR
       "Northbound debugging\n"
       "Callbacks\n"
       "Configuration\n"
       "State\n"
       "RPC\n"
       "Notifications\n"
       "Notifications\n"
       "Events\n"
       "libyang debugging\n")
{
	uint32_t mode = DEBUG_NODE2MODE(vty->node);
	bool all = false;

	/* no specific debug --> act on all of them */
	if (strmatch(argv[argc - 1]->text, "northbound"))
		all = true;

	if (cbs || all) {
		bool none = (!cbs_cfg && !cbs_state && !cbs_rpc && !cbs_notify);

		if (none || cbs_cfg)
			DEBUG_MODE_SET(&nb_dbg_cbs_config, mode, !no);
		if (none || cbs_state)
			DEBUG_MODE_SET(&nb_dbg_cbs_state, mode, !no);
		if (none || cbs_rpc)
			DEBUG_MODE_SET(&nb_dbg_cbs_rpc, mode, !no);
		if (none || cbs_notify)
			DEBUG_MODE_SET(&nb_dbg_cbs_notify, mode, !no);
	}
	if (notifications || all)
		DEBUG_MODE_SET(&nb_dbg_notif, mode, !no);
	if (events || all)
		DEBUG_MODE_SET(&nb_dbg_events, mode, !no);
	if (libyang || all) {
		DEBUG_MODE_SET(&nb_dbg_libyang, mode, !no);
		yang_debugging_set(!no);
	}

	return CMD_SUCCESS;
}

void nb_cli_install_default(int node)
{
	_install_element(node, &show_config_candidate_section_cmd);
}

/* YANG module autocomplete. */
static void yang_module_autocomplete(vector comps, struct cmd_token *token)
{
	const struct lys_module *module;
	struct yang_translator *module_tr;
	uint32_t idx;

	idx = 0;
	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &idx)))
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, module->name));

	RB_FOREACH (module_tr, yang_translators, &yang_translators) {
		idx = 0;
		while ((module = ly_ctx_get_module_iter(module_tr->ly_ctx,
							&idx)))
			vector_set(comps,
				   XSTRDUP(MTYPE_COMPLETION, module->name));
	}
}

/* YANG module translator autocomplete. */
static void yang_translator_autocomplete(vector comps, struct cmd_token *token)
{
	struct yang_translator *module_tr;

	RB_FOREACH (module_tr, yang_translators, &yang_translators)
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, module_tr->family));
}

static const struct cmd_variable_handler yang_var_handlers[] = {
	{.varname = "module_name", .completions = yang_module_autocomplete},
	{.varname = "translator_family",
	 .completions = yang_translator_autocomplete},
	{.completions = NULL}};

void nb_cli_init(struct event_loop *tm)
{
	/* Initialize the shared candidate configuration. */
	vty_shared_candidate_config = nb_config_new(NULL);

	debug_install(&nb_dbg_cbs_config);
	debug_install(&nb_dbg_cbs_state);
	debug_install(&nb_dbg_cbs_rpc);
	debug_install(&nb_dbg_cbs_notify);
	debug_install(&nb_dbg_notif);
	debug_install(&nb_dbg_events);
	debug_install(&nb_dbg_libyang);

	install_element(ENABLE_NODE, &debug_nb_cmd);
	install_element(CONFIG_NODE, &debug_nb_cmd);

	install_element(ENABLE_NODE, &show_config_running_cmd);
	install_element(CONFIG_NODE, &yang_module_translator_load_cmd);
	install_element(CONFIG_NODE, &yang_module_translator_unload_cmd);
	install_element(ENABLE_NODE, &show_yang_operational_data_cmd);
	install_element(ENABLE_NODE, &show_yang_module_cmd);
	install_element(ENABLE_NODE, &show_yang_module_detail_cmd);
	install_element(ENABLE_NODE, &show_yang_module_translator_cmd);
	cmd_variable_handler_register(yang_var_handlers);
}

void nb_cli_terminate(void)
{
	nb_config_free(vty_shared_candidate_config);
}
