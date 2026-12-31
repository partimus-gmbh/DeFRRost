// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Backend Client Library api interfaces
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#include <zebra.h>
#include "debug.h"
#include "compiler.h"
#include "darr.h"
#include "libfrr.h"
#include "lib_errors.h"
#include "mgmt_be_client.h"
#include "mgmt_msg.h"
#include "mgmt_msg_native.h"
#include "network.h"
#include "northbound.h"
#include "stream.h"
#include "sockopt.h"
#include "northbound_cli.h"
/* the test hook's commands */
#include "command.h"
#include "defaults_nb.h"
#include "json.h"
#include "vty.h"

#include "lib/mgmt_be_client_clippy.c"

DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_CLIENT, "backend client");
DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_CLIENT_NAME, "backend client name");
DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_BATCH, "backend transaction batch data");
DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_TXN, "backend transaction data");
DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_GT_CB_ARGS, "backend get-tree cb args");
DEFINE_MTYPE_STATIC(LIB, MGMTD_BE_HELD_CFG_REQ, "backend CFG_REQ held for a test");

struct be_oper_iter_arg {
	struct lyd_node *root; /* the tree we are building */
	struct lyd_node *hint; /* last node added */
};

struct mgmt_be_txn_ctx {
	/* Txn-Id as assigned by MGMTD */
	uint64_t txn_id;
	uint32_t flags;

	struct mgmt_be_client_txn_ctx client_data;
	struct mgmt_be_client *client;

	struct nb_config *candidate_config;
	struct nb_transaction *nb_txn;
};
#define MGMTD_BE_TXN_FLAGS_CFGPREP_FAILED (1U << 1)
/* the full configuration of a commit, to validate only (mgmt_msg_cfg_req, proposed) */
#define MGMTD_BE_TXN_FLAGS_PROPOSED (1U << 2)

struct mgmt_be_client {
	struct msg_client client;

	char *name;

	struct nb_config *running_config;

	uint64_t num_edit_nb_cfg;
	uint64_t avg_edit_nb_cfg_tm;
	uint64_t num_prep_nb_cfg;
	uint64_t avg_prep_nb_cfg_tm;
	uint64_t num_apply_nb_cfg;
	uint64_t avg_apply_nb_cfg_tm;

	struct mgmt_be_txn_ctx *config_txn;

	/*
	 * mgmtd sent struct mgmt_msg_cfg_init_done: the first configuration
	 * is applied. Set once, never cleared: a fact of the process, not of
	 * the connection.
	 */
	bool config_arrived;

	/*
	 * Of this connection, set at its subscribe: it asked for the full
	 * configuration first and that has not arrived yet
	 * (mgmt_msg_cfg_init_done), so a transaction meanwhile is mgmtd's
	 * snapshot (nb_context.snapshot), or the full configuration of a
	 * commit to validate (mgmt_msg_cfg_req, proposed). replaced: a
	 * transaction of that snapshot replaced what the client held at its
	 * drop_xpaths.
	 */
	bool snapshot_pending;
	bool snapshot_replaced;

	/*
	 * Where mgmtd's configuration replaces what the client holds, made
	 * from config_xpaths (be_client_drop_xpaths()), strings of the darr.
	 */
	char **drop_xpaths;
	/* cbs.config_xpaths: the daemon's and those of lib (darr) */
	const char **config_xpaths;

	struct mgmt_be_client_cbs cbs;
	uintptr_t user_data;
};

struct debug mgmt_dbg_be_client = {
	.conf = "debug mgmt client backend",
	.desc = "Management backend client operations",
};

/* NOTE: only one client per proc for now. */
static struct mgmt_be_client *__be_client;

DEFINE_HOOK(mgmt_be_client_config_arrived, (), ());

bool mgmt_be_client_config_awaited(bool *connected)
{
	if (connected)
		*connected = __be_client && __be_client->client.conn.fd != -1;
	return __be_client && __be_client->cbs.config_first && !__be_client->config_arrived;
}

static int be_client_send_native_msg(struct mgmt_be_client *client_ctx,
				     void *msg, size_t len,
				     bool short_circuit_ok)
{
	return msg_conn_send_msg(&client_ctx->client.conn,
				 MGMT_MSG_VERSION_NATIVE, msg, len, NULL,
				 short_circuit_ok);
}

static struct mgmt_be_txn_ctx *
mgmt_be_find_txn_by_id(struct mgmt_be_client *client_ctx, uint64_t txn_id,
		       bool warn)
{
	if (client_ctx->config_txn && client_ctx->config_txn->txn_id == txn_id)
		return client_ctx->config_txn;
	if (warn)
		log_err_be_client("client %s unkonwn txn-id: %" PRIu64, client_ctx->name, txn_id);
	return NULL;
}

static struct mgmt_be_txn_ctx *
mgmt_be_txn_create(struct mgmt_be_client *client_ctx, uint64_t txn_id)
{
	struct mgmt_be_txn_ctx *txn = NULL;

	txn = mgmt_be_find_txn_by_id(client_ctx, txn_id, false);
	if (txn) {
		log_err_be_client("Can't create existing txn-id: %" PRIu64,
				  txn_id);
		return NULL;
	}

	txn = XCALLOC(MTYPE_MGMTD_BE_TXN, sizeof(struct mgmt_be_txn_ctx));
	txn->txn_id = txn_id;
	txn->client = client_ctx;
	/*
	 * NOTE: If this is ends up being expensive then we should just offload
	 * creating one in a thread whenever updating running_config.
	 */
	txn->candidate_config = nb_config_dup(client_ctx->running_config);
	if (!txn->candidate_config) {
		log_err_be_client("Failed to create candidate config for txn-id: %" PRIu64, txn_id);
		XFREE(MTYPE_MGMTD_BE_TXN, txn);
		return NULL;
	}
	/* record that we have one going */
	client_ctx->config_txn = txn;

	debug_be_client("Created new txn-id: %" PRIu64, txn_id);

	return txn;
}

static void mgmt_be_txn_delete(struct mgmt_be_txn_ctx *txn)
{
	struct mgmt_be_client *client_ctx;
	char err_msg[] = "MGMT Transaction Delete";

	if (!txn)
		return;
	/*
	 * Stop tracking this transaction from the client context
	 */
	client_ctx = txn->client;
	assert(client_ctx->config_txn == txn);
	client_ctx->config_txn = NULL;

	/*
	 * Delete the northbound transaction which should also take care
	 * of cleaning up any allocations made so far.
	 */
	if (txn->nb_txn)
		nb_candidate_commit_abort(txn->nb_txn, err_msg, sizeof(err_msg));

	nb_config_free(txn->candidate_config);

	XFREE(MTYPE_MGMTD_BE_TXN, txn);
}

static void mgmt_be_cleanup_all_txns(struct mgmt_be_client *client_ctx)
{
	mgmt_be_txn_delete(client_ctx->config_txn);
	assert(client_ctx->config_txn == NULL);
}


/**
 * Send an error back to MGMTD using native messaging.
 *
 * Args:
 *	client: the BE client.
 *	txn_id: the txn_id this error pertains to.
 *	short_circuit_ok: True if OK to short-circuit the call.
 *	error: An integer error value.
 *	errfmt: An error format string (i.e., printfrr)
 *      ...: args for use by the `errfmt` format string.
 *
 * Return:
 *	the return value from the underlying send message function.
 */
static int be_client_send_error(struct mgmt_be_client *client, uint64_t txn_id,
				uint64_t req_id, bool short_circuit_ok,
				int16_t error, const char *errfmt, ...)
	PRINTFRR(6, 7);

static int be_client_send_error(struct mgmt_be_client *client, uint64_t txn_id,
				uint64_t req_id, bool short_circuit_ok,
				int16_t error, const char *errfmt, ...)
{
	va_list ap;
	int ret;

	va_start(ap, errfmt);
	ret = vmgmt_msg_native_send_error(&client->client.conn, txn_id, req_id,
					  short_circuit_ok, error, errfmt, ap);
	va_end(ap);

	return ret;
}

static int __send_notification(struct mgmt_be_client *client, const char *xpath,
			       const struct lyd_node *tree, uint8_t op, uint64_t refer_id)
{
	struct mgmt_msg_notify_data *msg = NULL;
	// LYD_FORMAT format = LYD_LYB;
	LYD_FORMAT format = LYD_JSON;
	uint8_t **darrp;
	LY_ERR err;
	int ret = 0;

	assert(op != NOTIFY_OP_NOTIFICATION || xpath || tree);
	debug_be_client("%s: sending %sYANG %snotification: %s", __func__,
			op == NOTIFY_OP_DS_DELETE    ? "delete "
			: op == NOTIFY_OP_DS_REPLACE ? "replace "
			: op == NOTIFY_OP_DS_PATCH   ? "patch "
						     : "",
			op == NOTIFY_OP_NOTIFICATION ? "" : "DS ", xpath ?: tree->schema->name);
	/*
	 * Allocate a message and append the data to it using `format`
	 */
	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_notify_data, 0, MTYPE_MSG_NATIVE_NOTIFY);
	msg->code = MGMT_MSG_CODE_NOTIFY;
	msg->result_type = format;
	msg->refer_id = refer_id;
	msg->op = op;

	mgmt_msg_native_xpath_encode(msg, xpath);

	if (tree) {
		darrp = mgmt_msg_native_get_darrp(msg);
		err = yang_print_tree_append(darrp, tree, format,
					     (LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT |
					      LYD_PRINT_SIBLINGS));
		if (err) {
			flog_err(EC_LIB_LIBYANG, "%s: error creating notification data: %s",
				 __func__, ly_strerrcode(err));
			ret = 1;
			goto done;
		}
	}

	ret = be_client_send_native_msg(client, msg, mgmt_msg_native_get_msg_len(msg), false);
done:
	mgmt_msg_native_free_msg(msg);
	return ret;
}

/**
 * mgmt_be_send_ds_delete_notification() - Send DS notification to mgmtd
 */
int mgmt_be_send_ds_delete_notification(const char *path)
{
	if (!__be_client) {
		debug_be_client("%s: No mgmtd connection for DS delete notification: %s", __func__,
				path);
		return 1;
	}
	return __send_notification(__be_client, path, NULL, NOTIFY_OP_DS_DELETE, 0);
}

/**
 * mgmt_be_send_ds_patch_notification() - Send a YANG patch DS notification to mgmtd
 */
int mgmt_be_send_ds_patch_notification(const char *path, const struct lyd_node *patch)
{
	if (!__be_client) {
		debug_be_client("%s: No mgmtd connection for DS delete notification: %s", __func__,
				path);
		return 1;
	}
	return __send_notification(__be_client, path, patch, NOTIFY_OP_DS_PATCH, 0);
}

/**
 * mgmt_be_send_ds_replace_notification() - Send a replace DS notification to mgmtd
 */
int mgmt_be_send_ds_replace_notification(const char *path, const struct lyd_node *tree,
					 uint64_t refer_id)
{
	uint8_t op = refer_id ? NOTIFY_OP_DS_GET_SYNC : NOTIFY_OP_DS_REPLACE;

	if (!__be_client) {
		debug_be_client("%s: No mgmtd connection for DS delete notification: %s", __func__,
				path);
		return 1;
	}

	return __send_notification(__be_client, path, tree, op, refer_id);
}

/**
 * mgmt_be_send_notification() - Send notification to mgmtd
 *
 * This function is attached to the northbound notification hook.
 */
static int mgmt_be_send_notification(void *__client, const char *path, const struct lyd_node *tree)
{
	__send_notification(__client, path, tree, NOTIFY_OP_NOTIFICATION, 0);
	return 0;
}

/* ===================== */
/* CONFIGURATION PROCESS */
/* ===================== */

/* ------------------------- */
/* Receive Config from MgmtD */
/* ------------------------- */

static int mgmt_be_send_cfg_reply(struct mgmt_be_client *client_ctx, uint64_t txn_id, bool success,
				  const char *error_if_any)
{
	struct mgmt_msg_cfg_reply *msg;
	int ret;

	if (!success) {
		if (!error_if_any)
			error_if_any = "Unknown error";
		return be_client_send_error(client_ctx, txn_id, 0, false, EINVAL,
					    "Failed to create cfgdata: %s", error_if_any);
	}
	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_cfg_reply, 0, MTYPE_MSG_NATIVE_CFG_REPLY);
	msg->code = MGMT_MSG_CODE_CFG_REPLY;
	msg->refer_id = txn_id;

	debug_be_client("Sending CFG_REPLY txn-id: %" PRIu64, txn_id);

	ret = be_client_send_native_msg(client_ctx, msg, mgmt_msg_native_get_msg_len(msg), false);
	mgmt_msg_native_free_msg(msg);
	return ret;
}

static void mgmt_be_txn_cfg_abort(struct mgmt_be_txn_ctx *txn)
{
	char errmsg[BUFSIZ] = {0};

	assert(txn && txn->client);
	if (txn->nb_txn) {
		log_err_be_client("Aborting configs after prep for txn-id: %" PRIu64,
				  txn->txn_id);
		nb_candidate_commit_abort(txn->nb_txn, errmsg, sizeof(errmsg));
		txn->nb_txn = 0;
	}
}

/* ------------------------------------------------ */
/* Received All Configuration, Prepare and Validate */
/* ------------------------------------------------ */

static bool be_client_change_edit_config(struct nb_config *candidate_config, const char **changes,
					 char *err_buf, int err_bufsize)
{
	enum nb_change_result result;
	enum nb_operation operation;
	const char *actions;
	const char *xpath;
	const char *value;
	uint end = darr_len(changes);
	bool error = false;
	uint i = 0;

	assert(end > 0);
	end -= 1;
	actions = changes[end]; /* action string in last element */
	while (i < end) {
		char action = *actions++;

		xpath = changes[i++];

		if (action == 'm') {
			operation = NB_OP_MODIFY;
			assert(i < end);
			value = changes[i++];
		} else if (action == 'd') {
			operation = NB_OP_DESTROY;
			value = NULL;
		} else {
			assert(!"config change action is invalid");
			value = NULL;
		}
		result = nb_candidate_edit_config_change(candidate_config, operation, xpath, value,
							 true);
		if (result != NB_CHANGE_OK)
			error = true;
		if (result == NB_CHANGE_ERR)
			break;
	}
	if (error) {
		char buf[BUFSIZ];

		snprintf(err_buf, err_bufsize, "%% Failed to edit configuration.\n\n%s",
			 yang_print_errors(ly_native_ctx, buf, sizeof(buf)));
		err_buf[err_bufsize - 1] = 0;
	}
	return error;
}

/* The nodes of tree at xpath, every top-level node for "/". False on a failure. */
static bool be_client_find(const struct lyd_node *tree, const char *xpath, struct ly_set **set)
{
	const struct lyd_node *node;

	if (strcmp(xpath, "/"))
		return !lyd_find_xpath(tree, xpath, set);
	if (ly_set_new(set))
		return false;
	LY_LIST_FOR (lyd_first_sibling(tree), node)
		if (ly_set_add(*set, (void *)node, true, NULL)) {
			ly_set_free(*set, NULL);
			return false;
		}
	return true;
}

/* Take what *tree holds at xpath out of it. False on a failed lookup. */
static bool be_client_subtree_drop(struct lyd_node **tree, const char *xpath)
{
	struct lyd_node *node;
	struct ly_set *set;

	if (!*tree)
		return true;
	if (!be_client_find(*tree, xpath, &set))
		return false;
	for (uint32_t k = 0; k < set->count; k++) {
		node = set->dnodes[k];
		/* the first top-level node: the next is first now */
		if (node == *tree)
			*tree = node->next;
		lyd_free_tree(node);
	}
	ly_set_free(set, NULL);
	return true;
}

/* Take what config holds at the client's drop paths out of it. False on a failure. */
static bool be_client_subtrees_drop(struct mgmt_be_client *client, struct nb_config *config)
{
	char **xpath;

	darr_foreach_p (client->drop_xpaths, xpath)
		if (!be_client_subtree_drop(&config->dnode, *xpath))
			return false;
	return true;
}

/* A node of the subtree at root is configuration: no implicit default. */
static bool be_client_subtree_holds(const struct lyd_node *root)
{
	const struct lyd_node *node;
	const struct lysc_node *snode;

	LYD_TREE_DFS_BEGIN (root, node) {
		snode = node->schema;
		if (snode && !(node->flags & LYD_DEFAULT) &&
		    ((snode->nodetype & (LYS_LEAF | LYS_LEAFLIST | LYS_LIST)) ||
		     (snode->nodetype == LYS_CONTAINER && !lysc_is_np_cont(snode))))
			return true;
		LYD_TREE_DFS_END(root, node);
	}
	return false;
}

/*
 * The process holds configuration where mgmtd's would replace it. Read from
 * running, not from what the process applied: a configuration that deleted
 * all it had left nothing to keep. A failed lookup counts as holding.
 */
static bool be_client_holds_config(struct mgmt_be_client *client)
{
	struct ly_set *set;
	char **xpath;
	bool holds = false;

	if (!running_config->dnode)
		return false;
	darr_foreach_p (client->drop_xpaths, xpath) {
		if (!be_client_find(running_config->dnode, *xpath, &set))
			return true;
		for (uint32_t k = 0; k < set->count && !holds; k++)
			holds = be_client_subtree_holds(set->dnodes[k]);
		ly_set_free(set, NULL);
		if (holds)
			return true;
	}
	return false;
}

/**
 * be_txn_config_prepare() - Prepare to apply the given configuration.
 * @client_ctx: The backend client context.
 * @txn_id: The transaction id for this configuration change.
 *
 * The configuration changes are applied to the candidate configuration and
 * validated. If the configuration is valid it is saved in a northbound
 * transaction that is saved in a mgmtd txn associated with the @txn_id.
 *
 * If there is a config validation error the error is returned to mgmtd. For any
 * other error the connection is dropped.
 *
 * Currently the global candidate configuration is used. This will be changed to
 * a per TXN candidate eventually. For now it is assumed that we only have one
 * change TXN at a time.
 *
 * A proposed configuration (struct mgmt_msg_cfg_req, proposed) builds the
 * candidate of a first configuration, but is checked as the commit it is.
 *
 * Return: true if the connection should be dropped.
 */
static bool mgmt_be_txn_cfg_prepare(struct mgmt_be_client *client_ctx, uint64_t txn_id,
				    const char **config, bool proposed)
{
	struct mgmt_be_txn_ctx *txn;
	struct nb_context nb_ctx = { 0 };
	struct timeval edit_nb_cfg_start;
	struct timeval edit_nb_cfg_end;
	unsigned long edit_nb_cfg_tm;
	struct timeval prep_nb_cfg_start;
	struct timeval prep_nb_cfg_end;
	unsigned long prep_nb_cfg_tm;
	bool error;
	char err_buf[BUFSIZ];
	size_t num_processed;
	bool disconnect = false;
	int err;

	num_processed = 0;
	nb_ctx.client = NB_CLIENT_CLI;
	nb_ctx.snapshot = client_ctx->snapshot_pending && !proposed;
	nb_ctx.connect_proposed = client_ctx->snapshot_pending && proposed;
	/*
	 * mgmtd asked the constraints of the configuration that a commit
	 * leads to. What it sends on a new connection is asked here: that
	 * replaces what the process holds from before.
	 */
	nb_ctx.constraints_asked = !client_ctx->snapshot_pending;
	err_buf[0] = 0;

	debug_be_client("Creating new txn-id %" PRIu64, txn_id);

	/*
	 * First validate there's no other config txn right now. Eventually we
	 * may want to support multiple CFG_REQ prioer to a CFG_APPLY.
	 */
	if (client_ctx->config_txn) {
		log_err_be_client("Cannot prepare cfg for txn-id: %" PRIu64
				  ", another txn-id: %" PRIu64 " was in progress",
				  txn_id, client_ctx->config_txn->txn_id);
		return true;
	}

	/* Create a txn to track the config changes for later apply */
	txn = mgmt_be_txn_create(client_ctx, txn_id);
	if (!txn) {
		log_err_be_client("Failed to create txn for txn_id: %" PRIu64, txn_id);
		return true;
	}
	if (proposed)
		SET_FLAG(txn->flags, MGMTD_BE_TXN_FLAGS_PROPOSED);

	/* mgmtd's snapshot replaces what the client holds at its drop paths */
	if (client_ctx->snapshot_pending && darr_len(client_ctx->drop_xpaths) &&
	    !be_client_subtrees_drop(client_ctx, txn->candidate_config)) {
		log_err_be_client("client %s: txn-id %" PRIu64
				  ": its subtrees could not be taken out of the candidate",
				  client_ctx->name, txn_id);
		disconnect = true;
		error = true;
		goto done;
	}

	/* Apply the list of config changes to the candidate config */
	gettimeofday(&edit_nb_cfg_start, NULL);
	error = be_client_change_edit_config(txn->candidate_config, config, err_buf,
					     sizeof(err_buf));
	if (error) {
		log_err_be_client("Failed to update configs for txn-id: %" PRIu64
				  " to candidate, err: '%s'",
				  txn->txn_id, err_buf);
		disconnect = true;
		goto done;
	}

	gettimeofday(&edit_nb_cfg_end, NULL);
	edit_nb_cfg_tm = timeval_elapsed(edit_nb_cfg_end, edit_nb_cfg_start);
	client_ctx->avg_edit_nb_cfg_tm =
		((client_ctx->avg_edit_nb_cfg_tm * client_ctx->num_edit_nb_cfg) + edit_nb_cfg_tm) /
		(client_ctx->num_edit_nb_cfg + 1);
	client_ctx->num_edit_nb_cfg++;

	/* Create a northbound transaction and prepare for the changes */

	/*
	 * XXX this takes the candidate config we just applied a list of config
	 * changes to, creates a diff, then creates a new list of changes,
	 * again, so that we can use that to call the callbacks. Would should
	 * just use the original list!
	 *
	 * We do need the changes applied to the candidate config for validation
	 * and to eventually replace the running config, but we should be able
	 * to go back and just use the original list. The only possible issue is
	 * if the list includes any new changes. We should maybe build a new
	 * list and then validate that it is the same as the original list (or a
	 * subset of it) in development mode, but not in production build.
	 *
	 * Anyway we should time it to see if this is a big deal or not.
	 */
	gettimeofday(&prep_nb_cfg_start, NULL);
	err = nb_candidate_commit_prepare(nb_ctx, txn->candidate_config, &txn->nb_txn, false, true,
					  err_buf, sizeof(err_buf) - 1);
	if (err != NB_OK) {
		err_buf[sizeof(err_buf) - 1] = 0;
		if (err == NB_ERR_VALIDATION) {
			/* maybe semantic validation error isn't a LOGERR? */
			log_err_be_client("Failed to validate configs txn-id: %" PRIu64
					  " %zu batches, err: '%s'",
					  txn->txn_id, num_processed, err_buf);
			if (err_buf[0] == 0)
				snprintf(err_buf, sizeof(err_buf), "config validation failed");
		} else {
			log_err_be_client("Failed to prepare configs for txn-id: %" PRIu64
					  " %zu batches, err: '%s'",
					  txn->txn_id, num_processed, err_buf);
			if (err_buf[0] == 0)
				snprintf(err_buf, sizeof(err_buf), "prepare config failed");
		}
		error = true;
		SET_FLAG(txn->flags, MGMTD_BE_TXN_FLAGS_CFGPREP_FAILED);
	} else
		debug_be_client("Prepared configs for txn-id: %" PRIu64
				" %zu batches",
				txn->txn_id, num_processed);

	gettimeofday(&prep_nb_cfg_end, NULL);
	prep_nb_cfg_tm = timeval_elapsed(prep_nb_cfg_end, prep_nb_cfg_start);
	client_ctx->avg_prep_nb_cfg_tm =
		((client_ctx->avg_prep_nb_cfg_tm * client_ctx->num_prep_nb_cfg) + prep_nb_cfg_tm) /
		(client_ctx->num_prep_nb_cfg + 1);
	client_ctx->num_prep_nb_cfg++;

	/*
	 * Replying to mgmtd
	 */
	disconnect = !!mgmt_be_send_cfg_reply(client_ctx, txn->txn_id, !error,
					      error ? err_buf : NULL);

	debug_be_client("Avg-nb-edit-duration %" PRIu64
			" uSec, nb-prep-duration %lu (avg: %" PRIu64 ") uSec, batch size %u",
			client_ctx->avg_edit_nb_cfg_tm, prep_nb_cfg_tm,
			client_ctx->avg_prep_nb_cfg_tm, (uint32_t)num_processed);
done:
	/*
	 * If we have any error we abort the new transaction and delete the txn
	 */
	if (error || disconnect) {
		mgmt_be_txn_cfg_abort(txn);
		mgmt_be_txn_delete(txn);
	}

	return disconnect;
}

/*
 * A test hook, as apply_hold below for the apply: while validate_hold is
 * set, a CFG_REQ that arrives is kept unprocessed, and mgmtd waits for its
 * reply. The release processes it, which also ends the hold. A test makes
 * the backend go while mgmtd waits for its validation. A TXN_DELETE of the
 * kept transaction drops it, the connection takes the kept CFG_REQ and the
 * hold with it. Off at start, only the hidden commands of ENABLE_NODE set
 * it.
 */
static bool validate_hold;
static void *validate_held_msg;
static size_t validate_held_len;
static uint64_t validate_held_txn_id;

static void validate_held_drop(void)
{
	XFREE(MTYPE_MGMTD_BE_HELD_CFG_REQ, validate_held_msg);
	validate_held_len = 0;
	validate_hold = false;
}

static void be_client_handle_cfg(struct mgmt_be_client *client, uint64_t txn_id, void *msgbuf,
				 size_t msg_len)
{
	struct mgmt_msg_cfg_req *msg = msgbuf;
	const char **config = NULL;

	debug_be_client("Got CFG_REQ txn-id: %" PRIu64, txn_id);

	if (validate_hold && !validate_held_msg) {
		validate_held_msg = XMALLOC(MTYPE_MGMTD_BE_HELD_CFG_REQ, msg_len);
		memcpy(validate_held_msg, msgbuf, msg_len);
		validate_held_len = msg_len;
		validate_held_txn_id = txn_id;
		zlog_info("client %s: CFG_REQ txn-id %" PRIu64 " held for a test", client->name,
			  txn_id);
		return;
	}

	config = mgmt_msg_native_strings_decode(msg, msg_len, msg->config);
	if (darr_len(config) == 0) {
		log_err_be_client("No config data in CFG_REQ");
		goto failed;
	}

	debug_be_client("CFG_REQ processing");

	if (mgmt_be_txn_cfg_prepare(client, txn_id, config, msg->proposed))
		goto failed;

	darr_free_free(config);
	return;

failed:
	darr_free_free(config);
	log_err_be_client("Disconnecting client %s due to error handling CFG_REQ", client->name);
	msg_conn_disconnect(&client->client.conn, true);
}

/* ----------------------------- */
/* Apply Config Message Handling */
/* ----------------------------- */

static int mgmt_be_send_apply_reply(struct mgmt_be_client *client_ctx, uint64_t txn_id,
				    const char *error_if_any)
{
	struct mgmt_msg_cfg_apply_reply *msg;
	int ret;

	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_cfg_apply_reply, 0,
					MTYPE_MSG_NATIVE_CFG_APPLY_REPLY);
	msg->code = MGMT_MSG_CODE_CFG_APPLY_REPLY;
	msg->refer_id = txn_id;

	if (error_if_any && error_if_any[0])
		mgmt_msg_native_add_str(msg, error_if_any);

	debug_be_client("Sending CFG_APPLY_REPLY txn-id %" PRIu64, txn_id);

	ret = be_client_send_native_msg(client_ctx, msg, mgmt_msg_native_get_msg_len(msg), false);
	mgmt_msg_native_free_msg(msg);
	return ret;
}

/* Whether the client's drop paths take the top-level tree node as a whole. */
static bool be_client_owns_tree(struct mgmt_be_client *client, const struct lyd_node *node)
{
	const struct lysc_node *snode;
	char **xpath;

	darr_foreach_p (client->drop_xpaths, xpath) {
		/* one entry of a list, or everything: be_client_subtree_drop() does it */
		if (strchr(*xpath, '[') || strmatch(*xpath, "/"))
			continue;
		snode = yang_find_snode(ly_native_ctx, *xpath, 0);
		if (snode && snode == node->schema)
			return true;
	}
	return false;
}

/*
 * running_config has two writers in a daemon that is a backend and keeps
 * commands of the classic CLI that edit its own datastore (bgpd --model:
 * the interface and VRF lines): this client, and the vty. The vty commits from
 * vty_shared_candidate_config and makes running what that candidate holds, so
 * a candidate without what mgmtd sent would take it all away at the next
 * local command. After every commit of mgmtd the client's subtrees (its drop
 * paths) of the shared candidate are made those of running. The vty does not
 * write them, it refuses a change there (mgmt_be_client_owns_xpath()). So the
 * commands the vty has not committed yet are in other subtrees and stay.
 *
 * The apply made running a version newer, and a vty takes a candidate older
 * than running for stale and replaces it with running before its next
 * command (cmd_execute_command_real()). That would drop the commands of a
 * file load that wait for their commit in a batch, and a commit of an older
 * candidate would set running's version back (nb_candidate_commit_apply()
 * increments the candidate's). So a candidate that was in step with running
 * before the apply (version before) is in step after it too. One that was
 * behind stays behind: another writer changed running outside the subtrees
 * copied here, and the vty must still take running for it.
 *
 * The new tree is made beside the candidate's, each tree of it copied once,
 * from the candidate or from running. Where a step fails (a lookup, a copy of
 * a subtree, a merge) the new one goes, the candidate stays as it was with its
 * older version, and the failure is logged. The candidate's own subtrees are
 * then older than running's, so it is never committed as it is: the vty
 * replaces it by running before its next command, and commands of a batch
 * that wait in it for their commit are refused, at their next command, at
 * the end of the batch or when the session closes
 * (nb_cli_pending_commit_check()). Returns false on a failure.
 */
static bool be_client_shared_candidate_rebuild(struct mgmt_be_client *client,
					       const struct lyd_node *candidate,
					       struct lyd_node **tree)
{
	const uint32_t dup_flags = LYD_DUP_RECURSIVE | LYD_DUP_WITH_PARENTS | LYD_DUP_WITH_FLAGS;
	const struct lyd_node *node;
	struct lyd_node *dup;
	struct ly_set *set;

	LY_LIST_FOR (candidate ? lyd_first_sibling(candidate) : NULL, node) {
		if (be_client_owns_tree(client, node))
			continue;
		if (lyd_dup_single(node, NULL, dup_flags, &dup))
			return false;
		if (lyd_insert_sibling(*tree, dup, tree)) {
			lyd_free_tree(dup);
			return false;
		}
	}

	for (uint i = 0; i < darr_len(client->drop_xpaths); i++) {
		const char *xpath = client->drop_xpaths[i];

		if (!be_client_subtree_drop(tree, xpath))
			return false;
		if (!running_config->dnode)
			continue;
		if (!be_client_find(running_config->dnode, xpath, &set))
			return false;
		for (uint32_t k = 0; k < set->count; k++) {
			if (lyd_dup_single(set->dnodes[k], NULL, dup_flags, &dup)) {
				ly_set_free(set, NULL);
				return false;
			}
			/* a whole tree: none like it is there any more */
			if (!lyd_parent(dup)) {
				if (!yang_config_insert_tree(tree, dup))
					continue;
				ly_set_free(set, NULL);
				return false;
			}
			while (lyd_parent(dup))
				dup = lyd_parent(dup);
			/* not destructive: dup is whole after a failed merge */
			if (yang_config_merge(tree, dup, 0)) {
				lyd_free_all(dup);
				ly_set_free(set, NULL);
				return false;
			}
			lyd_free_all(dup);
		}
		ly_set_free(set, NULL);
	}
	return true;
}

static void be_client_shared_candidate_sync(struct mgmt_be_client *client, uint64_t before)
{
	struct nb_config *candidate = vty_shared_candidate_config;
	struct lyd_node *tree = NULL;

	if (!candidate)
		return;
	if (!be_client_shared_candidate_rebuild(client, candidate->dnode, &tree)) {
		if (tree)
			yang_dnode_free(tree);
		log_err_be_client("client %s: shared candidate not synchronised, kept until the vty replaces it by running",
				  client->name);
		return;
	}
	if (candidate->dnode)
		yang_dnode_free(candidate->dnode);
	candidate->dnode = tree;
	if (candidate->version == before)
		candidate->version = running_config->version;
}

static bool mgmt_be_txn_proc_cfgapply(struct mgmt_be_txn_ctx *txn)
{
	struct mgmt_be_client *client_ctx;
	struct timeval apply_nb_cfg_start;
	struct timeval apply_nb_cfg_end;
	unsigned long apply_nb_cfg_tm;
	char err_buf[BUFSIZ] = {};
	bool disconnect;
	uint64_t before = running_config->version;

	assert(txn && txn->client);
	client_ctx = txn->client;
	assert(client_ctx->config_txn == txn);

	assert(txn->nb_txn);

	/*
	 * Now apply all the batches we have applied in one go.
	 */
	gettimeofday(&apply_nb_cfg_start, NULL);
	if (client_ctx->snapshot_pending)
		client_ctx->snapshot_replaced = true;
	/* the candidate ends with the transaction: its tree becomes running's */
	nb_candidate_commit_apply_take(txn->nb_txn, err_buf, sizeof(err_buf) - 1);
	be_client_shared_candidate_sync(client_ctx, before);
	gettimeofday(&apply_nb_cfg_end, NULL);

	apply_nb_cfg_tm = timeval_elapsed(apply_nb_cfg_end, apply_nb_cfg_start);
	client_ctx->avg_apply_nb_cfg_tm =
		((client_ctx->avg_apply_nb_cfg_tm * client_ctx->num_apply_nb_cfg) + apply_nb_cfg_tm) /
		(client_ctx->num_apply_nb_cfg + 1);
	client_ctx->num_apply_nb_cfg++;
	txn->nb_txn = NULL;

	disconnect = !!mgmt_be_send_apply_reply(client_ctx, txn->txn_id,
						err_buf[0] ? err_buf : NULL);

	debug_be_client("Nb-apply-duration %lu (avg: %" PRIu64 ") uSec", apply_nb_cfg_tm,
			client_ctx->avg_apply_nb_cfg_tm);

	mgmt_be_txn_delete(txn);

	return disconnect;
}

/*
 * A test hook: a test makes one backend apply a
 * commit after the others. mgmtd sends CFG_APPLY_REQ to every backend of a
 * commit at once (mgmtd/mgmt_txn_cfg.c, txn_cfg_send_cfg_apply()), so which
 * backend applies first is up to the scheduler. While apply_hold is set, a
 * CFG_APPLY_REQ that arrives is kept and processed at the release, which
 * also ends the hold. mgmtd answers the commit when every backend replied
 * to the apply, so the answer comes after the held apply too.
 *
 * Off at start; only the hidden commands of ENABLE_NODE below set it, no
 * configuration reaches it. mgmtd's timer of the commit, armed at its
 * CFG_REQ (MGMTD_TXN_CFG_COMMIT_MAX_DELAY_SEC, 600 s), runs on while the
 * apply is held: when it fires, mgmtd ends the commit as applied and drops
 * this client. A test releases well inside it.
 */
static bool apply_hold;
static bool apply_held;
static uint64_t apply_held_txn_id;
/*
 * The last transaction this client applied (0: none), shown by apply-state:
 * a test establishes the order of the applies by it, not by the state the
 * daemon runs with (tests/topotests/lib/mgmt_apply_order.py).
 */
static uint64_t apply_last_txn_id;
/*
 * mgmtd sent struct mgmt_msg_cfg_init_done on the current connection, shown
 * by apply-state: a test sees when the initial configuration of this
 * backend, which holds mgmtd's running datastore, has ended.
 */
static bool conn_init_done;

static void be_client_handle_cfg_apply(struct mgmt_be_client *client, uint64_t txn_id)
{
	struct mgmt_be_txn_ctx *txn = NULL;

	debug_be_client("Got CFG_APPLY_REQ for client %s txn-id %" PRIu64, client->name, txn_id);

	if (apply_hold && !apply_held) {
		apply_held = true;
		apply_held_txn_id = txn_id;
		zlog_info("client %s: CFG_APPLY_REQ txn-id %" PRIu64 " held for a test",
			  client->name, txn_id);
		return;
	}

	if (client->config_txn && client->config_txn->txn_id == txn_id)
		txn = client->config_txn;
	else
		log_err_be_client("client %s unkonwn config txn-id: %" PRIu64, client->name,
				  txn_id);
	if (txn && CHECK_FLAG(txn->flags, MGMTD_BE_TXN_FLAGS_PROPOSED)) {
		log_err_be_client("client %s: txn-id %" PRIu64
				  " holds a proposed configuration, it is never applied",
				  client->name, txn_id);
		txn = NULL;
	}

	if (!txn || mgmt_be_txn_proc_cfgapply(txn))
		msg_conn_disconnect(&client->client.conn, true);
	else
		apply_last_txn_id = txn_id;
}

/*
 * This currently serves as the CFG_ABORT
 */
static void be_client_handle_txn_req(struct mgmt_be_client *client, uint64_t txn_id, void *msgbuf,
				     size_t msg_len)
{
	struct mgmt_msg_txn_req *msg = msgbuf;

	debug_be_client("Got TXN_DELETE txn-id: %" PRIu64, txn_id);
	if (msg->create) {
		log_err_be_client("Unsupported TXN_REQ create for txn-id: %" PRIu64, txn_id);
		goto failed;
	}
	if (validate_held_msg && validate_held_txn_id == txn_id) {
		zlog_info("client %s: held CFG_REQ txn-id %" PRIu64 " dropped, mgmtd ended it",
			  client->name, txn_id);
		validate_held_drop();
		return;
	}
	if (!client->config_txn || client->config_txn->txn_id != txn_id) {
		debug_be_client("Ignoring TXN_DELETE of removed (or never present) txn-id: %" PRIu64,
				txn_id);
		return;
	}
	mgmt_be_txn_delete(client->config_txn);
	return;
failed:
	msg_conn_disconnect(&client->client.conn, true);
}


struct be_client_tree_data_batch_args {
	struct mgmt_be_client *client;
	uint64_t txn_id;
	uint64_t req_id;
	LYD_FORMAT result_type;
};

/* Send tree as data of the reply; non-zero when it could not be printed. */
static int be_client_send_tree_data(struct mgmt_be_client *client,
				    const struct be_client_tree_data_batch_args *args,
				    const struct lyd_node *tree, bool more, int8_t partial_error)
{
	struct mgmt_msg_tree_data *tree_msg;
	uint8_t **darrp;
	LY_ERR err;

	tree_msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_tree_data, 0,
					     MTYPE_MSG_NATIVE_TREE_DATA);
	tree_msg->refer_id = args->txn_id;
	tree_msg->req_id = args->req_id;
	tree_msg->code = MGMT_MSG_CODE_TREE_DATA;
	tree_msg->result_type = args->result_type;
	tree_msg->more = more;
	tree_msg->partial_error = partial_error;

	darrp = mgmt_msg_native_get_darrp(tree_msg);
	err = yang_print_tree_append(darrp, tree, args->result_type,
				     (LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT |
				      LYD_PRINT_SIBLINGS));
	if (err) {
		mgmt_msg_native_free_msg(tree_msg);
		return -1;
	}
	(void)be_client_send_native_msg(client, tree_msg, mgmt_msg_native_get_msg_len(tree_msg),
					false);
	mgmt_msg_native_free_msg(tree_msg);
	return 0;
}

/*
 * Process the get-tree request on our local oper state
 */
static enum nb_error be_client_send_tree_data_batch(const struct lyd_node *tree,
						    void *arg, enum nb_error ret)
{
	struct be_client_tree_data_batch_args *args = arg;
	struct mgmt_be_client *client = args->client;
	bool more = false;

	if (ret == NB_YIELD) {
		more = true;
		ret = NB_OK;
	}
	/* A walk that went past branches that failed: what the others gave, marked partial. */
	if (ret != NB_OK && tree && !be_client_send_tree_data(client, args, tree, false, -EIO)) {
		ret = NB_OK;
		goto done;
	}
	if (ret != NB_OK) {
		if (be_client_send_error(client, args->txn_id, args->req_id, false, -EINVAL,
					 "BE client %s txn-id %" PRIu64
					 " error fetching oper state %d",
					 client->name, args->txn_id, ret))
			ret = NB_ERR;
		else
			ret = NB_OK;
		goto done;
	}

	/* We will be called again to send the error */
	if (be_client_send_tree_data(client, args, tree, more, 0))
		return NB_ERR;
done:
	if (ret != NB_OK || !more)
		XFREE(MTYPE_MGMTD_BE_GT_CB_ARGS, args);
	return ret;
}

/*
 * Process the get-tree request on our local oper state
 */
static void be_client_handle_get_tree(struct mgmt_be_client *client,
				      uint64_t txn_id, void *msgbuf,
				      size_t msg_len)
{
	struct mgmt_msg_get_tree *get_tree_msg = msgbuf;
	struct be_client_tree_data_batch_args *args;

	debug_be_client("Received get-tree request for client %s txn-id %" PRIu64
			" req-id %" PRIu64,
			client->name, txn_id, get_tree_msg->req_id);

	/* NOTE: removed the translator, if put back merge with northbound_cli
	 * code
	 */

	args = XMALLOC(MTYPE_MGMTD_BE_GT_CB_ARGS, sizeof(*args));
	args->client = client;
	args->txn_id = get_tree_msg->refer_id;
	args->req_id = get_tree_msg->req_id;
	args->result_type = get_tree_msg->result_type;
	nb_oper_walk(get_tree_msg->xpath, NULL, 0, true, NULL, NULL,
		   be_client_send_tree_data_batch, args);
}

static void be_client_send_rpc_reply(struct mgmt_be_client *client,
				     uint64_t txn_id, uint64_t req_id,
				     uint8_t result_type,
				     struct lyd_node *output)
{
	struct mgmt_msg_rpc_reply *rpc_reply_msg;
	uint8_t **darrp;
	LY_ERR err;
	int ret = NB_OK;

	rpc_reply_msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_rpc_reply, 0,
						  MTYPE_MSG_NATIVE_RPC_REPLY);
	rpc_reply_msg->refer_id = txn_id;
	rpc_reply_msg->req_id = req_id;
	rpc_reply_msg->code = MGMT_MSG_CODE_RPC_REPLY;
	rpc_reply_msg->result_type = result_type;

	if (output) {
		darrp = mgmt_msg_native_get_darrp(rpc_reply_msg);
		err = yang_print_tree_append(darrp, output, result_type,
					     LYD_PRINT_SHRINK);
		lyd_free_all(output);
		if (err) {
			ret = NB_ERR;
			goto done;
		}
	}

	(void)be_client_send_native_msg(client, rpc_reply_msg,
					mgmt_msg_native_get_msg_len(
						rpc_reply_msg),
					false);
done:
	mgmt_msg_native_free_msg(rpc_reply_msg);
	if (ret != NB_OK)
		be_client_send_error(client, txn_id, req_id, false, -EINVAL,
				     "Can't format RPC reply");
}

/*
 * Process the RPC request.
 */
static void be_client_handle_rpc(struct mgmt_be_client *client, uint64_t txn_id,
				 void *msgbuf, size_t msg_len)
{
	struct mgmt_msg_rpc *rpc_msg = msgbuf;
	struct nb_node *nb_node;
	struct lyd_node *input, *output;
	const char *xpath;
	const char *data;
	char errmsg[BUFSIZ] = { 0 };
	LY_ERR err;
	int ret;

	debug_be_client("Received RPC request for client %s txn-id %" PRIu64
			" req-id %" PRIu64,
			client->name, txn_id, rpc_msg->req_id);

	xpath = mgmt_msg_native_xpath_data_decode(rpc_msg, msg_len, data);
	if (!xpath) {
		be_client_send_error(client, txn_id, rpc_msg->req_id, false,
				     -EINVAL, "Corrupt RPC message");
		return;
	}

	nb_node = nb_node_find(xpath);
	if (!nb_node) {
		be_client_send_error(client, txn_id, rpc_msg->req_id, false,
				     -EINVAL, "No schema found for RPC: %s",
				     xpath);
		return;
	}

	if (!nb_node->cbs.rpc) {
		be_client_send_error(client, txn_id, rpc_msg->req_id, false,
				     -EINVAL, "No RPC callback for: %s", xpath);
		return;
	}

	if (data && rpc_msg->restconf) {
		err = yang_parse_restconf_rpc(xpath, rpc_msg->request_type, data, false, &input);
	} else if (data) {
		err = yang_parse_rpc(xpath, rpc_msg->request_type, data, false, &input);
	} else {
		/*
		 * If there's no input data, create an empty input container.
		 * It is especially needed for actions, because their parents
		 * may hold necessary information.
		 */
		err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, NULL, &input);
	}
	if (err) {
		be_client_send_error(client, txn_id, rpc_msg->req_id, false, -EINVAL,
				     "Can't parse RPC data for: %s", xpath);
		return;
	}

	err = yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, NULL, &output);
	if (err) {
		lyd_free_all(input);
		be_client_send_error(client, txn_id, rpc_msg->req_id, false,
				     -EINVAL,
				     "Can't create output node for RPC: %s",
				     xpath);
		return;
	}

	ret = nb_callback_rpc(nb_node, xpath, input, output, errmsg,
			      sizeof(errmsg));
	if (ret != NB_OK) {
		lyd_free_all(input);
		lyd_free_all(output);
		be_client_send_error(client, txn_id, rpc_msg->req_id, false,
				     -EINVAL, "%s", errmsg);
		return;
	}

	lyd_free_all(input);
	if (!lyd_child(output)) {
		lyd_free_all(output);
		output = NULL;
	}

	be_client_send_rpc_reply(client, txn_id, rpc_msg->req_id,
				 rpc_msg->request_type, output);
}

/*
 * Process the notification.
 */
static void be_client_handle_notify(struct mgmt_be_client *client, void *msgbuf,
				    size_t msg_len)
{
	struct mgmt_msg_notify_data *notif_msg = msgbuf;
	struct lyd_node *dnode = NULL;
	const struct lysc_node *snode;
	struct nb_node *nb_node;
	const char *data = NULL;
	const char *notif;
	bool is_yang_notify;
	LY_ERR err = LY_SUCCESS;

	debug_be_client("Received notification for client %s", client->name);

	notif = mgmt_msg_native_xpath_data_decode(notif_msg, msg_len, data);
	if (!notif) {
		log_err_be_client("Corrupt notify msg");
		return;
	}
	if (!data && (notif_msg->op == NOTIFY_OP_DS_REPLACE || notif_msg->op == NOTIFY_OP_DS_PATCH)) {
		log_err_be_client("Corrupt replace/patch notify msg: missing data");
		return;
	}

	nb_node = nb_node_find(notif);
	if (!nb_node) {
		log_err_be_client("No schema found for notification: %s", notif);
		return;
	}

	is_yang_notify = !!CHECK_FLAG(nb_node->snode->nodetype, LYS_NOTIF);

	if (is_yang_notify && !nb_node->cbs.notify) {
		debug_be_client("No notification callback for: %s", notif);
		return;
	}

	if (!nb_node->cbs.notify) {
		/*
		 * See if a parent has a callback, this is so backend's can
		 * listen for changes on an entire datastore sub-tree.
		 */
		snode = nb_node->snode;
		for (snode = snode->parent; snode; snode = snode->parent)
			if (((struct nb_node *)snode->priv)->cbs.notify)
				break;
		if (!snode) {
			debug_be_client("Including parents, no DS notification callback for: %s",
					notif);
			return;
		}
		nb_node = (struct nb_node *)snode->priv;
	}

	if (data && is_yang_notify) {
		err = yang_parse_notification(notif, notif_msg->result_type, data, &dnode);
	} else if (data) {
		err = yang_parse_data(notif, notif_msg->result_type, false, true, false, data,
				      &dnode);
	}
	if (err) {
		log_err_be_client("Can't parse notification data for: %s", notif);
		return;
	}

	nb_callback_notify(nb_node, notif_msg->op, notif, dnode);

	lyd_free_all(dnode);
}

/*
 * Process a notify select msg
 */
static void be_client_handle_notify_select(struct mgmt_be_client *client, void *msgbuf,
					   size_t msg_len)
{
	struct mgmt_msg_notify_select *msg = msgbuf;
	const char **proposed = NULL;
	const char *const *oper, *const *eoper;
	const char **selectors = NULL;
	int plen, olen;
	uint i;

	debug_be_client("Received notify-select for client %s", client->name);

	if (msg_len >= sizeof(*msg))
		proposed = mgmt_msg_native_strings_decode(msg, msg_len, msg->selectors);

	/* filter the selectors to only our operational state */
	darr_foreach_i (proposed, i) {
		plen = strlen(proposed[i]);
		oper = client->cbs.oper_xpaths;
		eoper = oper + client->cbs.noper_xpaths;
		for (; oper < eoper; oper++) {
			olen = strlen(*oper);
			if (!strncmp(*oper, proposed[i], olen <= plen ? olen : plen)) {
				*darr_append(selectors) = proposed[i];
				break;
			}
		}
		if (oper == eoper)
			darr_free(proposed[i]);
	}
	darr_free(proposed);

	if (!msg->get_only)
		nb_notif_set_filters(selectors, msg->replace);
	if (msg->get_only || msg->subscribing)
		nb_notif_get_state(selectors, msg->refer_id);

	darr_free_free(selectors);
}

/*
 * Handle a native encoded message
 *
 * We don't create transactions with native messaging.
 */
/*
 * mgmtd holds nothing of what the client subscribed to: it sends no
 * transaction, only CFG_INIT_DONE. What the client still holds at its
 * drop paths (from before a loss of mgmtd) goes in one transaction of its
 * own. False when that failed: the next connection does it again.
 */
static bool be_client_snapshot_empty(struct mgmt_be_client *client)
{
	struct nb_context context = { .client = NB_CLIENT_CLI, .snapshot = true };
	uint64_t before = running_config->version;
	struct nb_config *candidate;
	char errmsg[BUFSIZ] = "";
	int ret;

	candidate = nb_config_dup(running_config);
	if (!be_client_subtrees_drop(client, candidate)) {
		log_err_be_client("client %s: its subtrees could not be taken out of the candidate",
				  client->name);
		nb_config_free(candidate);
		return false;
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	if (ret == NB_OK)
		be_client_shared_candidate_sync(client, before);
	else if (ret != NB_ERR_NO_CHANGES) {
		log_err_be_client("client %s: removing what mgmtd no longer holds failed: %s",
				  client->name, errmsg);
		return false;
	}
	return true;
}

static void be_client_handle_native_msg(struct mgmt_be_client *client,
					struct mgmt_msg_header *msg,
					size_t msg_len)
{
	uint64_t txn_id = msg->refer_id;

	switch (msg->code) {
	case MGMT_MSG_CODE_TXN_REQ:
		/* XXX used as a CFG_ABORT_REQ */
		be_client_handle_txn_req(client, txn_id, msg, msg_len);
		break;
	case MGMT_MSG_CODE_CFG_REQ:
		be_client_handle_cfg(client, txn_id, msg, msg_len);
		break;
	case MGMT_MSG_CODE_CFG_APPLY_REQ:
		be_client_handle_cfg_apply(client, txn_id);
		break;
	case MGMT_MSG_CODE_CFG_INIT_DONE:
		debug_be_client("initial config of client %s complete", client->name);
		if (client->snapshot_pending && darr_len(client->drop_xpaths) &&
		    !client->snapshot_replaced && !be_client_snapshot_empty(client)) {
			/* not replaced: this connection does not count as having it */
			msg_conn_disconnect(&client->client.conn, true);
			break;
		}
		client->snapshot_pending = false;
		conn_init_done = true;
		if (!client->config_arrived) {
			client->config_arrived = true;
			hook_call(mgmt_be_client_config_arrived);
		}
		if (client->cbs.config_init_done)
			client->cbs.config_init_done(client, client->user_data);
		break;
	case MGMT_MSG_CODE_GET_TREE:
		be_client_handle_get_tree(client, txn_id, msg, msg_len);
		break;
	case MGMT_MSG_CODE_RPC:
		be_client_handle_rpc(client, txn_id, msg, msg_len);
		break;
	case MGMT_MSG_CODE_NOTIFY:
		be_client_handle_notify(client, msg, msg_len);
		break;
	case MGMT_MSG_CODE_NOTIFY_SELECT:
		be_client_handle_notify_select(client, msg, msg_len);
		break;
	default:
		log_err_be_client("unknown native message txn-id %" PRIu64
				  " req-id %" PRIu64 " code %u to client %s",
				  txn_id, msg->req_id, msg->code, client->name);
		be_client_send_error(client, msg->refer_id, msg->req_id, false,
				     -1,
				     "BE client %s recv msg unknown txn-id %" PRIu64,
				     client->name, txn_id);
		break;
	}
}

static void mgmt_be_client_process_msg(uint8_t version, uint8_t *data,
				       size_t len, struct msg_conn *conn)
{
	struct mgmt_be_client *client_ctx;
	struct msg_client *client;

	client = container_of(conn, struct msg_client, conn);
	client_ctx = container_of(client, struct mgmt_be_client, client);

	if (version == MGMT_MSG_VERSION_NATIVE) {
		struct mgmt_msg_header *msg = (typeof(msg))data;

		if (len >= sizeof(*msg))
			be_client_handle_native_msg(client_ctx, msg, len);
		else
			log_err_be_client("native message to client %s too short %zu",
					  client_ctx->name, len);
		return;
	}

	log_err_be_client("Protobuf no longer used in backend API");
	msg_conn_disconnect(&client_ctx->client.conn, true);
}

/**
 * mgmt_be_send_subscribe() - Send subscription request to mgmtd.
 * @client: the client.
 *
 * Return: 0 on success, negative value on error.
 */
static int mgmt_be_send_subscribe(struct mgmt_be_client *client)
{
	const struct mgmt_be_client_cbs *cbs = &client->cbs;
	struct mgmt_msg_subscribe *msg;
	const struct lys_module *module;
	uint32_t idx;
	int ret;
	uint i;

	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_subscribe, 0, MTYPE_MSG_NATIVE_SUBSCRIBE);
	msg->code = MGMT_MSG_CODE_SUBSCRIBE;

	mgmt_msg_native_add_str(msg, client->name);

	for (i = 0; i < cbs->nconfig_xpaths; i++)
		mgmt_msg_native_add_str(msg, cbs->config_xpaths[i]);
	msg->nconfig = cbs->nconfig_xpaths;

	for (i = 0; i < cbs->noper_xpaths; i++)
		mgmt_msg_native_add_str(msg, cbs->oper_xpaths[i]);
	msg->noper = cbs->noper_xpaths;

	for (i = 0; i < cbs->nnotify_xpaths; i++)
		mgmt_msg_native_add_str(msg, cbs->notify_xpaths[i]);
	msg->nnotify = cbs->nnotify_xpaths;

	for (i = 0; i < cbs->nrpc_xpaths; i++)
		mgmt_msg_native_add_str(msg, cbs->rpc_xpaths[i]);
	msg->nrpc = cbs->nrpc_xpaths;

	/* the modules of the paths mgmtd may send this client */
	idx = 0;
	while ((module = ly_ctx_get_module_iter(ly_native_ctx, &idx))) {
		if (!module->implemented)
			continue;
		mgmt_msg_native_add_str(msg, module->name);
		msg->nmodules++;
	}

	/*
	 * Every client with configuration on every connection: mgmtd's
	 * configuration replaces what it holds at its drop paths, so mgmtd
	 * leaves it out of a commit until that configuration is applied
	 * (mgmtd/mgmt_be_adapter.h, cfg_pending). Whether it holds some tells
	 * mgmtd whether running may replace it before running is whole
	 * (mgmtd/mgmt_startup.h).
	 */
	msg->fresh = cbs->nconfig_xpaths > 0;
	msg->holds_config = msg->fresh && be_client_holds_config(client);
	client->snapshot_pending = msg->fresh;
	client->snapshot_replaced = false;

	debug_be_client("Sending SUBSCRIBE name: %s xpaths: config %d oper: %d notify: %d rpc: %d modules: %u fresh: %s holds config: %s",
			client->name, cbs->nconfig_xpaths, cbs->noper_xpaths, cbs->nnotify_xpaths,
			cbs->nrpc_xpaths, msg->nmodules, msg->fresh ? "yes" : "no",
			msg->holds_config ? "yes" : "no");

	ret = be_client_send_native_msg(client, msg, mgmt_msg_native_get_msg_len(msg), false);
	mgmt_msg_native_free_msg(msg);

	return ret;
}

static int _notify_conenct_disconnect(struct msg_client *msg_client,
				      bool connected)
{
	struct mgmt_be_client *client =
		container_of(msg_client, struct mgmt_be_client, client);
	int ret;

	/* a new connection gets its initial configuration again */
	conn_init_done = false;
	nb_notif_set_connected(connected);

	if (connected) {
		assert(msg_client->conn.fd != -1);
		ret = mgmt_be_send_subscribe(client);
		if (ret) {
			log_err_be_client("Failed to send subscribe on connect: %s", client->name);
			return ret;
		}
		debug_be_client("Sent subscribe on connect: %s: fd: %d", client->name,
				msg_client->conn.fd);
	}

	if (!connected) {
		/* Remove all our notify selectors - they'll be added back on reconnect */
		nb_notif_set_filters(NULL, true);
		/* Cleanup any in-progress TXN on disconnect */
		mgmt_be_cleanup_all_txns(client);
		/* a held apply or validation and the holds go with the connection */
		apply_hold = false;
		apply_held = false;
		validate_held_drop();
	}

	/*
	 * Notify BE client through registered callback (if any). On a loss
	 * this comes after the cleanup, so the callback sees no open txn
	 * (contract in mgmt_be_client.h).
	 */
	if (client->cbs.client_connect_notify)
		(void)(*client->cbs.client_connect_notify)(client, client->user_data, connected);

	return 0;
}

static int mgmt_be_client_notify_conenct(struct msg_client *client)
{
	return _notify_conenct_disconnect(client, true);
}

static int mgmt_be_client_notify_disconenct(struct msg_conn *conn)
{
	struct msg_client *client = container_of(conn, struct msg_client, conn);

	return _notify_conenct_disconnect(client, false);
}

/*
 * Debug Flags
 */

static void mgmt_debug_client_be_set(uint32_t flags, bool set)
{
	DEBUG_FLAGS_SET(&mgmt_dbg_be_client, flags, set);

	if (!__be_client)
		return;

	__be_client->client.conn.debug = DEBUG_MODE_CHECK(&mgmt_dbg_be_client,
							  DEBUG_MODE_ALL);
}

DEFPY(debug_mgmt_client_be, debug_mgmt_client_be_cmd,
      "[no] debug mgmt client backend",
      NO_STR DEBUG_STR MGMTD_STR "client\n"
				 "backend\n")
{
	mgmt_debug_client_be_set(DEBUG_NODE2MODE(vty->node), !no);

	return CMD_SUCCESS;
}

/*
 * XPath: /frr-backend:clients/client
 *
 * We only implement a list of one entry (for the this backend client) the
 * results will be merged inside mgmtd.
 */
static const void *clients_client_get_next(struct nb_cb_get_next_args *args)
{
	if (args->list_entry == NULL)
		return __be_client;
	return NULL;
}

static int clients_client_get_keys(struct nb_cb_get_keys_args *args)
{
	args->keys->num = 1;
	strlcpy(args->keys->key[0], __be_client->name, sizeof(args->keys->key[0]));

	return NB_OK;
}

static const void *clients_client_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const char *name = args->keys->key[0];

	if (!strcmp(name, __be_client->name))
		return __be_client;

	return NULL;
}

/*
 * XPath: /frr-backend:clients/client/name
 */
static enum nb_error clients_client_name_get(const struct nb_node *nb_node,
					     const void *parent_list_entry, struct lyd_node *parent)
{
	const struct lysc_node *snode = nb_node->snode;
	LY_ERR err;

	err = lyd_new_term(parent, snode->module, snode->name, __be_client->name, false, NULL);
	if (err != LY_SUCCESS)
		return NB_ERR_RESOURCE;

	return NB_OK;
}

/*
 * XPath: /frr-backend:clients/client/state/candidate-config-version
 */
static enum nb_error clients_client_state_candidate_config_version_get(
	const struct nb_node *nb_node, const void *parent_list_entry, struct lyd_node *parent)
{
	const struct lysc_node *snode = nb_node->snode;
	uint64_t version;
	char value[21]; /* UINT64_MAX has 20 digits */

	if (__be_client->config_txn)
		version = __be_client->config_txn->candidate_config->version;
	else
		version = __be_client->running_config->version;

	snprintfrr(value, sizeof(value), "%" PRIu64, version);
	if (lyd_new_term(parent, snode->module, snode->name, value, LYD_NEW_PATH_UPDATE, NULL))
		return NB_ERR_RESOURCE;

	return NB_OK;
}

/*
 * XPath: /frr-backend:clients/client/state/running-config-version
 */
static enum nb_error clients_client_state_running_config_version_get(const struct nb_node *nb_node,
								     const void *parent_list_entry,
								     struct lyd_node *parent)
{
	const struct lysc_node *snode = nb_node->snode;
	uint64_t version = __be_client->running_config->version;
	char value[21]; /* UINT64_MAX has 20 digits */

	snprintfrr(value, sizeof(value), "%" PRIu64, version);
	if (lyd_new_term(parent, snode->module, snode->name, value, LYD_NEW_PATH_UPDATE, NULL))
		return NB_ERR_RESOURCE;

	return NB_OK;
}

/*
 * XPath: /frr-backend:clients/client/state/notify-selectors
 *
 * Is this better in northbound_notif.c? Let's decide when we add more to this module.
 */

static enum nb_error clients_client_state_notify_selectors_get(const struct nb_node *nb_node,
							       const void *parent_list_entry,
							       struct lyd_node *parent)
{
	const struct lysc_node *snode = nb_node->snode;
	const char **p;
	LY_ERR err;

	darr_foreach_p (nb_notif_filters, p) {
		err = lyd_new_term(parent, snode->module, snode->name, *p, false, NULL);
		if (err != LY_SUCCESS)
			return NB_ERR_RESOURCE;
	}

	return NB_OK;
}

/* clang-format off */
const struct frr_yang_module_info frr_backend_info = {
	.name = "frr-backend",
	.nodes = {
		{
			.xpath = "/frr-backend:clients/client",
			.cbs = {
				.get_next = clients_client_get_next,
				.get_keys = clients_client_get_keys,
				.lookup_entry = clients_client_lookup_entry,
			}
		},
		{
			.xpath = "/frr-backend:clients/client/name",
			.cbs.get = clients_client_name_get,
		},
		{
			.xpath = "/frr-backend:clients/client/state/candidate-config-version",
			.cbs = {
				.get = clients_client_state_candidate_config_version_get,
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/running-config-version",
			.cbs = {
				.get = clients_client_state_running_config_version_get,
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/edit-count",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, num_edit_nb_cfg),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/avg-edit-time",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, avg_edit_nb_cfg_tm),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/prep-count",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, num_prep_nb_cfg),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/avg-prep-time",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, avg_prep_nb_cfg_tm),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/apply-count",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, num_apply_nb_cfg),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/avg-apply-time",
			.cbs = {
				.get = nb_oper_uint64_get,
				.get_elem = (void *)(intptr_t)offsetof(struct mgmt_be_client, avg_apply_nb_cfg_tm),
			}
		},
		{
			.xpath = "/frr-backend:clients/client/state/notify-selectors",
			.cbs.get = clients_client_state_notify_selectors_get,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */

/*
 * The commands of the test hook (apply_hold above). In ENABLE_NODE of every
 * backend, installed when the process becomes one (mgmt_be_client_create()),
 * also where mgmt_be_client_lib_vty_init() is not called. vtysh sends them
 * to every daemon (python/xref2vtysh.py, the names mgmt_be_client_test_*):
 * a test names the daemon (vtysh -d).
 */
DEFUN_HIDDEN(mgmt_be_client_test_hold_apply, mgmt_be_client_test_hold_apply_cmd,
	     "mgmt backend test hold-apply",
	     MGMTD_STR "Backend client\n"
		       "Test hooks\n"
		       "Keep the next configuration apply of mgmtd until release-apply\n")
{
	apply_hold = true;
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(mgmt_be_client_test_release_apply, mgmt_be_client_test_release_apply_cmd,
	     "mgmt backend test release-apply",
	     MGMTD_STR "Backend client\n"
		       "Test hooks\n"
		       "End the hold and process the configuration apply it kept\n")
{
	uint64_t txn_id = apply_held_txn_id;
	bool held = apply_held;

	apply_hold = false;
	apply_held = false;
	if (!held || !__be_client)
		return CMD_SUCCESS;
	zlog_info("client %s: held CFG_APPLY_REQ txn-id %" PRIu64 " released", __be_client->name,
		  txn_id);
	/* the transaction went meanwhile: nothing to apply (mgmtd ended it) */
	if (!__be_client->config_txn || __be_client->config_txn->txn_id != txn_id) {
		vty_out(vty, "%% the held transaction %" PRIu64 " is gone\n", txn_id);
		return CMD_WARNING;
	}
	be_client_handle_cfg_apply(__be_client, txn_id);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(mgmt_be_client_test_hold_validate, mgmt_be_client_test_hold_validate_cmd,
	     "mgmt backend test hold-validate",
	     MGMTD_STR "Backend client\n"
		       "Test hooks\n"
		       "Keep the next configuration of mgmtd to validate until release-validate\n")
{
	validate_hold = true;
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(mgmt_be_client_test_release_validate, mgmt_be_client_test_release_validate_cmd,
	     "mgmt backend test release-validate",
	     MGMTD_STR "Backend client\n"
		       "Test hooks\n"
		       "End the hold and validate the configuration it kept\n")
{
	void *msg = validate_held_msg;
	size_t len = validate_held_len;
	uint64_t txn_id = validate_held_txn_id;

	validate_held_msg = NULL;
	validate_held_drop();
	if (!msg)
		return CMD_SUCCESS;
	if (__be_client) {
		zlog_info("client %s: held CFG_REQ txn-id %" PRIu64 " released", __be_client->name,
			  txn_id);
		be_client_handle_cfg(__be_client, txn_id, msg, len);
	}
	XFREE(MTYPE_MGMTD_BE_HELD_CFG_REQ, msg);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(mgmt_be_client_test_apply_state, mgmt_be_client_test_apply_state_cmd,
	     "mgmt backend test apply-state",
	     MGMTD_STR "Backend client\n"
		       "Test hooks\n"
		       "The connection, its initial configuration and the holds, as JSON\n")
{
	struct json_object *json = json_object_new_object();

	json_object_boolean_add(json, "connected",
				__be_client && __be_client->client.conn.fd != -1);
	json_object_boolean_add(json, "initialConfig", conn_init_done);
	json_object_boolean_add(json, "hold", apply_hold);
	json_object_boolean_add(json, "held", apply_held);
	if (apply_held)
		json_object_int_add(json, "heldTxnId", (int64_t)apply_held_txn_id);
	if (apply_last_txn_id)
		json_object_int_add(json, "appliedTxnId", (int64_t)apply_last_txn_id);
	json_object_boolean_add(json, "validateHold", validate_hold);
	json_object_boolean_add(json, "validateHeld", !!validate_held_msg);
	if (validate_held_msg)
		json_object_int_add(json, "validateHeldTxnId", (int64_t)validate_held_txn_id);
	return vty_json(vty, json);
}

static void mgmt_be_client_test_vty_init(void)
{
	static bool installed;

	if (installed)
		return;
	installed = true;
	install_element(ENABLE_NODE, &mgmt_be_client_test_hold_apply_cmd);
	install_element(ENABLE_NODE, &mgmt_be_client_test_release_apply_cmd);
	install_element(ENABLE_NODE, &mgmt_be_client_test_hold_validate_cmd);
	install_element(ENABLE_NODE, &mgmt_be_client_test_release_validate_cmd);
	install_element(ENABLE_NODE, &mgmt_be_client_test_apply_state_cmd);
}

/*
 * Every backend that takes configuration takes the profile of defaults
 * from mgmtd (defaults_nb.h): lib adds its root to the daemon's
 * subscriptions, so that no daemon can miss it. A client without any
 * (mgmtd's own, which applies the profile itself) takes none.
 */
static void config_xpaths_lib(struct mgmt_be_client *client)
{
	bool covered = false;

	for (uint i = 0; i < client->cbs.nconfig_xpaths; i++) {
		const char *xpath = client->cbs.config_xpaths[i];

		*darr_append(client->config_xpaths) = xpath;
		if (!strcmp(xpath, "/") || !strcmp(xpath, FRR_DEFAULTS_XPATH))
			covered = true;
	}
	if (client->cbs.nconfig_xpaths && !covered && yang_module_find("frr-defaults"))
		*darr_append(client->config_xpaths) = FRR_DEFAULTS_XPATH;
	client->cbs.config_xpaths = client->config_xpaths;
	client->cbs.nconfig_xpaths = darr_len(client->config_xpaths);
}

/* Past the predicates that start at xpath, quoted values included. */
static const char *xpath_skip_predicates(const char *xpath)
{
	char quote = 0;

	while (*xpath == '[') {
		for (xpath++; *xpath && (quote || *xpath != ']'); xpath++) {
			if (quote && *xpath == quote)
				quote = 0;
			else if (!quote && (*xpath == '\'' || *xpath == '"'))
				quote = *xpath;
		}
		if (*xpath)
			xpath++;
	}
	return xpath;
}

/* xpath, a data path with or without predicates, is at or below path, a schema path. */
static bool xpath_at_or_below(const char *xpath, const char *path)
{
	if (!strcmp(path, "/"))
		return true;
	while (*path) {
		xpath = xpath_skip_predicates(xpath);
		if (*xpath != *path)
			return false;
		xpath++;
		path++;
	}
	xpath = xpath_skip_predicates(xpath);
	return *xpath == '\0' || *xpath == '/';
}

bool mgmt_be_client_owns_xpath(const char *xpath)
{
	char **path;

	if (!__be_client)
		return false;
	darr_foreach_p (__be_client->drop_xpaths, path)
		if (xpath_at_or_below(xpath, *path))
			return true;
	return false;
}

const struct mgmt_be_client_cbs *mgmt_be_client_subscription(const struct mgmt_be_client *client)
{
	return &client->cbs;
}

static bool be_client_drop_xpath_has(struct mgmt_be_client *client, const char *path)
{
	char **xpath;

	darr_foreach_p (client->drop_xpaths, xpath)
		if (!strcmp(*xpath, path))
			return true;
	return false;
}

/*
 * Where mgmtd's configuration replaces what the client holds: for each config
 * path the outermost list on its schema path, else the path. mgmtd sends the
 * entries of such a list as ancestors of the path (mgmtd/mgmt_be_adapter.c,
 * mgmt_be_xpath_prefix()), so the client holds them from mgmtd only, and an
 * entry mgmtd no longer has goes with its subtree. "/" is the whole tree. A
 * path of a module the process did not load holds nothing.
 */
static void be_client_drop_xpaths(struct mgmt_be_client *client)
{
	const struct lysc_node *snode, *top;
	uint32_t llopts = 0;
	char *path;

	for (uint i = 0; i < client->cbs.nconfig_xpaths; i++) {
		const char *xpath = client->cbs.config_xpaths[i];

		if (!strcmp(xpath, "/")) {
			path = strdup(xpath);
		} else {
			ly_temp_log_options(&llopts);
			snode = yang_find_snode(ly_native_ctx, xpath, 0);
			ly_temp_log_options(NULL);
			if (!snode)
				continue;
			top = NULL;
			for (; snode; snode = snode->parent)
				if (snode->nodetype == LYS_LIST)
					top = snode;
			path = top ? lysc_path(top, LYSC_PATH_DATA, NULL, 0) : strdup(xpath);
		}
		assert(path);
		if (!be_client_drop_xpath_has(client, path))
			*darr_append(client->drop_xpaths) = darr_strdup(path);
		free(path);
	}
}

struct mgmt_be_client *mgmt_be_client_create(const char *client_name,
					     struct mgmt_be_client_cbs *cbs,
					     uintptr_t user_data,
					     struct event_loop *event_loop)
{
	struct mgmt_be_client *client;
	char server_path[MAXPATHLEN];

	if (__be_client)
		return NULL;

	/* the test hook's commands */
	mgmt_be_client_test_vty_init();

	client = XCALLOC(MTYPE_MGMTD_BE_CLIENT, sizeof(*client));
	__be_client = client;

	/* Only call after frr_init() */
	assert(running_config);

	client->name = XSTRDUP(MTYPE_MGMTD_BE_CLIENT_NAME, client_name);
	client->running_config = running_config;
	// client->candidate_config = vty_shared_candidate_config;
	if (cbs)
		client->cbs = *cbs;
	config_xpaths_lib(client);
	be_client_drop_xpaths(client);

	snprintf(server_path, sizeof(server_path), MGMTD_BE_SOCK_NAME);

	msg_client_init(&client->client, event_loop, server_path,
			mgmt_be_client_notify_conenct,
			mgmt_be_client_notify_disconenct,
			mgmt_be_client_process_msg, MGMTD_BE_MAX_NUM_MSG_PROC,
			MGMTD_BE_MAX_NUM_MSG_WRITE, MGMTD_BE_MAX_MSG_LEN, false,
			"BE-client", debug_check_be_client());

	/* Hook to receive notifications */
	if (!client->cbs.no_notifications)
		hook_register_arg(nb_notification_tree_send, mgmt_be_send_notification, client);

	debug_be_client("Initialized client '%s'", client_name);

	return client;
}


void mgmt_be_client_lib_vty_init(void)
{
	debug_install(&mgmt_dbg_be_client);

	install_element(ENABLE_NODE, &debug_mgmt_client_be_cmd);
	install_element(CONFIG_NODE, &debug_mgmt_client_be_cmd);
}

void mgmt_be_client_destroy(struct mgmt_be_client *client)
{
	assert(client == __be_client);

	debug_be_client("Destroying MGMTD Backend Client '%s'", client->name);

	if (!client->cbs.no_notifications)
		hook_unregister_arg(nb_notification_tree_send, mgmt_be_send_notification, client);

	nb_oper_cancel_all_walks();
	msg_client_cleanup(&client->client);
	mgmt_be_cleanup_all_txns(client);

	darr_free_free(client->drop_xpaths);
	darr_free(client->config_xpaths);
	XFREE(MTYPE_MGMTD_BE_CLIENT_NAME, client->name);
	XFREE(MTYPE_MGMTD_BE_CLIENT, client);

	__be_client = NULL;
}
