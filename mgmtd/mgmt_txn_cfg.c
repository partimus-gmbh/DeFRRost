// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * November 18 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */

#include <zebra.h>
#include "mgmtd/mgmt_be_reply.h"
#include "mgmtd/mgmt_txn_priv.h"

/* ================================ */
/* Config Request Types and Globals */
/* ================================ */

enum mgmt_commit_phase {
	MGMTD_COMMIT_PHASE_SEND_CFG = 0,
	MGMTD_COMMIT_PHASE_APPLY_CFG,
	MGMTD_COMMIT_PHASE_FINISH,
};

static const char *const mgmt_commit_phase_name[] = {
	[MGMTD_COMMIT_PHASE_SEND_CFG] = "SEND-CFG",
	[MGMTD_COMMIT_PHASE_APPLY_CFG] = "APPLY-CFG",
	[MGMTD_COMMIT_PHASE_FINISH] = "FINISH",
};

struct txn_req_commit {
	struct txn_req req;
	enum mgmt_ds_id src_ds_id;
	struct mgmt_ds_ctx *src_ds_ctx;
	enum mgmt_ds_id dst_ds_id;
	struct mgmt_ds_ctx *dst_ds_ctx;

	uint8_t validate_only : 1;
	uint8_t abort : 1;
	uint8_t implicit : 1;
	uint8_t init : 1;
	uint8_t unlock_info : 1;
	uint8_t record : 1;
	uint8_t op : 1; /* the commit is mgmt_owner's op: its end is told to it */

	/*
	 * The CLI engines (CLI_ENGINE_BIT) whose modules the commit takes from
	 * the candidate, and what running becomes: running with those modules
	 * of the candidate. The changes sent to the backends point into it.
	 */
	unsigned int engines;
	struct nb_config *target;

	/* Track commit phases */
	enum mgmt_commit_phase phase;

	/*
	 * Additional information when the commit is triggered by native edit
	 * request.
	 */
	struct mgmt_edit_req *edit;


	/* Used for holding changes mgmtd itself is interested in */
	struct nb_transaction *mgmtd_nb_txn;

	/*
	 * Details on all the Backend Clients associated with
	 * this commit.
	 */
	uint64_t clients;      /* interested clients */
	uint64_t clients_wait; /* set when cfg_req sent */
	/*
	 * Of clients, those that wait for their full configuration: they
	 * validate it as the target holds it, and nothing is applied to them
	 * (txn_cfg_add_proposed()).
	 */
	uint64_t proposed;

	char *info_msgs; /* darr: collected info messages from backends */

	/*
	 * A load's commit: its target came with the request, its end goes to
	 * the load (struct mgmt_txn_load_hooks), recorded where it happens.
	 */
	const struct mgmt_txn_load_hooks *load;
	struct mgmt_load_commit_end load_end;

	/*
	 * The statistics of this commit. The frontend session or the backend
	 * it is for may go while it runs: txn_finish_commit() gives them to
	 * it only when it is still there.
	 */
	struct mgmt_commit_stats stats;
};
#define as_commit(txn_req)                                                                        \
	({                                                                                        \
		assert((txn_req)->req_type == TXN_REQ_TYPE_COMMIT);                               \
		(struct txn_req_commit *)(txn_req);                                               \
	})

/*
 * The first configurations in flight (txn_cfg_be_client_connect()) read
 * running together: mgmt_owner counts them (mgmt_owner.h, INIT_BEGIN and
 * INIT_END). The first of them needs no commit to run and no session to
 * hold a part of running, the others join it, running is free again when
 * the last of them ends. So a commit of any kind and a first configuration
 * exclude each other: a commit, a validate-only one included, is refused as
 * busy while one reads running (mgmt_fe_adapter.c), a first configuration
 * retries while a commit runs. No backend is sent a commit's CFG_REQ while
 * its first configuration is open, nor its first configuration while a
 * commit's is open: a second transaction is a fault to a backend
 * (lib/mgmt_be_client.c, mgmt_be_txn_cfg_prepare()). A backend that waits
 * for its first configuration reads nothing and is not counted.
 */
static bool txn_init_hold(void)
{
	struct mgmt_owner_event event = { .type = MGMT_OWNER_INIT_BEGIN };
	struct mgmt_owner_answer answer;

	mgmt_ds_owner_step(&event, &answer, NULL);
	return answer.verdict == MGMT_OWNER_ADMIT;
}

static void txn_init_release(void)
{
	struct mgmt_owner_event event = { .type = MGMT_OWNER_INIT_END };
	struct mgmt_owner_answer answer;

	mgmt_ds_owner_step(&event, &answer, NULL);
}

/*
 * The end of the commit to mgmt_owner, once: its op ends, the parts it took
 * are free, and the datastores become what the owner's answer says (struct
 * mgmt_owner_effects): the target into the candidate and running once the
 * apply started, running over the candidate after an abort, the origin's
 * put-back after a failure before the apply. Before the reply to the
 * frontend: the reply resumes a vty at once (short-circuit), and its next
 * command may lock running. Returns whom the result goes to.
 */
static enum mgmt_owner_tell txn_cfg_op_end(struct txn_req_commit *ccreq, enum mgmt_result result)
{
	struct mgmt_owner_event event = { .type = MGMT_OWNER_END };
	struct mgmt_owner_effects effects;
	struct mgmt_owner_answer answer;

	if (!ccreq->op)
		return MGMT_OWNER_TELL_NONE;
	ccreq->op = false;
	if (result == MGMTD_SUCCESS)
		event.result = MGMT_OWNER_OK;
	else if (result == MGMTD_NO_CFG_CHANGES)
		event.result = MGMT_OWNER_NO_CHANGE;
	else
		event.result = MGMT_OWNER_FAILED;
	mgmt_ds_owner_step(&event, &answer, &effects);
	/*
	 * The candidate's trees of the engines become what was validated and
	 * committed: validation resolved them (a choice keeps the case set
	 * last) and nothing in them is new anymore.
	 */
	mgmt_ds_owner_apply(&effects, ccreq->target,
			    result != MGMTD_NO_CFG_CHANGES && ccreq->record,
			    ccreq->edit ? ccreq->edit->nb_backup : NULL);
	return effects.tell;
}

/* The result of a commit whose session went, to the log: nobody else gets it. */
static void txn_cfg_log_detached(struct txn_req_commit *ccreq, enum mgmt_result result,
				 const char *error_if_any)
{
	struct mgmt_txn *txn = ccreq->req.txn;
	const char *what = ccreq->validate_only ? "validate" : ccreq->abort ? "abort" : "commit";

	if (result == MGMTD_SUCCESS || result == MGMTD_NO_CFG_CHANGES)
		zlog_notice("The %s txn-id %" PRIu64 " of session-id %" PRIu64
			    ", which is gone, succeeded%s%s",
			    what, txn->txn_id, txn->session_id,
			    result == MGMTD_NO_CFG_CHANGES ? " without a change" : "",
			    error_if_any && *error_if_any ? ", with notes" : "");
	else
		zlog_warn("The %s txn-id %" PRIu64 " of session-id %" PRIu64
			  ", which is gone, failed: %s",
			  what, txn->txn_id, txn->session_id,
			  error_if_any && *error_if_any ? error_if_any : "no reason given");
}

static void txn_cfg_timeout(struct event *event);
static void txn_cfg_adapter_acked(struct txn_req_commit *ccreq,
				  struct mgmt_be_client_adapter *adapter);
static int txn_cfg_send_txn_delete(struct mgmt_be_client_adapter *adapter, uint64_t txn_id);
static bool txn_cfg_unsent_lost(struct txn_req_commit *ccreq, uint64_t lost);

/* The first problem of the apply is the one the end records */
static void txn_cfg_apply_problem(struct txn_req_commit *ccreq, enum mgmt_load_apply apply)
{
	if (ccreq->load_end.apply == MGMT_LOAD_APPLY_ACK)
		ccreq->load_end.apply = apply;
}

/* ------------------------------------- */
/* Utility Functions for Commit Requests */
/* ------------------------------------- */

static inline struct txn_req_commit *txn_txn_req_commit(struct mgmt_txn *txn)
{
	struct txn_req *first_req = TAILQ_FIRST(&txn->reqs);

	if (first_req && first_req->req_type == TXN_REQ_TYPE_COMMIT)
		return as_commit(first_req);
	return NULL;
}

static int txn_set_config_error(struct txn_req *txn_req, enum mgmt_result error,
				const char *error_info)
{
	txn_req->error = error;
	darr_in_strdup(txn_req->err_info, error_info);
	return -1;
}

/* ------------------------------------ */
/* Allocate and Cleanup Commit Requests */
/* ------------------------------------ */

static struct txn_req_commit *txn_req_commit_alloc(struct mgmt_txn *txn, uint64_t req_id)
{
	struct txn_req *txn_req = txn_req_alloc(txn, req_id, TXN_REQ_TYPE_COMMIT,
						sizeof(struct txn_req_commit));
	assert(txn->type == MGMTD_TXN_TYPE_CONFIG);
	return as_commit(txn_req);
}

void txn_cfg_cleanup(struct txn_req *txn_req)
{
	struct txn_req_commit *ccreq = as_commit(txn_req);
	struct mgmt_be_client_adapter *adapter;
	enum mgmt_commit_phase phase;
	mgmt_be_client_id_t id;
	uint64_t txn_id = txn_req->txn->txn_id;
	uint64_t clients, waited;

	_dbg("Deleting COMMITCFG req-id: %" PRIu64 " txn-id: %" PRIu64, txn_req->req_id, txn_id);

	/*
	 * A commit that ends without its finish (mgmtd ends before its apply
	 * decision, mgmt_txn_end_applies()): it failed. After TERMINATE the
	 * owner frees what it took and changes no data.
	 */
	txn_cfg_op_end(ccreq, MGMTD_INTERNAL_ERROR);

	/* an edit that no reply took: mgmtd ends the commit (mgmt_txn_destroy()) */
	if (ccreq->edit)
		nb_config_free(ccreq->edit->nb_backup);
	XFREE(MTYPE_MGMTD_TXN_REQ, ccreq->edit);
	darr_free(ccreq->info_msgs);

	/* If we (still) had an internal nb transaction, abort it */
	if (ccreq->mgmtd_nb_txn) {
		nb_candidate_commit_abort(ccreq->mgmtd_nb_txn, NULL, 0);
		ccreq->mgmtd_nb_txn = NULL;
	}
	if (ccreq->target) {
		nb_config_free(ccreq->target);
		ccreq->target = NULL;
	}

	/*
	 * What state are we in:
	 *
	 * FINISH: Everything went OK. If this was NOT validate-only then all
	 * clients have replied to the CFG_APPLY and deleted their txn state. We
	 * have nothing to do. Otherwise, this is validate-only and all the
	 * clients still have config txn state with the changes. We need to
	 * clean that txn state up. Treat the phase as SEND-CFG so we send
	 * config abort (TXN-delete) to have the clients delete their txn state.
	 *
	 * APPLY: Any clients that have not CFG_APPLY_REPLY'd yet (clients_wait)
	 * need to be disconnected so they will resync config state on reconnect.
	 *
	 * SEND-CFG: Some clients may have cfg txn state. We send all clients
	 * config abort (TXN-delete) to cleanup any transaction state. Even if
	 * clients have rejected the config and deleted txn state already they
	 * are expected to handle receiving TXN-delete gracefully (e.g., their
	 * reply may still be in flight when we got here).
	 */
	phase = ccreq->phase;
	if (phase == MGMTD_COMMIT_PHASE_FINISH && ccreq->validate_only)
		phase = MGMTD_COMMIT_PHASE_SEND_CFG;

	switch (phase) {
	case MGMTD_COMMIT_PHASE_FINISH:
		break;
	case MGMTD_COMMIT_PHASE_APPLY_CFG:
		/* cache and clear the bits as they are checked on client disconnect */
		clients = ccreq->clients_wait;
		ccreq->clients_wait = 0;
		ccreq->clients = 0;
		ccreq->proposed = 0;
		FOREACH_BE_ADAPTER_BITS (id, adapter, clients) {
			_dbg("Disconnect client: %s for txn-id: %" PRIu64 " resync required",
			     adapter->name, txn_id);
			msg_conn_disconnect(adapter->conn, false);
		}
		break;
	case MGMTD_COMMIT_PHASE_SEND_CFG:
		/* cache and clear the bits as they are checked on client disconnect */
		clients = ccreq->clients;
		waited = ccreq->clients_wait;
		ccreq->clients_wait = 0;
		ccreq->clients = 0;
		ccreq->proposed = 0;
		FOREACH_BE_ADAPTER_BITS (id, adapter, clients) {
			/* its reply may cross the end */
			if (mgmt_be_reply_end(&adapter->ended_txns,
					      IS_IDBIT_SET(waited, id)
						      ? MGMT_BE_REPLY_TXN_VALIDATE_WAIT
						      : MGMT_BE_REPLY_TXN_VALIDATE_DONE,
					      txn_id) == MGMT_BE_REPLY_END_CLOSE) {
				_log_err("backend '%s' owes answers to more than %d ended commits, it is not serving: resetting connection",
					 adapter->name, MGMT_BE_REPLY_ENDED_MAX);
				mgmt_be_adapter_drop(adapter,
						     "it does not answer commits any more");
				continue;
			}
			if (!txn_cfg_send_txn_delete(adapter, txn_id))
				continue;
			_dbg("Disconnect client: %s for txn-id: %" PRIu64
			     " failed to send CFG_ABORT",
			     adapter->name, txn_id);
			msg_conn_disconnect(adapter->conn, false);
		}
		break;
	}
}

/* =============================================== */
/*  Config Phases For Syncing with Backend Clients */
/* =============================================== */

/* --------- */
/* Any Phase */
/* --------- */

/*
 * Abort and Cleanup Config Changes.
 *
 * This will cleanup the Config Txn on the backend client. Backends that have
 * replied to SEND_CFG with an error (validation/prepare) have already cleaned
 * up. Likewise Backends that have replied to APPLY_CFG with an success
 * have also already done this. In any case Backends must handle receiving this
 * message even if they've already cleaned up.
 */
static int txn_cfg_send_txn_delete(struct mgmt_be_client_adapter *adapter, uint64_t txn_id)
{
	struct mgmt_msg_txn_req *msg;
	int ret;

	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_txn_req, 0, MTYPE_MSG_NATIVE_TXN_REQ);
	msg->code = MGMT_MSG_CODE_TXN_REQ;
	msg->refer_id = txn_id;
	msg->create = false;

	ret = mgmt_be_adapter_send(adapter, msg);
	mgmt_msg_native_free_msg(msg);
	return ret;
}


/* -------------- */
/* SEND_CFG phase */
/* -------------- */

/*
 * This is the real workhorse. Take the list of changes and check each change
 * against our backend clients to see who is interested. For each interested
 * client we create a config message -- we also track which changes mgmtd itself
 * is interested in. If a client is interested we add the change to it's config
 * message and track the type of change in another string array.
 *
 * When done with the changes we first handle mgmtd's own changes, validating,
 * and preparing them into the mgmtd candidate (using normal lib/northbound
 * routines). Then for each backend client we complete it's config message by
 * append the action string and then we send it to the client.
 *
 * Return: 0 on success, the caller should arrange to receive REPLIES from the
 * clients before proceeding further, if no clients were interested the caller
 * should proceed to apply the mgmtd local changes (if any) to complete the txn.
 *
 * On failure, if we were called from a front-end client (the TXN has a
 * session_id) we have it reply with the error and cleanup the txn. Otherwise
 * this is an internal txn and we just cleanup the txn in that case. In either
 * case we return -1 and the caller should not proceed further.
 *
 * Can disconnect backends, but this is not called from backends, so it's safe.
 */

/* The config messages of a commit under construction, by client id (darrs). */
struct txn_cfg_msgs {
	struct mgmt_msg_cfg_req **msgs;
	char **actions;
	uint64_t *num_data;
	uint items;
};

/*
 * Add the change chg, of the node at xpath, to the config message of every
 * connected client of clients. Returns those clients.
 */
static uint64_t txn_cfg_msgs_add(struct txn_cfg_msgs *m, struct txn_req_commit *ccreq,
				 uint64_t clients, const struct nb_config_change *chg,
				 const char *xpath)
{
	struct txn_req *txn_req = &ccreq->req;
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;
	uint64_t chg_clients = 0;
	const char *value;
	char op;

	value = lyd_get_value(chg->cb.dnode);
	if (!value)
		value = MGMTD_BE_CONTAINER_NODE_VAL;

	_dbg("XPATH: %s, Value: '%s'", xpath, value);

	FOREACH_BE_ADAPTER_BITS (id, adapter, clients) {
		SET_IDBIT(chg_clients, id);

		darr_ensure_i(m->msgs, id);
		darr_ensure_i(m->actions, id);
		if (!m->msgs[id]) {
			/* Allocate a new config message */
			struct mgmt_msg_cfg_req *msg;

			msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_cfg_req, 0,
							MTYPE_MSG_NATIVE_CFG_REQ);
			msg->code = MGMT_MSG_CODE_CFG_REQ;
			msg->refer_id = txn_req->txn->txn_id;
			msg->req_id = txn_req->req_id;
			m->msgs[id] = msg;
		}

		/*
		 * On the backend, we don't really care if it's CREATE
		 * or MODIFY, because the existence was already checked
		 * on the frontend. Therefore we use SET for both.
		 *
		 * A change whose target is an implicit default is a reset
		 * to the default (a leaf's MODIFY, or a CREATE of a
		 * leaf-list instance that the schema defaults brought
		 * back). Send it as a delete, so the backend
		 * re-materializes the default itself instead of storing it
		 * as an explicitly configured value.
		 */
		if (chg->cb.operation == NB_CB_DESTROY ||
		    CHECK_FLAG(chg->cb.dnode->flags, LYD_DEFAULT))
			op = 'd';
		else
			op = 'm';
		darr_push(m->actions[id], op);

		mgmt_msg_native_add_str(m->msgs[id], xpath);
		if (op == 'm')
			mgmt_msg_native_add_str(m->msgs[id], value);
		if (DEBUG_MODE_CHECK(&mgmt_debug_txn, DEBUG_MODE_ALL)) {
			darr_ensure_i(m->num_data, id);
			m->num_data[id]++;
			_dbg(" -- %s item: %" PRIu64, adapter->name, m->num_data[id]);
		}

		m->items++;
	}

	if (clients && clients != chg_clients)
		_dbg("Some daemons interested in XPATH are not currently connected");

	return chg_clients;
}

/*
 * The clients of proposed wait for their full configuration (struct
 * mgmt_msg_subscribe, fresh): while mgmtd holds it back until its startup
 * configuration is complete (mgmtd/mgmt_startup.h), or for the moment
 * until it is sent. Applying a commit to them would give them a part of
 * their configuration before the whole. Leaving them out would let the
 * commit into running without their validation, and they would refuse
 * their full configuration later, on every new connection, while running
 * holds what they refused.
 *
 * So each of them validates the full configuration the commit would give
 * it: its configuration in the commit's target, the same changes as its
 * first configuration, marked proposed (struct mgmt_msg_cfg_req). Its
 * answer counts as any other client's: a refusal refuses the commit. What
 * it prepared is never applied (txn_cfg_send_cfg_apply()). Its first
 * configuration reads running when it is sent, after this commit (which
 * runs as mgmt_owner's op, which no first configuration meets): it carries
 * the commit.
 *
 * What such a client has a say in is narrower than every commit:
 * - only a commit whose changed paths it subscribed to (proposed is taken
 *   from them), and only when its full configuration in the target is not
 *   empty: otherwise nothing is sent to it;
 * - not a commit sent before it subscribed: it gets running as its first
 *   configuration, which carries the commit and which it does not refuse
 *   for what the process cannot apply now (nb_context.snapshot);
 * - only a client that subscribed with fresh set: one without it is not
 *   pending and takes ordinary changes, also while mgmtd holds its first
 *   configuration (mgmt_be_adapter.c, be_adapter_conn_init()). Every
 *   client of lib with configuration subscribes with fresh set
 *   (lib/mgmt_be_client.c, mgmt_be_send_subscribe()).
 */
static void txn_cfg_add_proposed(struct txn_cfg_msgs *m, struct txn_req_commit *ccreq,
				 uint64_t proposed)
{
	struct mgmt_be_client_adapter *adapter;
	struct nb_config_cbs full;
	struct nb_config_cb *cb;
	mgmt_be_client_id_t id;
	char *xpath;

	FOREACH_BE_ADAPTER_BITS (id, adapter, proposed) {
		full = mgmt_be_adapter_get_config(adapter, ccreq->target);
		RB_FOREACH (cb, nb_config_cbs, &full) {
			xpath = lyd_path(cb->dnode, LYD_PATH_STD, NULL, 0);
			assert(xpath);
			txn_cfg_msgs_add(m, ccreq, IDBIT_MASK(id),
					 (const struct nb_config_change *)cb, xpath);
			free(xpath);
		}
		nb_config_diff_del_changes(&full);
		/* none: its first configuration is empty, there is nothing to validate */
		if (id >= darr_len(m->msgs) || !m->msgs[id])
			continue;
		_dbg("txn-id: %" PRIu64 " has %s validate its full config", ccreq->req.txn->txn_id,
		     adapter->name);
		m->msgs[id]->proposed = 1;
		SET_IDBIT(ccreq->clients, id);
		SET_IDBIT(ccreq->proposed, id);
	}
}

static int txn_cfg_make_and_send_cfg_req(struct txn_req_commit *ccreq,
					 const struct nb_config_cbs *changes,
					 uint64_t init_client_mask)
{
	struct nb_config_cb *cb, *nxt;
	struct nb_config_change *chg;
	struct nb_config_cbs mgmtd_changes = { 0 };
	char *xpath = NULL;
	mgmt_be_client_id_t id;
	struct mgmt_be_client_adapter *adapter;
	struct txn_req *txn_req = &ccreq->req;
	struct txn_cfg_msgs m = {};
	bool mgmtd_interest;
	uint num_chgs = 0;
	uint64_t clients;
	/* the clients that wait for their full configuration (txn_cfg_add_proposed()) */
	uint64_t pending = init_client_mask ? 0 : mgmt_be_cfg_pending_clients();
	uint64_t proposed = 0;
	uint64_t lost = 0;
	int ret = -1;

	RB_FOREACH_SAFE (cb, nb_config_cbs, changes, nxt) {
		chg = (struct nb_config_change *)cb;

		xpath = lyd_path(chg->cb.dnode, LYD_PATH_STD, NULL, 0);
		assert(xpath);

		/* Collect changes for mgmtd itself */
		mgmtd_interest = false;
		if (!init_client_mask && mgmt_is_mgmtd_interested(xpath) &&
		    /* We send tree changes to BEs that we don't need callbacks for */
		    nb_cb_operation_is_valid(cb->operation, cb->dnode->schema)) {
			nb_config_diff_copy_change(&mgmtd_changes, cb);
			mgmtd_interest = true;
		}
		if (init_client_mask)
			clients = init_client_mask;
		else {
			clients = mgmt_be_cfg_clients(xpath, chg->cb.dnode->schema, "SEND-CFG");
			proposed |= clients & pending;
			clients &= ~pending;
		}
		if (!clients)
			_dbg("No backends interested in xpath: %s", xpath);

		if (mgmtd_interest || clients)
			num_chgs++;

		ccreq->clients |= txn_cfg_msgs_add(&m, ccreq, clients, chg, xpath);

		free(xpath);
	}
	_dbg("Total xpath changes processed: %u sent", num_chgs);

	txn_cfg_add_proposed(&m, ccreq, proposed);

	ccreq->stats.last_batch_cnt = m.items;

	if (!RB_EMPTY(nb_config_cbs, &mgmtd_changes)) {
		/* Create a northbound transaction for local mgmtd config changes */
		char errmsg[BUFSIZ] = { 0 };
		size_t errmsg_len = sizeof(errmsg);
		struct nb_context nb_ctx = { 0 };

		_dbg("Processing mgmtd bound changes");

		assert(!ccreq->mgmtd_nb_txn);
		nb_ctx.client = NB_CLIENT_MGMTD_SERVER;

		/*
		 * Prepare the mgmtd local config changes, towards the commit's
		 * target: what another session holds in the candidate is not
		 * mgmtd's to apply. This isn't calling the VALIDATE callback,
		 * it's just running PREPARE. See #19948
		 */
		if (nb_changes_commit_prepare(nb_ctx, mgmtd_changes, ccreq->target,
					      &ccreq->mgmtd_nb_txn, errmsg, errmsg_len)) {
			_log_err("Failed to prepare local config for mgmtd: %s", errmsg);
			if (ccreq->mgmtd_nb_txn) {
				nb_candidate_commit_abort(ccreq->mgmtd_nb_txn, NULL, 0);
				ccreq->mgmtd_nb_txn = NULL;
			}
			(void)txn_set_config_error(txn_req, MGMTD_INTERNAL_ERROR,
						   "Failed to prepare local config for mgmtd");
			goto done;
		}
		assert(ccreq->mgmtd_nb_txn);
	}

	/* Record txn create start time */
	if (mm->perf_stats_en)
		gettimeofday(&ccreq->stats.txn_create_start, NULL);

	/*
	 * Send the messages to the backends and wait for the reply of each. One
	 * that cannot be sent its request is lost before it validated.
	 */
	ccreq->clients_wait = ccreq->clients;
	FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->clients) {
		/* NUL terminate actions string and add to tail of message */
		darr_ensure_i(m.actions, id); /* required for clang SA NULL ptr check */
		darr_push(m.actions[id], 0);
		mgmt_msg_native_add_str(m.msgs[id], m.actions[id]);
		_dbg("Finished CFG_REQ for '%s' txn-id: %" PRIu64 " with actions: %s",
		     adapter->name, txn_req->txn->txn_id, m.actions[id]);

		if (mgmt_be_adapter_send(adapter, m.msgs[id]))
			SET_IDBIT(lost, id);
		ccreq->stats.last_num_cfgdata_reqs++;
	}

	if (txn_cfg_unsent_lost(ccreq, lost)) {
		/* a lost backend answered and freed the commit */
		ret = 0;
	} else if (ccreq->clients) {
		/* set a timeout for hearing back from the backend clients */
		_dbg("Set timeout (%us) for txn-id: %" PRIu64 " backend client CFG_REPLYs",
		     MGMTD_TXN_CFG_COMMIT_MAX_DELAY_SEC, txn_req->txn->txn_id);
		event_add_timer(mm->master, txn_cfg_timeout, txn_req,
				MGMTD_TXN_CFG_COMMIT_MAX_DELAY_SEC, &txn_req->timeout);
	} else {
		/* We have no connected interested clients */
		if (ccreq->mgmtd_nb_txn)
			_dbg("No connected and interested backend clients, proceed with mgmtd local changes");
		else
			_dbg("No connected and interested backend clients, proceed to apply changes");
		txn_cfg_adapter_acked(ccreq, NULL);
	}

	ret = 0;
done:
	darr_free(m.num_data);
	darr_free_func(m.msgs, mgmt_msg_native_free_msg);
	darr_free_free(m.actions);
	return ret;
}

/* --------------- */
/* APPLY_CFG phase */
/* --------------- */

/* event happens to each backend of clients, with the text that came with it */
static void txn_cfg_start_event(uint64_t clients, enum mgmt_be_start_event event, const char *text)
{
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;

	FOREACH_BE_ADAPTER_BITS (id, adapter, clients)
		mgmt_be_adapter_start_event(adapter, event, text);
}

/* Add what a daemon could not apply to the notes of the commit's answer. */
static void txn_cfg_add_info(struct txn_req_commit *ccreq, const char *name, const char *errmsg)
{
	char buf[BUFSIZ];
	size_t i;

	if (!errmsg || !errmsg[0])
		return;

	for (i = 0; i < sizeof(buf) - 1 && name[i]; i++)
		buf[i] = toupper((unsigned char)name[i]);
	buf[i] = '\0';

	if (darr_strlen(ccreq->info_msgs))
		darr_in_strcat(ccreq->info_msgs, "\n");
	darr_in_strcat(ccreq->info_msgs, buf);
	darr_in_strcat(ccreq->info_msgs, ": ");
	darr_in_strcat(ccreq->info_msgs, errmsg);
}

/*
 * Send CFG_APPLY_REQs to all the backend client.
 */
static void txn_cfg_send_cfg_apply(struct txn_req_commit *ccreq)
{
	mgmt_be_client_id_t id;
	struct mgmt_be_client_adapter *adapter;
	struct mgmt_msg_cfg_apply_req *msg;
	uint64_t txn_id = ccreq->req.txn->txn_id;
	uint64_t lost = 0;

	assert(ccreq->req.txn->type == MGMTD_TXN_TYPE_CONFIG);

	assert(!ccreq->validate_only);

	if (mm->perf_stats_en)
		gettimeofday(&ccreq->stats.apply_cfg_start, NULL);

	/*
	 * The clients that validated their full configuration are done: what
	 * they prepared is aborted, as when another client refused the commit.
	 */
	FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->proposed) {
		UNSET_IDBIT(ccreq->clients, id);
		if (txn_cfg_send_txn_delete(adapter, txn_id))
			msg_conn_disconnect(adapter->conn, false);
	}
	ccreq->proposed = 0;
	/*
	 * Handle mgmtd internal special case
	 */
	if (ccreq->mgmtd_nb_txn) {
		char errmsg[BUFSIZ] = { 0 };

		_dbg("Applying mgmtd local bound changes");

		(void)nb_candidate_commit_apply(ccreq->mgmtd_nb_txn, errmsg, sizeof(errmsg));
		ccreq->mgmtd_nb_txn = NULL;
		/* what mgmtd could not apply, as a backend's apply reply says it */
		txn_cfg_add_info(ccreq, "mgmtd", errmsg);
		if (errmsg[0]) {
			ccreq->load_end.problems.mgmtd = true;
			txn_cfg_apply_problem(ccreq, MGMT_LOAD_APPLY_ERROR);
		}
	}

	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_cfg_apply_req, 0,
					MTYPE_MSG_NATIVE_CFG_APPLY_REQ);
	msg->code = MGMT_MSG_CODE_CFG_APPLY_REQ;
	msg->refer_id = txn_id;
	/* one that cannot be sent its request is lost before it applied */
	FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->clients) {
		SET_IDBIT(ccreq->clients_wait, id);
		if (mgmt_be_adapter_send(adapter, msg)) {
			SET_IDBIT(lost, id);
			continue;
		}
		ccreq->stats.last_num_apply_reqs++;
	}
	mgmt_msg_native_free_msg(msg);

	if (txn_cfg_unsent_lost(ccreq, lost))
		return;
	if (!ccreq->clients_wait) {
		_dbg("No backends to wait for on CFG_APPLY for txn-id: %" PRIu64, txn_id);
		txn_cfg_adapter_acked(ccreq, NULL);
	}
}


/* ------------ */
/* FINISH phase */
/* ------------ */

/*
 * Finish processing a commit-config request.
 *
 * NOTE: can disconnect (and delete) backends.
 */
static void txn_finish_commit(struct txn_req_commit *ccreq, enum mgmt_result result,
			      const char *error_if_any)
{
	struct txn_req *txn_req = as_txn_req(ccreq);
	struct mgmt_txn *txn = txn_req->txn;
	const struct mgmt_txn_load_hooks *load = ccreq->load;
	struct mgmt_load_commit_end load_end = ccreq->load_end;
	uint64_t txn_id = txn->txn_id;
	char *load_text = NULL;
	struct mgmt_be_client_adapter *adapter;
	enum mgmt_owner_tell tell;
	mgmt_be_client_id_t id;
	uint64_t retry = 0;
	bool success;
	int ret = 0;

	success = (result == MGMTD_SUCCESS || result == MGMTD_NO_CFG_CHANGES);

	/*
	 * Stop the commit-timeout timer.
	 */
	event_cancel(&txn_req->timeout);

	/*
	 * What the datastores become comes from mgmt_owner: a commit that
	 * started its apply is accepted into running (the clients that did not
	 * ack the apply are disconnected in the cleanup and sync to running on
	 * reconnect), a successful abort puts running back over the candidate,
	 * a failure before the apply puts back what its origin says. Each
	 * touches the modules of the commit's engines only.
	 */
	tell = txn_cfg_op_end(ccreq, result);

	/*
	 * For internal txns do lock cleanup, for front-end session send replies.
	 */
	if (ccreq->init) {
		/*
		 * This is the backend init request. Unlock the running
		 * datastore if we are the last reader.
		 */
		txn_init_release();
		/* the statistics to the backend, unless it went (txn_cfg_backend_lost()) */
		FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->clients)
			adapter->cfg_stats = ccreq->stats;
		/*
		 * A backend that applied the configuration has all of it, see
		 * struct mgmt_msg_cfg_init_done. One that rejected it gets it
		 * again on a new connection, one that did not answer the apply
		 * in time is disconnected for that by the cleanup. Running is
		 * released above (or stays locked by another init) and
		 * CFG_INIT_DONE ends cfg_pending here, in the same event: no
		 * commit can fall between the two.
		 */
		if (success)
			FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->clients & ~ccreq->clients_wait)
				mgmt_be_adapter_send_cfg_init_done(adapter);
		else {
			retry = ccreq->clients;
			/* the reason where the backend gave none: mgmtd could not send it */
			txn_cfg_start_event(retry, MGMT_BE_START_DROPPED, error_if_any);
		}
		TXN_DECREF(txn);
	} else if (load) {
		/*
		 * The load answers, after the request is freed. A failure of
		 * mgmtd's own before PREPARED (its local prepare) is a refusal by
		 * mgmtd.
		 */
		load_text = XSTRDUP(MTYPE_TMP, error_if_any ?: "");
		if (load_end.changed && ccreq->phase == MGMTD_COMMIT_PHASE_SEND_CFG &&
		    load_end.prepare == MGMT_LOAD_COMMIT_PREPARED) {
			load_end.prepare = MGMT_LOAD_COMMIT_REFUSED;
			load_end.refusers.mgmtd = true;
		}
	} else if (tell == MGMT_OWNER_TELL_LOG) {
		/* its session went: the edit's backup goes with the request */
		txn_cfg_log_detached(ccreq, result, error_if_any);
	} else if (!ccreq->edit) {
		/*
		 * This means we are in the mgmtd CLI vty code -- session code
		 * will release it's reference on the TXN
		 */
		ret = mgmt_fe_send_commit_cfg_reply(txn->session_id, txn->txn_id, ccreq->src_ds_id,
						    ccreq->dst_ds_id,
						    ccreq->engines & CLI_ENGINE_BIT(CLI_ENGINE_MD)
							    ? CLI_ENGINE_MD
							    : CLI_ENGINE_LEGACY,
						    txn_req->req_id, ccreq->validate_only,
						    ccreq->unlock_info, result, error_if_any,
						    &ccreq->stats);
	} else {
		/* Session code will release it's reference on the TXN */
		ret = mgmt_fe_adapter_send_edit_reply(txn->session_id, txn->txn_id,
						      txn_req->req_id, &ccreq->edit, result,
						      error_if_any, &ccreq->stats);
	}
	if (ret)
		_log_err("Failed sending config reply for txn-id: %" PRIu64 " session-id: %" PRIu64,
			 txn->txn_id, txn->session_id);

	txn_req_free(txn_req);

	FOREACH_BE_ADAPTER_BITS (id, adapter, retry) {
		_log_warn("Initial config of '%s' failed, it gets it again on reconnect",
			  adapter->name);
		msg_conn_disconnect(adapter->conn, false);
	}
	if (load) {
		load->ended(txn_id, &load_end, load_text);
		XFREE(MTYPE_TMP, load_text);
	}
}

/* ---------------------- */
/* Config Phase Machinery */
/* ---------------------- */

static void txn_cfg_next_phase(struct txn_req_commit *ccreq)
{
	struct txn_req *txn_req = &ccreq->req;

	switch (ccreq->phase) {
	case MGMTD_COMMIT_PHASE_SEND_CFG:
		if (ccreq->validate_only)
			ccreq->phase = MGMTD_COMMIT_PHASE_FINISH;
		else
			ccreq->phase = MGMTD_COMMIT_PHASE_APPLY_CFG;
		break;
	case MGMTD_COMMIT_PHASE_APPLY_CFG:
		if (mm->perf_stats_en)
			gettimeofday(&ccreq->stats.apply_cfg_end, NULL);
		ccreq->phase = MGMTD_COMMIT_PHASE_FINISH;
		break;
	case MGMTD_COMMIT_PHASE_FINISH:
	default:
		assert(!"Invalid commit phase transition from FINISH");
		break;
	}

	_dbg("CONFIG-STATE-MACHINE txn-id: %" PRIu64 " transition to state: %s",
	     txn_req->txn->txn_id, mgmt_commit_phase_name[ccreq->phase]);

	switch (ccreq->phase) {
	case MGMTD_COMMIT_PHASE_APPLY_CFG:
		if (ccreq->op) {
			struct mgmt_owner_event event = { .type = MGMT_OWNER_PREPARED };
			struct mgmt_owner_answer answer;

			/* every backend validated it: running takes it from here */
			mgmt_ds_owner_step(&event, &answer, NULL);
		}
		if (ccreq->init)
			txn_cfg_start_event(ccreq->clients, MGMT_BE_START_ACCEPTED, NULL);
		if (ccreq->load)
			ccreq->load->prepared(ccreq->req.txn->txn_id, &ccreq->load_end);
		txn_cfg_send_cfg_apply(ccreq);
		break;
	case MGMTD_COMMIT_PHASE_FINISH:
		if (mm->perf_stats_en)
			gettimeofday(&ccreq->stats.txn_del_start, NULL);
		txn_finish_commit(ccreq, MGMTD_SUCCESS, ccreq->info_msgs);
		return;
	case MGMTD_COMMIT_PHASE_SEND_CFG:
	default:
		assert(!"Invalid commit phase transition to SEND_CFG");
	}
}

static void txn_cfg_adapter_acked(struct txn_req_commit *ccreq,
				  struct mgmt_be_client_adapter *adapter)
{
	struct txn_req *txn_req = &ccreq->req;

	_dbg("CONFIG-STATE-MACHINE txn-id: %" PRIu64 " in state: %s", txn_req->txn->txn_id,
	     mgmt_commit_phase_name[ccreq->phase]);

	if (adapter) {
		mgmt_be_client_id_t id = adapter->id;

		if (IS_IDBIT_SET(ccreq->clients_wait, id))
			UNSET_IDBIT(ccreq->clients_wait, id);
		else
			_dbg("Wasn't waiting on client: %s", adapter->name);
	}

	if (ccreq->clients_wait) {
		_dbg("CONFIG-STATE-MACHINE txn-id: %" PRIu64
		     " still waiting on clients: 0x%" PRIx64,
		     txn_req->txn->txn_id, ccreq->clients_wait);
		return;
	}

	txn_cfg_next_phase(ccreq);
}

/*
 * The apply of a commit past PREPARED ends now: it cannot be undone, the
 * commit succeeds. Each backend that did not acknowledge it is a problem,
 * named with why: the cleanup disconnects it, it syncs to running again.
 */
static void txn_cfg_apply_ends(struct txn_req_commit *ccreq, const char *why)
{
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;

	ccreq->load_end.problems.ids |= ccreq->clients_wait;
	txn_cfg_apply_problem(ccreq, MGMT_LOAD_APPLY_TIMEOUT);
	FOREACH_BE_ADAPTER_BITS (id, adapter, ccreq->clients_wait)
		txn_cfg_add_info(ccreq, adapter->name, why);
	/* the cleanup closes their connections */
	if (ccreq->init)
		txn_cfg_start_event(ccreq->clients_wait, MGMT_BE_START_LATE, NULL);
	else
		txn_cfg_start_event(ccreq->clients_wait, MGMT_BE_START_DROPPED,
				    "it did not apply a commit in time");
	txn_finish_commit(ccreq, MGMTD_SUCCESS, ccreq->info_msgs);
}

static void txn_cfg_timeout(struct event *event)
{
	struct txn_req *txn_req;
	struct txn_req_commit *ccreq;

	txn_req = EVENT_ARG(event);
	ccreq = as_commit(txn_req);

	/*
	 * If we are applying changes we need to return SUCCESS as there is no
	 * way to abort those. Slow backends that haven't replied yet will be
	 * disconnected. If we are still sending config for validate/prepare
	 * phase we return an error and abort the commit.
	 */
	if (ccreq->phase < MGMTD_COMMIT_PHASE_APPLY_CFG) {
		ccreq->load_end.prepare = MGMT_LOAD_COMMIT_TIMEOUT;
		ccreq->load_end.refusers.ids |= ccreq->clients_wait;
		_log_err("Backend timeout validating txn-id: %" PRIu64 " waiting: 0x%" PRIx64
			 " aborting commit",
			 txn_req->txn->txn_id, ccreq->clients_wait);
		if (ccreq->init)
			txn_cfg_start_event(ccreq->clients_wait, MGMT_BE_START_LATE, NULL);
		txn_finish_commit(ccreq, MGMTD_INTERNAL_ERROR,
				  "Some backend clients taking too long to validate the changes.");
	} else {
		_log_warn("Backend timeout applying txn-id: %" PRIu64 " waiting: 0x%" PRIx64
			  ", applying commit",
			  txn_req->txn->txn_id, ccreq->clients_wait);
		txn_cfg_apply_ends(ccreq,
				   "did not apply the changes in time, it gets running when it connects again");
	}
}

bool txn_cfg_end_apply(struct mgmt_txn *txn)
{
	struct txn_req_commit *ccreq = txn_txn_req_commit(txn);

	if (!ccreq || ccreq->phase != MGMTD_COMMIT_PHASE_APPLY_CFG)
		return false;
	_log_warn("mgmtd ends while txn-id: %" PRIu64 " applies, waiting: 0x%" PRIx64
		  ", applying commit",
		  txn->txn_id, ccreq->clients_wait);
	txn_cfg_apply_ends(ccreq, "had not applied the changes when mgmtd ended");
	return true;
}

/*
 * Given a list of config changes, make backend client messages and send them. Also
 * apply any mgmtd specific config as well.
 */
static int txn_cfg_send_config_changes(struct txn_req_commit *ccreq,
				       struct nb_config_cbs *cfg_chgs, uint64_t init_client_mask)
{
	int ret;

	if (mm->perf_stats_en)
		gettimeofday(&ccreq->stats.prep_cfg_start, NULL);

	ret = txn_cfg_make_and_send_cfg_req(ccreq, cfg_chgs, init_client_mask);
	nb_config_diff_del_changes(cfg_chgs);
	return ret;
}

/* ================================== */
/* APIs for Backend Clients (daemons) */
/* ================================== */

/* ------------------------------------ */
/* Handle Messages From Backend Clients */
/* ------------------------------------ */

/*
 * What mgmtd holds under @txn_id for @adapter, and the commit it is when
 * there is one with the backend in it (@ccreq).
 */
static enum mgmt_be_reply_txn txn_cfg_reply_state(uint64_t txn_id,
						  struct mgmt_be_client_adapter *adapter,
						  struct txn_req_commit **ccreq)
{
	struct mgmt_txn *txn = txn_lookup(txn_id);
	bool waited;

	*ccreq = NULL;
	if (!txn)
		return MGMT_BE_REPLY_TXN_NONE;
	if (txn->type == MGMTD_TXN_TYPE_CONFIG)
		*ccreq = txn_txn_req_commit(txn);
	if (!*ccreq || !IS_IDBIT_SET((*ccreq)->clients, adapter->id)) {
		*ccreq = NULL;
		return MGMT_BE_REPLY_TXN_OTHER;
	}
	waited = IS_IDBIT_SET((*ccreq)->clients_wait, adapter->id);
	if ((*ccreq)->phase == MGMTD_COMMIT_PHASE_SEND_CFG)
		return waited ? MGMT_BE_REPLY_TXN_VALIDATE_WAIT : MGMT_BE_REPLY_TXN_VALIDATE_DONE;
	return waited ? MGMT_BE_REPLY_TXN_APPLY_WAIT : MGMT_BE_REPLY_TXN_APPLY_DONE;
}

/*
 * A reply of @kind from @adapter for @txn_id: the commit that takes it, or
 * NULL when it is dropped, the backend's connection reset where it broke the
 * protocol (mgmt_be_reply_decide()).
 *
 * NOTE: can disconnect (and delete) the backend.
 */
static struct txn_req_commit *txn_cfg_reply_check(uint64_t txn_id,
						  struct mgmt_be_client_adapter *adapter,
						  enum mgmt_be_reply_kind kind)
{
	struct txn_req_commit *ccreq;
	enum mgmt_be_reply_txn state = txn_cfg_reply_state(txn_id, adapter, &ccreq);
	struct mgmt_be_reply_answer answer;

	answer = mgmt_be_reply_decide(kind, state, txn_id,
				      mgmt_be_reply_ended_ids(&adapter->ended_txns),
				      adapter->ended_txns.count);
	mgmt_be_reply_ended_ack(&adapter->ended_txns, answer.acked);

	switch (answer.verdict) {
	case MGMT_BE_REPLY_TAKE:
		return ccreq;
	case MGMT_BE_REPLY_LATE:
		_dbg("%s from '%s' for txn-id: %" PRIu64 " that mgmtd ended, dropped",
		     mgmt_be_reply_kind_name(kind), adapter->name, txn_id);
		return NULL;
	case MGMT_BE_REPLY_STRAY:
		_log_err("%s from '%s' for txn-id: %" PRIu64 " that mgmtd does not know, dropped",
			 mgmt_be_reply_kind_name(kind), adapter->name, txn_id);
		return NULL;
	case MGMT_BE_REPLY_RESET:
		break;
	}
	_log_err("%s from '%s' for txn-id: %" PRIu64 " %s, resetting connection",
		 mgmt_be_reply_kind_name(kind), adapter->name, txn_id,
		 mgmt_be_reply_txn_name(state));
	mgmt_be_adapter_drop(adapter, "its answer fits no commit that mgmtd sent it");
	return NULL;
}

/*
 * Handle CFG_REQ reply from backend client adapter. This is the only point of
 * failure that is expected in the config commit process; it is where the
 * backend client can report validation or prepare errors.
 *
 * NOTE: can disconnect (and delete) the backend.
 */
static void txn_cfg_handle_cfg_reply(struct txn_req_commit *ccreq, bool success,
				     const char *error_if_any,
				     struct mgmt_be_client_adapter *adapter)
{
	if (success)
		_dbg("CFG_REPLY from '%s'", adapter->name);
	else {
		_log_err("CFG_REQ to '%s' failed err: %s", adapter->name, error_if_any ?: "None");
		/* its refusal is its answer: nothing more comes from it for the commit */
		UNSET_IDBIT(ccreq->clients_wait, adapter->id);
		ccreq->load_end.prepare = MGMT_LOAD_COMMIT_REFUSED;
		SET_IDBIT(ccreq->load_end.refusers.ids, adapter->id);
		if (ccreq->init)
			mgmt_be_adapter_start_event(adapter, MGMT_BE_START_REFUSED, error_if_any);
		txn_finish_commit(ccreq, MGMTD_VALIDATION_ERROR,
				  error_if_any ?: "config validation failed by backend daemon");
		return;
	}

	txn_cfg_adapter_acked(ccreq, adapter);
}

/*
 * NOTE: can disconnect (and delete) the backend.
 */
void mgmt_txn_handle_cfg_reply(uint64_t txn_id, struct mgmt_be_client_adapter *adapter)
{
	struct txn_req_commit *ccreq = txn_cfg_reply_check(txn_id, adapter, MGMT_BE_REPLY_CFG);

	if (ccreq)
		txn_cfg_handle_cfg_reply(ccreq, true, NULL, adapter);
}

/*
 * NOTE: can disconnect (and delete) the backend.
 */
void mgmt_txn_handle_cfg_apply_reply(uint64_t txn_id, struct mgmt_be_client_adapter *adapter,
				     const char *errmsg)
{
	struct txn_req_commit *ccreq = txn_cfg_reply_check(txn_id, adapter, MGMT_BE_REPLY_APPLY);

	if (!ccreq)
		return;

	txn_cfg_add_info(ccreq, adapter->name, errmsg);
	if (errmsg && errmsg[0]) {
		SET_IDBIT(ccreq->load_end.problems.ids, adapter->id);
		txn_cfg_apply_problem(ccreq, MGMT_LOAD_APPLY_ERROR);
		if (ccreq->init)
			mgmt_be_adapter_start_event(adapter, MGMT_BE_START_TROUBLE, errmsg);
	}
	txn_cfg_adapter_acked(ccreq, adapter);
}

/*
 * An error from @adapter for the commit of @txn_id: its refusal of the
 * CFG_REQ (validation or preparation).
 *
 * NOTE: can disconnect (and delete) the backend.
 */
void txn_cfg_handle_error(uint64_t txn_id, struct mgmt_be_client_adapter *adapter,
			  const char *errstr)
{
	struct txn_req_commit *ccreq = txn_cfg_reply_check(txn_id, adapter,
							   MGMT_BE_REPLY_CFG_ERROR);

	if (ccreq)
		txn_cfg_handle_cfg_reply(ccreq, false, errstr, adapter);
}

/* ----------------------------------- */
/* Backend Client Connect / Disconnect */
/* ----------------------------------- */

int txn_cfg_be_client_connect(struct mgmt_be_client_adapter *adapter)
{
	struct nb_config_cbs adapter_cfgs;
	struct mgmt_txn *txn;
	struct txn_req_commit *ccreq;
	struct mgmt_ds_ctx *ds_ctx;

	ds_ctx = mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_RUNNING);
	assert(ds_ctx);

	/* We don't send configs to ourselves we already have them */
	if (adapter->id == MGMTD_BE_CLIENT_ID_MGMTD) {
		_dbg("Not sending initial config to myself");
		return 0;
	}

	/*
	 * A CONFIG transaction to push the configuration to the backend. It
	 * holds running with the first configurations in parallel to it
	 * (txn_init_hold()) until it ends (txn_finish_commit()).
	 */
	txn = txn_create(MGMTD_TXN_TYPE_CONFIG);
	if (!txn_init_hold()) {
		_log_warn("Unable to lock DS:%s for init config of BE client '%s' will retry",
			  mgmt_ds_id2name(MGMTD_DS_RUNNING), adapter->name);
		TXN_DECREF(txn);
		return -1;
	}

	/* Get config for this single backend client */
	adapter_cfgs = mgmt_be_adapter_get_config(adapter, mgmt_ds_get_nb_config(ds_ctx));
	if (RB_EMPTY(nb_config_cbs, &adapter_cfgs)) {
		txn_init_release();
		TXN_DECREF(txn);
		/* nothing to wait for: the backend has its (empty) config */
		mgmt_be_adapter_send_cfg_init_done(adapter);
		return 0;
	}

	_dbg("Created initial txn-id: %" PRIu64 " for BE client '%s'", txn->txn_id,
	     adapter->name);

	/*
	 * Set the changeset for transaction to commit and trigger the
	 * commit request.
	 */
	ccreq = txn_req_commit_alloc(txn, 0);
	ccreq->src_ds_id = MGMTD_DS_NONE;
	ccreq->src_ds_ctx = 0;
	ccreq->dst_ds_id = MGMTD_DS_RUNNING;
	ccreq->dst_ds_ctx = ds_ctx;
	ccreq->validate_only = false;
	ccreq->abort = false;
	ccreq->init = true;

	/*
	 * Apply the initial changes.
	 */
	mgmt_be_adapter_start_event(adapter, MGMT_BE_START_SENT, NULL);
	return txn_cfg_send_config_changes(ccreq, &adapter_cfgs, IDBIT_MASK(adapter->id));
}

/*
 * A backend of the commit is lost: it went away, or the request of the
 * current phase could not be sent to it. Unless mgmtd waits for its reply in
 * the current phase, the commit goes on without it: it gets running when it
 * connects again. Lost while mgmtd waits for its reply:
 *
 * SEND-CFG: it never validated the changes, so the commit fails here and
 * nothing is applied, as when it refuses them.
 *
 * APPLY-CFG: the changes are validated and the other backends apply them,
 * so running takes them as when the apply times out. The answer notes that
 * the backend went, it gets running when it connects again.
 *
 * The caller goes on with the commit for one reply fewer, unless this
 * returns true: then the commit is answered and freed.
 *
 * NOTE: can disconnect (and delete) backends.
 */
static bool txn_cfg_backend_lost(struct txn_req_commit *ccreq,
				 struct mgmt_be_client_adapter *adapter)
{
	uint64_t txn_id = ccreq->req.txn->txn_id;
	bool validated = IS_IDBIT_SET(ccreq->clients, adapter->id) &&
			 !IS_IDBIT_SET(ccreq->proposed, adapter->id);
	char errmsg[BUFSIZ];

	UNSET_IDBIT(ccreq->clients, adapter->id);
	UNSET_IDBIT(ccreq->proposed, adapter->id);
	if (!IS_IDBIT_SET(ccreq->clients_wait, adapter->id)) {
		if (validated && ccreq->phase == MGMTD_COMMIT_PHASE_SEND_CFG) {
			/* what it validated it does not apply: running reaches it later */
			_log_warn("Backend '%s' went away after it validated txn-id: %" PRIu64,
				  adapter->name, txn_id);
			txn_cfg_add_info(ccreq, adapter->name,
					 "went away after it validated the changes, it gets running when it connects again");
			ccreq->load_end.lost_validated = true;
			SET_IDBIT(ccreq->load_end.problems.ids, adapter->id);
		}
		return false;
	}
	UNSET_IDBIT(ccreq->clients_wait, adapter->id);

	switch (ccreq->phase) {
	case MGMTD_COMMIT_PHASE_SEND_CFG:
		ccreq->load_end.prepare = MGMT_LOAD_COMMIT_LOST;
		SET_IDBIT(ccreq->load_end.refusers.ids, adapter->id);
		_log_err("Backend '%s' went away before it validated txn-id: %" PRIu64
			 ", aborting commit",
			 adapter->name, txn_id);
		snprintfrr(errmsg, sizeof(errmsg), "%s went away before it validated the changes",
			   adapter->name);
		txn_finish_commit(ccreq, MGMTD_INTERNAL_ERROR, errmsg);
		return true;
	case MGMTD_COMMIT_PHASE_APPLY_CFG:
		_log_warn("Backend '%s' went away before it applied txn-id: %" PRIu64,
			  adapter->name, txn_id);
		txn_cfg_add_info(ccreq, adapter->name,
				 "went away before it applied the changes, it gets running when it connects again");
		SET_IDBIT(ccreq->load_end.problems.ids, adapter->id);
		txn_cfg_apply_problem(ccreq, MGMT_LOAD_APPLY_LOST);
		break;
	case MGMTD_COMMIT_PHASE_FINISH:
		break;
	}
	return false;
}

/*
 * The backends of @lost could not be sent the request of the current phase,
 * which mgmtd waits for (clients_wait). Each is lost as one that went away
 * while mgmtd waited for its reply, and its connection is reset. The reset
 * comes after the loss, so a disconnect that calls back into the commit, now
 * or later, finds the backend out of it. Once a loss answered the commit,
 * the cleanup of the commit took the other backends out of it. Returns true
 * when a loss answered and freed the commit.
 */
static bool txn_cfg_unsent_lost(struct txn_req_commit *ccreq, uint64_t lost)
{
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;
	bool ended = false;

	FOREACH_BE_ADAPTER_BITS (id, adapter, lost) {
		if (!ended)
			ended = txn_cfg_backend_lost(ccreq, adapter);
		msg_conn_disconnect(adapter->conn, false);
	}
	return ended;
}

/*
 * A backend of the commit went away, see txn_cfg_backend_lost().
 *
 * NOTE: can disconnect (and delete) backends.
 */
/* static */ void txn_cfg_txn_be_client_disconnect(struct mgmt_txn *txn,
						   struct mgmt_be_client_adapter *adapter)
{
	struct txn_req_commit *ccreq = txn_txn_req_commit(txn);
	bool waited;

	if (!ccreq)
		return;

	waited = IS_IDBIT_SET(ccreq->clients_wait, adapter->id);
	if (txn_cfg_backend_lost(ccreq, adapter) || !waited)
		return;
	txn_cfg_adapter_acked(ccreq, NULL);
}

/* ================================================ */
/* APIs for Frontend Clients (vtysh, restconf, ...) */
/* ================================================ */

/*
 * Prepare and send config changes by comparing the source and destination
 * datastores.
 */
static int txn_get_config_changes(struct txn_req_commit *ccreq, struct nb_config_cbs *cfg_chgs)
{
	struct nb_config *nb_config;
	struct txn_req *txn_req = &ccreq->req;
	int ret = 0;

	if (ccreq->src_ds_id != MGMTD_DS_CANDIDATE) {
		return txn_set_config_error(txn_req, MGMTD_INVALID_PARAM,
					    "Source DS cannot be any other than CANDIDATE!");
	}

	if (ccreq->dst_ds_id != MGMTD_DS_RUNNING) {
		return txn_set_config_error(txn_req, MGMTD_INVALID_PARAM,
					    "Destination DS cannot be any other than RUNNING!");
	}

	if (!ccreq->src_ds_ctx) {
		return txn_set_config_error(txn_req, MGMTD_INVALID_PARAM,
					    "No such source datastore!");
	}

	if (!ccreq->dst_ds_ctx) {
		return txn_set_config_error(txn_req, MGMTD_INVALID_PARAM,
					    "No such destination datastore!");
	}

	if (ccreq->abort) {
		/*
		 * This is a commit abort request. Return back success.
		 * The reply routing special cases abort, this isn't pretty,
		 * fix in later cleanup.
		 */
		return txn_set_config_error(txn_req, MGMTD_SUCCESS, "commit abort");
	}

	nb_config = mgmt_ds_get_nb_config(ccreq->src_ds_ctx);
	if (!nb_config) {
		return txn_set_config_error(txn_req, MGMTD_INTERNAL_ERROR,
					    "Unable to retrieve Commit DS Config Tree!");
	}

	/*
	 * What running becomes: the modules of the commit's engines from the
	 * candidate, the others as they are in running. A change of another
	 * engine in the candidate is neither committed nor validated here. A
	 * load brought its own target: the candidate is not read.
	 */
	if (!ccreq->load) {
		assert(!ccreq->target);
		ccreq->target = nb_config_dup_engines(mgmt_ds_get_nb_config(ccreq->dst_ds_ctx),
						      nb_config, ccreq->engines);
	}
	nb_config = ccreq->target;

	/*
	 * Validate YANG contents of the target and get the diff
	 * between destination DS contents and the target.
	 */
	char err_buf[BUFSIZ] = { 0 };

	ret = nb_candidate_validate_yang(nb_config, true, err_buf, sizeof(err_buf) - 1);
	if (ret != NB_OK) {
		if (strncmp(err_buf, " ", strlen(err_buf)) == 0)
			strlcpy(err_buf, "Validation failed", sizeof(err_buf));
		return txn_set_config_error(txn_req, MGMTD_VALIDATION_ERROR, err_buf);
	}
	ccreq->load_end.valid = true;

	nb_config_diff(mgmt_ds_get_nb_config(ccreq->dst_ds_ctx), nb_config, cfg_chgs);
	if (RB_EMPTY(nb_config_cbs, cfg_chgs)) {
		return txn_set_config_error(txn_req, MGMTD_NO_CFG_CHANGES,
					    "No changes found to be committed!");
	}
	ccreq->load_end.changed = true;

	/*
	 * Cross-tree checks of the modules mgmtd hands to backends, before
	 * any backend sees the change: a commit, proposed.
	 */
	ret = nb_candidate_validate_modules(NULL, nb_config, cfg_chgs, err_buf,
					    sizeof(err_buf) - 1);
	if (ret != NB_OK) {
		nb_config_diff_del_changes(cfg_chgs);
		ccreq->load_end.valid = false;
		return txn_set_config_error(txn_req, MGMTD_VALIDATION_ERROR, err_buf);
	}
	return 0;
}

/**
 * mgmt_txn_send_commit_config_req() - Send a commit config request
 * @txn_id - A config TXN which must exist.
 *
 * Return: -1 on setup failure -- should immediately handle error, Otherwise 0
 * and will reply to session with any downstream error.
 */
/* The commit's changes to the backends, or its end at once */
static void txn_cfg_start(struct txn_req_commit *ccreq)
{
	struct nb_config_cbs changes = { 0 };
	int ret;

	ret = txn_get_config_changes(ccreq, &changes);
	if (ret == 0)
		ret = txn_cfg_send_config_changes(ccreq, &changes, 0);
	if (ret)
		txn_finish_commit(ccreq, ccreq->req.error, ccreq->req.err_info);
}

void mgmt_txn_send_commit_config_req(uint64_t txn_id, uint64_t req_id, enum mgmt_ds_id src_ds_id,
				     struct mgmt_ds_ctx *src_ds_ctx, enum mgmt_ds_id dst_ds_id,
				     struct mgmt_ds_ctx *dst_ds_ctx, unsigned int engines,
				     bool validate_only, bool abort, bool implicit, bool unlock,
				     bool record, struct mgmt_edit_req *edit)
{
	struct mgmt_txn *txn;
	struct txn_req_commit *ccreq;

	txn = txn_lookup(txn_id);
	assert(txn && txn->type == MGMTD_TXN_TYPE_CONFIG);

	/* Only one outstanding commit request per txn */
	assert(txn_txn_req_commit(txn) == NULL);

	ccreq = txn_req_commit_alloc(txn, req_id);

	/* the caller had mgmt_owner admit the commit as its op */
	assert(mgmt_ds_owner()->op.txn == txn->txn_id);
	ccreq->op = true;

	ccreq->src_ds_id = src_ds_id;
	ccreq->src_ds_ctx = src_ds_ctx;
	ccreq->dst_ds_id = dst_ds_id;
	ccreq->dst_ds_ctx = dst_ds_ctx;
	ccreq->validate_only = validate_only;
	ccreq->abort = abort;
	ccreq->implicit = implicit;  /* this is only true iff edit */
	ccreq->unlock_info = unlock; /* this is true for implicit commit in front-end */
	ccreq->record = record;
	ccreq->engines = engines;
	ccreq->edit = edit;
	txn_cfg_start(ccreq);
}

void mgmt_txn_send_load_commit(uint64_t txn_id, uint64_t req_id, struct nb_config *target,
			       unsigned int engines, const struct mgmt_txn_load_hooks *hooks)
{
	struct mgmt_txn *txn = txn_lookup(txn_id);
	struct txn_req_commit *ccreq;

	assert(txn && txn->type == MGMTD_TXN_TYPE_CONFIG && !txn_txn_req_commit(txn));
	assert(target && hooks);

	ccreq = txn_req_commit_alloc(txn, req_id);
	/* the load had mgmt_owner admit it as its op, of origin LOAD */
	assert(mgmt_ds_owner()->op.txn == txn_id);
	ccreq->op = true;
	ccreq->src_ds_id = MGMTD_DS_CANDIDATE;
	ccreq->src_ds_ctx = mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE);
	ccreq->dst_ds_id = MGMTD_DS_RUNNING;
	ccreq->dst_ds_ctx = mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_RUNNING);
	ccreq->record = true;
	ccreq->engines = engines;
	ccreq->target = target;
	ccreq->load = hooks;
	txn_cfg_start(ccreq);
}
