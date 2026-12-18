// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * November 15 2025, Christian Hopps <chopps@labn.net>
 *
 * Copyright (c) 2025, LabN Consulting, L.L.C.
 *
 */

#include <zebra.h>

#include <sys/stat.h>

#include <libyang/libyang.h>
#include <libyang/version.h>
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/command.h"
#include "lib/lib_vty.h"
#include "lib/model_driven.h"
#include "lib/northbound_cli.h"
#include "lib/vty.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_conf_files.h"
#include "mgmtd/mgmt_fe_adapter.h"
#include "mgmtd/mgmt_load_rx.h"
#include "mgmtd/mgmt_startup.h"
#include "lib/mgmt_backends.h"

#define _dbg		    debug_fe_client
#define _log_err	    log_err_fe_client
#define _log_warn(fmt, ...) zlog_warn("FE-CLIENT: %s: WARNING: " fmt, __func__, ##__VA_ARGS__)

/* static */ struct mgmt_fe_client *mgmt_fe_client;
static bool mgmt_fe_connected;

static uint64_t mgmt_client_id_next;

/* the daemons whose files mgmtd reads at its start (python/mgmt_backends.py) */
char const *const mgmt_daemons[] = { MGMT_OWNED_DAEMONS };
uint mgmt_daemons_count = array_size(mgmt_daemons);


/* ================= */
/* Utility Functions */
/* ================= */

static bool vty_mgmt_fe_enabled(void)
{
	return mgmt_fe_client && mgmt_fe_connected;
}

static void fe_client_set_vty_callbacks(bool connected);
static int vty_mgmt_send_lockds_req(struct vty *vty, enum mgmt_ds_id ds_id, enum cli_engine engine,
				    bool lock, bool scok);

/* Whether the session of vty holds the lock of engine on ds_id (mgmt_owner's). */
static bool vty_mgmt_holds(struct vty *vty, enum mgmt_ds_id ds_id, enum cli_engine engine)
{
	return vty->mgmt_session_id && mgmt_ds_holder(ds_id, engine) == vty->mgmt_session_id;
}

/* The UNLOCK is answered in the same call (short-circuit). */
static int vty_mgmt_unlock_inline(struct vty *vty, enum mgmt_ds_id ds_id, enum cli_engine engine)
{
	assert(vty_mgmt_holds(vty, ds_id, engine));
	(void)vty_mgmt_send_lockds_req(vty, ds_id, engine, false, true);
	return vty_mgmt_holds(vty, ds_id, engine) ? -1 : 0;
}

void vty_mgmt_resume_response(struct vty *vty, int ret)
{
	if (!vty->mgmt_req_pending_cmd) {
		zlog_err("vty resume response called without mgmt_req_pending_cmd");
		return;
	}

	debug_fe_client("resuming CLI cmd after %s on vty session-id: %" PRIu64 " with '%s'",
			vty->mgmt_req_pending_cmd, vty->mgmt_session_id,
			ret == CMD_SUCCESS ? "success" : "failed");

	vty->mgmt_req_pending_cmd = NULL;
	if (ret != CMD_SUCCESS)
		vty_mgmt_load_fail(vty);

	vty_resume_response(vty, ret);
}

/* ======================================================= */
/* The start of the configuration.                        */
/* ======================================================= */

/* Whether path is proven absent: an open that failed for another cause is no absence. */
static bool mgmt_config_absent(const char *path)
{
	struct stat st;

	return stat(path, &st) && (errno == ENOENT || errno == ENOTDIR);
}

/*
 * The per-daemon files of the daemons mgmtd holds and of mgmtd itself: none
 * is read, the configuration of the router is frr.conf. Beside frr.conf they
 * are named in a warning, without it the start fails and names them
 * (mgmt_conf_files.h).
 */
static void mgmt_conf_files_check(void)
{
	const char *pathspace = mgmt_daemon_info->pathspace;
	char dir[PATH_MAX];
	char path[PATH_MAX];
	char found[8 * PATH_MAX];
	bool exists[array_size(mgmt_daemons) + 1];
	size_t count = 0, index;
	bool frr_conf;

	/* the directory of the files as the daemons and vtysh name it (lib/libfrr.c) */
	snprintfrr(dir, sizeof(dir), "%s%s%s", frr_sysconfdir, pathspace ? pathspace : "",
		   pathspace ? "/" : "");
	found[0] = '\0';
	for (index = 0; index <= array_size(mgmt_daemons); index++) {
		snprintfrr(path, sizeof(path), "%s%s.conf", dir,
			   index < array_size(mgmt_daemons) ? mgmt_daemons[index] : "mgmtd");
		exists[count] = !mgmt_config_absent(path);
		if (exists[count]) {
			if (found[0])
				strlcat(found, ", ", sizeof(found));
			strlcat(found, path, sizeof(found));
		}
		count++;
	}
	snprintfrr(path, sizeof(path), "%s%s", dir, INTEGRATE_DEFAULT_CONFIG);
	frr_conf = !mgmt_config_absent(path);

	switch (mgmt_conf_files_verdict(frr_conf, exists, count)) {
	case MGMT_CONF_FILES_NONE:
		break;
	case MGMT_CONF_FILES_IGNORED:
		zlog_warn("mgmtd: not read, the configuration is %s alone: %s", path, found);
		break;
	case MGMT_CONF_FILES_REFUSED:
		zlog_err("mgmtd: per-daemon configuration files are not read, move their configuration into %s: %s",
			 path, found);
		fprintf(stderr,
			"mgmtd: per-daemon configuration files are not read, move their configuration into %s: %s\n",
			path, found);
		exit(1);
	}
}


/*
 * The start of mgmtd's configuration: it reads no file, frr.conf is loaded
 * by vtysh. A start that finds per-daemon files and no frr.conf ends here.
 */
static void mgmt_config_read_in(struct event *event)
{
	struct mgmt_owner_event read_done = { .type = MGMT_OWNER_READ_DONE };
	struct mgmt_owner_answer answer;
	bool complete;

	if (vty_mgmt_fe_enabled()) {
		mgmt_conf_files_check();
		complete = true;
		/* mgmt_owner admits others now, before the backends are let go */
		mgmt_ds_owner_step(&read_done, &answer, NULL);
		mgmt_startup_files_read(complete);
	} else {
		zlog_warn("%s: no connection to front-end server, retry in 1s", __func__);
		event_add_timer(mm->master, mgmt_config_read_in, NULL, 1,
				&mgmt_daemon_info->read_in);
	}
}

static ssize_t vty_mgmt_libyang_print(void *user_data, const void *buf, size_t count)
{
	struct vty *vty = user_data;

	vty_out(vty, "%.*s", (int)count, (const char *)buf);
	return count;
}

static void vty_out_yang_error(struct vty *vty, LYD_FORMAT format, const struct ly_err_item *ei)
{
	bool have_apptag = ei->apptag && ei->apptag[0] != 0;
	bool have_path = ei->data_path && ei->data_path[0] != 0;
	bool have_msg = ei->msg && ei->msg[0] != 0;
	const char *severity = NULL;
	const char *evalid = NULL;
	const char *ecode = NULL;
	LY_ERR err = ei->err;

	if (ei->level == LY_LLERR)
		severity = "error";
	else if (ei->level == LY_LLWRN)
		severity = "warning";

	ecode = ly_strerrcode(err);
	if (err == LY_EVALID && ei->vecode != LYVE_SUCCESS)
		evalid = ly_strvecode(ei->vecode);

	switch (format) {
	case LYD_XML:
		vty_out(vty, "<rpc-error xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">");
		vty_out(vty, "<error-type>application</error-type>");
		if (severity)
			vty_out(vty, "<error-severity>%s</error-severity>", severity);
		if (ecode)
			vty_out(vty, "<error-code>%s</error-code>", ecode);
		if (evalid)
			vty_out(vty, "<error-validation>%s</error-validation>\n", evalid);
		if (have_path)
			vty_out(vty, "<error-path>%s</error-path>\n", ei->data_path);
		if (have_apptag)
			vty_out(vty, "<error-app-tag>%s</error-app-tag>\n", ei->apptag);
		if (have_msg)
			vty_out(vty, "<error-message>%s</error-message>\n", ei->msg);

		vty_out(vty, "</rpc-error>");
		break;
	case LYD_JSON:
		vty_out(vty, "{ \"error-type\": \"application\"");
		if (severity)
			vty_out(vty, ", \"error-severity\": \"%s\"", severity);
		if (ecode)
			vty_out(vty, ", \"error-code\": \"%s\"", ecode);
		if (evalid)
			vty_out(vty, ", \"error-validation\": \"%s\"", evalid);
		if (have_path)
			vty_out(vty, ", \"error-path\": \"%s\"", ei->data_path);
		if (have_apptag)
			vty_out(vty, ", \"error-app-tag\": \"%s\"", ei->apptag);
		if (have_msg)
			vty_out(vty, ", \"error-message\": \"%s\"", ei->msg);

		vty_out(vty, "}");
		break;
	case LYD_UNKNOWN:
	case LYD_LYB:
	case LYD_CBOR:
	default:
		vty_out(vty, "%% error");
		if (severity)
			vty_out(vty, " severity: %s", severity);
		if (evalid)
			vty_out(vty, " invalid: %s", evalid);
		if (have_path)
			vty_out(vty, " path: %s", ei->data_path);
		if (have_apptag)
			vty_out(vty, " app-tag: %s", ei->apptag);
		if (have_msg)
			vty_out(vty, " msg: %s", ei->msg);
		break;
	}
}

static uint vty_out_yang_errors(struct vty *vty, LYD_FORMAT format)
{
	const struct ly_err_item *ei = ly_err_first(ly_native_ctx);
	uint count;

	if (!ei)
		return 0;

	if (format == LYD_JSON)
		vty_out(vty, "\"ietf-restconf:errors\": [ ");

	for (count = 0; ei; count++, ei = ei->next) {
		if (count)
			vty_out(vty, ", ");
		vty_out_yang_error(vty, format, ei);
	}

	if (format == LYD_JSON)
		vty_out(vty, " ]");

	ly_err_clean(ly_native_ctx, NULL);

	return count;
}


static int vty_mgmt_handle_error_reply(struct mgmt_fe_client *client, uintptr_t user_data,
				       uint64_t client_id, uint64_t session_id,
				       uintptr_t session_ctx, uint64_t req_id, int error,
				       const char *errstr)
{
	struct vty *vty = (struct vty *)session_ctx;
	const char *cname = mgmt_fe_client_name(client);

	if (!vty->mgmt_req_pending_cmd) {
		debug_fe_client("Error with no pending command: %d returned for client %s 0x%" PRIx64
				" session-id %" PRIu64 " req-id %" PRIu64 " error-str %s",
				error, cname, client_id, session_id, req_id, errstr);
		vty_out(vty, "%% Error %d from MGMTD for %s with no pending command: %s\n", error,
			cname, errstr);
		return CMD_WARNING;
	}

	debug_fe_client("Error %d returned for client %s 0x%" PRIx64 " session-id %" PRIu64
			" req-id %" PRIu64 "error-str %s",
			error, cname, client_id, session_id, req_id, errstr);

	vty_out(vty, "%% %s (for %s, client %s)\n", errstr, vty->mgmt_req_pending_cmd, cname);

	vty_mgmt_resume_response(vty, error ? CMD_WARNING : CMD_SUCCESS);

	return 0;
}

/* =================================== */
/* Mgmtd Frontend Client Functionality */
/* =================================== */

/* ------- */
/* Locking */
/* ------- */

static int vty_mgmt_send_lockds_req(struct vty *vty, enum mgmt_ds_id ds_id, enum cli_engine engine,
				    bool lock, bool scok)
{
	assert(mgmt_fe_client);
	assert(vty->mgmt_session_id);

	vty->mgmt_req_id++;
	if (mgmt_fe_send_lockds_req(mgmt_fe_client, vty->mgmt_session_id, vty->mgmt_req_id, ds_id,
				    engine, lock, scok)) {
		zlog_err("Failed sending %sLOCK-DS-REQ req-id %" PRIu64, lock ? "" : "UN",
			 vty->mgmt_req_id);
		vty_out(vty, "Failed to send %sLOCK-DS-REQ to MGMTD!\n", lock ? "" : "UN");
		return -1;
	}

	if (!scok)
		vty->mgmt_req_pending_cmd = "MESSAGE_LOCKDS_REQ";

	return 0;
}

static void vty_mgmt_handle_lock_ds_reply(struct mgmt_fe_client *client, uintptr_t usr_data,
					  uint64_t client_id, uintptr_t session_id,
					  uintptr_t session_ctx, uint64_t req_id, bool lock_ds,
					  bool success, enum mgmt_ds_id ds_id,
					  enum cli_engine engine, char *errmsg_if_any)
{
	struct vty *vty;
	bool is_short_circuit = mgmt_fe_client_current_msg_short_circuit(client);

	vty = (struct vty *)session_ctx;

	assert(engine < CLI_ENGINE_COUNT);
	if (!success)
		zlog_err("%socking for DS %u engine %s failed, Err: '%s' vty %p",
			 lock_ds ? "L" : "Unl", ds_id, cli_engine_name(engine), errmsg_if_any, vty);
	else {
		debug_fe_client("%socked DS %u engine %s successfully", lock_ds ? "L" : "Unl",
				ds_id, cli_engine_name(engine));
	}

	if (!is_short_circuit && vty->mgmt_req_pending_cmd) {
		assert(!strcmp(vty->mgmt_req_pending_cmd, "MESSAGE_LOCKDS_REQ"));
		vty_mgmt_resume_response(vty, success ? CMD_SUCCESS : CMD_WARNING);
	}
}

/* ------------------------------------------------ */
/* "Send" Config Data -- actually just edits inline */
/* ------------------------------------------------ */

void vty_mgmt_refuse_op(struct vty *vty, const struct mgmt_owner_answer *answer)
{
	const char *ds;
	const char *holder;
	char buf[80];

	/*
	 * The texts of the LOCKs the operation replaced: the datastore of the
	 * cell the owner found held (running while the first configurations
	 * hold it, else the candidate), and the holder the owner names.
	 */
	ds = mgmt_ds_id2name(mgmt_ds_holder_ds(answer, answer->holder == MGMT_OWNER_HOLDER_INIT
							       ? MGMTD_DS_RUNNING
							       : MGMTD_DS_CANDIDATE));
	holder = mgmt_ds_holder_text(answer, buf, sizeof(buf));
	if (holder)
		vty_out(vty, "%% could not lock %s DS: held by %s\n", ds, holder);
	else
		vty_out(vty, "%% could not lock %s DS\n", ds);
}

void vty_mgmt_refuse_part(struct vty *vty, const char *part, const struct mgmt_owner_answer *answer)
{
	switch (answer->reason) {
	case MGMT_OWNER_DIRTY:
		vty_out(vty,
			"%% The candidate holds model-driven changes that are not committed, commit or discard them and load the file again\n");
		return;
	case MGMT_OWNER_REASON_NONE:
	case MGMT_OWNER_TERMINATING:
	case MGMT_OWNER_PROTOCOL:
	case MGMT_OWNER_NOT_HELD:
	case MGMT_OWNER_NOT_HOLDER:
	case MGMT_OWNER_OWN_OP:
	case MGMT_OWNER_OUT_OF_MASK:
	case MGMT_OWNER_NO_TXN:
		break;
	}
	vty_mgmt_refuse_op(vty, answer);
}

/* A command to stage for a later commit that mgmt_owner refused. */
static void vty_mgmt_refuse_staged(struct vty *vty, const struct mgmt_owner_answer *answer)
{
	char buf[80];

	switch (answer->holder) {
	case MGMT_OWNER_HOLDER_SESSION:
	case MGMT_OWNER_HOLDER_OP:
		vty_out(vty, "%% The legacy candidate is held by %s, the command is not staged\n",
			mgmt_ds_holder_text(answer, buf, sizeof(buf)));
		return;
	case MGMT_OWNER_HOLDER_NONE:
	case MGMT_OWNER_HOLDER_INIT:
	case MGMT_OWNER_HOLDER_READ:
		break;
	}
	if (answer->reason == MGMT_OWNER_NOT_HELD)
		vty_out(vty,
			"%% The legacy candidate is not locked by this session (configure terminal file-lock locks it), the command is not staged\n");
	else
		vty_mgmt_refuse_op(vty, answer);
}

/*
 * The changes of a command of the legacy CLI into the shared candidate,
 * asked of mgmt_owner before they are made. A command committed at once
 * (implicit_commit) takes the legacy parts of candidate and running it
 * does not hold, until its commit ends: they are its op's. A command staged
 * for a later commit needs the legacy part of the candidate held, the lock
 * of the configuration mode (configure terminal file-lock): the commit that
 * takes the command along is its holder's.
 *
 * compute, when given, enqueues the command's changes from what the
 * candidate holds (nb_cli_apply_computed_changes()): it runs once the edit
 * is admitted, so it reads a candidate no other writer holds. A command it
 * refuses ends the edit with no change.
 */
int vty_mgmt_send_config_data(struct vty *vty, const char *xpath_base, bool implicit_commit,
			      nb_cli_compute_cb compute, void *arg)
{
	const unsigned int legacy = CLI_ENGINE_BIT(CLI_ENGINE_LEGACY);
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_EDIT,
		.session = vty->mgmt_session_id,
		.origin = implicit_commit ? MGMT_OWNER_VTY_ONE : MGMT_OWNER_VTY_BATCH_EDIT,
		.engines = legacy,
	};
	struct mgmt_owner_event done = {
		.type = MGMT_OWNER_EDIT_DONE,
		.session = vty->mgmt_session_id,
	};
	struct mgmt_owner_answer answer;
	char err_buf[BUFSIZ];
	bool error = false;

	assert(vty->mgmt_client_id && vty->mgmt_session_id);
	mgmt_ds_owner_step(&event, &answer, NULL);
	if (answer.verdict != MGMT_OWNER_ADMIT) {
		if (implicit_commit)
			vty_mgmt_refuse_op(vty, &answer);
		else
			vty_mgmt_refuse_staged(vty, &answer);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (compute) {
		int ret = compute(vty, arg);

		if (ret == CMD_SUCCESS && nb_cli_refuse_mgmtd_owned(vty, xpath_base))
			ret = CMD_WARNING_CONFIG_FAILED;
		if (ret != CMD_SUCCESS) {
			mgmt_ds_owner_step(&done, &answer, NULL);
			return ret;
		}
	}

	nb_candidate_edit_config_changes(vty->candidate_config, vty->cfg_changes,
					 darr_len(vty->cfg_changes), xpath_base, false, err_buf,
					 sizeof(err_buf), &error);
	if (error) {
		/* none of the command's edits stayed in the candidate */
		vty_out(vty, "%% Couldn't apply changes: %s", err_buf);
		mgmt_ds_owner_step(&done, &answer, NULL);
		return CMD_WARNING_CONFIG_FAILED;
	}

	done.ok = true;
	done.changed = legacy;
	if (!implicit_commit) {
		mgmt_ds_owner_step(&done, &answer, NULL);
		return CMD_SUCCESS;
	}

	/* the command's op, started by its COMMIT */
	mgmt_fe_vty_op_step(vty->mgmt_session_id, &done, &answer, NULL);
	assert(answer.verdict == MGMT_OWNER_ADMIT);
	if (vty_mgmt_send_commit_config(vty, CLI_ENGINE_LEGACY, VTY_MGMT_COMMIT_ONE) < 0)
		return CMD_WARNING_CONFIG_FAILED;

	return CMD_SUCCESS;
}

int vty_mgmt_lock_candidate(struct vty *vty, enum cli_engine engine)
{
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_LOCK,
		.session = vty->mgmt_session_id,
		.ds = mgmt_ds_owner_id(MGMTD_DS_CANDIDATE),
		.engine = (enum mgmt_owner_engine)engine,
	};
	struct mgmt_owner_answer answer;

	if (vty_mgmt_holds(vty, MGMTD_DS_CANDIDATE, engine))
		return 0;

	/* asked of mgmt_owner here, so that the refusal names who holds it */
	mgmt_ds_owner_step(&event, &answer, NULL);
	if (answer.verdict != MGMT_OWNER_ADMIT) {
		vty_mgmt_refuse_op(vty, &answer);
		return -1;
	}
	return 0;
}

void vty_mgmt_unlock_for_change(struct vty *vty, enum cli_engine engine)
{
	if (vty_mgmt_holds(vty, MGMTD_DS_RUNNING, engine))
		vty_mgmt_unlock_inline(vty, MGMTD_DS_RUNNING, engine);
	if (vty_mgmt_holds(vty, MGMTD_DS_CANDIDATE, engine))
		vty_mgmt_unlock_inline(vty, MGMTD_DS_CANDIDATE, engine);
}

/* ------------- */
/* Commit Config */
/* ------------- */

int vty_mgmt_send_commit_config(struct vty *vty, enum cli_engine engine, enum vty_mgmt_commit kind)
{
	bool unlock = kind == VTY_MGMT_COMMIT_ONE || kind == VTY_MGMT_COMMIT_LOAD;

	if (!mgmt_fe_client || !vty->mgmt_session_id)
		return 0;

	/*
	 * An op of an origin only the vty knows is admitted already
	 * (mgmt_fe_vty_op_step()): its COMMIT starts it, at once
	 * (short-circuit). The parts of a load are commits of the session that
	 * holds every part they write, admitted by the frontend adapter.
	 */
	vty->mgmt_req_id++;
	if (mgmt_fe_send_commit_req(mgmt_fe_client, vty->mgmt_session_id, vty->mgmt_req_id,
				    MGMTD_DS_CANDIDATE, MGMTD_DS_RUNNING, engine,
				    kind == VTY_MGMT_VALIDATE, false, unlock,
				    kind == VTY_MGMT_COMMIT_ONE, true)) {
		zlog_err("Failed sending COMMIT-REQ req-id %" PRIu64, vty->mgmt_req_id);
		vty_out(vty, "Failed to send COMMIT-REQ to MGMTD!\n");
		/* the admitted op ends failed: what it staged goes */
		mgmt_fe_vty_op_unsent(vty->mgmt_session_id);
		return -1;
	}

	vty->mgmt_req_pending_cmd = "MESSAGE_COMMCFG_REQ";
	return 0;
}

static void vty_mgmt_handle_commit_config_reply(struct mgmt_fe_client *client, uintptr_t usr_data,
						uint64_t client_id, uintptr_t session_id,
						uintptr_t session_ctx, uint64_t req_id,
						bool success, enum mgmt_ds_id src_ds_id,
						enum mgmt_ds_id dst_ds_id, enum cli_engine engine,
						bool validate_only, bool unlock,
						const char *errmsg_if_any)
{
	struct vty *vty;

	vty = (struct vty *)session_ctx;

	if (!success) {
		zlog_err("COMMIT_CONFIG request for client 0x%" PRIx64 " failed, Error: '%s'",
			 client_id, errmsg_if_any ? errmsg_if_any : "Unknown");
		vty_out(vty, "%% Configuration failed.\n\n");
		if (errmsg_if_any)
			vty_out(vty, "%s\n", errmsg_if_any);
	} else {
		debug_fe_client("COMMIT_CONFIG request for client 0x%" PRIx64 " req-id %" PRIu64
				" was successfull%s%s",
				client_id, req_id, errmsg_if_any ? ": " : "", errmsg_if_any ?: "");
		if (errmsg_if_any)
			vty_out(vty, "%% Configuration applied with notes:\n%s\n", errmsg_if_any);
	}

	/*
	 * What the commit took is free again (the end of mgmt_owner's op). A
	 * failed part of a file load failed the load: it holds nothing from
	 * now on, another session works at once.
	 */
	vty_mgmt_resume_response(vty, success ? CMD_SUCCESS : CMD_WARNING_CONFIG_FAILED);
}

/* -------- */
/* Get Data */
/* -------- */

int vty_mgmt_send_get_data_req(struct vty *vty, uint8_t datastore, LYD_FORMAT result_type,
			       uint8_t flags, uint8_t defaults, const char *xpath)
{
	LYD_FORMAT intern_format = result_type;

	vty->mgmt_req_id++;

	if (mgmt_fe_send_get_data_req(mgmt_fe_client, vty->mgmt_session_id, vty->mgmt_req_id,
				      datastore, intern_format, flags, defaults, xpath)) {
		zlog_err("Failed to send GET-DATA to MGMTD session-id: %" PRIu64 " req-id %" PRIu64
			 ".",
			 vty->mgmt_session_id, vty->mgmt_req_id);
		vty_out(vty, "Failed to send GET-DATA to MGMTD!\n");
		return -1;
	}

	vty->mgmt_req_pending_cmd = "MESSAGE_GET_DATA_REQ";
	vty->mgmt_req_pending_data = result_type;

	return 0;
}

static int vty_mgmt_handle_get_tree_reply(struct mgmt_fe_client *client, uintptr_t user_data,
					  uint64_t client_id, uint64_t session_id,
					  uintptr_t session_ctx, uint64_t req_id,
					  enum mgmt_ds_id ds_id, LYD_FORMAT result_type,
					  void *result, size_t len, int partial_error)
{
	struct vty *vty;
	struct lyd_node *dnode;
	uint32_t parse_options = LYD_PARSE_ONLY;
	int ret = CMD_SUCCESS;
	LY_ERR err;

	vty = (struct vty *)session_ctx;

	debug_fe_client("GET_TREE request %ssucceeded, client 0x%" PRIx64 " req-id %" PRIu64,
			partial_error ? "partially " : "", client_id, req_id);

	if (mgmt_mdcli_get_reply(vty, result_type, result, len))
		return 0;

	assert(result_type == LYD_LYB || result_type == vty->mgmt_req_pending_data);

	if (vty->mgmt_req_pending_data == LYD_XML && partial_error)
		vty_out(vty, "<!-- some errors occurred gathering results -->\n");

	if (result_type == LYD_LYB) {
		/*
		 * parse binary into tree and print in the specified format
		 */
		result_type = vty->mgmt_req_pending_data;

#ifdef LYD_PARSE_LYB_SKIP_MODULE_CHECK
		parse_options |= LYD_PARSE_LYB_SKIP_MODULE_CHECK;
#endif
		err = lyd_parse_data_mem(ly_native_ctx, result, LYD_LYB, parse_options, 0, &dnode);
		if (!err)
			err = lyd_print_clb(vty_mgmt_libyang_print, vty, dnode, result_type,
					    LYD_PRINT_SIBLINGS);
		lyd_free_all(dnode);

		if (vty_out_yang_errors(vty, result_type) || err)
			ret = CMD_WARNING;
	} else {
		/*
		 * Print the in-format result
		 */
		assert(result_type == LYD_XML || result_type == LYD_JSON);
		vty_out(vty, "%.*s\n", (int)len - 1, (const char *)result);
	}

	vty_mgmt_resume_response(vty, ret);

	return 0;
}


/* =========== */
/* Execute RPC */
/* =========== */

int vty_mgmt_send_rpc_req(struct vty *vty, LYD_FORMAT request_type, const char *xpath,
			  const char *data)
{
	vty->mgmt_req_id++;

	if (mgmt_fe_send_rpc_req(mgmt_fe_client, vty->mgmt_session_id, vty->mgmt_req_id,
				 request_type, xpath, data)) {
		zlog_err("Failed to send RPC to MGMTD session-id: %" PRIu64 " req-id %" PRIu64 ".",
			 vty->mgmt_session_id, vty->mgmt_req_id);
		vty_out(vty, "Failed to send RPC to MGMTD!\n");
		return -1;
	}

	vty->mgmt_req_pending_cmd = "MESSAGE_RPC_REQ";

	return 0;
}

static int vty_mgmt_handle_rpc_reply(struct mgmt_fe_client *client, uintptr_t user_data,
				     uint64_t client_id, uint64_t session_id,
				     uintptr_t session_ctx, uint64_t req_id, const char *result)
{
	struct vty *vty = (struct vty *)session_ctx;

	debug_fe_client("RPC request for client 0x%" PRIx64 " req-id %" PRIu64 " was successful",
			client_id, req_id);

	if (result)
		vty_out(vty, "%s\n", result);

	vty_mgmt_resume_response(vty, CMD_SUCCESS);

	return 0;
}


/* ==================================== */
/* VTY Augmenting/Hooking Functionality */
/* ==================================== */

static void vty_new_mgmt(struct vty *new)
{
	if (!mgmt_fe_client)
		return;
	if (!mgmt_client_id_next)
		mgmt_client_id_next++;
	new->mgmt_client_id = mgmt_client_id_next++;
	new->mgmt_session_id = 0;
	mgmt_fe_create_client_session(mgmt_fe_client, new->mgmt_client_id, (uintptr_t)new);

	/* we short-circuit create the session so it must be set now */
	assertf(new->mgmt_session_id != 0, "Failed to create client session for VTY");
}

static void vty_close_mgmt(struct vty *vty)
{
	/* a load it sent goes on, before its session goes */
	mgmt_load_rx_vty_gone(vty);
	if (!mgmt_fe_client || !vty->mgmt_client_id)
		return;

	debug_fe_client("closing vty session");
	mgmt_mdcli_session_close(vty);
	mgmt_yang_section_free(vty);
	mgmt_fe_destroy_client_session(mgmt_fe_client, vty->mgmt_client_id);
	vty->mgmt_session_id = 0;
}

/* A load of a file mgmt_owner did not admit: who holds what it needs. */
static void vty_mgmt_refuse_load(struct vty *vty, const struct mgmt_owner_answer *answer)
{
	char holder[80];
	char why[160];

	switch (answer->holder) {
	case MGMT_OWNER_HOLDER_SESSION:
		snprintfrr(why, sizeof(why), "%s datastore locked by another session: %" PRIu64,
			   mgmt_ds_id2name(mgmt_ds_holder_ds(answer, MGMTD_DS_CANDIDATE)),
			   answer->holder_id);
		break;
	case MGMT_OWNER_HOLDER_OP:
		snprintfrr(why, sizeof(why), "the datastores are locked by %s",
			   mgmt_ds_holder_text(answer, holder, sizeof(holder)));
		break;
	case MGMT_OWNER_HOLDER_INIT:
		strlcpy(why,
			"running datastore held by mgmtd for the initial configuration of a backend",
			sizeof(why));
		break;
	case MGMT_OWNER_HOLDER_READ:
		strlcpy(why, "mgmtd has not read its configuration files yet", sizeof(why));
		break;
	case MGMT_OWNER_HOLDER_NONE:
		if (answer->reason == MGMT_OWNER_TERMINATING)
			strlcpy(why, "mgmtd is shutting down", sizeof(why));
		else
			strlcpy(why, "this session loads a file or commits already", sizeof(why));
		break;
	}

	/* also logged: a boot's load that waits shows its output nowhere else */
	zlog_notice("The load of a file by session-id %" PRIu64 " does not begin: %s",
		    vty->mgmt_session_id, why);
	vty_out(vty, "%% Can't enter config; %s\n", why);
}

/*
 * The locks the vty's load took go, those it found held stay: the load
 * releases what it took and nothing else, on every end.
 */
static void vty_mgmt_load_unlock(struct vty *vty)
{
	static const enum mgmt_ds_id ds_ids[] = { MGMTD_DS_RUNNING, MGMTD_DS_CANDIDATE };
	enum cli_engine engine;

	FOREACH_CLI_ENGINE (engine) {
		for (size_t i = 0; i < array_size(ds_ids); i++) {
			unsigned int bit = MGMT_OWNER_CELL_BIT(mgmt_ds_owner_id(ds_ids[i]),
							       (enum mgmt_owner_engine)engine);

			if ((vty->mgmt_load_locks & bit) && vty_mgmt_holds(vty, ds_ids[i], engine))
				vty_mgmt_unlock_inline(vty, ds_ids[i], engine);
		}
	}
	vty->mgmt_load_locks = 0;
}

const char *vty_mgmt_workflow_refusal(struct vty *vty, enum mgmt_workflow workflow)
{
	static char why[160];
	const char *mode = mgmt_mdcli_session_mode(vty);
	enum mgmt_workflow in = vty->mgmt_load ? MGMT_WORKFLOW_FILE_LOAD
				: mode	       ? MGMT_WORKFLOW_MDCLI
					       : MGMT_WORKFLOW_NONE;

	if (mgmt_workflow_admit(in, workflow))
		return NULL;
	if (in == MGMT_WORKFLOW_MDCLI)
		snprintfrr(why, sizeof(why),
			   "%s; this session is in the %s mode of the MD-CLI, leave it first",
			   workflow == MGMT_WORKFLOW_FILE_LOAD ? "Can't enter config"
							       : "Can't begin a configuration load",
			   mode);
	else if (workflow == MGMT_WORKFLOW_FILE_LOAD)
		snprintfrr(why, sizeof(why),
			   "Can't enter config; this session loads a file already");
	else
		snprintfrr(why, sizeof(why),
			   "This session loads a file (configure terminal file-lock), it runs no %s until the load ends",
			   workflow == MGMT_WORKFLOW_MDCLI ? "MD-CLI line"
							   : "configuration load request");
	return why;
}

bool vty_mgmt_workflow_admit(struct vty *vty, enum mgmt_workflow workflow)
{
	const char *why = vty_mgmt_workflow_refusal(vty, workflow);

	if (why)
		vty_out(vty, "%% %s\n", why);
	return !why;
}

/*
 * What a load staged of engine and did not commit goes: running back over
 * the candidate's engine, as an edit of the session that holds it, and the
 * owner's mark of the engine goes with what it staged. Not while mgmtd
 * ends: nothing is written then.
 */
void vty_mgmt_load_drop(struct vty *vty, enum cli_engine engine)
{
	const unsigned int bit = CLI_ENGINE_BIT(engine);
	struct nb_config *candidate =
		mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_EDIT,
		.session = vty->mgmt_session_id,
		.origin = MGMT_OWNER_NATIVE_EDIT,
		.engines = bit,
	};
	struct mgmt_owner_event done = {
		.type = MGMT_OWNER_EDIT_DONE,
		.session = vty->mgmt_session_id,
		.ok = true,
		.changed = bit,
	};
	/* the engine is a copy of running's: equal without a comparison */
	struct mgmt_owner_event clean = {
		.type = MGMT_OWNER_CLEAN,
		.engines = bit,
	};
	struct mgmt_owner_answer answer;

	mgmt_ds_owner_step(&event, &answer, NULL);
	if (answer.verdict != MGMT_OWNER_ADMIT)
		return;
	yang_dnode_replace_engine(&candidate->dnode,
				  yang_dnode_dup_engine(running_config->dnode, engine), engine);
	mgmt_ds_owner_step(&done, &answer, NULL);
	mgmt_ds_owner_step(&clean, &answer, NULL);
}

void vty_mgmt_load_fail(struct vty *vty)
{
	if (!vty->mgmt_load)
		return;
	vty->mgmt_load_failed = true;
	if (vty->mgmt_num_pending_setcfg)
		vty_mgmt_load_drop(vty, CLI_ENGINE_LEGACY);
	vty->mgmt_num_pending_setcfg = 0;
	vty_mgmt_load_unlock(vty);
}

/*
 * configure terminal file-lock: the load of a file, in one session. Its text
 * lines are staged and committed at its end in one commit, its YANG section
 * follows in a commit of its own (mgmtd/mgmt_yang_section.c). From here to
 * the session's exit from the configuration mode the session locks every
 * part of candidate and running: nothing of another session comes between
 * its parts, and a backend's first configuration waits for it. A failed
 * part fails the load: it takes no further part and does not end complete.
 * The session is in no other workflow meanwhile (vty_mgmt_workflow_admit()):
 * the load starts from none, and its locks are those it took.
 */
static int vty_config_enter_mgmt(struct vty *vty, bool file_lock)
{
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_LOCK,
		.session = vty->mgmt_session_id,
	};
	struct mgmt_owner_answer answer = {};
	struct mgmt_owner_effects effects;
	enum cli_engine engine;

	/*
	 * Without file-lock the vty commits every command at once: each takes
	 * what it needs for its own commit (vty_mgmt_send_config_data()).
	 */
	if (!file_lock)
		return CMD_SUCCESS;

	if (!vty_mgmt_workflow_admit(vty, MGMT_WORKFLOW_FILE_LOAD))
		return CMD_WARNING_CONFIG_FAILED;
	vty->mgmt_load_locks = 0;
	FOREACH_CLI_ENGINE (engine) {
		event.engine = (enum mgmt_owner_engine)engine;
		event.ds = mgmt_ds_owner_id(MGMTD_DS_CANDIDATE);
		mgmt_ds_owner_step(&event, &answer, &effects);
		vty->mgmt_load_locks |= effects.taken;
		if (answer.verdict != MGMT_OWNER_ADMIT)
			break;
		event.ds = mgmt_ds_owner_id(MGMTD_DS_RUNNING);
		mgmt_ds_owner_step(&event, &answer, &effects);
		vty->mgmt_load_locks |= effects.taken;
		if (answer.verdict != MGMT_OWNER_ADMIT)
			break;
	}
	if (answer.verdict != MGMT_OWNER_ADMIT) {
		vty_mgmt_load_unlock(vty);
		vty_mgmt_refuse_load(vty, &answer);
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* the lines wait for the commit at the end of the text */
	vty->pending_allowed = true;
	/* a section sent before the load is no part of it */
	mgmt_yang_section_free(vty);
	/* a load of a file: the first one may be the startup configuration */
	vty->mgmt_load = true;
	vty->mgmt_load_failed = false;
	vty->mgmt_load_declared = false;
	vty->mgmt_load_section = false;
	vty->mgmt_load_complete = false;

	return CMD_SUCCESS;
}

static void vty_config_node_exit_mgmt(struct vty *vty)
{
	/*
	 * complete only when the command that ends the session came right
	 * after the declaration: not on a session that is lost
	 */
	bool pending = vty->mgmt_num_pending_setcfg != 0;
	bool complete = vty->mgmt_load_after_complete && !vty->mgmt_load_failed && !pending;

	if (!vty->mgmt_load)
		return;
	vty->mgmt_load = false;
	/*
	 * A load that leaves before the commit of its text (end, exit, or its
	 * vtysh gone) applies none of its lines: running goes back over the
	 * candidate. A commit of a part that still runs ends on its own.
	 */
	if (pending)
		vty_mgmt_load_drop(vty, CLI_ENGINE_LEGACY);
	vty_mgmt_load_unlock(vty);
	vty->mgmt_num_pending_setcfg = 0;
	vty->mgmt_load_declared = false;
	vty->mgmt_load_section = false;
	vty->mgmt_load_complete = false;
	/* the startup configuration hears the end of the load, once */
	mgmt_startup_file_load_end(complete);
}

/*
 * The loader of a complete configuration declares, in the locked session of
 * its load and after all of it applied, that running now is that
 * configuration (mgmt_startup.h). Taken once per load, only while nothing of
 * the load failed and nothing of it waits uncommitted, and never from a file:
 * it is the loader's word, no line of a configuration. The load counts as
 * complete only if the next command ends the session: any other command
 * withdraws the word (vty_command()).
 */
DEFUN_NOSH(mgmt_load_complete, mgmt_load_complete_cmd, "XFRR_load_complete",
	   "The load is the complete configuration, all of it applied\n")
{
	const char *why = NULL;

	if (vty->type == VTY_FILE)
		why = "the loader says so, it is no line of a file";
	else if (!vty->mgmt_load)
		why = "the session is no load of a file (configure terminal file-lock)";
	else if (vty->mgmt_load_declared)
		why = "the load said so already, it is taken once";
	else if (vty->mgmt_load_failed)
		why = "a command or a commit of the load failed";
	else if (vty->mgmt_num_pending_setcfg || vty->mgmt_yang_section)
		why = "a part of the load is not committed";
	if (vty->mgmt_load)
		vty->mgmt_load_declared = true;
	if (why) {
		vty_out(vty, "%% The load is not complete: %s\n", why);
		return CMD_WARNING_CONFIG_FAILED;
	}
	vty->mgmt_load_complete = true;
	return CMD_SUCCESS;
}

/* A test hook: the connection of mgmtd's vtys to mgmtd ends at one end. */
static void vty_mgmt_drop_connection(struct event *event)
{
	if (mgmt_fe_client)
		mgmt_fe_client_drop_connection(mgmt_fe_client, EVENT_VAL(event));
}

DEFUN_HIDDEN(mgmt_frontend_test_drop_connection, mgmt_frontend_test_drop_connection_cmd,
	     "mgmt frontend test drop-connection <client-end|server-end>",
	     MGMTD_STR "Frontend client of mgmtd's vtys\n"
		       "Test hooks\n"
		       "End the connection of mgmtd's vtys to mgmtd after this command, as on an error of its socket\n"
		       "At the end of the vtys\n"
		       "At the end of mgmtd's adapter\n")
{
	/* after this command: its vty is one of those that end */
	event_add_event(mm->master, vty_mgmt_drop_connection, NULL,
			strmatch(argv[4]->text, "server-end"), NULL);
	return CMD_SUCCESS;
}

/*
 * The end of the text of a load (XFRR_end_configuration): the lines staged
 * by vty_mgmt_send_config_data() go in the one commit of the text, a commit
 * of the session that holds the legacy parts. A refusal or a failure before
 * the apply puts running back over the candidate and fails the load, and the
 * end marker fails with it. A text without a line to commit lets the YANG
 * section come.
 */
static void vty_end_config_mgmt(struct vty *vty)
{
	if (!vty->mgmt_num_pending_setcfg)
		return;
	/* not sent: the lines stay staged, the exit of the load drops them */
	if (vty_mgmt_send_commit_config(vty, CLI_ENGINE_LEGACY, VTY_MGMT_COMMIT_LOAD)) {
		vty->pending_commit_failed = true;
		vty_mgmt_load_fail(vty);
		return;
	}
	/* the lines are the commit's now: no other commit of the vty takes them */
	vty->mgmt_num_pending_setcfg = 0;
}

static int nb_cli_apply_changes_mgmt(struct vty *vty, const char *xpath_base_abs)
{
	bool implicit_commit;

	VTY_CHECK_XPATH;

	assert(vty->type != VTY_FILE && vty_mgmt_fe_enabled());
	/*
	 * The legacy user wanted to clear pending (i.e., perform a
	 * commit immediately) due to some non-yang compatible
	 * functionality. This new mgmtd code however, continues to send
	 * changes putting off the commit until XFRR_end is received
	 * (i.e., end-of-config-file). This should be fine b/c all
	 * conversions to mgmtd require full proper implementations.
	 */
	if (!darr_len(vty->cfg_changes))
		return CMD_SUCCESS;

	implicit_commit = !vty->pending_allowed;
	if (vty_mgmt_send_config_data(vty, xpath_base_abs, implicit_commit, NULL, NULL) !=
	    CMD_SUCCESS) {
		vty_out(vty, "%% Failed to apply configuration data.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	if (!implicit_commit)
		++vty->mgmt_num_pending_setcfg;
	return CMD_SUCCESS;
}

/*
 * A command that computes its changes from the candidate: admitted before
 * compute reads it, also when it computes no change (an empty edit, and
 * committed at once, a commit that changes nothing).
 */
static int nb_cli_apply_computed_mgmt(struct vty *vty, const char *xpath_base_abs,
				      nb_cli_compute_cb compute, void *arg)
{
	bool implicit_commit = !vty->pending_allowed;
	int ret;

	VTY_CHECK_XPATH;

	assert(vty->type != VTY_FILE && vty_mgmt_fe_enabled());
	ret = vty_mgmt_send_config_data(vty, xpath_base_abs, implicit_commit, compute, arg);
	if (ret != CMD_SUCCESS)
		return ret;
	if (!implicit_commit)
		++vty->mgmt_num_pending_setcfg;
	return CMD_SUCCESS;
}

static int nb_cli_rpc_mgmt(struct vty *vty, const char *xpath, const struct lyd_node *input)
{
	char *data = NULL;
	LY_ERR err;
	int ret;

	err = lyd_print_mem(&data, input, LYD_JSON, LYD_PRINT_SHRINK);
	assert(err == LY_SUCCESS);

	ret = vty_mgmt_send_rpc_req(vty, LYD_JSON, xpath, data);

	free(data);
	if (ret < 0)
		return CMD_WARNING;
	return CMD_SUCCESS;
}

static void fe_client_set_vty_callbacks(bool connected)
{
	if (connected) {
		/* only call when connected */
		vty_config_enter_mgmt_cb = vty_config_enter_mgmt;
		vty_config_node_exit_mgmt_cb = vty_config_node_exit_mgmt;
		cmd_init_config_callbacks(NULL, vty_end_config_mgmt, NULL);
		nb_cli_apply_changes_mgmt_cb = nb_cli_apply_changes_mgmt;
		nb_cli_apply_computed_mgmt_cb = nb_cli_apply_computed_mgmt;
		nb_cli_rpc_mgmt_cb = nb_cli_rpc_mgmt;
	} else {
		vty_config_enter_mgmt_cb = NULL;
		vty_config_node_exit_mgmt_cb = NULL;
		cmd_init_config_callbacks(NULL, NULL, NULL);
		nb_cli_apply_changes_mgmt_cb = NULL;
		nb_cli_apply_computed_mgmt_cb = NULL;
		nb_cli_rpc_mgmt_cb = NULL;
	}
}

/* ====================== */
/* Initialize and Cleanup */
/* ====================== */

static void vty_mgmt_client_connect_notified(struct mgmt_fe_client *client, uintptr_t usr_data,
					     bool connected)
{
	debug_fe_client("Got %sconnected %s MGMTD Frontend Server", !connected ? "dis: " : "",
			!connected ? "from" : "to");

	/*
	 * We should not have any sessions for connecting or disconnecting case.
	 * The  fe client library will delete all session on disconnect before
	 * calling us.
	 */
	assert(mgmt_fe_client_session_count(client) == 0);

	mgmt_fe_connected = connected;
	fe_client_set_vty_callbacks(connected);

	/* Start or stop listening for vty connections */
	if (connected)
		frr_vty_serv_start(true);
	else
		frr_vty_serv_stop();
}

/*
 * A session has successfully been created for a vty.
 */
static void vty_mgmt_client_session_notified(struct mgmt_fe_client *client, uintptr_t usr_data,
					     uint64_t client_id, bool create, bool success,
					     uintptr_t session_id, uintptr_t session_ctx)
{
	struct vty *vty;

	vty = (struct vty *)session_ctx;

	if (!success) {
		zlog_err("%s session for client %" PRIu64 " failed!",
			 create ? "Creating" : "Destroying", client_id);
		return;
	}

	debug_fe_client("%s session for client %" PRIu64 " successfully",
			create ? "Created" : "Destroyed", client_id);

	if (create) {
		assert(session_id != 0);
		vty->mgmt_session_id = session_id;
	} else if (vty->status == VTY_CLOSE) {
		/* the end vty_close_mgmt() asked for */
		vty->mgmt_session_id = 0;
	} else {
		/*
		 * The session ended under the vty (its connection ended). The
		 * vty closes now, under the session: its load and its exclusive
		 * mode end while mgmt_owner still knows the session, before the
		 * adapter's end of it (lib/mgmt_msg.c ends the client's end of
		 * the connection first). vty_close_mgmt() clears the id, and
		 * nothing of the vty comes after.
		 */
		vty_close(vty);
	}
}


static struct mgmt_fe_client_cbs mgmt_cbs = {
	.client_connect_notify = vty_mgmt_client_connect_notified,
	.client_session_notify = vty_mgmt_client_session_notified,
	.lock_ds_notify = vty_mgmt_handle_lock_ds_reply,
	.commit_config_notify = vty_mgmt_handle_commit_config_reply,
	.get_tree_notify = vty_mgmt_handle_get_tree_reply,
	.rpc_notify = vty_mgmt_handle_rpc_reply,
	.error_notify = vty_mgmt_handle_error_reply,

};

void vty_mgmt_init(void)
{
	char name[40];

	assert(mm->master);
	assert(!mgmt_fe_client);
	snprintf(name, sizeof(name), "vty-%s-%ld", frr_get_progname(), (long)getpid());
	mgmt_fe_client = mgmt_fe_client_create(name, &mgmt_cbs, 0, true, mm->master);
	vty_new_mgmt_cb = vty_new_mgmt;
	vty_close_mgmt_cb = vty_close_mgmt;
	assert(mgmt_fe_client);

	install_element(CONFIG_NODE, &mgmt_load_complete_cmd);
	install_element(ENABLE_NODE, &mgmt_frontend_test_drop_connection_cmd);

	event_add_event(mm->master, mgmt_config_read_in, NULL, 0, &mgmt_daemon_info->read_in);
}

void vty_mgmt_terminate(void)
{
	if (mgmt_fe_client) {
		mgmt_fe_client_destroy(mgmt_fe_client);
		mgmt_fe_client = NULL;
		vty_new_mgmt_cb = NULL;
		vty_close_mgmt_cb = NULL;
	}
}
