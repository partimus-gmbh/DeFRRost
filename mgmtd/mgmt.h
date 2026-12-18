// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD message definition header.
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#ifndef _FRR_MGMTD_H
#define _FRR_MGMTD_H

#include "debug.h"
#include "vrf.h"
#include "stream.h"
#include "mgmt_defines.h"

#include "mgmtd/mgmt_memory.h"
#include "mgmtd/mgmt_history.h"
#include "mgmtd/mgmt_txn.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_load.h"

#define MGMTD_SOCKET_BUF_SIZE 65535
#define MGMTD_MAX_COMMIT_LIST 10

extern struct debug mgmt_debug_be;
extern struct debug mgmt_debug_ds;
extern struct debug mgmt_debug_fe;
extern struct debug mgmt_debug_txn;

#define MGMT_DEBUG_BE_CHECK()  DEBUG_MODE_CHECK(&mgmt_debug_be, DEBUG_MODE_ALL)
#define MGMT_DEBUG_DS_CHECK()  DEBUG_MODE_CHECK(&mgmt_debug_ds, DEBUG_MODE_ALL)
#define MGMT_DEBUG_FE_CHECK()  DEBUG_MODE_CHECK(&mgmt_debug_fe, DEBUG_MODE_ALL)
#define MGMT_DEBUG_TXN_CHECK() DEBUG_MODE_CHECK(&mgmt_debug_tx, DEBUG_MODE_ALL)

/* The first 1000 session IDs are reserved for backend clients IDs */
#define MGMT_FE_SESSION_ID_MIN 1001
#define MGMT_FE_SESSION_ID_MAX UINTPTR_MAX

#define MGMT_BE_CLIENT_TO_SESSION_ID(client_id)	 ((client_id) + 1)
#define MGMT_FE_SESSION_TO_CLIENT_ID(session_id) (assert((session_id) > 0), ((session_id) - 1))

struct mgmt_txn;

/*
 * MGMTD master for system wide configurations and variables.
 */
struct mgmt_master {
	struct event_loop *master;

	/* How big should we set the socket buffer size */
	uint32_t socket_buffer;

	/* Datastores */
	struct mgmt_ds_ctx *running_ds;
	struct mgmt_ds_ctx *candidate_ds;
	struct mgmt_ds_ctx *oper_ds;

	bool terminating;   /* global flag that sigint terminate seen */
	bool perf_stats_en; /* to enable performance stats measurement */

	/* List of commit infos */
	struct mgmt_cmt_infos_head cmts; /* List of last 10 commits executed. */
};

extern struct frr_daemon_info *mgmt_daemon_info;
extern struct mgmt_master *mm;

/* Inline functions */

/*
 * Remove trailing separator from a string.
 *
 * str
 *    A null terminated string.
 *
 * sep
 *    Trailing character that needs to be removed.
 */
static inline void mgmt_remove_trailing_separator(char *str, char sep)
{
	size_t len;

	len = strlen(str);
	if (len && str[len - 1] == sep)
		str[len - 1] = '\0';
}

/* Prototypes. */
extern void mgmt_terminate(void);
extern void mgmt_reset(void);
extern time_t mgmt_clock(void);

extern int mgmt_config_write(struct vty *vty);
extern struct vty *mgmt_vty_read_config(const char *config_file, char *config_default_dir);
extern void mgmt_master_init(struct event_loop *master, const int buffer_size);

extern void mgmt_init(void);
extern void mgmt_vty_init(void);

/*
 * mgmt vty
 */
extern void vty_mgmt_init(void);
extern void vty_mgmt_terminate(void);

/* What a commit request of a vty does. */
enum vty_mgmt_commit {
	/* apply the changes, recorded in the commit history */
	VTY_MGMT_COMMIT,
	VTY_MGMT_VALIDATE,
	/*
	 * Apply the changes of one command: its op, admitted with its edit
	 * (vty_mgmt_send_config_data()), holds what it took until it ends, a
	 * failure puts running back over the candidate, and the commit is not
	 * recorded in the commit history.
	 */
	VTY_MGMT_COMMIT_ONE,
	/*
	 * The commit of a part of a file load, its text or its YANG section,
	 * recorded: its op, admitted for the session's load
	 * (mgmt_fe_vty_op_step()), fails the load when it fails.
	 */
	VTY_MGMT_COMMIT_LOAD,
};

/*
 * Commit or validate the changes of the candidate to the modules that engine
 * owns, see struct mgmt_msg_commit: the op mgmt_owner admitted for the vty
 * (mgmt_fe_vty_op_step()). Not sent: the op ends failed.
 */
extern int vty_mgmt_send_commit_config(struct vty *vty, enum cli_engine engine,
				       enum vty_mgmt_commit kind);
extern int vty_mgmt_send_get_data_req(struct vty *vty, uint8_t datastore, LYD_FORMAT result_type,
				      uint8_t flags, uint8_t defaults, const char *xpath);
extern void vty_mgmt_resume_response(struct vty *vty, int ret);


extern int vty_mgmt_send_config_data(struct vty *vty, const char *xpath_base, bool implicit_commit,
				     int (*compute)(struct vty *vty, void *arg), void *arg);

struct mgmt_owner_answer;
/*
 * A refused operation of the vty (mgmt_owner's answer): the text of the
 * LOCK it replaced, naming the datastore whose part could not be taken and
 * its holder, both as mgmt_owner names them.
 */
extern void vty_mgmt_refuse_op(struct vty *vty, const struct mgmt_owner_answer *answer);
/*
 * A part of a file load mgmt_owner refused (part: "text" or "YANG
 * section"): why, in the words of the load.
 */
extern void vty_mgmt_refuse_part(struct vty *vty, const char *part,
				 const struct mgmt_owner_answer *answer);
/* What the vty's load staged of engine and did not commit goes */
extern void vty_mgmt_load_drop(struct vty *vty, enum cli_engine engine);
/*
 * A part of the vty's load failed: the load fails and holds nothing from
 * now on. What it staged goes, the locks it took go, its later parts are
 * refused.
 */
extern void vty_mgmt_load_fail(struct vty *vty);

/*
 * Why the vty's session may not start or use workflow now
 * (mgmt_workflow_admit(), mgmtd/mgmt_load.h), NULL when it may. A load
 * request is no workflow the session is in here: a line beside it drops it.
 */
extern const char *vty_mgmt_workflow_refusal(struct vty *vty, enum mgmt_workflow workflow);
/* Whether the vty may start or use workflow now; on false it said why. */
extern bool vty_mgmt_workflow_admit(struct vty *vty, enum mgmt_workflow workflow);
/* engine's lock of the candidate, and the release of what the vty holds of engine */
extern int vty_mgmt_lock_candidate(struct vty *vty, enum cli_engine engine);
extern void vty_mgmt_unlock_for_change(struct vty *vty, enum cli_engine engine);

/* The MD-CLI engine, mgmtd/mgmt_mdcli.c */
extern void mgmt_mdcli_init(void);
extern void mgmt_mdcli_session_close(struct vty *vty);
/* The name of the mode the vty's MD-CLI session is in, NULL when in none */
extern const char *mgmt_mdcli_session_mode(struct vty *vty);
/* True if the get-data reply was for the MD-CLI, which rendered it. */
extern bool mgmt_mdcli_get_reply(struct vty *vty, LYD_FORMAT format, const void *result,
				 size_t len);

/* The YANG section of the configuration file, mgmtd/mgmt_yang_section.c */
extern void mgmt_yang_section_init(void);
extern void mgmt_yang_section_free(struct vty *vty);
extern bool mgmt_yang_section_read_file(struct vty *vty, FILE *fp, const char *path, bool replace);
/*
 * Parse JSON data (len bytes, NUL-terminated after them) that holds the
 * configuration of model-driven modules only, nothing else: one JSON object,
 * or white space alone (no data). A NUL byte inside it, or a byte before or
 * behind the object but white space, is an error. On an error *tree is
 * NULL and errmsg says why, with what as the name of the data.
 */
extern int mgmt_md_config_parse(const char *data, size_t len, const char *what,
				struct lyd_node **tree, char *errmsg, size_t errmsg_len);
extern int vty_mgmt_send_rpc_req(struct vty *vty, LYD_FORMAT request_type, const char *xpath,
				 const char *data);

// clang-format off
#ifdef _FRR_ATTRIBUTE_PRINTFRR
#pragma FRR printfrr_ext "%pMBI" (mgmt_be_client_id_t *)
#pragma FRR printfrr_ext "%pMBM" (uint64_t *)
#endif
// clang-format on

#endif /* _FRR_MGMTD_H */
