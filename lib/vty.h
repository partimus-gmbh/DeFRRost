// SPDX-License-Identifier: GPL-2.0-or-later
/* Virtual terminal [aka TeletYpe] interface routine
 * Copyright (C) 1997 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_VTY_H
#define _ZEBRA_VTY_H

#include <sys/types.h>

#include "frrevent.h"
#include "log.h"
#include "sockunion.h"
#include "qobj.h"
#include "compiler.h"
#include "northbound.h"
#include "policy_file.h"
#include "zlog_live.h"
#include "libfrr.h"
#include "mgmt_fe_client.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct frregex;
struct mgmt_load_req;

#define VTY_BUFSIZ   8192
#define VTY_MAXHIST  20
#define VTY_MAXDEPTH 8

#define VTY_MAXRPCPARAMS 16

struct vty_error {
	char error_buf[VTY_BUFSIZ];
	uint32_t line_num;
	int cmd_ret;
};

struct vty_cfg_change {
	char xpath[XPATH_MAXLEN];
	enum nb_operation operation;
	const char *value;
};

/* Current vty status. */
enum vty_status {
	VTY_NORMAL,
	VTY_CLOSE,
	VTY_MORE,
	VTY_MORELINE,
	VTY_PASSFD,
};

PREDECL_DLIST(vtys);

/* VTY struct. */
struct vty {
	struct vtys_item itm;

	/* File descriptor of this vty. */
	int fd;

	/* output FD, to support stdin/stdout combination */
	int wfd;

	/* File output, used for VTYSH only */
	FILE *of;
	FILE *of_saved;

	/* whether we are using pager or not */
	bool is_paged;

	/* Is this vty connect to file or not */
	enum {
		VTY_TERM,	/* telnet conn or stdin/stdout UI */
		VTY_FILE,	/* reading and writing config files */
		VTY_SHELL,	/* vtysh client side UI */
		VTY_SHELL_SERV, /* server-side vtysh connection */
		VTY_STAGE,	/* staging a load's lines (vty_stage_new()) */
	} type;

	/* Node status of this vty */
	int node;

	/* Failure count */
	int fail;

	/* Output filer regex */
	bool filter;
	struct frregex *include;

	/* Line buffer */
	struct buffer *lbuf;

	/* Output buffer. */
	struct buffer *obuf;

	/* Command input buffer */
	char *buf;

	/* Command input error buffer */
	struct list *error;

	/* Command cursor point */
	int cp;

	/* Command length */
	int length;

	/* Command max length. */
	int max;

	/* History of command */
	char *hist[VTY_MAXHIST];

	/* History lookup current point */
	int hp;

	/* History insert end point */
	int hindex;

	/*
	 * The changes the command enqueued for the candidate configuration
	 * (darr), as many as it makes.
	 */
	struct nb_cfg_change *cfg_changes;

	/* Input parameters */
	size_t num_rpc_params;
	struct nb_cfg_change rpc_params[VTY_MAXRPCPARAMS];

	/* XPath of the current node */
	int xpath_index;
	char xpath[VTY_MAXDEPTH][XPATH_MAXLEN];

	/* In configure mode. */
	bool config;

	/* Private candidate configuration mode. */
	bool private_config;

	/* Candidate configuration. */
	struct nb_config *candidate_config;

	/*
	 * VTY_STAGE: an edit primitive failed (lib/northbound_cli.c). It
	 * stays set: the load refuses whatever the handler returned.
	 */
	bool stage_sticky;

	/* Dynamic transaction information. */
	size_t buffer_cmd_count;
	bool pending_allowed;
	/* a load of configuration began on this vty and has not ended (lib/command.h) */
	bool config_load;
	bool pending_commit;
	/* a commit of pending commands failed, the end of the batch mode has not said so yet */
	bool pending_commit_failed;
	/*
	 * vtysh: the line in buf waits for the first configuration from mgmtd
	 * or for the end of the open configuration transaction (lib/vty.c,
	 * vtysh_nb_wait()), at most until t_nb_wait. nb_wait_given_up: the
	 * transaction whose wait ran out, nb_wait_init_given_up: the wait for
	 * the first configuration ran out; neither is waited for again.
	 */
	bool nb_wait;
	struct event *t_nb_wait;
	uint64_t nb_wait_given_up;
	bool nb_wait_init_given_up;
	char *pending_cmds_buf;
	size_t pending_cmds_buflen;
	size_t pending_cmds_bufpos;

	/* qobj object ID (replacement for "index") */
	uint64_t qobj_index;

	/* qobj second-level object ID (replacement for "index_sub") */
	uint64_t qobj_index_sub;

	/* For escape character. */
	unsigned char escape;

	/* Current vty status. */
	enum vty_status status;

	/* vtysh socket/fd passing (for terminal monitor) */
	int pass_fd;

	/* CLI command return value (likely CMD_SUCCESS) when pass_fd != -1 */
	uint8_t pass_fd_status[4];

	/* live logging target / terminal monitor */
	struct zlog_live_cfg live_log;

	/* IAC handling: was the last character received the
	   IAC (interpret-as-command) escape character (and therefore the next
	   character will be the command code)?  Refer to Telnet RFC 854. */
	unsigned char iac;

	/* IAC SB (option subnegotiation) handling */
	unsigned char iac_sb_in_progress;
/* At the moment, we care only about the NAWS (window size) negotiation,
   and that requires just a 5-character buffer (RFC 1073):
     <NAWS char> <16-bit width> <16-bit height> */
#define TELNET_NAWS_SB_LEN 5
	unsigned char sb_buf[TELNET_NAWS_SB_LEN];
	/* How many subnegotiation characters have we received?  We just drop
	   those that do not fit in the buffer. */
	size_t sb_len;

	/* Window width/height. */
	int width;
	int height;

	/* Configure lines. */
	int lines;

	/* Read and write thread. */
	struct event *t_read;
	struct event *t_write;

	/* Timeout seconds and thread. */
	unsigned long v_timeout;
	struct event *t_timeout;

	/* What address is this vty coming from. */
	char address[SU_ADDRSTRLEN];

	/* "frame" output.  This is buffered and will be printed if some
	 * actual output follows, or will be discarded if the frame ends
	 * without any output. */
	size_t frame_pos;
	char frame[1024];

	uint64_t mgmt_session_id; /* FE adapter identifies session w/ this */
	uint64_t mgmt_client_id;  /* FE vty client identifies w/ this ID */
	uint64_t mgmt_req_id;
	/* set when we have sent mgmtd a *REQ command in response to some vty
	 * CLI command and we are waiting on the reply so we can respond to the
	 * vty user. */
	const char *mgmt_req_pending_cmd;
	uintptr_t mgmt_req_pending_data;
	/*
	 * A configuration load request this vty sends (mgmtd): its record
	 * lives apart and outlives the vty, which only points to it.
	 */
	struct mgmt_load_req *mgmt_load_req;
	/* The YANG section of a configuration file as vtysh sends it (mgmtd). */
	char *mgmt_yang_section;
	size_t mgmt_yang_section_len;
	/* Incremental write/flush limit and current accumulator. When
	 * producing large outputs, we try to avoid buffering the entire
	 * output, sending incremental output periodically
	 * as the application code produces it.
	 */
	size_t vty_buf_threshold;
	size_t vty_buf_size_accum;

	/* During output, it's possible for a vty to schedule a task to
	 * continue flushing buffered output. Some specialized callers
	 * in the library code may be holding the event-loop mutex while
	 * they produce output: in those paths, we defer task-scheduling
	 * to avoid deadlocks
	 */
	bool avoid_sched;
};

static inline void vty_push_context(struct vty *vty, int node, uint64_t id)
{
	vty->node = node;
	vty->qobj_index = id;
}

/* note: VTY_PUSH_CONTEXT(..., NULL) doesn't work, since it will try to
 * dereference "NULL->qobj_node.nid" */
#define VTY_PUSH_CONTEXT(nodeval, ptr) vty_push_context(vty, nodeval, QOBJ_ID_0SAFE(ptr))
#define VTY_PUSH_CONTEXT_NULL(nodeval) vty_push_context(vty, nodeval, 0ULL)
#define VTY_PUSH_CONTEXT_SUB(nodeval, ptr)                                                        \
	do {                                                                                      \
		vty->node = nodeval;                                                              \
		/* qobj_index stays untouched */                                                  \
		vty->qobj_index_sub = QOBJ_ID_0SAFE(ptr);                                         \
	} while (0)

/* can return NULL if context is invalid! */
#define VTY_GET_CONTEXT(structname)	QOBJ_GET_TYPESAFE(vty->qobj_index, structname)
#define VTY_GET_CONTEXT_SUB(structname) QOBJ_GET_TYPESAFE(vty->qobj_index_sub, structname)

/* will return if ptr is NULL. */
#define VTY_CHECK_CONTEXT(ptr)                                                                    \
	if (!ptr) {                                                                               \
		vty_out(vty, "Current configuration object was deleted "                          \
			     "by another process.\n");                                            \
		return CMD_WARNING;                                                               \
	}

/* struct structname *ptr = <context>;   ptr will never be NULL. */
#define VTY_DECLVAR_CONTEXT(structname, ptr)                                                      \
	struct structname *ptr = VTY_GET_CONTEXT(structname);                                     \
	VTY_CHECK_CONTEXT(ptr);
#define VTY_DECLVAR_CONTEXT_SUB(structname, ptr)                                                  \
	struct structname *ptr = VTY_GET_CONTEXT_SUB(structname);                                 \
	VTY_CHECK_CONTEXT(ptr);
#define VTY_DECLVAR_INSTANCE_CONTEXT(structname, ptr)                                             \
	if (vty->qobj_index == 0)                                                                 \
		return CMD_NOT_MY_INSTANCE;                                                       \
	struct structname *ptr = VTY_GET_CONTEXT(structname);                                     \
	VTY_CHECK_CONTEXT(ptr);

#define VTY_DECLVAR_CONTEXT_VRF(vrfptr)                                                           \
	struct vrf *vrfptr;                                                                       \
	if (vty->node == CONFIG_NODE)                                                             \
		vrfptr = vrf_lookup_by_id(VRF_DEFAULT);                                           \
	else                                                                                      \
		vrfptr = VTY_GET_CONTEXT(vrf);                                                    \
	VTY_CHECK_CONTEXT(vrfptr);                                                                \
	MACRO_REQUIRE_SEMICOLON() /* end */

/* XPath macros. */
#define VTY_PUSH_XPATH(nodeval, value)                                                            \
	do {                                                                                      \
		if (vty->xpath_index >= VTY_MAXDEPTH) {                                           \
			vty_out(vty, "%% Reached maximum CLI depth (%u)\n", VTY_MAXDEPTH);        \
			return CMD_WARNING;                                                       \
		}                                                                                 \
		vty->node = nodeval;                                                              \
		strlcpy(vty->xpath[vty->xpath_index], value, sizeof(vty->xpath[0]));              \
		vty->xpath_index++;                                                               \
	} while (0)

#define VTY_CURR_XPATH vty->xpath[vty->xpath_index - 1]

#define VTY_CHECK_XPATH                                                                           \
	do {                                                                                      \
		if (vty->type != VTY_FILE && !vty->private_config && vty->xpath_index > 0 &&      \
		    !yang_dnode_exists(vty->candidate_config->dnode, VTY_CURR_XPATH)) {           \
			vty_out(vty, "Current configuration object was deleted "                  \
				     "by another process.\n\n");                                  \
			return CMD_WARNING;                                                       \
		}                                                                                 \
	} while (0)

struct vty_arg {
	const char *name;
	const char *value;
	const char **argv;
	int argc;
};

/* Integrated configuration file. */
#define INTEGRATE_DEFAULT_CONFIG "frr.conf"

/* Default time out value */
#define VTY_TIMEOUT_DEFAULT 600

/* Vty read buffer size. */
#define VTY_READ_BUFSIZ 512

/* Vty max send buffer size */
#define VTY_SEND_BUF_MAX 16777216

/* Directory separator. */
#ifndef DIRECTORY_SEP
#define DIRECTORY_SEP '/'
#endif /* DIRECTORY_SEP */

#ifndef IS_DIRECTORY_SEP
#define IS_DIRECTORY_SEP(c) ((c) == DIRECTORY_SEP)
#endif

extern struct nb_config *vty_mgmt_candidate_config;
extern bool vty_log_commands;

extern char const *const mgmt_daemons[];
extern uint mgmt_daemons_count;

/* Prototypes. */
extern void vty_init(struct event_loop *m, bool do_command_logging);
extern void vty_init_vtysh(void);
extern void vty_terminate(void);
extern void vty_reset(void);
extern struct vty *vty_new(void);
/*
 * A staging vty (VTY_STAGE) in CONFIG_NODE over target, which it borrows:
 * made without the hook that opens a frontend session, freed with
 * vty_stage_free(), which frees only the vty's own state. No event is
 * armed on it: a line that would arm one (a timeout of vtys) changes only
 * the process default, and its free cancels whatever a caller armed.
 */
extern struct vty *vty_stage_new(struct nb_config *target);
extern void vty_stage_free(struct vty **vty);
extern struct vty *vty_stdio(void (*atclose)(int isexit));

/* - vty_frame() output goes to a buffer (for context-begin markers)
 * - vty_out() will first print this buffer, and clear it
 * - vty_endframe() clears the buffer without printing it, and prints an
 *   extra string if the buffer was empty before (for context-end markers)
 */
extern int vty_out(struct vty *vty, const char *format, ...) PRINTFRR(2, 3);
extern void vty_frame(struct vty *vty, const char *format, ...) PRINTFRR(2, 3);
extern void vty_endframe(struct vty *vty, const char *endtext);
extern bool vty_set_include(struct vty *vty, const char *regexp);
/* returns CMD_SUCCESS so you can do a one-line "return vty_json(...)"
 * NULL check and json_object_free() is included.
 *
 * _no_pretty means do not add a bunch of newlines and dump the output
 * as densely as possible.
 */
extern int vty_json(struct vty *vty, struct json_object *json);
extern int vty_json_no_pretty(struct vty *vty, struct json_object *json);
void vty_json_key(struct vty *vty, const char *key, bool *first_key);
void vty_json_close(struct vty *vty, bool first_key);
extern void vty_json_empty(struct vty *vty, struct json_object *json);
/* Answer of a show command that refuses its arguments: "% <msg>" in the text
 * form, {"warning": "<msg>"} for JSON, so that a caller that asked for JSON
 * gets JSON on this path too. Returns CMD_WARNING.
 */
extern int vty_show_refuse(struct vty *vty, bool use_json, const char *format, ...) PRINTFRR(3, 4);
/* post fd to be passed to the vtysh client
 * fd is owned by the VTY code after this and will be closed when done
 */
extern void vty_pass_fd(struct vty *vty, int fd);

/*
 * The file, or its backup put into its place. NULL: *answer is
 * POLICY_FILE_NOT_THERE, or POLICY_FILE_OLD_FORMAT for a backup that is
 * refused, which stays where it is. The log says why.
 */
extern FILE *vty_open_config(const char *config_file, char *config_default_dir,
			     enum policy_file_answer *answer);
/*
 * Read the configuration file and run its lines. The file is read whole before
 * the first of them, and none is run for another answer than POLICY_FILE_READ,
 * the log says why. After a read error the lines in front of it are run. A
 * backup takes the place of a file that is not there.
 */
extern enum policy_file_answer vty_load_config(struct nb_config *config, const char *config_file,
					       char *config_default_dir);
/* The same, false for POLICY_FILE_NOT_THERE alone. */
extern bool vty_read_config(struct nb_config *config, const char *config_file,
			    char *config_default_dir);
/*
 * The same file again while the daemon runs. before() makes room for the new
 * configuration and after() puts it into force, both may be NULL. Neither is
 * called when the file is not there, is not read to its end or is refused: what
 * runs goes on.
 */
extern void vty_reload_config(const char *config_file, char *config_default_dir,
			      void (*before)(void), void (*after)(void));
extern void vty_read_file(struct nb_config *config, FILE *confp);
extern bool vty_read_file_finish(struct vty *vty, struct nb_config *config);
extern void vty_time_print(struct vty *vty, int cr);
extern void vty_serv_start(const char *addr, unsigned short port, const char *path);
extern void vty_serv_stop(void);
extern void vty_close(struct vty *vty);
extern char *vty_get_cwd(void);
extern void vty_update_xpath(const char *oldpath, const char *newpath);
extern int vty_config_enter(struct vty *vty);
extern void vty_config_exit(struct vty *vty);
extern int vty_config_node_exit(struct vty *vty);
extern int vty_is_shell(const struct vty *vty);
extern int vty_is_shell_serv(const struct vty *vty);
extern void vty_hello(struct vty *vty);

/* ^Z / SIGTSTP handling */
extern void vty_stdio_suspend(void);
extern void vty_stdio_resume(void);
extern void vty_stdio_close(void);


/* Applications can check vty status */
static inline bool vty_is_closed(const struct vty *vty)
{
	if (vty == NULL || vty->status == VTY_CLOSE)
		return true;
	/*
	 * VTY_SHELL (vtysh) uses fd = wfd = -1 and outputs
	 * through vty->of (stdout) instead of socket FDs. If FDs are
	 * valid, the VTY can produce output. Otherwise, fall back to
	 * checking the FILE output path used by VTY_SHELL.
	 */
	if (vty->fd >= 0 && vty->wfd >= 0)
		return false;

	return (vty->of == NULL && vty->of_saved == NULL);
}

/*
 * Semi-private APIs for use in mgmtd-vty code
 */
extern void vty_resume_response(struct vty *vty, int ret);

/* Defer scheduling tasks, used when the caller will be holding the
 * scheduling mutex and must avoid deadlock. These callers are inside
 * the scheduling library, so far.
 */
void vty_defer_scheduling(struct vty *vty, bool defer_p);

/* --------------------------------------------------- */
/* Callbacks for Mgmtd front-end CLI vty modifications */
/* --------------------------------------------------- */
extern void (*vty_new_mgmt_cb)(struct vty *vty);
extern void (*vty_close_mgmt_cb)(struct vty *vty);
/*
 * Every line of a vty before the CLI, its bytes as they arrived, for the
 * load requests of the vty: true when the hook took the line, *ret its
 * status (CMD_SUSPEND: the answer comes later); false: the CLI runs it.
 */
extern bool (*vty_load_line_mgmt_cb)(struct vty *vty, const char *line, int *ret);
extern int (*nb_cli_apply_changes_mgmt_cb)(struct vty *vty, const char *xpath_base_abs);
extern int (*nb_cli_apply_computed_mgmt_cb)(struct vty *vty, const char *xpath_base_abs,
					    int (*compute)(struct vty *vty, void *arg), void *arg);
extern int (*nb_cli_rpc_mgmt_cb)(struct vty *vty, const char *xpath, const struct lyd_node *input);


/*
 * The longest a configuration of the vty waits for the first configuration
 * a process gets from mgmtd, or for a transaction of mgmtd in flight
 * (lib/vty.c, lib/libfrr.c). When it runs out the configuration goes on
 * without it, logged.
 */
#define VTY_NB_WAIT_SEC 60

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VTY_H */
