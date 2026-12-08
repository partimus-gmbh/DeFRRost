// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Backend Client Library api interfaces
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#ifndef _FRR_MGMTD_BE_CLIENT_H_
#define _FRR_MGMTD_BE_CLIENT_H_

#ifdef __cplusplus
extern "C" {
#endif

#include "northbound.h"
#include "mgmt_defines.h"

/***************************************************************
 * Constants
 ***************************************************************/

#define MGMTD_BE_MAX_NUM_MSG_PROC  500
#define MGMTD_BE_MAX_NUM_MSG_WRITE 1000
/* Messages can be any size, this is just the preallocated buffer size */
#define MGMTD_BE_MAX_MSG_LEN (4 * 1024)

#define MGMTD_BE_CONTAINER_NODE_VAL "<<container>>"

/***************************************************************
 * Data-structures
 ***************************************************************/

#define MGMTD_BE_MAX_CLIENTS_PER_XPATH_REG 32

struct mgmt_be_client;

struct mgmt_be_client_txn_ctx {
	uintptr_t *user_ctx;
};

/**
 * Backend client callbacks.
 *
 * Callbacks:
 *	client_connect_notify: called when connection is made/lost to mgmtd.
 *	txn_notify: called when a txn has been created
 *	config_xpaths: config xpaths to register with mgmtd.
 *	nconfig_xpaths: number of config xpaths.
 *	oper_xpaths: oper-state xpaths to register with mgmtd.
 *	noper_xpaths: number of oper-state xpaths.
 *	notify_xpaths: notify xpaths to register with mgmtd.
 *	nnotify_xpaths: number of notify xpaths.
 *	rpc_xpaths: rpc xpaths to register with mgmtd.
 *	nrpc_xpaths: number of rpc xpaths.
 *
 */
struct mgmt_be_client_cbs {
	/*
	 * connected true: a connection to mgmtd is open and SUBSCRIBE is
	 * queued (queued only: it proves nothing about mgmtd).
	 *
	 * connected false: called once for each connection to mgmtd that was
	 * open and closed, for any cause: EOF or read error, write error, a
	 * close by this library after a protocol error, a failed SUBSCRIBE,
	 * a close by mgmtd. It is not called for a connect attempt that found
	 * no mgmtd, and not from mgmt_be_client_destroy(). It comes after the
	 * library dropped the open txn and the notify filters of the
	 * connection.
	 *
	 * The callback must not destroy the client or exit inside the call.
	 * A daemon that ends schedules its end. If the daemon goes on, the
	 * library reconnects as usual.
	 */
	void (*client_connect_notify)(struct mgmt_be_client *client, uintptr_t usr_data,
				      bool connected);
	/* the initial configuration is applied, see struct mgmt_msg_cfg_init_done */
	void (*config_init_done)(struct mgmt_be_client *client, uintptr_t usr_data);
	/*
	 * Opt in: as long as this process has applied no configuration from
	 * mgmtd, ask mgmtd for nothing but the full configuration until it is
	 * applied (struct mgmt_msg_subscribe, fresh). A client that applied
	 * something keeps the old order on a reconnect: its full configuration
	 * is merged into what it holds and cannot carry a delete, so it must
	 * not miss a commit.
	 */
	bool config_first;
	const char *const *config_xpaths;
	uint nconfig_xpaths;
	/*
	 * Opt in, with config_first: the subtrees at these xpaths, each one
	 * of config_xpaths too, are mgmtd's alone (the policy roots of
	 * lib/mgmt_be_policy.h). On every connection the client asks for the
	 * full configuration first, also when it holds some, and the first
	 * configuration of the connection replaces what it holds at these
	 * roots in one transaction: what mgmtd deleted while the connection
	 * was down is deleted here, and a configuration without any of them,
	 * which mgmtd sends as no transaction at all, deletes them all in a
	 * transaction of the client's own. The other config_xpaths are merged
	 * as before, and whatever else running holds stays. A replacement
	 * that does not complete is repeated on the next connection.
	 */
	const char *const *replace_xpaths;
	uint nreplace_xpaths;
	const char *const *oper_xpaths;
	uint noper_xpaths;
	const char *const *notify_xpaths;
	uint nnotify_xpaths;
	const char *const *rpc_xpaths;
	uint nrpc_xpaths;
};

/***************************************************************
 * Global data exported
 ***************************************************************/

extern struct debug mgmt_dbg_be_client;

extern const struct frr_yang_module_info frr_backend_info;

/***************************************************************
 * API prototypes
 ***************************************************************/

#define debug_be_client(fmt, ...)                                              \
	DEBUGD(&mgmt_dbg_be_client, "BE-CLIENT: %s: " fmt, __func__,           \
	       ##__VA_ARGS__)
#define log_err_be_client(fmt, ...)                                            \
	zlog_err("BE-CLIENT: %s: ERROR: " fmt, __func__, ##__VA_ARGS__)
#define debug_check_be_client()                                                \
	DEBUG_MODE_CHECK(&mgmt_dbg_be_client, DEBUG_MODE_ALL)

/**
 * Create backend client and connect to MGMTD.
 *
 * Args:
 *	client_name: the name of the client
 *	cbs: callbacks for various events.
 *	event_loop: the main event loop.
 *
 * Returns:
 *    Backend client object.
 */
extern struct mgmt_be_client *
mgmt_be_client_create(const char *name, struct mgmt_be_client_cbs *cbs,
		      uintptr_t user_data, struct event_loop *event_loop);


/**
 * mgmt_be_send_ds_delete_notification() - Send a datastore delete notification.
 */
extern int mgmt_be_send_ds_delete_notification(const char *path);

/**
 * mgmt_be_send_ds_patch_notification() - Send a datastore YANG patch notification.
 */
extern int mgmt_be_send_ds_patch_notification(const char *path, const struct lyd_node *tree);

/**
 * mgmt_be_send_ds_replace_notification() - Send a datastore replace notification.
 */
extern int mgmt_be_send_ds_replace_notification(const char *path, const struct lyd_node *tree,
						uint64_t refer_id);

/*
 * Initialize library vty (adds debug support).
 *
 * This call should be added to your component when enabling other vty code to
 * enable mgmtd client debugs. When adding, one needs to also add a their
 * component in `xref2vtysh.py` as well.
 */
extern void mgmt_be_client_lib_vty_init(void);

/*
 * Destroy backend client and cleanup everything.
 */
extern void mgmt_be_client_destroy(struct mgmt_be_client *client);

/*
 * The first configuration of this process is still on its way from mgmtd:
 * the client of the process asked for it first (config_first) and has not
 * got struct mgmt_msg_cfg_init_done yet. False for a process without a
 * client, for a client that did not ask, and once it arrived (a fact of the
 * process, never true again). *connected, when not NULL: a connection to
 * mgmtd is open.
 */
extern bool mgmt_be_client_config_awaited(bool *connected);

/*
 * mgmt_be_client_config_awaited(), and the client subscribed to the subtree
 * at xpath (one of its config_xpaths): what the process holds there is
 * not known yet.
 */
extern bool mgmt_be_client_subtree_awaited(const char *xpath);

/* The first configuration arrived (mgmt_be_client_config_awaited()). */
DECLARE_HOOK(mgmt_be_client_config_arrived, (), ());

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_BE_CLIENT_H_ */
