// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Backend Client Connection Adapter
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 * Copyright (c) 2023, LabN Consulting, L.L.C.
 */

#ifndef _FRR_MGMTD_BE_ADAPTER_H_
#define _FRR_MGMTD_BE_ADAPTER_H_

#include "mgmt_be_client.h"
#include "mgmt_msg.h"
#include "mgmt_defines.h"
#include "mgmtd/mgmt_be_reply.h"
#include "mgmtd/mgmt_be_start.h"
#include "mgmtd/mgmt_ds.h"
#include "queue.h"

#define MGMTD_BE_CONN_INIT_DELAY_MSEC 50

#define MGMTD_FIND_ADAPTER_BY_INDEX(adapter_index)	\
	mgmt_adaptr_ref[adapter_index]

typedef uint mgmt_be_client_id_t;

PREDECL_LIST(mgmt_be_adapters);

/**
 * Backend client adapter structure.
 *
 * @conn: Message connection to the backend client.
 * @conn_init_ev: Event used to initialize the backend client (i.e., send init config)
 * @id: Client ID assigned to this backend client. This will be MAX value until
 * the client subscribes. However, no messages will be handled until this
 * happens. Once a client (by name) has a name subscribed it will retain that ID
 * henceforth regardless of dis- and re-connects.
 * @name: Name of the backend client. As with the ID, this is assigned on subscribe.
 * @cfg_stats: The statistics of its first configuration, given at its end.
 * @link: Linkage for the global list of backend adapters.
 */
struct mgmt_be_client_adapter {
	struct msg_conn *conn;

	struct event *conn_init_ev;

	mgmt_be_client_id_t id;
	char *name;
	char **notify_xpaths;
	/* The YANG modules the client has implemented, from its subscribe */
	char **modules;

	struct mgmt_commit_stats cfg_stats;

	/*
	 * Subscribed with fresh set and has no CFG_INIT_DONE yet: commits apply
	 * nothing to it, it validates them as its full configuration
	 * (mgmt_be_cfg_pending_clients()). Lives and dies with the adapter, so
	 * a disconnect leaves nothing behind.
	 */
	bool cfg_pending;
	/*
	 * Its first configuration waits for mgmtd's startup configuration
	 * (mgmtd/mgmt_startup.h): nothing of running is read for it yet.
	 */
	bool cfg_held;
	/* It subscribed holding configuration (struct mgmt_msg_subscribe). */
	bool holds_config;
	/*
	 * Not in sync: it holds configuration, and running is not whole
	 * (mgmt_startup_running_whole()). Its first configuration waits for a
	 * load that is applied, it keeps what it holds meanwhile.
	 */
	bool cfg_unsynced;
	/* mgmtd sent it CFG_INIT_DONE on this connection */
	bool cfg_init_sent;
	/*
	 * Commits mgmtd ended while it waited for this backend's validation,
	 * until the backend acknowledged the end: their replies may still come.
	 */
	struct mgmt_be_reply_ended ended_txns;

	LIST_ENTRY(mgmt_be_client_adapter) link;
};

/* --------- */
/* CLIENT-ID */
/* --------- */
#define MGMTD_BE_CLIENT_ID_MIN	 0
#define MGMTD_BE_CLIENT_ID_MGMTD 0
#define MGMTD_BE_CLIENT_ID_MAX	 64


extern struct mgmt_be_client_adapter **mgmt_be_adapters_by_id;

#define IDBIT_MASK(id)	      (1ull << (id))
#define IS_IDBIT_UNSET(v, id) (!((v)&IDBIT_MASK(id)))
#define IS_IDBIT_SET(v, id)   (!IS_IDBIT_UNSET(v, id))
#define SET_IDBIT(v, id)      ((v) |= IDBIT_MASK(id))
#define UNSET_IDBIT(v, id)    ((v) &= ~IDBIT_MASK(id))

#define _GET_NEXT_SET(id, bits)                                                                   \
	({                                                                                        \
		mgmt_be_client_id_t _gns_id = (id);                                               \
                                                                                                  \
		for (; _gns_id < darr_len(mgmt_be_adapters_by_id); _gns_id++)                     \
			if (IS_IDBIT_SET(bits, _gns_id))                                          \
				break;                                                            \
		_gns_id;                                                                          \
	})

#define FOREACH_BE_CLIENT_BITS(id, bits)                                                          \
	for ((id) = _GET_NEXT_SET(MGMTD_BE_CLIENT_ID_MIN, bits);                                  \
	     (id) < darr_len(mgmt_be_adapters_by_id); (id) = _GET_NEXT_SET((id) + 1, bits))

/* This is required to avoid assignment in if conditional in FOREACH_BE_ADAPTER_BITS :( */
#define _GET_NEXT_SET_ADAPTER(id, adapter, bits)                                                  \
	({                                                                                        \
		mgmt_be_client_id_t _gnsa_id = (id);                                              \
                                                                                                  \
		for (; _gnsa_id < darr_len(mgmt_be_adapters_by_id); _gnsa_id++) {                 \
			if (IS_IDBIT_SET(bits, _gnsa_id)) {                                       \
				(adapter) = mgmt_be_get_adapter_by_id(_gnsa_id);                  \
				if ((adapter))                                                    \
					break;                                                    \
			}                                                                         \
		}                                                                                 \
		_gnsa_id;                                                                         \
	})


#define FOREACH_BE_ADAPTER_BITS(id, adapter, bits)                                                \
	for ((adapter) = NULL,                                                                    \
	    (id) = _GET_NEXT_SET_ADAPTER(MGMTD_BE_CLIENT_ID_MIN, (adapter), (bits));              \
	     (id) < darr_len(mgmt_be_adapters_by_id);                                             \
	     (id) = _GET_NEXT_SET_ADAPTER((id) + 1, (adapter), (bits)))

/* ---------- */
/* Prototypes */
/* ---------- */

/* Initialise backend adapter module. */
extern void mgmt_be_adapter_init(struct event_loop *tm);

/* Destroy the backend adapter module. */
extern void mgmt_be_adapter_destroy(void);

/* Fetch backend adapter given an client ID. */
extern struct mgmt_be_client_adapter *mgmt_be_get_adapter_by_id(mgmt_be_client_id_t id);

/*
 * The initial configuration of adapter is applied, or there is none. Ends
 * the adapter's cfg_pending.
 */
extern void mgmt_be_adapter_send_cfg_init_done(struct mgmt_be_client_adapter *adapter);

/*
 * The clients that wait for their full configuration (cfg_pending): held
 * until mgmtd's startup configuration is complete (mgmtd/mgmt_startup.h),
 * not in sync until running is whole, or about to get it. An ordinary commit, validate-only included, applies
 * nothing to them: each validates the full configuration the commit would
 * give it, and the full configuration it gets later carries the commit.
 */
extern uint64_t mgmt_be_cfg_pending_clients(void);

/* Toggle debug on or off for connected clients. */
extern void mgmt_be_adapter_toggle_client_debug(bool set);

/*
 * The full configuration of adapter in config, as changes: running for its
 * first configuration, the target of a commit for what it validates of it
 * meanwhile (mgmt_be_cfg_pending_clients()).
 */
extern struct nb_config_cbs mgmt_be_adapter_get_config(struct mgmt_be_client_adapter *adapter,
						       const struct nb_config *config);

/*
 * mgmtd's startup configuration is complete, or running became whole: send
 * the held and the not in sync whose wait is over their first one.
 */
extern void mgmt_be_adapter_startup_release(void);

/*
 * event happens to the start of adapter (mgmt_be_start.h), text is the reason
 * that came with it, or NULL. Shown by mgmt_be_adapter_down_write().
 */
extern void mgmt_be_adapter_start_event(struct mgmt_be_client_adapter *adapter,
					enum mgmt_be_start_event event, const char *text);

/*
 * Close the connection of adapter for what it did, why says it of "it". The
 * adapter is deleted, at once or after the message handler that runs.
 */
extern void mgmt_be_adapter_drop(struct mgmt_be_client_adapter *adapter, const char *why);

/* `show mgmt backend-adapter all [json]`. */
extern void mgmt_be_adapter_status_write(struct vty *vty, bool uj);

/* `show mgmt backend-adapter down [json]`. */
extern void mgmt_be_adapter_down_write(struct vty *vty, bool uj);

/*
 * Dump xpath registry for each backend client to vty.
 */
extern void mgmt_be_xpath_register_write(struct vty *vty, const char *type_str);

/*
 * The registry of type_str ("config", "oper", "rpc") as JSON: each path
 * with its keyed form (the keys of the lists on it) and the names of the
 * clients registered there, also those not connected now.
 */
extern void mgmt_be_xpath_register_json(struct vty *vty, const char *type_str);


/**
 * Send a native message to a backend client
 *
 * Args:
 *	adapter: the client to send the message to.
 *	msg: a native message from mgmt_msg_native_alloc_msg()
 *
 * Return:
 *	Any return value from msg_conn_send_msg().
 */
extern int mgmt_be_adapter_send(struct mgmt_be_client_adapter *adapter, void *msg);

enum mgmt_be_xpath_subscr_type {
	MGMT_BE_XPATH_SUBSCR_TYPE_CFG,
	MGMT_BE_XPATH_SUBSCR_TYPE_OPER,
	MGMT_BE_XPATH_SUBSCR_TYPE_NOTIF,
	MGMT_BE_XPATH_SUBSCR_TYPE_RPC,
};

/**
 * Lookup the clients which are subscribed to a given `xpath`
 * and the way they are subscribed.
 *
 * Args:
 *     xpath - the xpath to check for subscription information.
 *     type - type of subscription to check for.
 */
extern uint64_t mgmt_be_interested_clients(const char *xpath,
					   enum mgmt_be_xpath_subscr_type type, const char *dbg_user);

/**
 * mgmt_be_cfg_clients() - The clients that take a configuration change.
 * @xpath: The data path of the changed node.
 * @snode: Its schema node, NULL for a path that names none (no client).
 * @dbg_user: The caller, for the debug records.
 *
 * Returns: the clients subscribed to @xpath that have the YANG module of
 * @snode and of each of its schema ancestors.
 */
extern uint64_t mgmt_be_cfg_clients(const char *xpath, const struct lysc_node *snode,
				    const char *dbg_user);

/**
 * mgmt_be_oper_clients() - The clients that provide operational state.
 * @xpath: The data path of the query, a notify selector or a periodic one.
 * @dbg_user: The caller, for the debug records.
 *
 * Returns: the clients that registered operational state along @xpath (one
 * path a prefix of the other) and have the YANG module of the schema node of
 * @xpath and of each of its schema ancestors, the rule of
 * mgmt_be_cfg_clients(). Where @xpath names several schema nodes the
 * modules of one of them are enough. A path that names none (the root)
 * selects by the registrations alone.
 */
extern uint64_t mgmt_be_oper_clients(const char *xpath, const char *dbg_user);

/**
 * mgmt_be_oper_bound() - Keep of a backend's operational reply its own part.
 * @adapter: The backend that sent the reply.
 * @tree: The reply, its first top-level sibling; NULL when nothing is kept.
 *
 * Keeps the subtrees at or below the operational paths @adapter registered
 * and the path to them, the ancestors with their list keys. Drops every
 * other node, and a list entry or container that holds nothing beyond its
 * keys once that is done. So a backend asked for an ancestor of what it
 * registered, as isisd for the interface list, adds its own subtree and
 * neither entries nor leaves of another backend's part.
 */
extern void mgmt_be_oper_bound(const struct mgmt_be_client_adapter *adapter,
			       struct lyd_node **tree);

/**
 * mgmt_be_get_notify_conn() - Get the connection associated with the special session_id.
 * @client_id: The client id to get the backend client connection for.
 * @format: The notification data format to use for this connection.
 *
 * Returns: The connection to use for sending notifications for the given session_id.
 */
extern struct msg_conn *mgmt_be_get_notify_conn(uint client_id, LYD_FORMAT *format);

/*
 * Dump backend client information for a given xpath to vty.
 */
extern void mgmt_be_adapter_show_xpath_registries(struct vty *vty, const char *xpath);

/*
 * Specials for mgmtd internally handling BE like behaviors
 */
extern bool mgmt_is_mgmtd_interested(const char *xpath);

#endif /* _FRR_MGMTD_BE_ADAPTER_H_ */
