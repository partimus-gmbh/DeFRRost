// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Backend Client Connection Adapter
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 * Copyright (c) 2023-2025, LabN Consulting, L.L.C.
 */

#include <zebra.h>
#include "darr.h"
#include "frrevent.h"
#include "frrstr.h"
#include "json.h"
#include "sockopt.h"
#include "network.h"
#include "libfrr.h"
#include "mgmt_msg.h"
#include "mgmt_msg_native.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_memory.h"
#include "mgmt_be_client.h"
#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_be_start.h"
#include "mgmtd/mgmt_startup.h"

#define _dbg_nf(fmt, ...)   DEBUGD(&mgmt_debug_be, "BE-ADAPTER: " fmt, ##__VA_ARGS__)
#define _dbg(fmt, ...)	    DEBUGD(&mgmt_debug_be, "BE-ADAPTER: %s: " fmt, __func__, ##__VA_ARGS__)
#define _log_warn(fmt, ...) zlog_warn("BE-ADAPTER: %s: WARNING: " fmt, __func__, ##__VA_ARGS__)
#define _log_err(fmt, ...)  zlog_err("BE-ADAPTER: %s: ERROR: " fmt, __func__, ##__VA_ARGS__)

/* ----- */
/* Types */
/* ----- */

/*
 * Mapping of YANG XPath prefixes to their corresponding backend clients.
 */
struct mgmt_be_xpath_map {
	char *xpath_prefix;
	uint64_t clients;
};

/* ---------- */
/* Prototypes */
/* ---------- */

/* Forward declarations */
static void be_adapter_sched_init_event(struct mgmt_be_client_adapter *adapter);
static const char *be_adapter_init_state(const struct mgmt_be_client_adapter *adapter);
static void be_start_event(const char *name, enum mgmt_be_start_event event, const char *text);

static void be_adapter_delete(struct mgmt_be_client_adapter *adapter);

/* --------- */
/* Constants */
/* --------- */

/*
 * Client IDs
 */

/* ---------------- */
/* Global Variables */
/* ---------------- */

/*
 * We would like to have a better ADT than one with O(n) comparisons
 *
 * Perhaps it's possible to sort this array in a way that allows binary search
 * to find the start, then walk until no possible match can follow? Intuition
 * says this probably involves exact match/no-match on a stem in the map array
 * or something like that.
 */

static struct mgmt_be_xpath_map *be_cfg_xpath_map;
static struct mgmt_be_xpath_map *be_oper_xpath_map;
static struct mgmt_be_xpath_map *be_notif_xpath_map;
static struct mgmt_be_xpath_map *be_rpc_xpath_map;

static struct event_loop *mgmt_loop;
static struct msg_server mgmt_be_server = {.fd = -1};

LIST_HEAD(be_adapter_list_head, mgmt_be_client_adapter) be_adapters;

typedef uint mgmt_be_client_id_t;
static char **mgmt_be_client_names;

/*
 * What mgmtd saw of each backend that ever subscribed to it, by its name:
 * the connection it has now and the last one that ended. Shown while the
 * backend is down or does not have its configuration.
 */
struct mgmt_be_record {
	char *name; /* darr */
	struct mgmt_be_start start;
	char *now_reason;     /* darr, of the connection it has now */
	time_t now_connected; /* when it began */
	/* of the connection whose end is start.last */
	char *reason; /* darr */
	time_t connected;
	time_t ended;
	/* when a connection ended on which it had its configuration, 0: none did */
	time_t ran;
};
static struct mgmt_be_record *be_records; /* darr */
static time_t be_records_since;
struct mgmt_be_client_adapter **mgmt_be_adapters_by_id;

/*
 * Mgmtd has it's own special "interested-in" xpath maps since it's not actually
 * a backend client of itself; it's own tree is modified directly when
 * processing changes from the front end clients
 */
static const char *const mgmtd_config_xpaths[] = {
	/* this router's name, domain, allow-reserved-ranges and logging */
	"/frr-system:system",
	/* the key chains of frr-key-chain, for the state of their keys */
	"/frr-key-chain:key-chains",
	/* the profile of defaults, also mgmtd's (defaults_nb.h) */
	"/frr-defaults:defaults",
};


/* ---------------- */
/* Lookup Functions */
/* ---------------- */

static struct mgmt_be_client_adapter *mgmt_be_find_adapter_by_fd(int conn_fd)
{
	struct mgmt_be_client_adapter *adapter;

	LIST_FOREACH (adapter, &be_adapters, link)
		if (adapter->conn->fd == conn_fd)
			return adapter;
	return NULL;
}

struct mgmt_be_client_adapter *mgmt_be_get_adapter_by_id(mgmt_be_client_id_t id)
{
	if (id < darr_len(mgmt_be_adapters_by_id))
		return mgmt_be_adapters_by_id[id];
	return NULL;
}

printfrr_ext_autoreg_p("MBI", printfrr_be_id);
static ssize_t printfrr_be_id(struct fbuf *buf, struct printfrr_eargs *ea, const void *ptr)
{
	mgmt_be_client_id_t id = *(mgmt_be_client_id_t *)ptr;

	if (id < darr_len(mgmt_be_client_names))
		return bputs(buf, mgmt_be_client_names[id]);
	return bprintfrr(buf, "unknown-client-id-%d", id);
}

printfrr_ext_autoreg_p("MBM", printfrr_be_mask);
static ssize_t printfrr_be_mask(struct fbuf *buf, struct printfrr_eargs *ea, const void *ptr)
{
	uint64_t bits = *(const uint64_t *)ptr;
	mgmt_be_client_id_t id;
	size_t total_len = 0;
	bool first = true;

	for (id = 0; id < 64; id++) {
		if (IS_IDBIT_UNSET(bits, id))
			continue;
		if (!first)
			total_len += bputch(buf, '|');
		if (id >= darr_len(mgmt_be_client_names))
			total_len += bprintfrr(buf, "unknown-client-id-%d", id);
		else
			total_len += bputs(buf, mgmt_be_client_names[id]);
		first = false;
	}
	return total_len;
}

/* ======================= */
/* XPath Mapping Functions */
/* ======================= */

/*
 * Check if either map_path or xpath is a prefix of the other along path
 * boundaries (i.e., either module name ending with ':' or path segment ending
 * with '/' or 0 byte). Before checking
 * the xpath is converted to a regular path string (i.e., removing predicates).
 */
static bool mgmt_be_xpath_prefix(const char *map_path, const char *xpath)
{
	int xc, pc = 0;

	while ((xc = *xpath++)) {
		if (xc == '[') {
			xpath = frrstr_skip_over_char(xpath, ']');
			if (!xpath)
				return false;
			continue;
		}
		pc = *map_path++;
		if (!pc)
			/* pc is done, if xpath ends at a path separator, it's a match */
			return (xc == '/' || xc == ':');
		if (pc != xc)
			return false;
	}
	pc = *map_path++;
	/* if they are equal, or map_path ends at a path separator, it's a match */
	return (!pc || pc == '/' || pc == ':');
}

/*
 * Whether the client has implemented the YANG module of the schema node
 * snode and of each of its ancestors. A subscription to a tree matches the
 * nodes other modules add to it by augments too, and a client that lacks
 * such a module cannot take them.
 */
static bool be_adapter_has_modules_of(const struct mgmt_be_client_adapter *adapter,
				      const struct lysc_node *snode)
{
	char *const *module;
	bool found;

	for (; snode; snode = snode->parent) {
		found = false;
		darr_foreach_p (adapter->modules, module) {
			if (!strcmp(*module, snode->module->name)) {
				found = true;
				break;
			}
		}
		if (!found)
			return false;
	}
	return true;
}

/*
 * Get the mask of clients interested in an xpath: the clients subscribed to
 * it. The clients that take a configuration change are fewer, see
 * mgmt_be_cfg_clients().
 */
uint64_t mgmt_be_interested_clients(const char *xpath, enum mgmt_be_xpath_subscr_type type,
				    const char *dbg_user)
{
	struct mgmt_be_xpath_map *maps = NULL, *map;
	uint64_t clients = 0;
	const char *typ = "providers";
	bool wild_root;

	switch (type) {
	case MGMT_BE_XPATH_SUBSCR_TYPE_CFG:
		typ = "consumers";
		maps = be_cfg_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_OPER:
		maps = be_oper_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_NOTIF:
		typ = "consumers";
		maps = be_notif_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_RPC:
		maps = be_rpc_xpath_map;
		break;
	}

	/* wild_root will select all clients that advertise op-state */
	wild_root = !strcmp(xpath, "/") || !strcmp(xpath, "/*");
	darr_foreach_p (maps, map) {
		if (wild_root || mgmt_be_xpath_prefix(map->xpath_prefix, xpath)) {
			_dbg_nf("%s: xpath: '%s' matched map-prefix: '%s' clients: %s %pMBM",
				dbg_user, xpath, map->xpath_prefix, typ, &map->clients);
			clients |= map->clients;
		}
	}

	if (clients)
		_dbg_nf("%s: xpath: '%s' registered clients: %pMBM", dbg_user, xpath, &clients);
	else
		_dbg_nf("%s: no registered clients for xpath: '%s'", dbg_user, xpath);

	return clients;
}

/*
 * The clients that take a change of the configuration node at xpath, whose
 * schema node is snode: a client that subscribed to xpath and has the module
 * of snode and of each of its ancestors. A commit and the configuration of a
 * client that connects both ask here.
 */
uint64_t mgmt_be_cfg_clients(const char *xpath, const struct lysc_node *snode, const char *dbg_user)
{
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;
	uint64_t clients;

	clients = mgmt_be_interested_clients(xpath, MGMT_BE_XPATH_SUBSCR_TYPE_CFG, dbg_user);
	FOREACH_BE_ADAPTER_BITS (id, adapter, clients) {
		if (snode && be_adapter_has_modules_of(adapter, snode))
			continue;
		_dbg_nf("%s: xpath: '%s' is of a module client %pMBI lacks", dbg_user, xpath, &id);
		UNSET_IDBIT(clients, id);
	}
	return clients;
}

uint64_t mgmt_be_oper_clients(const char *xpath, const char *dbg_user)
{
	const struct lysc_node **snodes = NULL;
	const struct lysc_node **snode;
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;
	uint64_t clients;
	bool simple, has;

	clients = mgmt_be_interested_clients(xpath, MGMT_BE_XPATH_SUBSCR_TYPE_OPER, dbg_user);
	if (!clients || !strcmp(xpath, "/") || !strcmp(xpath, "/*"))
		return clients;
	if (yang_resolve_snode_xpath(ly_native_ctx, xpath, &snodes, &simple) != LY_SUCCESS ||
	    !darr_len(snodes)) {
		darr_free(snodes);
		return clients;
	}

	FOREACH_BE_ADAPTER_BITS (id, adapter, clients) {
		has = false;
		darr_foreach_p (snodes, snode) {
			if (be_adapter_has_modules_of(adapter, *snode)) {
				has = true;
				break;
			}
		}
		if (has)
			continue;
		_dbg_nf("%s: xpath: '%s' is of a module client %pMBI lacks", dbg_user, xpath, &id);
		UNSET_IDBIT(clients, id);
	}
	darr_free(snodes);
	return clients;
}

/* Whether the schema node above is node or one of its schema ancestors. */
static bool be_snode_at_or_above(const struct lysc_node *above, const struct lysc_node *node)
{
	for (; node; node = node->parent)
		if (node == above)
			return true;
	return false;
}

/* Whether a list entry or container holds a node besides its keys. */
static bool be_dnode_has_non_key_child(const struct lyd_node *dnode)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(dnode), child)
		if (!child->schema || !lysc_is_key(child->schema))
			return true;
	return false;
}

/*
 * Prune the siblings starting at *first to the schema nodes in bounds, see
 * mgmt_be_oper_bound(). *first follows when the first sibling goes.
 */
static void be_oper_prune_siblings(struct lyd_node **first, const struct lysc_node **bounds)
{
	const struct lysc_node **bound;
	struct lyd_node *dnode, *next;
	bool inside, above;

	for (dnode = *first; dnode; dnode = next) {
		next = dnode->next;
		inside = above = false;
		if (dnode->schema && lysc_is_key(dnode->schema))
			continue;
		darr_foreach_p (bounds, bound) {
			if (!dnode->schema)
				break;
			if (be_snode_at_or_above(*bound, dnode->schema)) {
				inside = true;
				break;
			}
			if (be_snode_at_or_above(dnode->schema, *bound))
				above = true;
		}
		if (inside)
			continue;
		if (above) {
			struct lyd_node *child = lyd_child(dnode);

			be_oper_prune_siblings(&child, bounds);
			if (be_dnode_has_non_key_child(dnode))
				continue;
		}
		if (dnode == *first)
			*first = next;
		lyd_free_tree(dnode);
	}
}

void mgmt_be_oper_bound(const struct mgmt_be_client_adapter *adapter, struct lyd_node **tree)
{
	const struct lysc_node **bounds = NULL;
	const struct lysc_node *snode;
	struct mgmt_be_xpath_map *map;

	darr_foreach_p (be_oper_xpath_map, map) {
		if (IS_IDBIT_UNSET(map->clients, adapter->id))
			continue;
		if (!strcmp(map->xpath_prefix, "/")) {
			darr_free(bounds);
			return;
		}
		snode = lys_find_path(ly_native_ctx, NULL, map->xpath_prefix, 0);
		if (snode)
			*darr_append(bounds) = snode;
	}
	be_oper_prune_siblings(tree, bounds);
	darr_free(bounds);
}

/*
 * Test for interest by mgmtd in xpath.
 *
 * Mgmtd handles it's own config directly vs as a backend client of
 * itself. This function supports that.
 */
bool mgmt_is_mgmtd_interested(const char *xpath)
{
	const char *const *match = mgmtd_config_xpaths;
	const char *const *ematch = match + array_size(mgmtd_config_xpaths);

	for (; match < ematch; match++) {
		if (mgmt_be_xpath_prefix(*match, xpath)) {
			_dbg("mgmtd: subscribed to %s", xpath);
			return true;
		}
	}
	return false;
}


/*
 * Whether the configuration of a connecting client holds the node at xpath:
 * the same answer as for a commit that changes it.
 */
static bool be_client_wants_cfg(const char *xpath, const struct lyd_node *dnode,
				mgmt_be_client_id_t id)
{
	uint64_t clients = mgmt_be_cfg_clients(xpath, dnode->schema, "init-config");

	if (IS_IDBIT_SET(clients, id)) {
		_dbg_nf("init-config: %pMBI: WANTS: %s", &id, xpath);
		return true;
	}
	_dbg_nf("init-config: %pMBI: unwanted: %s", &id, xpath);
	return false;
}

/*
 * The full configuration of adapter in config: the create-changes of what
 * config holds that the adapter takes.
 */
struct nb_config_cbs mgmt_be_adapter_get_config(struct mgmt_be_client_adapter *adapter,
						const struct nb_config *config)
{
	struct nb_config_cbs changes = { 0 };
	const struct lyd_node *root, *dnode;
	uint32_t seq = 0;
	char *xpath;

	_dbg("Getting the full config for backend client: %s", adapter->name);

	LY_LIST_FOR (config->dnode, root) {
		LYD_TREE_DFS_BEGIN (root, dnode) {
			/*
			 * Implicit defaults are not configuration: the backend
			 * re-materializes them from the schema on validation.
			 * Pushing them would make every default-valued leaf
			 * explicitly set on the backend side. An implicit node
			 * can only carry implicit descendants (libyang clears
			 * the parent's default flag when an explicit child is
			 * inserted), so the whole subtree can be skipped.
			 */
			if (CHECK_FLAG(dnode->flags, LYD_DEFAULT)) {
				LYD_TREE_DFS_continue = 1;
			} else if (!lysc_is_key(dnode->schema)) {
				xpath = lyd_path(dnode, LYD_PATH_STD, NULL, 0);
				if (be_client_wants_cfg(xpath, dnode, adapter->id))
					nb_config_diff_add_change(&changes, NB_CB_CREATE, &seq,
								  dnode);
				else
					LYD_TREE_DFS_continue = 1; /* skip any subtree */
				free(xpath);
			}
			LYD_TREE_DFS_END(root, dnode);
		}
	}
	return changes;
}

static bool be_adapter_subscribe_prefix_ok(const char *prefix)
{
	const char *sep;
	char *module_name;
	int err;

	if (*prefix++ != '/')
		return false;

	/* A subscription to "/" is valid and means "all modules" */
	if (*prefix == 0)
		return true;

	sep = strchr(prefix, ':');
	if (!sep) {
		if (!nb_assure_module(prefix))
			return true;
		_log_err("Cannot load YANG module matching subscription request: %s", prefix);
		return false;
	}
	module_name = darr_sprintf("%.*s", (int)(sep - prefix), prefix);
	err = nb_assure_module(module_name);
	darr_free(module_name);

	if (!err && nb_node_find(--prefix))
		return true;
	_log_err("Cannot find schema node matching subscription request: %s", prefix);
	return false;
}

static void be_adapter_register_client_xpath(mgmt_be_client_id_t id, const char *xpath,
					     enum mgmt_be_xpath_subscr_type type)
{
	struct mgmt_be_xpath_map **maps, *map;
	const char *interest = "interest in";
	const char *typ = NULL;

	maps = NULL;

	switch (type) {
	case MGMT_BE_XPATH_SUBSCR_TYPE_CFG:
		typ = "CONFIG";
		maps = &be_cfg_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_OPER:
		interest = "to provide";
		typ = "OPER-STATE";
		maps = &be_oper_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_NOTIF:
		typ = "NOTIFICATION";
		maps = &be_notif_xpath_map;
		break;
	case MGMT_BE_XPATH_SUBSCR_TYPE_RPC:
		typ = "RPC";
		maps = &be_rpc_xpath_map;
		break;
	}

	darr_foreach_p (*maps, map) {
		if (!strcmp(xpath, map->xpath_prefix)) {
			_dbg("%pMBI registers %s %s xpath: '%s' joining: %pMBM", &id, interest,
			     typ, xpath, &map->clients);
			SET_IDBIT(map->clients, id);
			return;
		}
	}
	/* we didn't find a matching entry */
	map = darr_append(*maps);
	map->xpath_prefix = darr_strdup(xpath);
	map->clients = (1ul << id);
	_dbg("%pMBI registers %s %s xpath: '%s'", &id, interest, typ, xpath);
}

static void be_adapter_xpath_maps_init(void)
{
	be_adapter_register_client_xpath(MGMTD_BE_CLIENT_ID_MGMTD, "/frr-backend:clients",
					 MGMT_BE_XPATH_SUBSCR_TYPE_OPER);
	be_adapter_register_client_xpath(MGMTD_BE_CLIENT_ID_MGMTD, "/frr-system",
					 MGMT_BE_XPATH_SUBSCR_TYPE_RPC);
	be_adapter_register_client_xpath(MGMTD_BE_CLIENT_ID_MGMTD, "/frr-key-chain:key-chains",
					 MGMT_BE_XPATH_SUBSCR_TYPE_OPER);
}

/*
 * Cleanup the xpath maps.
 */
static void be_adapter_xpath_maps_cleanup(void)
{
	struct mgmt_be_xpath_map *map;

	darr_foreach_p (be_cfg_xpath_map, map)
		darr_free(map->xpath_prefix);
	darr_free(be_cfg_xpath_map);

	darr_foreach_p (be_oper_xpath_map, map)
		darr_free(map->xpath_prefix);
	darr_free(be_oper_xpath_map);

	darr_foreach_p (be_notif_xpath_map, map)
		darr_free(map->xpath_prefix);
	darr_free(be_notif_xpath_map);

	darr_foreach_p (be_rpc_xpath_map, map)
		darr_free(map->xpath_prefix);
	darr_free(be_rpc_xpath_map);
}


/* ============================== */
/* Backend Message (API) Handling */
/* ============================== */

/*
 * The TXN module is the primary producer/consumer of messages to/from backend
 * clients so that is where you will find most of the backend message handling
 * functions.
 */

int mgmt_be_adapter_send(struct mgmt_be_client_adapter *adapter, void *_msg)
{
	struct mgmt_msg_header *msg = (struct mgmt_msg_header *)_msg;
	uint64_t txn_id = msg->refer_id;
	int ret;

	_dbg("Sending %s to '%s' txn-id: %" PRIu64, mgmt_msg_code_name(msg->code), adapter->name,
	     txn_id);

	ret = mgmt_msg_native_send_msg(adapter->conn, msg, false);
	if (ret) {
		_log_err("Failed sending %s to '%s' txn-id: %" PRIu64,
			 mgmt_msg_code_name(msg->code), adapter->name, txn_id);
		/* the connection ends by it: here, so that no caller has to tell why */
		mgmt_be_adapter_start_event(adapter, MGMT_BE_START_DROPPED,
					    "mgmtd could not send it a message");
	}
	return ret;
}

struct msg_conn *mgmt_be_get_notify_conn(uint client_id, LYD_FORMAT *format)
{
	struct mgmt_be_client_adapter *adapter = mgmt_be_get_adapter_by_id(client_id);

	*format = LYD_JSON;
	if (!adapter)
		return NULL;
	return adapter->conn;
}

/* ----------------------------- */
/* What mgmtd saw of its backends */
/* ----------------------------- */

static struct mgmt_be_record *be_record_find(const char *name)
{
	struct mgmt_be_record *record;

	darr_foreach_p (be_records, record)
		if (!strcmp(record->name, name))
			return record;
	return NULL;
}

/* event happens to the backend name, text is the reason that came with it */
static void be_start_event(const char *name, enum mgmt_be_start_event event, const char *text)
{
	struct mgmt_be_record *record;
	enum mgmt_be_start_step was;
	bool takes;

	/* mgmtd's own client gets no configuration and ends with mgmtd */
	if (!strcmp(name, mgmt_be_client_names[MGMTD_BE_CLIENT_ID_MGMTD]))
		return;
	record = be_record_find(name);
	if (!record) {
		/* it has a client id: there are as many records at most */
		if (event != MGMT_BE_START_CONNECTED ||
		    darr_len(be_records) >= MGMTD_BE_CLIENT_ID_MAX)
			return;
		record = darr_appendz(be_records);
		record->name = darr_strdup(name);
	}

	was = record->start.step;
	takes = mgmt_be_start_step(&record->start, event);
	if (event == MGMT_BE_START_CONNECTED) {
		record->now_connected = time(NULL);
		darr_free(record->now_reason);
	} else if (event == MGMT_BE_START_GONE) {
		if (was == MGMT_BE_STEP_CONFIGURED)
			record->ran = time(NULL);
		if (takes) {
			record->connected = record->now_connected;
			record->ended = time(NULL);
			darr_free(record->reason);
			if (mgmt_be_end_has_reason(record->start.last)) {
				record->reason = record->now_reason;
				record->now_reason = NULL;
			}
		}
		darr_free(record->now_reason);
	} else if (takes) {
		darr_free(record->now_reason);
		record->now_reason = text && text[0] ? darr_strdup(text) : NULL;
	}
	if (record->start.last == MGMT_BE_END_NONE)
		darr_free(record->reason);
}

/*
 * A subscribe of name that mgmtd does not take. It makes no backend, so only
 * one that is known and down has a start that failed by it.
 */
static void be_record_refused(const char *name, const char *why)
{
	const struct mgmt_be_record *record = be_record_find(name);

	if (!record || record->start.step != MGMT_BE_STEP_DOWN)
		return;
	be_start_event(name, MGMT_BE_START_CONNECTED, NULL);
	be_start_event(name, MGMT_BE_START_DROPPED, why);
	be_start_event(name, MGMT_BE_START_GONE, NULL);
}

static void be_records_free(void)
{
	struct mgmt_be_record *record;

	darr_foreach_p (be_records, record) {
		darr_free(record->name);
		darr_free(record->now_reason);
		darr_free(record->reason);
	}
	darr_free(be_records);
}

void mgmt_be_adapter_start_event(struct mgmt_be_client_adapter *adapter,
				 enum mgmt_be_start_event event, const char *text)
{
	/* before its subscribe the backend has no name */
	if (adapter->id < MGMTD_BE_CLIENT_ID_MAX)
		be_start_event(adapter->name, event, text);
}

void mgmt_be_adapter_drop(struct mgmt_be_client_adapter *adapter, const char *why)
{
	mgmt_be_adapter_start_event(adapter, MGMT_BE_START_DROPPED, why);
	msg_conn_disconnect(adapter->conn, false);
}

static void be_adapter_handle_subscribe(struct mgmt_msg_subscribe *msg, size_t msg_len,
					struct mgmt_be_client_adapter *adapter)
{
	mgmt_be_client_id_t id;
	struct mgmt_be_client_adapter *old;
	const char **s = NULL;
	const char *new_name;
	uint i = 0;
	uint j;

	_dbg("SUBSCRIBE '%s' to register xpaths config: %u oper: %u notif: %u rpc: %u",
	     adapter->name, msg->nconfig, msg->noper, msg->nnotify, msg->nrpc);

	s = mgmt_msg_native_strings_decode(msg, msg_len, msg->strings);
	if (!s) {
		_log_err("Corrupt subscribe msg from '%s'", adapter->name);
		mgmt_be_adapter_drop(adapter, "its subscribe message is corrupt");
		return;
	}
	if (darr_len(s) !=
	    (1u + msg->nconfig + msg->noper + msg->nnotify + msg->nrpc + msg->nmodules)) {
		_log_err("Corrupt subscribe msg from '%s': len == %u", adapter->name, darr_len(s));
		mgmt_be_adapter_drop(adapter, "its subscribe message is corrupt");
		goto done;
	}

	/*
	 * Every configuration path names a module: a client that names none
	 * (one older than the module list) would register and be sent nothing.
	 */
	if (!msg->nmodules) {
		_log_err("Backend '%s' names no YANG modules, it could take no configuration: disconnecting",
			 s[i]);
		be_record_refused(s[i],
				  "it names no YANG modules, it is of another version than mgmtd");
		msg_conn_disconnect(adapter->conn, false);
		goto done;
	}

	new_name = s[i++];
	_dbg("\"%s\" now known as \"%s\"", adapter->name, new_name);
	darr_in_strdup(adapter->name, new_name);

	for (j = i; j < darr_len(s) - msg->nmodules; j++) {
		if (!be_adapter_subscribe_prefix_ok(s[j]))
			_log_warn("invalid xpath prefix: %s", s[j]);
	}

	/* Get or allocate the ID based on the name */
	for (id = 0; id < darr_len(mgmt_be_client_names); id++)
		if (!strcmp(mgmt_be_client_names[id], adapter->name))
			break;
	/* Only allow new ID if we have space in uin64_t bitmask i.e., 64 */
	if (id >= MGMTD_BE_CLIENT_ID_MAX) {
		_log_err("No available client IDs for '%s', disconnecting.", adapter->name);
		be_adapter_delete(adapter);
		goto done;
	}
	/* Allocate new ID */
	if (id == darr_len(mgmt_be_client_names))
		*darr_append(mgmt_be_client_names) = darr_strdup(adapter->name);

	adapter->id = id;
	if (id >= darr_len(mgmt_be_adapters_by_id))
		darr_ensure_i(mgmt_be_adapters_by_id, id);
	else if (mgmt_be_adapters_by_id[id]) {
		old = mgmt_be_adapters_by_id[id];
		_dbg("client: %s using fd: %d reconnected with fd: %d", old->name, old->conn->fd,
		     adapter->conn->fd);
		be_adapter_delete(old);
	}
	mgmt_be_adapters_by_id[adapter->id] = adapter;
	be_start_event(adapter->name, MGMT_BE_START_CONNECTED, NULL);

	/*
	 * Nothing but the full configuration until CFG_INIT_DONE. mgmtd's own
	 * client gets no initial configuration and no CFG_INIT_DONE
	 * (txn_cfg_be_client_connect()), so it is never pending.
	 */
	adapter->cfg_pending = msg->fresh && id != MGMTD_BE_CLIENT_ID_MGMTD;
	adapter->holds_config = adapter->cfg_pending && msg->holds_config;

	_dbg("\"%s\" backend has client id: %u%s%s", adapter->name, id,
	     adapter->cfg_pending ? ", full configuration first" : "",
	     adapter->holds_config ? ", holds configuration" : "");

	/* schedule INIT sequence now that it is registered */
	be_adapter_sched_init_event(adapter);

	for (j = 0; j < msg->nconfig; j++)
		be_adapter_register_client_xpath(adapter->id, s[i++],
						 MGMT_BE_XPATH_SUBSCR_TYPE_CFG);

	for (j = 0; j < msg->noper; j++)
		be_adapter_register_client_xpath(adapter->id, s[i++],
						 MGMT_BE_XPATH_SUBSCR_TYPE_OPER);

	darr_ensure_avail(adapter->notify_xpaths, msg->nnotify);
	for (j = 0; j < msg->nnotify; i++, j++)
		*darr_append(adapter->notify_xpaths) = darr_strdup(s[i]);

	for (j = 0; j < msg->nrpc; j++)
		be_adapter_register_client_xpath(adapter->id, s[i++],
						 MGMT_BE_XPATH_SUBSCR_TYPE_RPC);

	darr_ensure_avail(adapter->modules, msg->nmodules);
	for (j = 0; j < msg->nmodules; i++, j++)
		*darr_append(adapter->modules) = darr_strdup(s[i]);

	/* Now add our notify-select strings to the global ADT */
	if (darr_len(adapter->notify_xpaths))
		mgmt_fe_ns_string_add_be_client(id, (const char **)adapter->notify_xpaths);

	/*
	 * Need to update the backend with its notify selectors, it can then
	 * resend it's operational state to keep everyone interested up-to-date.
	 */
	mgmt_txn_send_notify_selectors(0, 0, IDBIT_MASK(id), true, NULL);

	zlog_notice("Backend daemon: %s registers with mgmtd (client-id: %u)", adapter->name,
		    adapter->id);
done:
	darr_free_free(s);
}


static void be_adapter_process_msg(uint8_t version, uint8_t *data, size_t msg_len,
				   struct msg_conn *conn)
{
	struct mgmt_be_client_adapter *adapter = conn->user;
	struct mgmt_msg_header *msg = (typeof(msg))data;
	struct mgmt_msg_error *error_msg;

	if (version != MGMT_MSG_VERSION_NATIVE) {
		_log_err("Protobuf not supported for backend messages (adapter: %s)",
			 adapter->name);
		return;
	}
	if (msg_len < sizeof(*msg)) {
		_log_err("native message to adapter %s too short %zu", adapter->name, msg_len);
		return;
	}
	/* the handlers read the fixed fields of their message */
	if (msg_len < mgmt_msg_get_min_size(msg->code)) {
		_log_err("%s from adapter %s too short %zu", mgmt_msg_code_name(msg->code),
			 adapter->name, msg_len);
		mgmt_be_adapter_drop(adapter, "it sent a message that is too short");
		return;
	}

	/*
	 * Most messages are sent to the TXN module for processing.
	 *
	 * NOTE: Handling the config messages may lead to disconnect and
	 * deletion of the adapter. So don't do with it after calling the txn
	 * function.
	 */

	_dbg("Got %s from '%s' txn-id %" PRIu64, mgmt_msg_code_name(msg->code), adapter->name,
	     msg->refer_id);

	if (adapter->id == MGMTD_BE_CLIENT_ID_MAX && msg->code != MGMT_MSG_CODE_SUBSCRIBE) {
		_log_err("backend client '%s' sent message type %s without subscribing first",
			 adapter->name, mgmt_msg_code_name(msg->code));
		msg_conn_disconnect(adapter->conn, false);
		return;
	}

	switch (msg->code) {
	case MGMT_MSG_CODE_SUBSCRIBE:
		be_adapter_handle_subscribe((struct mgmt_msg_subscribe *)msg, msg_len, adapter);
		return;
	case MGMT_MSG_CODE_TXN_REPLY:
		/* mgmtd never asks for one */
		_log_err("backend client '%s' sent a TXN_REPLY, disconnecting", adapter->name);
		mgmt_be_adapter_drop(adapter, "it sent a message that mgmtd never asks for");
		return;
	case MGMT_MSG_CODE_CFG_REPLY:
		mgmt_txn_handle_cfg_reply(msg->refer_id, adapter);
		return;
	case MGMT_MSG_CODE_CFG_APPLY_REPLY: {
		const char *errmsg = NULL;

		if (msg_len > sizeof(struct mgmt_msg_cfg_apply_reply)) {
			if (!MGMT_MSG_VALIDATE_NUL_TERM((struct mgmt_msg_cfg_apply_reply *)msg,
							msg_len)) {
				_log_err("Corrupt CFG_APPLY_REPLY from adapter %s", adapter->name);
				mgmt_be_adapter_drop(adapter, "its answer to a commit is corrupt");
				return;
			}
			errmsg = (const char *)(msg + 1);
		}
		mgmt_txn_handle_cfg_apply_reply(msg->refer_id, adapter, errmsg);
		return;
	}
	case MGMT_MSG_CODE_ERROR:
		error_msg = (typeof(error_msg))msg;
		mgmt_txn_handle_error_reply(adapter, msg->refer_id, msg->req_id, error_msg->error,
					    error_msg->errstr);
		return;
	case MGMT_MSG_CODE_TREE_DATA:
		mgmt_txn_handle_tree_data_reply(adapter, (struct mgmt_msg_tree_data *)msg, msg_len);
		return;
	case MGMT_MSG_CODE_RPC_REPLY:
		mgmt_txn_handle_rpc_reply(adapter, (struct mgmt_msg_rpc_reply *)msg, msg_len);
		return;
	case MGMT_MSG_CODE_NOTIFY:
		mgmt_fe_adapter_send_notify(adapter->id, (struct mgmt_msg_notify_data *)msg,
					    msg_len);
		return;
	default:
		_log_err("unknown native message txn-id %" PRIu64 " req-id %" PRIu64
			 " code %u from BE client for adapter %s",
			 msg->refer_id, msg->req_id, msg->code, adapter->name);
		return;
	}
}

/* =================== */
/* Backend VTY support */
/* =================== */

/* A time of day, with the date and the offset */
static const char *be_time_str(time_t t, char *buf, size_t size)
{
	struct tm tm;

	localtime_r(&t, &tm);
	strftime(buf, size, "%Y-%m-%dT%H:%M:%S%z", &tm);
	return buf;
}

/* A backend that is down */
static bool be_record_down(const struct mgmt_be_record *record)
{
	return record->start.step == MGMT_BE_STEP_DOWN && record->start.last != MGMT_BE_END_NONE;
}

static uint be_records_down(void)
{
	struct mgmt_be_record *record;
	uint count = 0;

	darr_foreach_p (be_records, record)
		count += be_record_down(record);
	return count;
}

/* How the last connection of the backend ended, in an object of JSON */
static void be_record_end_json(const struct mgmt_be_record *record, struct json_object *json)
{
	char buf[64];

	json_object_string_add(json, "lastEnd", mgmt_be_end_name(record->start.last));
	json_object_string_add(json, "lastEndText", mgmt_be_end_text(record->start.last));
	if (record->reason)
		json_object_string_add(json, "lastEndReason", record->reason);
	json_object_string_add(json, "lastEndTime", be_time_str(record->ended, buf, sizeof(buf)));
	if (record->ran)
		json_object_string_add(json, "lastRanTime",
				       be_time_str(record->ran, buf, sizeof(buf)));
}

static void be_record_end_write(const struct mgmt_be_record *record, struct vty *vty)
{
	char buf[64];

	vty_out(vty, "    Last-Ran: \t\t\t%s\n",
		record->ran ? be_time_str(record->ran, buf, sizeof(buf))
			    : "not since mgmtd started");
	vty_out(vty, "    Last-End: \t\t\t%s: %s%s%s\n",
		be_time_str(record->ended, buf, sizeof(buf)), mgmt_be_end_text(record->start.last),
		record->reason ? ": " : "", record->reason ?: "");
}

void mgmt_be_adapter_down_write(struct vty *vty, bool uj)
{
	struct json_object *json = NULL, *jdown = NULL, *jrecord;
	struct mgmt_be_record *record;
	char buf[64];

	if (uj) {
		json = json_object_new_object();
		jdown = json_object_new_array();
		json_object_string_add(json, "mgmtdStartTime",
				       be_time_str(be_records_since, buf, sizeof(buf)));
		json_object_object_add(json, "down", jdown);
	} else {
		vty_out(vty, "MGMTD Backends that are down\n");
	}

	darr_foreach_p (be_records, record) {
		if (!be_record_down(record))
			continue;
		if (uj) {
			jrecord = json_object_new_object();
			json_object_string_add(jrecord, "name", record->name);
			json_object_string_add(jrecord, "lastConnectTime",
					       be_time_str(record->connected, buf, sizeof(buf)));
			be_record_end_json(record, jrecord);
			json_object_array_add(jdown, jrecord);
			continue;
		}
		vty_out(vty, "  Backend: \t\t\t%s\n", record->name);
		vty_out(vty, "    Last-Connect: \t\t%s\n",
			be_time_str(record->connected, buf, sizeof(buf)));
		be_record_end_write(record, vty);
	}

	if (uj) {
		vty_json(vty, json);
		return;
	}
	vty_out(vty, "  Total: %u\n", be_records_down());
	vty_out(vty,
		"  A daemon that is neither here nor in show mgmt backend-adapter all was no backend of this mgmtd, which started at %s: its own log tells why, or mgmtd's when mgmtd turned it away\n",
		be_time_str(be_records_since, buf, sizeof(buf)));
}

/* The record of a backend that is connected and whose last start failed */
static const struct mgmt_be_record *be_adapter_failed(const struct mgmt_be_client_adapter *adapter)
{
	const struct mgmt_be_record *record = be_record_find(adapter->name);

	return record && adapter->id < MGMTD_BE_CLIENT_ID_MAX &&
			       record->start.last != MGMT_BE_END_NONE
		       ? record
		       : NULL;
}

void mgmt_be_adapter_status_write(struct vty *vty, bool uj)
{
	const struct mgmt_be_record *failed;
	struct mgmt_be_client_adapter *adapter;
	struct json_object *json, *jstartup, *jadapters, *jadapter;
	uint count = 0;

	if (uj) {
		json = json_object_new_object();
		jstartup = json_object_new_object();
		mgmt_startup_status_write(vty, jstartup);
		json_object_object_add(json, "startupConfig", jstartup);
		jadapters = json_object_new_array();
		LIST_FOREACH (adapter, &be_adapters, link) {
			jadapter = json_object_new_object();
			json_object_string_add(jadapter, "name", adapter->name);
			json_object_int_add(jadapter, "clientId", adapter->id);
			json_object_string_add(jadapter, "initialConfig",
					       be_adapter_init_state(adapter));
			json_object_boolean_add(jadapter, "holdsConfig", adapter->holds_config);
			failed = be_adapter_failed(adapter);
			if (failed)
				be_record_end_json(failed, jadapter);
			json_object_array_add(jadapters, jadapter);
		}
		json_object_object_add(json, "adapters", jadapters);
		json_object_int_add(json, "downCount", be_records_down());
		vty_json(vty, json);
		return;
	}

	vty_out(vty, "MGMTD Backend Adapters\n");
	mgmt_startup_status_write(vty, NULL);

	LIST_FOREACH (adapter, &be_adapters, link) {
		vty_out(vty, "  Client: \t\t\t%s\n", adapter->name);
		vty_out(vty, "    Conn-FD: \t\t\t%d\n", adapter->conn->fd);
		vty_out(vty, "    Client-Id: \t\t\t%d\n", adapter->id);
		vty_out(vty, "    Holds-Config: \t\t%s\n", adapter->holds_config ? "yes" : "no");
		vty_out(vty, "    Initial-Config: \t\t%s\n", be_adapter_init_state(adapter));
		failed = be_adapter_failed(adapter);
		if (failed)
			be_record_end_write(failed, vty);
		vty_out(vty, "    Msg-Recvd: \t\t\t%" PRIu64 "\n", adapter->conn->mstate.nrxm);
		vty_out(vty, "    Bytes-Recvd: \t\t%" PRIu64 "\n", adapter->conn->mstate.nrxb);
		vty_out(vty, "    Msg-Sent: \t\t\t%" PRIu64 "\n", adapter->conn->mstate.ntxm);
		vty_out(vty, "    Bytes-Sent: \t\t%" PRIu64 "\n", adapter->conn->mstate.ntxb);
		count++;
	}
	vty_out(vty, "  Total: %u\n", count);
	if (be_records_down())
		vty_out(vty, "  Down: %u, see show mgmt backend-adapter down\n", be_records_down());
}

static void _show_xpath_map(struct vty *vty, const char *tag, const char *xpath, uint64_t clients)
{
	mgmt_be_client_id_t id;

	FOREACH_BE_CLIENT_BITS (id, clients) {
		if (!mgmt_be_get_adapter_by_id(id))
			UNSET_IDBIT(clients, id);
	}
	vty_out(vty, "%s: %s: %pMBM\n", tag, xpath, &clients);
}

void mgmt_be_xpath_register_write(struct vty *vty, const char *type_str)
{
	struct mgmt_be_xpath_map *map;

	if (!type_str || type_str[0] == 'c')
		darr_foreach_p (be_cfg_xpath_map, map)
			_show_xpath_map(vty, "config", map->xpath_prefix, map->clients);

	if (!type_str || type_str[0] == 'o')
		darr_foreach_p (be_oper_xpath_map, map)
			_show_xpath_map(vty, "oper", map->xpath_prefix, map->clients);

	if (!type_str || type_str[0] == 'n')
		mgmt_fe_show_be_notify_selectors(vty);

	if (!type_str || type_str[0] == 'r')
		darr_foreach_p (be_rpc_xpath_map, map)
			_show_xpath_map(vty, "rpc", map->xpath_prefix, map->clients);
}

/*
 * The path of xpath, a schema path, with the keys of each list on it in
 * brackets ("/m:a/l[k1,k2]/x"): what a consumer of the data, which knows
 * no schema, needs to tell the entries of a list apart. xpath as it is
 * when the schema does not have it.
 */
static char *be_xpath_keyed(const char *xpath)
{
	const struct lysc_node *snode, *node, *child;
	const struct lysc_node *path[64];
	uint32_t llopts = 0;
	char *keyed = NULL;
	bool first_key;
	uint n = 0, top;

	ly_temp_log_options(&llopts);
	snode = yang_find_snode(ly_native_ctx, xpath, 0);
	ly_temp_log_options(NULL);
	if (!snode)
		return darr_strdup(xpath);
	for (node = snode; node && n < array_size(path); node = node->parent)
		if (!(node->nodetype & (LYS_CHOICE | LYS_CASE)))
			path[n++] = node;
	if (node)
		return darr_strdup(xpath);
	top = n;
	while (n--) {
		node = path[n];
		/* the module is named where it changes, as in JSON */
		if (n + 1 == top || node->module != path[n + 1]->module)
			darr_in_strcatf(keyed, "/%s:%s", node->module->name, node->name);
		else
			darr_in_strcatf(keyed, "/%s", node->name);
		if (node->nodetype != LYS_LIST)
			continue;
		first_key = true;
		LY_LIST_FOR (lysc_node_child(node), child) {
			if (!lysc_is_key(child))
				continue;
			darr_in_strcatf(keyed, "%s%s", first_key ? "[" : ",", child->name);
			first_key = false;
		}
		if (!first_key)
			darr_in_strcat(keyed, "]");
	}
	return keyed;
}

static void be_xpath_map_json(struct json_object *jarray, struct mgmt_be_xpath_map *maps)
{
	struct json_object *jmap, *jclients;
	struct mgmt_be_xpath_map *map;
	mgmt_be_client_id_t id;
	char *keyed;

	darr_foreach_p (maps, map) {
		jmap = json_object_new_object();
		json_object_string_add(jmap, "xpath", map->xpath_prefix);
		keyed = be_xpath_keyed(map->xpath_prefix);
		json_object_string_add(jmap, "keyed", keyed);
		darr_free(keyed);
		jclients = json_object_new_array();
		FOREACH_BE_CLIENT_BITS (id, map->clients)
			if (id < darr_len(mgmt_be_client_names))
				json_object_array_add(jclients, json_object_new_string(
									mgmt_be_client_names[id]));
		json_object_object_add(jmap, "clients", jclients);
		json_object_array_add(jarray, jmap);
	}
}

void mgmt_be_xpath_register_json(struct vty *vty, const char *type_str)
{
	struct json_object *json = json_object_new_object();
	struct json_object *jarray = json_object_new_array();

	switch (type_str[0]) {
	case 'c':
		be_xpath_map_json(jarray, be_cfg_xpath_map);
		break;
	case 'o':
		be_xpath_map_json(jarray, be_oper_xpath_map);
		break;
	default:
		be_xpath_map_json(jarray, be_rpc_xpath_map);
		break;
	}
	json_object_object_add(json, type_str, jarray);
	vty_json(vty, json);
}

/*
 * Should replace this with proper YANG module
 */
void mgmt_be_adapter_show_xpath_registries(struct vty *vty, const char *xpath)
{
	mgmt_be_client_id_t id;
	struct mgmt_be_client_adapter *adapter;
	uint64_t cclients, nclients, oclients, rclients, combined;
	const struct lysc_node *snode = yang_find_snode(ly_native_ctx, xpath, 0);

	/*
	 * The modules are checked for one schema node. A query of none (the
	 * root, "/*") selects every subscription, as mgmt_be_interested_clients()
	 * does for it.
	 */
	if (snode)
		cclients = mgmt_be_cfg_clients(xpath, snode, "SHOW");
	else
		cclients = mgmt_be_interested_clients(xpath, MGMT_BE_XPATH_SUBSCR_TYPE_CFG, "SHOW");
	oclients = mgmt_be_oper_clients(xpath, "SHOW");
	nclients = mgmt_be_interested_clients(xpath, MGMT_BE_XPATH_SUBSCR_TYPE_NOTIF, "SHOW");
	rclients = mgmt_be_interested_clients(xpath, MGMT_BE_XPATH_SUBSCR_TYPE_RPC, "SHOW");
	combined = cclients | nclients | oclients | rclients;

	vty_out(vty, "XPath: '%s'\n", xpath);
	FOREACH_BE_CLIENT_BITS (id, combined) {
		vty_out(vty, "  -- Client: %pMBI\tconfig:%d notify:%d oper:%d rpc:%d\n", &id,
			IS_IDBIT_SET(cclients, id), IS_IDBIT_SET(nclients, id),
			IS_IDBIT_SET(oclients, id), IS_IDBIT_SET(rclients, id));
		adapter = mgmt_be_get_adapter_by_id(id);
		if (adapter)
			vty_out(vty, "    -- Adapter: %p\n", adapter);
	}
}

/* ========================== */
/* Backend Adapter Management */
/* ========================== */

void mgmt_be_adapter_toggle_client_debug(bool set)
{
	struct mgmt_be_client_adapter *adapter;

	LIST_FOREACH (adapter, &be_adapters, link)
		adapter->conn->debug = set;
}

/*
 * Delete a BE client adapter
 */
static void be_adapter_delete(struct mgmt_be_client_adapter *adapter)
{
	_dbg("deleting client adapter '%s'", adapter->name);

	if (adapter->id < darr_len(mgmt_be_adapters_by_id)) {
		mgmt_fe_ns_string_remove_be_client(adapter->id);
		mgmt_txn_handle_be_adapter_connect(adapter, false);
		mgmt_be_adapters_by_id[adapter->id] = NULL;
		be_start_event(adapter->name, MGMT_BE_START_GONE, NULL);
	}
	darr_free_free(adapter->notify_xpaths);
	darr_free_free(adapter->modules);
	LIST_REMOVE(adapter, link);
	event_cancel(&adapter->conn_init_ev);
	msg_server_conn_delete(adapter->conn);
	darr_free(adapter->name);
	XFREE(MTYPE_MGMTD_BE_ADPATER, adapter);
}

static int mgmt_be_adapter_notify_disconnect(struct msg_conn *conn)
{
	struct mgmt_be_client_adapter *adapter = conn->user;

	_dbg("notify disconnect for client adapter '%s'", adapter->name);

	be_adapter_delete(adapter);

	return 0;
}

/*
 * Initialize a BE client over a new connection
 */
static void be_adapter_conn_init(struct event *event)
{
	struct mgmt_be_client_adapter *adapter;
	mgmt_be_client_id_t id;

	adapter = (struct mgmt_be_client_adapter *)EVENT_ARG(event);
	assert(adapter && adapter->conn->fd >= 0);
	id = adapter->id;

	/*
	 * Notify TXN module to create a CONFIG transaction and
	 * download the CONFIGs identified for this new client.
	 * If the TXN module fails to initiate the CONFIG transaction
	 * retry a bit later. It only fails if there's an existing config
	 * transaction in progress.
	 */
	if (mgmt_txn_handle_be_adapter_connect(adapter, true) != 0) {
		/* Deal with a disconnect happening */
		if (id >= darr_len(mgmt_be_adapters_by_id) || !mgmt_be_adapters_by_id[id])
			return;
		_log_warn("Couldn't send initial config to adapter: %s will retry", adapter->name);
		be_adapter_sched_init_event(adapter);
	}
}

void mgmt_be_adapter_send_cfg_init_done(struct mgmt_be_client_adapter *adapter)
{
	struct mgmt_msg_cfg_init_done *msg;

	_dbg("initial config of adapter %s complete", adapter->name);
	msg = mgmt_msg_native_alloc_msg(struct mgmt_msg_cfg_init_done, 0,
					MTYPE_MSG_NATIVE_CFG_INIT_DONE);
	msg->code = MGMT_MSG_CODE_CFG_INIT_DONE;
	if (mgmt_be_adapter_send(adapter, msg))
		msg_conn_disconnect(adapter->conn, false);
	else {
		/* queued behind the configuration: commits may follow it now */
		adapter->cfg_pending = false;
		adapter->cfg_init_sent = true;
		be_start_event(adapter->name, MGMT_BE_START_CONFIGURED, NULL);
	}
	mgmt_msg_native_free_msg(msg);
}

uint64_t mgmt_be_cfg_pending_clients(void)
{
	struct mgmt_be_client_adapter *adapter;
	uint64_t clients = 0;

	LIST_FOREACH (adapter, &be_adapters, link)
		if (adapter->cfg_pending && adapter->id < MGMTD_BE_CLIENT_ID_MAX)
			SET_IDBIT(clients, adapter->id);
	return clients;
}

/*
 * Schedule the initialization of the BE client connection: its first
 * configuration, read from running. Not before mgmtd's startup configuration
 * is complete (mgmt_startup.h): until then the adapter is held. Not for an
 * adapter that holds configuration before running is whole: running would
 * replace what it holds with less, so it is not in sync and keeps it. In
 * both cases mgmt_be_adapter_startup_release() schedules it later.
 */
static void be_adapter_sched_init_event(struct mgmt_be_client_adapter *adapter)
{
	if (!mgmt_startup_complete()) {
		adapter->cfg_held = true;
		_dbg("first configuration of %s held until the startup configuration is complete",
		     adapter->name);
		return;
	}
	adapter->cfg_held = false;
	if (adapter->holds_config && !mgmt_startup_running_whole()) {
		if (!adapter->cfg_unsynced)
			zlog_notice("backend %s holds configuration and running is not whole: not in sync, it keeps its configuration until a load is applied",
				    adapter->name);
		adapter->cfg_unsynced = true;
		return;
	}
	if (adapter->cfg_unsynced)
		zlog_notice("backend %s gets running, which is whole, in place of what it holds",
			    adapter->name);
	adapter->cfg_unsynced = false;
	event_add_timer_msec(mgmt_loop, be_adapter_conn_init, adapter,
			     MGMTD_BE_CONN_INIT_DELAY_MSEC, &adapter->conn_init_ev);
}

void mgmt_be_adapter_startup_release(void)
{
	struct mgmt_be_client_adapter *adapter;

	LIST_FOREACH (adapter, &be_adapters, link)
		if (adapter->cfg_held || adapter->cfg_unsynced)
			be_adapter_sched_init_event(adapter);
}

static const char *be_adapter_init_state(const struct mgmt_be_client_adapter *adapter)
{
	if (adapter->id >= MGMTD_BE_CLIENT_ID_MAX)
		return "not subscribed";
	/* mgmtd's own adapter gets no configuration (txn_cfg_be_client_connect()) */
	if (adapter->id == MGMTD_BE_CLIENT_ID_MGMTD)
		return "none";
	if (adapter->cfg_held)
		return "held";
	if (adapter->cfg_unsynced)
		return "not in sync";
	return adapter->cfg_init_sent ? "sent" : "sending";
}

/*
 * The server accepted a new connection
 */
static struct msg_conn *be_adapter_create(int conn_fd, union sockunion *from)
{
	struct mgmt_be_client_adapter *adapter = NULL;

	assert(!mgmt_be_find_adapter_by_fd(conn_fd));

	adapter = XCALLOC(MTYPE_MGMTD_BE_ADPATER, sizeof(struct mgmt_be_client_adapter));
	adapter->id = MGMTD_BE_CLIENT_ID_MAX;
	adapter->name = darr_sprintf("init-client-fd-%d", conn_fd);

	LIST_INSERT_HEAD(&be_adapters, adapter, link);

	adapter->conn = msg_server_conn_create(mgmt_loop, conn_fd,
					       mgmt_be_adapter_notify_disconnect,
					       be_adapter_process_msg, MGMTD_BE_MAX_NUM_MSG_PROC,
					       MGMTD_BE_MAX_NUM_MSG_WRITE, MGMTD_BE_MAX_MSG_LEN,
					       adapter, "BE-adapter");

	adapter->conn->debug = DEBUG_MODE_CHECK(&mgmt_debug_be, DEBUG_MODE_ALL);

	_dbg("Added new MGMTD Backend adapter '%s'", adapter->name);

	return adapter->conn;
}

/*
 * Initialize the BE adapter module
 */
void mgmt_be_adapter_init(struct event_loop *tm)
{
	char server_path[MAXPATHLEN];

	assert(!mgmt_loop);
	mgmt_loop = tm;

	*darr_append(mgmt_be_client_names) = darr_strdup("mgmtd"); /* reserve ID 0 */
	be_records_since = time(NULL);
	be_adapter_xpath_maps_init();

	snprintf(server_path, sizeof(server_path), MGMTD_BE_SOCK_NAME);

	if (msg_server_init(&mgmt_be_server, server_path, tm, be_adapter_create, "backend",
			    &mgmt_debug_be)) {
		zlog_err("cannot initialize backend server");
		exit(1);
	}
}

/*
 * Destroy the BE adapter module
 */
void mgmt_be_adapter_destroy(void)
{
	struct mgmt_be_client_adapter *adapter, *next;

	msg_server_cleanup(&mgmt_be_server);
	LIST_FOREACH_SAFE (adapter, &be_adapters, link, next)
		be_adapter_delete(adapter);
	be_adapter_xpath_maps_cleanup();
	darr_free_free(mgmt_be_client_names);
	darr_free(mgmt_be_adapters_by_id);
	be_records_free();
}
