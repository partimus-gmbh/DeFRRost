// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018  NetDEF, Inc.
 *                     Renato Westphal
 */

#ifndef _FRR_NORTHBOUND_H_
#define _FRR_NORTHBOUND_H_

#include "frrevent.h"
#include "hook.h"
#include "linklist.h"
#include "openbsd-tree.h"
#include "yang.h"
#include "yang_translator.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Forward declaration(s). */
struct vty;
struct debug;
struct nb_node;

struct nb_yang_xpath_tag {
	uint32_t ns;
	uint32_t id;
};

struct nb_yang_value {
	struct lyd_value value;
	LY_DATA_TYPE value_type;
	uint8_t value_flags;
};

struct nb_yang_xpath_elem {
	struct nb_yang_xpath_tag tag;
	struct nb_yang_value val;
};

#define NB_MAX_NUM_KEYS UINT8_MAX
#define NB_MAX_NUM_XPATH_TAGS UINT8_MAX

struct nb_yang_xpath {
	uint8_t length;
	struct {
		uint8_t num_keys;
		struct nb_yang_xpath_elem keys[NB_MAX_NUM_KEYS];
	} tags[NB_MAX_NUM_XPATH_TAGS];
};

#define NB_YANG_XPATH_KEY(_xpath, _indx1, _indx2)                                                  \
	(((_xpath)->num_tags > (_indx1)) && ((_xpath)->tags[(_indx1)].num_keys > (_indx2))         \
		 ? &(_xpath)->tags[(_indx1)].keys[(_indx2)]                                        \
		 : NULL)

/* Northbound events. */
enum nb_event {
	/*
	 * The configuration callback is supposed to verify that the changes are
	 * valid and can be applied.
	 */
	NB_EV_VALIDATE,

	/*
	 * The configuration callback is supposed to prepare all resources
	 * required to apply the changes.
	 */
	NB_EV_PREPARE,

	/*
	 * Transaction has failed, the configuration callback needs to release
	 * all resources previously allocated.
	 */
	NB_EV_ABORT,

	/*
	 * The configuration changes need to be applied. The changes can't be
	 * rejected at this point (errors are logged and ignored).
	 */
	NB_EV_APPLY,
};

/*
 * Northbound callback operations.
 *
 * Refer to the documentation comments of nb_callbacks for more details.
 */
enum nb_cb_operation {
	NB_CB_CREATE,
	NB_CB_MODIFY,
	NB_CB_DESTROY,
	NB_CB_PRE_VALIDATE,
	NB_CB_APPLY_FINISH,
	NB_CB_GET_ELEM,
	NB_CB_GET_NEXT,
	NB_CB_GET_KEYS,
	NB_CB_LIST_ENTRY_DONE,
	NB_CB_LOOKUP_ENTRY,
	NB_CB_RPC,
	NB_CB_NOTIFY,
};

/* Northbound error codes. */
enum nb_error {
	NB_OK = 0,
	NB_ERR,
	NB_ERR_NO_CHANGES,
	NB_ERR_NOT_FOUND,
	NB_ERR_EXISTS,
	NB_ERR_LOCKED,
	NB_ERR_VALIDATION,
	NB_ERR_RESOURCE,
	NB_ERR_INCONSISTENCY,
	NB_YIELD,
};

union nb_resource {
	int fd;
	void *ptr;
};

/*
 * Northbound callbacks parameters.
 */

struct nb_cb_create_args {
	/* Context of the configuration transaction. */
	struct nb_context *context;

	/*
	 * The transaction phase. Refer to the documentation comments of
	 * nb_event for more details.
	 */
	enum nb_event event;

	/* libyang data node that is being created. */
	const struct lyd_node *dnode;

	/*
	 * Pointer to store resource(s) allocated during the NB_EV_PREPARE
	 * phase. The same pointer can be used during the NB_EV_ABORT and
	 * NB_EV_APPLY phases to either release or make use of the allocated
	 * resource(s). It's set to NULL when the event is NB_EV_VALIDATE.
	 */
	union nb_resource *resource;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_modify_args {
	/* Context of the configuration transaction. */
	struct nb_context *context;

	/*
	 * The transaction phase. Refer to the documentation comments of
	 * nb_event for more details.
	 */
	enum nb_event event;

	/* libyang data node that is being modified. */
	const struct lyd_node *dnode;

	/*
	 * Pointer to store resource(s) allocated during the NB_EV_PREPARE
	 * phase. The same pointer can be used during the NB_EV_ABORT and
	 * NB_EV_APPLY phases to either release or make use of the allocated
	 * resource(s). It's set to NULL when the event is NB_EV_VALIDATE.
	 */
	union nb_resource *resource;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_destroy_args {
	/* Context of the configuration transaction. */
	struct nb_context *context;

	/*
	 * The transaction phase. Refer to the documentation comments of
	 * nb_event for more details.
	 */
	enum nb_event event;

	/* libyang data node that is being deleted. */
	const struct lyd_node *dnode;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_pre_validate_args {
	/* Context of the configuration transaction. */
	struct nb_context *context;

	/* libyang data node associated with the 'pre_validate' callback. */
	const struct lyd_node *dnode;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_apply_finish_args {
	/* Context of the configuration transaction. */
	struct nb_context *context;

	/*
	 * libyang data node associated with the 'apply_finish' callback: the
	 * node in the configuration being committed, or the node in the
	 * previous running configuration if 'deleted' is set.
	 */
	const struct lyd_node *dnode;

	/*
	 * The same node in the previous running configuration, NULL if the
	 * node is new. Only set for nodes with F_NB_CB_FINISH_OBJECT.
	 */
	const struct lyd_node *old_dnode;

	/*
	 * The node was deleted by this transaction. Only reported for nodes
	 * with F_NB_CB_FINISH_OBJECT, others get no 'apply_finish' call for
	 * their own deletion.
	 */
	bool deleted;

	/*
	 * The configuration being committed, by its first top-level node
	 * (NULL when it is empty): the new configuration also when 'deleted'
	 * is set, so that the callback of a deleted object sees what stays.
	 * The previous configuration is running_config->dnode, which is
	 * replaced only after the 'apply_finish' callbacks.
	 */
	const struct lyd_node *tree;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_get_elem_args {
	/* YANG data path of the data we want to get. */
	const char *xpath;

	/* Pointer to list entry (might be NULL). */
	const void *list_entry;
};

struct nb_cb_get_next_args {
	/* Pointer to parent list entry. */
	const void *parent_list_entry;

	/* Pointer to (leaf-)list entry. */
	const void *list_entry;
};

struct nb_cb_get_keys_args {
	/* Pointer to list entry. */
	const void *list_entry;

	/*
	 * Structure to be filled based on the attributes of the provided list
	 * entry.
	 */
	struct yang_list_keys *keys;
};

struct nb_cb_lookup_entry_args {
	/* Pointer to parent list entry. */
	const void *parent_list_entry;

	/* Structure containing the keys of the list entry. */
	const struct yang_list_keys *keys;
};

struct nb_cb_rpc_args {
	/* XPath of the YANG RPC or action. */
	const char *xpath;

	/* Read-only "input" tree of the RPC/action. */
	const struct lyd_node *input;

	/* The "output" tree of the RPC/action to be populated by the callback. */
	struct lyd_node *output;

	/* Buffer to store human-readable error message in case of error. */
	char *errmsg;

	/* Size of errmsg. */
	size_t errmsg_len;
};

struct nb_cb_notify_args {
	/* XPath of the notification. */
	const char *xpath;
	uint8_t op;

	/*
	 * libyang data node representing the notification. If the notification
	 * is not top-level, it still points to the notification node, but it's
	 * part of the full data tree with all its parents.
	 */
	struct lyd_node *dnode;
};

/*
 * Set of configuration callbacks that can be associated to a northbound node.
 */
struct nb_callbacks {
	/*
	 * Configuration callback.
	 *
	 * A presence container, list entry, leaf-list entry or leaf of type
	 * empty has been created.
	 *
	 * For presence-containers and list entries, the callback is supposed to
	 * initialize the default values of its children (if any) from the YANG
	 * models.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_create_args for
	 *    details.
	 *
	 * Returns:
	 *    - NB_OK on success.
	 *    - NB_ERR_VALIDATION when a validation error occurred.
	 *    - NB_ERR_RESOURCE when the callback failed to allocate a resource.
	 *    - NB_ERR_INCONSISTENCY when an inconsistency was detected.
	 *    - NB_ERR for other errors.
	 */
	int (*create)(struct nb_cb_create_args *args);

	/*
	 * Configuration callback.
	 *
	 * The value of a leaf has been modified.
	 *
	 * List keys don't need to implement this callback. When a list key is
	 * modified, the northbound treats this as if the list was deleted and a
	 * new one created with the updated key value.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_modify_args for
	 *    details.
	 *
	 * Returns:
	 *    - NB_OK on success.
	 *    - NB_ERR_VALIDATION when a validation error occurred.
	 *    - NB_ERR_RESOURCE when the callback failed to allocate a resource.
	 *    - NB_ERR_INCONSISTENCY when an inconsistency was detected.
	 *    - NB_ERR for other errors.
	 */
	int (*modify)(struct nb_cb_modify_args *args);

	/*
	 * Configuration callback.
	 *
	 * A presence container, list entry, leaf-list entry or optional leaf
	 * has been deleted.
	 *
	 * The callback is supposed to delete the entire configuration object,
	 * including its children when they exist.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_destroy_args for
	 *    details.
	 *
	 * Returns:
	 *    - NB_OK on success.
	 *    - NB_ERR_VALIDATION when a validation error occurred.
	 *    - NB_ERR_INCONSISTENCY when an inconsistency was detected.
	 *    - NB_ERR for other errors.
	 */
	int (*destroy)(struct nb_cb_destroy_args *args);

	/*
	 * Flags to control the how northbound callbacks are invoked.
	 */
	uint flags;

	/*
	 * Optional configuration callback.
	 *
	 * This callback can be used to validate subsections of the
	 * configuration being committed before validating the configuration
	 * changes themselves. It's useful to perform more complex validations
	 * that depend on the relationship between multiple nodes.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_pre_validate_args for
	 *    details.
	 *
	 * Returns:
	 *    - NB_OK on success.
	 *    - NB_ERR_VALIDATION when a validation error occurred.
	 */
	int (*pre_validate)(struct nb_cb_pre_validate_args *args);

	/*
	 * Optional configuration callback.
	 *
	 * The 'apply_finish' callbacks are called after all other callbacks
	 * during the apply phase (NB_EV_APPLY). These callbacks are called only
	 * under one of the following two cases:
	 * - The data node has been created or modified (but not deleted);
	 * - Any change was made within the descendants of the data node (e.g. a
	 *   child leaf was modified, created or deleted).
	 *
	 * In the second case above, the 'apply_finish' callback is called only
	 * once even if multiple changes occurred within the descendants of the
	 * data node.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_apply_finish_args for
	 *    details.
	 */
	void (*apply_finish)(struct nb_cb_apply_finish_args *args);

	/*
	 * Operational data callback (new direct tree add method).
	 *
	 * The callback function should create a new lyd_node (leaf) or
	 * lyd_node's (leaf list) for the value and attach to parent.
	 *
	 * nb_node
	 *    The node representing the leaf or leaf list
	 * list_entry
	 *    List entry from get_next (or NULL).
	 * parent
	 *    The parent lyd_node to attach the leaf data to.
	 *
	 * Returns:
	 *    Returns an nb_error if the data could not be added to the tree.
	 */
	enum nb_error (*get)(const struct nb_node *nb_node, const void *list_entry,
			     struct lyd_node *parent);

	/*
	 * Operational data callback.
	 *
	 * The callback function should return the value of a specific leaf,
	 * leaf-list entry or inform if a typeless value (presence containers or
	 * leafs of type empty) exists or not.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_get_elem_args for
	 *    details.
	 *
	 * Returns:
	 *    Pointer to newly created yang_data structure, or NULL to indicate
	 *    the absence of data.
	 */
	struct yang_data *(*get_elem)(struct nb_cb_get_elem_args *args);

	/*
	 * Operational data callback for YANG lists and leaf-lists.
	 *
	 * The callback function should return the next entry in the list or
	 * leaf-list. The 'list_entry' parameter will be NULL on the first
	 * invocation.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_get_next_args for
	 *    details.
	 *
	 * Returns:
	 *    Pointer to the next entry in the (leaf-)list, or NULL to signal
	 *    that the end of the (leaf-)list was reached.
	 */
	const void *(*get_next)(struct nb_cb_get_next_args *args);

	/*
	 * Operational data callback for YANG lists.
	 *
	 * The callback function should fill the 'keys' parameter based on the
	 * given list_entry. Keyless lists don't need to implement this
	 * callback.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_get_keys_args for
	 *    details.
	 *
	 * Returns:
	 *    NB_OK on success, NB_ERR otherwise.
	 */
	int (*get_keys)(struct nb_cb_get_keys_args *args);

	/*
	 * Operational data callback for YANG lists.
	 *
	 * This callback function is called to cleanup any resources that may be
	 * held by a backend opaque `list_entry` value (e.g., a lock). It is
	 * called when the northbound code is done using a `list_entry` value it
	 * obtained using the lookup_entry() callback. It is also called on the
	 * `list_entry` returned from the get_next() or lookup_next() callbacks
	 * if the iteration aborts before walking to the end of the list. The
	 * intention is to allow any resources (e.g., a lock) to now be
	 * released.
	 *
	 * args
	 *    parent_list_entry - pointer to the parent list entry
	 *    list_entry - value returned previously from `lookup_entry()`
	 */
	void (*list_entry_done)(const void *parent_list_entry, const void *list_entry);

	/*
	 * Operational data callback for YANG lists.
	 *
	 * The callback function should return a list entry based on the list
	 * keys given as a parameter. Keyless lists don't need to implement this
	 * callback.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_lookup_entry_args for
	 *    details.
	 *
	 * Returns:
	 *    Pointer to the list entry if found, or NULL if not found.
	 */
	const void *(*lookup_entry)(struct nb_cb_lookup_entry_args *args);

	/*
	 * Operational data callback for YANG lists.
	 *
	 * The callback function should return the next list entry that would
	 * follow a list entry with the keys given as a parameter. Keyless
	 * lists don't need to implement this  callback.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_lookup_entry_args for
	 *    details.
	 *
	 * Returns:
	 *    Pointer to the list entry if found, or NULL if not found.
	 */
	const void *(*lookup_next)(struct nb_cb_lookup_entry_args *args);

	/*
	 * RPC and action callback.
	 *
	 * Both 'input' and 'output' are lists of 'yang_data' structures. The
	 * callback should fetch all the input parameters from the 'input' list,
	 * and add output parameters to the 'output' list if necessary.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_rpc_args for details.
	 *
	 * Returns:
	 *    NB_OK on success, NB_ERR otherwise.
	 */
	int (*rpc)(struct nb_cb_rpc_args *args);

	/*
	 * Notification callback.
	 *
	 * The callback is called when a YANG notification is received.
	 *
	 * args
	 *    Refer to the documentation comments of nb_cb_notify_args for
	 *    details.
	 */
	void (*notify)(struct nb_cb_notify_args *args);

	/*
	 * Optional callback to compare the data nodes when printing
	 * the CLI commands associated with them.
	 *
	 * dnode1
	 *    The first data node to compare.
	 *
	 * dnode2
	 *    The second data node to compare.
	 *
	 * Returns:
	 *    <0 when the CLI command for the dnode1 should be printed first
	 *    >0 when the CLI command for the dnode2 should be printed first
	 *     0 when there is no difference
	 */
	int (*cli_cmp)(const struct lyd_node *dnode1,
		       const struct lyd_node *dnode2);

	/*
	 * Optional callback to show the CLI command associated to the given
	 * YANG data node.
	 *
	 * vty
	 *    The vty terminal to dump the configuration to.
	 *
	 * dnode
	 *    libyang data node that should be shown in the form of a CLI
	 *    command.
	 *
	 * show_defaults
	 *    Specify whether to display default configuration values or not.
	 *    This parameter can be ignored most of the time since the
	 *    northbound doesn't call this callback for default leaves or
	 *    non-presence containers that contain only default child nodes.
	 *    The exception are commands associated to multiple configuration
	 *    nodes, in which case it might be desirable to hide one or more
	 *    parts of the command when this parameter is set to false.
	 */
	void (*cli_show)(struct vty *vty, const struct lyd_node *dnode,
			 bool show_defaults);

	/*
	 * Optional callback to show the CLI node end for lists or containers.
	 *
	 * vty
	 *    The vty terminal to dump the configuration to.
	 *
	 * dnode
	 *    libyang data node that should be shown in the form of a CLI
	 *    command.
	 */
	void (*cli_show_end)(struct vty *vty, const struct lyd_node *dnode);
};

/*
 * Flag indicating the northbound should recurse destroy the children of this
 * node when it is destroyed.
 */
#define F_NB_CB_DESTROY_RECURSE 0x01

/*
 * The node is an object that the daemon reconciles as a whole in its
 * 'apply_finish' callback. Any change below it calls that callback once,
 * with 'old_dnode' set, and no 'apply_finish' callback of an ancestor
 * runs for that change. Deleting the node calls it with 'deleted' set,
 * before the callbacks of surviving nodes, children before parents.
 * The node and everything below it may omit create, modify and destroy
 * callbacks. The node itself must have an 'apply_finish' callback.
 */
#define F_NB_CB_FINISH_OBJECT 0x02

/*
 * The process answers no state at or below the node: another process does.
 * State callbacks are optional at and below it, and a getter there is an
 * error. The node and everything below it is configuration only for the
 * process, so its operational walks pass over it.
 */
#define F_NB_CB_STATE_ELSEWHERE 0x04

struct nb_dependency_callbacks {
	void (*get_dependant_xpath)(const struct lyd_node *dnode, char *xpath);
	void (*get_dependency_xpath)(const struct lyd_node *dnode, char *xpath);
};

/*
 * Northbound-specific data that is allocated for each schema node of the native
 * YANG modules.
 */
struct nb_node {
	/* Back pointer to the libyang schema node. */
	const struct lysc_node *snode;

	/* Data path of this YANG node (allocated to its exact length). */
	char *xpath;

	/* Priority - lower priorities are processed first. */
	uint32_t priority;

	struct nb_dependency_callbacks dep_cbs;

	/* Callbacks implemented for this node. */
	struct nb_callbacks cbs;

	/*
	 * Pointer to the parent node (disconsidering non-presence containers).
	 */
	struct nb_node *parent;

	/* Pointer to the nearest parent list, if any. */
	struct nb_node *parent_list;

	/* Flags. */
	uint8_t flags;
};
/* The YANG container or list contains only config data. */
#define F_NB_NODE_CONFIG_ONLY 0x01
/* The YANG list doesn't contain key leafs. */
#define F_NB_NODE_KEYLESS_LIST 0x02
/* Ignore config callbacks for this node */
#define F_NB_NODE_IGNORE_CFG_CBS 0x04
/* Ignore state callbacks for this node */
#define F_NB_NODE_HAS_GET_TREE 0x08
/* A callback table of the process gave the node */
#define F_NB_NODE_REGISTERED 0x10
/* A second entry gave the node again: an error of the process's tables */
#define F_NB_NODE_REGISTERED_TWICE 0x20

/*
 * HACK: old gcc versions (< 5.x) have a bug that prevents C99 flexible arrays
 * from working properly on shared libraries. For those compilers, use a fixed
 * size array to work around the problem.
 */
#define YANG_MODULE_MAX_NODES 4000

struct nb_config;
struct nb_config_cbs;

struct frr_yang_module_info {
	/* YANG module name. */
	const char *name;

	/*
	 * Ignore configuration callbacks for this module. Set this to true to
	 * load module with only CLI-related callbacks. This is useful for
	 * modules loaded in mgmtd.
	 *
	 * An F_NB_CB_FINISH_OBJECT node that the list below gives is the
	 * exception: its 'apply_finish' callback runs. So a daemon implements
	 * objects of a module that another daemon owns (bgpd the l3vpn entries
	 * of frr-services) without callbacks for the rest of the module. Its
	 * other configuration callbacks, those of the object's own nodes
	 * included, are not called and not required.
	 *
	 * The operational callbacks the list gives (get_next, get_keys,
	 * lookup_entry, lookup_next, get_elem) run: a daemon gives state below
	 * the lists of another daemon's module (bfdd its sessions' local
	 * discriminators below the l3vpn entries) with callbacks for those
	 * lists alone. A list without them gives nothing.
	 */
	bool ignore_cfg_cbs;

	/*
	 * The NULL-terminated list of supported features.
	 * Features are defined with "feature" statements in the YANG model.
	 * Use ["*", NULL] to enable all features.
	 * Use NULL to disable all features.
	 */
	const char **features;

	/*
	 * If the module keeps its oper-state in a libyang tree
	 * this function should return that tree (locked if multi-threading).
	 * If this function is provided then the state callback functions
	 * (get_elem, get_keys, get_next, lookup_entry) need not be set for a
	 * module. The unlock_tree function if non-NULL will be called with
	 * the returned tree and the *user_lock value.
	 */
	const struct lyd_node *(*get_tree_locked)(void **user_lock);

	/*
	 * This function will be called following a call to get_tree_locked() in
	 * order to unlock the tree if locking was required.
	 */
	void (*unlock_tree)(const struct lyd_node *tree, void *user_lock);

	/*
	 * Validate the whole candidate configuration, for constraints that
	 * YANG cannot express or only at a high cost, such as uniqueness
	 * across separate lists. Called once per commit, after YANG
	 * validation, when the commit changes at least one node of this
	 * module. A node of this module that goes with a deleted ancestor of
	 * another module (an augment below a list entry that is removed) is
	 * changed too. A change of a node of another module beside this
	 * module's nodes is not (a leaf of the list entry that this module
	 * augments). Runs even with ignore_cfg_cbs set, so mgmtd checks the
	 * modules its backends implement before any backend sees the change.
	 * Return NB_OK, or NB_ERR_VALIDATION with errmsg set.
	 */
	int (*validate_candidate)(const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len);

	/*
	 * The schema paths of nodes of other modules (NULL-terminated, NULL:
	 * none) whose change also runs validate_candidate and apply_ahead: the
	 * nodes this module's rules read beside its own, such as the vrf leaf
	 * of the l3vpn entry that frr-bgp augments, which names the VRF of the
	 * tenant's BGP. A change of such a node, or one that goes with a deleted
	 * ancestor, counts as a change of this module. A path names
	 * the node with everything below it: a change of a descendant counts
	 * too.
	 */
	const char *const *validate_on;

	/*
	 * Build what the module configures from tree, the configuration as the
	 * transaction leaves it. Called once in the apply phase, before the
	 * first configuration callback of any module, when the transaction
	 * changes at least one node of this module. So whoever is called by
	 * the transaction finds the module's objects as they will be. Runs
	 * with ignore_cfg_cbs set too: a module that builds everything here
	 * has no other callback. It cannot fail, what it cannot build is
	 * refused by validate_candidate.
	 */
	void (*apply_ahead)(const struct nb_config_cbs *changes, const struct lyd_node *tree);

	/* Northbound callbacks. */
	struct {
		/* Data path of this YANG node. */
		const char *xpath;

		/* Callbacks implemented for this node. */
		struct nb_callbacks cbs;

		/* Priority - lower priorities are processed first. */
		uint32_t priority;
#if defined(__GNUC__) && ((__GNUC__ - 0) < 5) && !defined(__clang__)
	} nodes[YANG_MODULE_MAX_NODES + 1];
#else
	} nodes[];
#endif
};

/* Default priority. */
#define NB_DFLT_PRIORITY (UINT32_MAX / 2)

/* Northbound clients. */
enum nb_client {
	NB_CLIENT_NONE = 0,
	NB_CLIENT_CLI,
	NB_CLIENT_MGMTD_SERVER,
	NB_CLIENT_MGMTD_BE,
};

/* Northbound context. */
struct nb_context {
	/* Northbound client. */
	enum nb_client client;

	/*
	 * The transaction is mgmtd's snapshot of the subtrees a backend
	 * subscribed to, on a new connection (lib/mgmt_be_client.c). A check
	 * that needs the process's runtime does not refuse it: mgmtd took
	 * the configuration while the process was away, what the process
	 * cannot apply is left inactive, and a later commit that changes it
	 * is refused as usual. Checks ask nb_runtime_check().
	 */
	bool snapshot;

	/*
	 * The transaction is the full configuration mgmtd proposes to a
	 * backend on a new connection, before its snapshot (mgmtd's
	 * txn_cfg_add_proposed()). What the process held before is not what
	 * is committed, so the process cannot tell what the transaction adds.
	 */
	bool connect_proposed;

	/*
	 * mgmtd asked the final constraints of the whole configuration that
	 * the transaction leads to, so this process asks only those that
	 * mgmtd cannot answer for it (lib/yang_constraints.h).
	 */
	bool constraints_asked;
};

/* What a check that depends on the process does with a configuration. */
enum nb_runtime {
	/* the process can apply it */
	NB_RUNTIME_APPLY,
	/* a proposed configuration the process cannot apply: refuse it */
	NB_RUNTIME_REFUSE,
	/*
	 * mgmtd's snapshot of what is committed, which the process cannot
	 * apply: take it, leave what it cannot apply inactive and say so
	 */
	NB_RUNTIME_INACTIVE,
};

/*
 * The verdict of a check that depends on the process and not on the
 * configuration (a module the process loaded, an option it was started
 * with): runtime_ok is whether the process can apply the configuration of
 * the transaction of context. A proposed configuration the process cannot
 * apply is refused. mgmtd's snapshot of what is committed is not
 * (nb_context.snapshot): mgmtd took it while the process was away or ran
 * with what it needs, and a refusal would keep all the rest of it from the
 * process too, at every new connection. context NULL is a proposed
 * configuration. The rule for every such check, a node's validate callback
 * (args->context) or a module's validate_candidate hook
 * (nb_validate_candidate_context()).
 */
extern enum nb_runtime nb_runtime_check(const struct nb_context *context, bool runtime_ok);

/*
 * The context of the transaction whose validate_candidate hooks
 * nb_candidate_validate_modules() runs now, NULL outside them.
 */
extern const struct nb_context *nb_validate_candidate_context(void);

/* Northbound configuration callback. */
struct nb_config_cb {
	RB_ENTRY(nb_config_cb) entry;
	enum nb_cb_operation operation;
	uint32_t seq;
	const struct nb_node *nb_node;
	const struct lyd_node *dnode;
	/*
	 * Set for the modify that gives a leaf its default value because the
	 * leaf goes with its entry (F_NB_CB_DESTROY_RECURSE): the leaf in the
	 * old configuration. dnode then holds the default. The change is
	 * processed with the destroys, before the entry's own destroy.
	 */
	const struct lyd_node *deleted;
	/*
	 * The value is the same before and after: only the default flag
	 * changed (an implicit default became explicitly configured or the
	 * other way round), or a leaf explicitly at its default goes with its
	 * entry (deleted set). The change reaches the datastores and mgmtd's
	 * backends, so running records the node as explicit or implicit, but
	 * no callback runs for it: no configuration callback in any phase, no
	 * apply_finish because of it, no policy hook.
	 */
	bool same_value;
};
RB_HEAD(nb_config_cbs, nb_config_cb);
RB_PROTOTYPE(nb_config_cbs, nb_config_cb, entry, nb_config_cb_compare);

/* Northbound configuration change. */
struct nb_config_change {
	struct nb_config_cb cb;
	union nb_resource resource;
	bool prepare_ok;
	/* a tree the change owns (the defaults of an entry that goes), or NULL */
	struct lyd_node *owned;
};

/* Northbound configuration transaction. */
struct nb_transaction {
	struct nb_context context;
	/*
	 * What the configuration becomes: every callback of the transaction
	 * reads it, in every phase.
	 */
	struct nb_config *config;
	/*
	 * Whether the apply makes running a copy of config. When not, the
	 * owner of the commit replaces running itself (mgmtd, once its
	 * backends applied too).
	 */
	bool replaces_running;
	struct nb_config_cbs changes;
};

/* Northbound configuration. */
struct nb_config {
	/* The first top-level node: libyang walks siblings forward from it. */
	struct lyd_node *dnode;
	uint32_t version;
};

/*
 * Northbound operations. The semantics of operations is explained in RFC 8072,
 * section 2.5: https://datatracker.ietf.org/doc/html/rfc8072#section-2.5.
 */
enum nb_operation {
	NB_OP_CREATE_EXCL,	/* "create" */
	NB_OP_CREATE,		/* "merge" - kept for backward compatibility */
	NB_OP_MODIFY,		/* "merge" */
	NB_OP_DESTROY,		/* "remove" */
	NB_OP_DELETE,		/* "delete" */
	NB_OP_REPLACE,		/* "replace" */
	NB_OP_MOVE,		/* "move" */
};

/* Where NB_OP_MOVE puts an entry of a list or leaf-list the user orders. */
enum nb_move_place {
	NB_MOVE_FIRST,
	NB_MOVE_LAST,
	NB_MOVE_BEFORE,
	NB_MOVE_AFTER,
};

struct nb_cfg_change {
	char xpath[XPATH_MAXLEN];
	enum nb_operation operation;
	const char *value;
	/*
	 * NB_OP_MOVE alone: the place, and for NB_MOVE_BEFORE and
	 * NB_MOVE_AFTER the data path of the entry it is counted from, relative
	 * to the same base as xpath when it starts with '.'.
	 */
	enum nb_move_place place;
	const char *anchor;
};

/* Callback function used by nb_oper_data_iterate(). */
typedef int (*nb_oper_data_cb)(const struct lysc_node *snode,
			       struct yang_translator *translator,
			       struct yang_data *data, void *arg);

/**
 * nb_oper_data_finish_cb() - finish a portion or all of a oper data walk.
 * @tree: r/o copy of the tree created during this portion of the walk.
 * @arg: finish arg passed to nb_op_iterate_yielding.
 * @ret: NB_OK if done with walk, NB_YIELD if done with portion, otherwise an
 *        error.
 *
 * If nb_op_iterate_yielding() was passed with @should_batch set then this
 * callback will be invoked during each portion (batch) of the walk with @ret
 * set to NB_YIELD.
 *
 * The @tree is read-only and should not be modified or freed.
 *
 * A walk of several branches (every root, the entries of a root list) goes
 * past a branch that fails: the last call gives what the other branches gave
 * in @tree with the error of the first that failed in @ret. Otherwise an
 * error comes without a @tree.
 *
 * When @ret is NB_YIELD and this function returns anything but NB_OK then the
 * walk will be terminated, and this function *will* be called again with @ret
 * set the non-NB_OK return value it just returned. This allows the callback
 * have a single bit of code to send an error message and do any cleanup for any
 * type of failure, whether that failure was from itself or from the infra code.
 *
 * Return: NB_OK or an error during handling of @ret == NB_YIELD otherwise the
 * value is ignored.
 */
/* Callback function used by nb_oper_data_iter_yielding(). */
typedef enum nb_error (*nb_oper_data_finish_cb)(const struct lyd_node *tree,
						void *arg, enum nb_error ret);

/* Iterate over direct child nodes only. */
#define NB_OPER_DATA_ITER_NORECURSE 0x0001

/* Hooks. */
DECLARE_HOOK(nb_notification_tree_send,
	     (const char *xpath, const struct lyd_node *tree), (xpath, tree));
/* A transaction ended (nb_transaction_open()). */
DECLARE_HOOK(nb_transaction_end, (), ());

/*
 * The apply of a transaction (nb_candidate_commit_apply()) begins: before
 * its first APPLY callback. nb_transaction_apply_end follows once after
 * its last finish callback and nb_transaction_applied, and also where its
 * APPLY failed. Between the two the daemon's configuration is in flux: a
 * daemon that acts on the whole of its configuration waits for the end.
 */
DECLARE_HOOK(nb_transaction_apply_begin, (), ());
DECLARE_HOOK(nb_transaction_apply_end, (), ());

/* What nb_transaction_applied hands its functions. */
struct nb_transaction_applied_args {
	const struct nb_context *context;
	/* running before the transaction, NULL when it was empty */
	const struct lyd_node *old_tree;
	/* the configuration the transaction made, NULL when it is empty */
	const struct lyd_node *new_tree;
	/* the changes between the two */
	const struct nb_config_cbs *changes;
};

/*
 * A transaction is applied: every APPLY callback and every finish ran,
 * running is not replaced yet. Called once per applied transaction, in
 * the commit of a vty, of a backend of mgmtd and in mgmtd's own part of a
 * commit; never for an aborted transaction or one whose APPLY failed.
 * After its functions the policy hold ends (lib/policy_hold.h): the
 * daemon's hooks of access lists and its step have not run yet.
 */
DECLARE_HOOK(nb_transaction_applied, (const struct nb_transaction_applied_args *args), (args));

/* Northbound debugging records */
extern struct debug nb_dbg_cbs_config;
extern struct debug nb_dbg_cbs_state;
extern struct debug nb_dbg_cbs_rpc;
extern struct debug nb_dbg_cbs_notify;
extern struct debug nb_dbg_notif;
extern struct debug nb_dbg_events;
extern struct debug nb_dbg_libyang;

/* Global running configuration. */
extern struct nb_config *running_config;

/* Global notification filters */
extern const char **nb_notif_filters;

/* Wrappers for the northbound callbacks. */
extern struct yang_data *nb_callback_has_new_get_elem(const struct nb_node *nb_node);

extern struct yang_data *nb_callback_get_elem(const struct nb_node *nb_node, const char *xpath,
					      const void *list_entry);
extern const void *nb_callback_get_next(const struct nb_node *nb_node,
					const void *parent_list_entry,
					const void *list_entry);
extern int nb_callback_get_keys(const struct nb_node *nb_node,
				const void *list_entry,
				struct yang_list_keys *keys);
extern const void *nb_callback_lookup_entry(const struct nb_node *nb_node,
					    const void *parent_list_entry,
					    const struct yang_list_keys *keys);
extern void nb_callback_list_entry_done(const struct nb_node *nb_node,
					const void *parent_list_entry, const void *list_entry);
extern const void *nb_callback_lookup_node_entry(struct lyd_node *node,
						 const void *parent_list_entry);
extern const void *nb_callback_lookup_next(const struct nb_node *nb_node,
					   const void *parent_list_entry,
					   const struct yang_list_keys *keys);
extern int nb_callback_rpc(const struct nb_node *nb_node, const char *xpath,
			   const struct lyd_node *input, struct lyd_node *output,
			   char *errmsg, size_t errmsg_len);
extern void nb_callback_notify(const struct nb_node *nb_node, uint8_t op, const char *xpath,
			       struct lyd_node *dnode);

/*
 * Create a northbound node for all YANG schema nodes.
 */
void nb_nodes_create(void);

/*
 * Delete all northbound nodes from all YANG schema nodes.
 */
void nb_nodes_delete(void);

/*
 * Find the northbound node corresponding to a YANG data path.
 *
 * xpath
 *    XPath to search for (with or without predicates).
 *
 * Returns:
 *    Pointer to northbound node if found, NULL otherwise.
 */
extern struct nb_node *nb_node_find(const char *xpath);

/**
 * nb_nodes_find() - find the NB nodes corresponding to complex xpath.
 * @xpath: XPath to search for (with or without predicates).
 *
 * Return: a dynamic array (darr) of `struct nb_node *`s.
 */
extern struct nb_node **nb_nodes_find(const char *xpath);

extern void nb_node_set_dependency_cbs(const char *dependency_xpath,
				       const char *dependant_xpath,
				       struct nb_dependency_callbacks *cbs);

bool nb_node_has_dependency(struct nb_node *node);

/*
 * Create a new northbound configuration.
 *
 * dnode
 *    Pointer to a libyang data node containing the configuration data. If NULL
 *    is given, an empty configuration will be created.
 *
 * Returns:
 *    Pointer to newly created northbound configuration.
 */
extern struct nb_config *nb_config_new(struct lyd_node *dnode);

/*
 * Delete a northbound configuration.
 *
 * config
 *    Pointer to the config that is going to be deleted.
 */
extern void nb_config_free(struct nb_config *config);

/*
 * Duplicate a northbound configuration.
 *
 * config
 *    Northbound configuration to duplicate.
 *
 * Returns:
 *    Pointer to duplicated configuration.
 */
extern struct nb_config *nb_config_dup(const struct nb_config *config);

/*
 * Replace one configuration by another.
 *
 * config_dst
 *    Configuration to be replaced.
 *
 * config_src
 *    Configuration to replace config_dst.
 *
 * preserve_source
 *    Specify whether config_src should be deleted or not after the replace
 *    operation.
 */
extern void nb_config_replace(struct nb_config *config_dst,
			      struct nb_config *config_src,
			      bool preserve_source);

/*
 * config_dst gets the tree of config_src itself, no copy of it. The tree that
 * config_dst had is freed. Afterwards config_dst has the tree and frees it,
 * config_src has none (dnode is NULL) and is still its owner's to free.
 */
extern void nb_config_take(struct nb_config *config_dst, struct nb_config *config_src);

/*
 * Return a human-readable string representing a northbound operation.
 *
 * operation
 *    Northbound operation.
 *
 * Returns:
 *    String representation of the given northbound operation.
 */
extern const char *nb_operation_name(enum nb_operation operation);

/*
 * Validate if the northbound operation is allowed for the given node.
 *
 * nb_node
 *    Northbound node.
 *
 * operation
 *    Operation we want to check.
 *
 * Returns:
 *    true if the operation is allowed, false otherwise.
 */
extern bool nb_is_operation_allowed(struct nb_node *nb_node,
				    enum nb_operation oper);

/*
 * Edit a candidate configuration.
 *
 * candidate
 *    Candidate configuration to edit.
 *
 * nb_node
 *    Northbound node associated to the configuration being edited.
 *
 * operation
 *    Operation to apply.
 *
 * xpath
 *    XPath of the configuration node being edited.
 *
 * value
 *    New value of the configuration node.
 *
 * Returns:
 *    - NB_OK on success.
 *    - NB_ERR for other errors.
 */
extern int nb_candidate_edit(struct nb_config *candidate, const struct nb_node *nb_node,
			     enum nb_operation operation, const char *xpath, const char *value);

/*
 * Move an entry of a list or leaf-list the user orders to another place
 * among the entries of the same list. It keeps what is in it.
 *
 * xpath
 *    The data path of the entry.
 *
 * place, anchor
 *    See struct nb_cfg_change.
 *
 * Returns:
 *    - NB_OK on success, also when the entry is at that place already.
 *    - NB_ERR_NOT_FOUND when one of the two is no entry somebody set.
 *    - NB_ERR when the anchor is the entry itself or one of another list.
 */
extern enum nb_error nb_candidate_move(struct nb_config *candidate, const char *xpath,
				       enum nb_move_place place, const char *anchor);

/*
 * Edit a candidate configuration. Value is given as JSON/XML.
 *
 * candidate
 *    Candidate configuration to edit.
 *
 * operation
 *    Operation to apply.
 *
 * format
 *    LYD_FORMAT of the value.
 *
 * xpath
 *    XPath of the configuration node being edited.
 *    For create, it must be the parent.
 *
 * data
 *    New data tree for the node. It holds a node: data without one is
 *    refused. The root takes it, but for a create exclusive: a replace by
 *    nothing empties the candidate, a create and a modify change nothing.
 *
 * created
 *    OUT param set accordingly if a node was created or just updated
 *
 * xpath_created
 *    XPath of the created node if operation is "create".
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * A delete or a remove frees the one node xpath names, with its subtree,
 * or nothing: an implicit default and an xpath that names several nodes
 * are nothing to free. The root ("" or "/") is the whole tree. On every
 * result but NB_OK the candidate is unchanged, whatever the operation: its
 * data, their order and their flags. A caller needs no copy to undo it.
 *
 * Returns:
 *    - NB_OK on success, for a delete or a remove: it freed its node.
 *    - NB_ERR_NO_CHANGES for a remove that found nothing to free, and for
 *      a delete or a remove of the root of an empty tree.
 *    - NB_ERR_NOT_FOUND for a delete that found nothing to free.
 *    - NB_ERR for other errors.
 */
extern int nb_candidate_edit_tree(struct nb_config *candidate,
				  enum nb_operation operation, LYD_FORMAT format,
				  const char *xpath, const char *data,
				  bool *created, char *xpath_created,
				  char *errmsg, size_t errmsg_len);

/*
 * The two halves of nb_candidate_edit_tree() for an operation with data
 * (create exclusive, create, modify, replace), for a caller that decides
 * between them: nb_edit_data_parse() makes the data of the edit without a
 * look at any candidate, nb_candidate_edit_data() brings it into one.
 */
struct nb_edit_data;

/* NB_OK with *edit, which nb_edit_data_free() frees, or an error */
extern int nb_edit_data_parse(enum nb_operation operation, LYD_FORMAT format, const char *xpath,
			      const char *data, struct nb_edit_data **edit, char *errmsg,
			      size_t errmsg_len);
extern void nb_edit_data_free(struct nb_edit_data **edit);

/*
 * The engines (CLI_ENGINE_BIT) of the data's top-level nodes: a create or
 * a modify changes no other, a replace neither unless it is one of the
 * root. Data at a top-level xpath can hold more than the node named there.
 */
extern unsigned int nb_edit_data_engines(const struct nb_edit_data *edit);

/*
 * The first top-level node of the data, as module:name in buf, that belongs
 * to none of engines. False, with an empty buf, when there is none.
 */
extern bool nb_edit_data_outside(const struct nb_edit_data *edit, unsigned int engines, char *buf,
				 size_t size);

/* The results and the promise of nb_candidate_edit_tree() */
extern int nb_candidate_edit_data(struct nb_config *candidate, const struct nb_edit_data *edit,
				  bool *created, char *xpath_created, char *errmsg,
				  size_t errmsg_len);

/* True for the xpath of the root, the whole data tree: "" or "/". */
extern bool nb_xpath_is_root(const char *xpath);

/*
 * Create diff for configuration.
 *
 * dnode
 *    Pointer to a libyang data node containing the configuration data. If NULL
 *    is given, an empty configuration will be created.
 *
 * seq
 *    Returns sequence number assigned to the specific change.
 *
 * changes
 *    Northbound config callback head.
 */
extern void nb_config_diff_created(const struct lyd_node *dnode, uint32_t *seq,
				   struct nb_config_cbs *changes);

/*
 * Check if a candidate configuration is outdated and needs to be updated.
 *
 * candidate
 *    Candidate configuration to check.
 *
 * Returns:
 *    true if the candidate is outdated, false otherwise.
 */
extern bool nb_candidate_needs_update(const struct nb_config *candidate);


enum nb_change_result {
	NB_CHANGE_OK,
	NB_CHANGE_ERR,
	NB_CHANGE_ERR_CONT,
};

/*
 * Edit candidate configuration given single change.
 *
 * candidate_config
 *    Candidate configuration to edit.
 *
 * operation
 *    The type of change.
 *
 * xpath
 *     Absolute xpath of the configuration node being edited.
 *
 * value
 *    New value of the configuration node.
 *
 * in_backend
 *    If true then ignore errors due to schema non-presence.
 */
extern enum nb_change_result nb_candidate_edit_config_change(struct nb_config *candidate_config,
							     enum nb_operation operation,
							     const char *xpath, const char *value,
							     bool in_backend);

/*
 * Edit candidate configuration changes, all or none: when one fails, the
 * candidate is as it was before the call.
 *
 * candidate_config
 *    Candidate configuration to edit.
 *
 * cfg_changes
 *    Northbound config changes.
 *
 * num_cfg_changes
 *    Number of config changes.
 *
 * xpath_base
 *    Base xpath for config.
 *
 * in_backend
 *    Specify whether the changes are being applied in the backend or not.
 *
 * err_buf
 *    Buffer to store human-readable error message in case of error.
 *
 * err_bufsize
 *    Size of err_buf.
 *
 * error
 *    TRUE on error, FALSE on success
 *
 * Returns:
 *    The number of changes that edited the candidate. On error they are
 *    undone again: a caller that knows the candidate's state before the
 *    call need not trust the undo when the number is not 0.
 */
extern size_t nb_candidate_edit_config_changes(struct nb_config *candidate_config,
					       struct nb_cfg_change cfg_changes[],
					       size_t num_cfg_changes, const char *xpath_base,
					       bool in_backend, char *err_buf, int err_bufsize,
					       bool *error);


extern void nb_config_diff_add_change(struct nb_config_cbs *changes,
				      enum nb_cb_operation operation,
				      uint32_t *seq,
				      const struct lyd_node *dnode);

/*
 * Add to changes a copy of the change cb of another list, with all it says
 * about the change (same_value and deleted included), for a transaction of
 * its own. The copy borrows cb's nodes: a tree that cb owns stays cb's.
 */
extern void nb_config_diff_copy_change(struct nb_config_cbs *changes,
				       const struct nb_config_cb *cb);
/*
 * Delete candidate configuration changes.
 *
 * changes
 *    Northbound config changes.
 */
extern void nb_config_diff_del_changes(struct nb_config_cbs *changes);

/*
 * Create candidate diff and validate on yang tree
 *
 * context
 *    Context of the northbound transaction.
 *
 * candidate
 *    Candidate DB configuration.
 *
 * changes
 *    Northbound config changes.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    NB_OK on success, NB_ERR_VALIDATION otherwise
 */
extern int nb_candidate_diff_and_validate_yang(struct nb_context *context,
					       struct nb_config *candidate,
					       struct nb_config_cbs *changes,
					       char *errmsg, size_t errmsg_len);

/*
 * Calculate the delta between two different configurations.
 *
 * reference
 *    Running DB config changes to be compared against.
 *
 * incremental
 *    Candidate DB config changes that will be compared against reference.
 *
 * changes
 *    Will hold the final diff generated.
 *
 */
extern void nb_config_diff(const struct nb_config *reference,
			   const struct nb_config *incremental,
			   struct nb_config_cbs *changes);

/*
 * Perform YANG syntactic and semantic validation.
 *
 * WARNING: lyd_validate() can change the configuration as part of the
 * validation process.
 *
 * candidate
 *    Candidate DB configuration.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    NB_OK on success, NB_ERR_VALIDATION otherwise
 */
extern int nb_candidate_validate_yang(struct nb_config *candidate,
				      bool no_state, char *errmsg,
				      size_t errmsg_len);

/*
 * The same for a candidate without state whose final constraints mgmtd has
 * asked (nb_context.constraints_asked): those that mgmtd decides are not
 * asked again. A candidate that is refused is refused with the errors of
 * nb_candidate_validate_yang().
 */
extern int nb_candidate_validate_yang_asked(struct nb_config *candidate, char *errmsg,
					    size_t errmsg_len);

/*
 * Perform code-level validation using the northbound callbacks.
 *
 * context
 *    Context of the northbound transaction.
 *
 * candidate
 *    Candidate DB configuration.
 *
 * changes
 *    Northbound config changes.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    NB_OK on success, NB_ERR_VALIDATION otherwise
 */
extern int nb_candidate_validate_code(struct nb_context *context,
				      struct nb_config *candidate,
				      struct nb_config_cbs *changes,
				      char *errmsg, size_t errmsg_len);

/*
 * Run the validate_candidate hook of every loaded module that the changes
 * touch. nb_candidate_validate_code() calls it, mgmtd calls it directly.
 *
 * Returns:
 *    NB_OK on success, NB_ERR_VALIDATION otherwise
 */
extern int nb_candidate_validate_modules(const struct nb_context *context,
					 const struct nb_config *candidate,
					 const struct nb_config_cbs *changes, char *errmsg,
					 size_t errmsg_len);


/*
 * Validate a candidate configuration. Perform both YANG syntactic/semantic
 * validation and code-level validation using the northbound callbacks.
 *
 * WARNING: the candidate can be modified as part of the validation process
 * (e.g. add default nodes).
 *
 * context
 *    Context of the northbound transaction.
 *
 * candidate
 *    Candidate configuration to validate.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    NB_OK on success, NB_ERR_VALIDATION otherwise.
 */
extern int nb_candidate_validate(struct nb_context *context,
				 struct nb_config *candidate, char *errmsg,
				 size_t errmsg_len);

/*
 * Create a new configuration transaction but do not commit it yet. Only
 * validate the candidate and prepare all resources required to apply the
 * configuration changes.
 *
 * context
 *    Context of the northbound transaction.
 *
 * candidate
 *    Candidate configuration to commit.
 *
 * transaction
 *    Output parameter providing the created transaction when one is created
 *    successfully. In this case, it must be either aborted using
 *    nb_candidate_commit_abort() or committed using
 *    nb_candidate_commit_apply().
 *
 * skip_validate
 *    TRUE to skip commit validation, FALSE otherwise.
 *
 * ignore_zero_change
 *    TRUE to ignore if zero changes, FALSE otherwise.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    - NB_OK on success.
 *    - NB_ERR_NO_CHANGES when the candidate is identical to the running
 *      configuration.
 *    - NB_ERR_LOCKED when there's already another transaction in progress.
 *    - NB_ERR_VALIDATION when the candidate fails the validation checks.
 *    - NB_ERR_RESOURCE when the system fails to allocate resources to apply
 *      the candidate configuration.
 *    - NB_ERR for other errors.
 */
extern int nb_candidate_commit_prepare(struct nb_context context, struct nb_config *candidate,
				       struct nb_transaction **transaction, bool skip_validate,
				       bool ignore_zero_change, char *errmsg, size_t errmsg_len);


/*
 * Prepare changes that the caller computed from running to target, for
 * this process's own callbacks: mgmtd's part of a commit whose target it
 * also sends to its backends. Every callback, the finish callbacks and
 * nb_transaction_applied included, reads target, whatever another session
 * holds elsewhere. The apply does not replace running: the caller does
 * once the whole commit is done. target is not consumed and must outlive
 * the transaction. changes are consumed. Returns as
 * nb_candidate_commit_prepare() does, without its validation.
 */
extern int nb_changes_commit_prepare(struct nb_context context, struct nb_config_cbs changes,
				     struct nb_config *target, struct nb_transaction **transaction,
				     char *errmsg, size_t errmsg_len);

/*
 * Abort a previously created configuration transaction, releasing all resources
 * allocated during the preparation phase.
 *
 * transaction
 *    Candidate configuration to abort. It's consumed by this function.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 */
extern void nb_candidate_commit_abort(struct nb_transaction *transaction,
				      char *errmsg, size_t errmsg_len);

/*
 * Commit a previously created configuration transaction.
 *
 * transaction
 *    Configuration transaction to commit. It's consumed by this function.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 */
extern void nb_candidate_commit_apply(struct nb_transaction *transaction, char *errmsg,
				      size_t errmsg_len);

/*
 * The same for a candidate that ends with its commit. running_config gets the
 * tree of the candidate itself, where nb_candidate_commit_apply() gives it a
 * copy and leaves the candidate as it is. Until the callbacks and hooks are
 * through, the candidate has the tree. Afterwards running_config has it, the
 * candidate has none (dnode is NULL) and is still its owner's to free. A
 * transaction that is aborted instead leaves the candidate its tree. Not for
 * a transaction of nb_changes_commit_prepare(), which does not replace
 * running_config.
 */
extern void nb_candidate_commit_apply_take(struct nb_transaction *transaction, char *errmsg,
					   size_t errmsg_len);

/*
 * Create a new transaction to commit a candidate configuration. This is a
 * convenience function that performs the two-phase commit protocol
 * transparently to the user. The cost is reduced flexibility, since
 * network-wide and multi-daemon transactions require the network manager to
 * take into account the results of the preparation phase of multiple managed
 * entities.
 *
 * context
 *    Context of the northbound transaction.
 *
 * candidate
 *    Candidate configuration to commit. It's preserved regardless if the commit
 *    operation fails or not.
 *
 * errmsg
 *    Buffer to store human-readable error message in case of error.
 *
 * errmsg_len
 *    Size of errmsg.
 *
 * Returns:
 *    - NB_OK on success.
 *    - NB_ERR_NO_CHANGES when the candidate is identical to the running
 *      configuration.
 *    - NB_ERR_LOCKED when there's already another transaction in progress.
 *    - NB_ERR_VALIDATION when the candidate fails the validation checks.
 *    - NB_ERR_RESOURCE when the system fails to allocate resources to apply
 *      the candidate configuration.
 *    - NB_ERR for other errors.
 */
extern int nb_candidate_commit(struct nb_context context, struct nb_config *candidate,
			       char *errmsg, size_t errmsg_len);

/*
 * The transaction that is open, by its number, 0 when none is. One
 * transaction is open at a time, and another commit is refused meanwhile
 * ("there's already another transaction in progress"). A commit of
 * nb_candidate_commit() opens and ends its own within the call. A
 * transaction stays open across events only in phased commits: a backend's
 * commit of mgmtd from its CFG_REQ to its CFG_APPLY (lib/mgmt_be_client.c),
 * mgmtd's own part of a commit. The
 * hook nb_transaction_end runs at the end of every transaction, applied or
 * aborted.
 */
extern uint64_t nb_transaction_open(void);

/*
 * Iterate over operational data -- deprecated.
 *
 * xpath
 *    Data path of the YANG data we want to iterate over.
 *
 * translator
 *    YANG module translator (might be NULL).
 *
 * flags
 *    NB_OPER_DATA_ITER_ flags to control how the iteration is performed.
 *
 * should_batch
 *    Should call finish cb with partial results (i.e., creating batches)
 *
 * cb
 *    Function to call with each data node.
 *
 * arg
 *    Arbitrary argument passed as the fourth parameter in each call to 'cb'.
 *
 * tree
 *    If non-NULL will contain the data tree built from the walk.
 *
 * Returns:
 *    NB_OK on success, NB_ERR otherwise.
 */
extern enum nb_error nb_oper_iterate_legacy(const char *xpath,
					    struct yang_translator *translator,
					    uint32_t flags, nb_oper_data_cb cb,
					    void *arg, struct lyd_node **tree);

/**
 * nb_oper_walk() - walk the schema building operational state.
 * @xpath: data path of the YANG data we want to iterate over.
 * @translator: YANG module translator (might be NULL).
 * @flags: NB_OPER_DATA_ITER_ flags to control how the iteration is performed.
 * @should_batch: should allow yielding and processing portions of the tree.
 * @cb: callback invoked for each non-list, non-container node.
 * @arg: arg to pass to @cb.
 * @finish: function to call when done with portion or all of walk.
 * @finish_arg: arg to pass to @finish.
 * @tree: if non-NULL will be used to copy state data from during the walk.
 *
 * A query whose first step is a keyed list at the root of a module, without
 * a predicate that gives every key, reads the list's entries one by one: the
 * walk of each is that of the query with the entry's keys. A predicate on
 * other leaves of the list is not applied (the caller trims). A list whose
 * state the process does not answer gives no entry.
 *
 * Return: walk - a cookie that can be used to cancel the walk.
 */
extern void *nb_oper_walk(const char *xpath, struct yang_translator *translator,
			  uint32_t flags, bool should_batch, nb_oper_data_cb cb,
			  void *arg, nb_oper_data_finish_cb finish,
			  void *finish_arg);

/*
 * The cursor of the read of a root list's entries. Pure: the read asks
 * nb_op_rl_find() how to find the entry after the cursor, does so, and
 * gives what it found to nb_op_rl_step(), which says what to do next.
 */
enum nb_op_rl_state {
	NB_OP_RL_START, /* no entry read yet */
	NB_OP_RL_AT,	/* the entry of the cursor's keys was read last */
	NB_OP_RL_END,	/* the read of the list is over */
};

struct nb_op_rl_cursor {
	enum nb_op_rl_state state;
	struct yang_list_keys keys; /* NB_OP_RL_AT: the keys of the entry read last */
};

enum nb_op_rl_find {
	NB_OP_RL_FIND_FIRST,	  /* the first entry (get_next from none) */
	NB_OP_RL_FIND_NEXT_KEYS,  /* the entry after the cursor's keys (lookup_next) */
	NB_OP_RL_FIND_NEXT_ENTRY, /* the cursor's entry by its keys, then the one after it */
	NB_OP_RL_FIND_NONE,	  /* nothing to find */
};

enum nb_op_rl_event {
	NB_OP_RL_FOUND,	 /* an entry, with its keys */
	NB_OP_RL_NONE,	 /* no entry after the cursor */
	NB_OP_RL_LOST,	 /* NB_OP_RL_FIND_NEXT_ENTRY: the cursor's own entry is gone */
	NB_OP_RL_FAILED, /* the keys of the entry found could not be read */
};

enum nb_op_rl_verdict {
	NB_OP_RL_WALK,	  /* read the entry of the cursor's keys */
	NB_OP_RL_DONE,	  /* every entry is read */
	NB_OP_RL_STOPPED, /* the read ends before the end of the list */
};

/* How to find the entry after the cursor. */
extern enum nb_op_rl_find nb_op_rl_find(const struct nb_op_rl_cursor *cursor, bool has_lookup_next);

/*
 * Move the cursor by what was found (@keys for NB_OP_RL_FOUND). An entry
 * with the keys of the cursor's own one ends the read: the list does not
 * advance.
 */
extern enum nb_op_rl_verdict nb_op_rl_step(struct nb_op_rl_cursor *cursor,
					   enum nb_op_rl_event event,
					   const struct yang_list_keys *keys);

/*
 * May the read yield before it finds the next entry: only where the cursor
 * finds it again by its keys alone, after an entry.
 */
extern bool nb_op_rl_may_yield(const struct nb_op_rl_cursor *cursor, bool has_lookup_next);

/**
 * nb_oper_cancel_walk() - cancel the in progress walk.
 * @walk: value returned from nb_op_iterate_yielding()
 *
 * Should only be called on an in-progress walk. It is invalid to cancel and
 * already finished walk. The walks `finish` callback will not be called.
 */
extern void nb_oper_cancel_walk(void *walk);

/**
 * nb_op_cancel_all_walks() - cancel all in progress walks.
 */
extern void nb_oper_cancel_all_walks(void);

/**
 * nb_oper_walk_finish_arg() - return the finish arg for this walk
 */
extern void *nb_oper_walk_finish_arg(void *walk);
/**
 * nb_oper_walk_cb_arg() - return the callback arg for this walk
 */
extern void *nb_oper_walk_cb_arg(void *walk);

/* Generic getter functions */
extern enum nb_error nb_oper_int8_get(const struct nb_node *nb_node,
				      const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_int16_get(const struct nb_node *nb_node,
				       const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_int32_get(const struct nb_node *nb_node,
				       const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_int64_get(const struct nb_node *nb_node,
				       const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_uint8_get(const struct nb_node *nb_node,
				       const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_uint16_get(const struct nb_node *nb_node,
					const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_uint32_get(const struct nb_node *nb_node,
					const void *parent_list_entry, struct lyd_node *parent);

extern enum nb_error nb_oper_uint64_get(const struct nb_node *nb_node,
					const void *parent_list_entry, struct lyd_node *parent);

/*
 * Validate if the northbound callback operation is valid for the given node.
 *
 * operation
 *    Operation we want to check.
 *
 * snode
 *    libyang schema node we want to check.
 *
 * Returns:
 *    true if the operation is valid, false otherwise.
 */
extern bool nb_cb_operation_is_valid(enum nb_cb_operation operation,
				     const struct lysc_node *snode);

/*
 * DEPRECATED: This call and infra should no longer be used. Instead,
 * the mgmtd supported tree based call `nb_notification_tree_send` should be
 * used instead
 *
 * Send a YANG notification: the arguments become a libyang tree for
 * nb_notification_tree_send(). This is a no-op unless the
 * 'nb_notification_tree_send' hook was registered.
 *
 * xpath
 *    XPath of the YANG notification.
 *
 * arguments
 *    Linked list containing the arguments that should be sent. This list is
 *    deleted after being used.
 *
 * Returns:
 *    NB_OK on success, NB_ERR otherwise.
 */
extern int nb_notification_send(const char *xpath, struct list *arguments);

/*
 * Send a YANG notification from a backend . This is a no-op unless th
 * 'nb_notification_tree_send' hook was registered by a northbound plugin.
 *
 * xpath
 *    XPath of the YANG notification.
 *
 * tree
 *    The libyang tree for the notification.
 *
 * Returns:
 *    NB_OK on success, NB_ERR otherwise.
 */
extern int nb_notification_tree_send(const char *xpath,
				     const struct lyd_node *tree);

/*
 * Associate a user pointer to a configuration node.
 *
 * This should be called by northbound 'create' callbacks in the NB_EV_APPLY
 * phase only.
 *
 * dnode
 *    libyang data node - only its XPath is used.
 *
 * entry
 *    Arbitrary user-specified pointer.
 */
extern void nb_running_set_entry(const struct lyd_node *dnode, void *entry);

/*
 * Move an entire tree of user pointer nodes.
 *
 * Suppose we have xpath A/B/C/D, with user pointers associated to C and D. We
 * need to move B to be under Z, so the new xpath is Z/B/C/D. Because user
 * pointers are indexed with their absolute path, We need to move all user
 * pointers at and below B to their new absolute paths; this function does
 * that.
 *
 * xpath_from
 *    base xpath of tree to move (A/B)
 *
 * xpath_to
 *    base xpath of new location of tree (Z/B)
 */
extern void nb_running_move_tree(const char *xpath_from, const char *xpath_to);

/*
 * Unset the user pointer associated to a configuration node.
 *
 * This should be called by northbound 'destroy' callbacks in the NB_EV_APPLY
 * phase only.
 *
 * dnode
 *    libyang data node - only its XPath is used.
 *
 * Returns:
 *    The user pointer that was unset.
 */
extern void *nb_running_unset_entry(const struct lyd_node *dnode);

/*
 * Find the user pointer (if any) associated to a configuration node.
 *
 * The XPath associated to the configuration node can be provided directly or
 * indirectly through a libyang data node.
 *
 * If an user point is not found, this function follows the parent nodes in the
 * running configuration until an user pointer is found or until the root node
 * is reached.
 *
 * dnode
 *    libyang data node - only its XPath is used (can be NULL if 'xpath' is
 *    provided).
 *
 * xpath
 *    XPath of the configuration node (can be NULL if 'dnode' is provided).
 *
 * abort_if_not_found
 *    When set to true, abort the program if no user pointer is found.
 *
 *    As a rule of thumb, this parameter should be set to true in the following
 *    scenarios:
 *    - Calling this function from any northbound configuration callback during
 *      the NB_EV_APPLY phase.
 *    - Calling this function from a 'delete' northbound configuration callback
 *      during any phase.
 *
 *    In both the above cases, the given configuration node should contain an
 *    user pointer except when there's a bug in the code, in which case it's
 *    better to abort the program right away and eliminate the need for
 *    unnecessary NULL checks.
 *
 *    In all other cases, this parameter should be set to false and the caller
 *    should check if the function returned NULL or not.
 *
 * Returns:
 *    User pointer if found, NULL otherwise.
 */
extern void *nb_running_get_entry(const struct lyd_node *dnode,
				  const char *xpath, bool abort_if_not_found);

/*
 * Same as 'nb_running_get_entry', but doesn't search within parent nodes
 * recursively if an user point is not found.
 */
extern void *nb_running_get_entry_non_rec(const struct lyd_node *dnode,
					  const char *xpath,
					  bool abort_if_not_found);

/*
 * Return a human-readable string representing a northbound event.
 *
 * event
 *    Northbound event.
 *
 * Returns:
 *    String representation of the given northbound event.
 */
extern const char *nb_event_name(enum nb_event event);

/*
 * Return a human-readable string representing a northbound callback operation.
 *
 * operation
 *    Northbound callback operation.
 *
 * Returns:
 *    String representation of the given northbound callback operation.
 */
extern const char *nb_cb_operation_name(enum nb_cb_operation operation);

/*
 * Return a human-readable string representing a northbound error.
 *
 * error
 *    Northbound error.
 *
 * Returns:
 *    String representation of the given northbound error.
 */
extern const char *nb_err_name(enum nb_error error);

/*
 * Return a human-readable string representing a northbound client.
 *
 * client
 *    Northbound client.
 *
 * Returns:
 *    String representation of the given northbound client.
 */
extern const char *nb_client_name(enum nb_client client);

/*
 * Validate all northbound callbacks.
 *
 * Some errors, like missing callbacks or invalid priorities, are fatal and
 * can't be recovered from. Other errors, like unneeded callbacks, are logged
 * but otherwise ignored.
 *
 * Whenever a YANG module is loaded after startup, *all* northbound callbacks
 * need to be validated and not only the callbacks from the newly loaded module.
 * This is because augmentations can change the properties of the augmented
 * module, making mandatory the implementation of additional callbacks.
 *
 * Exits the process on a fatal error.
 */
void nb_validate_callbacks(void);

/*
 * The checks of nb_validate_callbacks() without the exit: logs each fatal
 * error and returns how many there are.
 */
extern unsigned int nb_validate_callbacks_count(void);

/*
 * The schema half of nb_init(): load the YANG modules, make the northbound
 * nodes, load the callback tables and mark the configuration only nodes.
 * The callbacks are not checked (nb_validate_callbacks_count()). Undone by
 * nb_nodes_delete() and yang_terminate().
 */
extern void nb_load_modules(const struct frr_yang_module_info *const modules[], size_t nmodules,
			    bool load_library);

/*
 * Initialize the northbound layer. Should be called only once during the
 * daemon initialization process. Exits the process when a callback table
 * does not fit its module (nb_validate_callbacks()).
 *
 * modules
 *    Array of YANG modules to parse and initialize.
 *
 * nmodules
 *    Size of the modules array.
 *
 * load_library
 *    Set this to have libyang to load/implement the ietf-yang-library.
 */
extern void nb_init(struct event_loop *tm, const struct frr_yang_module_info *const modules[],
		    size_t nmodules, bool load_library);

/*
 * Assure the module is loaded, if it has to be loaded, all features are
 * enabled. NOTE: Currently just fails if not loaded until other 1/2 is coded
 * up
 */
extern int nb_assure_module(const char *module_name);

/*
 * Finish the northbound layer gracefully. Should be called only when the daemon
 * is exiting.
 */
extern void nb_terminate(void);

extern void nb_oper_init(struct event_loop *loop);
extern void nb_oper_terminate(void);
extern bool nb_oper_is_yang_lib_query(const char *xpath);


/**
 * nb_op_update() - Create new state data.
 * @tree: subtree @path is relative to or NULL in which case @path must be
 *	  absolute.
 * @path: The path of the state node to create.
 * @value: The canonical value of the state.
 *
 * Return: The new libyang node.
 */
extern struct lyd_node *nb_op_update(struct lyd_node *tree, const char *path, const char *value);

/**
 * nb_op_update_delete() - Delete state data.
 * @tree: subtree @path is relative to or NULL in which case @path must be
 *	  absolute.
 * @path: The path of the state node to delete, or NULL if @tree should just be
 *	  deleted.
 */
extern void nb_op_update_delete(struct lyd_node *tree, const char *path);

/**
 * nb_op_update_pathf() - Create new state data.
 * @tree: subtree @path_fmt is relative to or NULL in which case @path_fmt must
 *        be absolute.
 * @path_fmt: The path format string of the state node to create.
 * @value: The canonical value of the state.
 * @...: The values to substitute into @path_fmt.
 *
 * Return: The new libyang node.
 */
extern struct lyd_node *nb_op_update_pathf(struct lyd_node *tree, const char *path_fmt,
					   const char *value, ...) PRINTFRR(2, 4);
extern struct lyd_node *nb_op_update_vpathf(struct lyd_node *tree, const char *path_fmt,
					    const char *value, va_list ap);
/**
 * nb_op_update_delete_pathf() - Delete state data.
 * @tree: subtree @path_fmt is relative to or NULL in which case @path_fmt must
 *	  be absolute.
 * @path: The path of the state node to delete.
 * @...: The values to substitute into @path_fmt.
 */
extern void nb_op_update_delete_pathf(struct lyd_node *tree, const char *path_fmt, ...)
	PRINTFRR(2, 3);
extern void nb_op_update_delete_vpathf(struct lyd_node *tree, const char *path_fmt, va_list ap);

/**
 * nb_op_updatef() - Create new state data.
 * @tree: subtree @path is relative to or NULL in which case @path must be
 *	  absolute.
 * @path: The path of the state node to create.
 * @val_fmt: The value format string to set the canonical value of the state.
 * @...: The values to substitute into @val_fmt.
 *
 * Return: The new libyang node.
 */
extern struct lyd_node *nb_op_updatef(struct lyd_node *tree, const char *path, const char *val_fmt,
				      ...) PRINTFRR(3, 4);

extern struct lyd_node *nb_op_vupdatef(struct lyd_node *tree, const char *path, const char *val_fmt,
				       va_list ap);
/**
 * nb_notif_add() - Notice that the value at `path` has changed.
 * @path: Absolute path in the state tree that has changed (either added or
 *	  updated).
 */
void nb_notif_add(const char *path);

/**
 * nb_notif_addf() - Notice that the value at `path` has changed.
 * @path: Absolute path format string in the state tree that has changed
 *	  (either added or updated).
 * @...: The values to substitute into `path`.
 */
void nb_notif_addf(const char *path, ...) PRINTFRR(1, 2);

/**
 * nb_notif_delete() - Notice that the value at `path` has been deleted.
 * @path: Absolute path in the state tree that has been deleted.
 */
void nb_notif_delete(const char *path);

/**
 * nb_notif_deletef() - Notice that the value at `path` has been deleted.
 * @path: Absolute path format string in the state tree that has been deleted.
 * @...: The values to substitute into `path`.
 */
void nb_notif_deletef(const char *path, ...) PRINTFRR(1, 2);

/**
 * nb_notif_set_filters() - add or replace notification filters
 * @selectors: darr array of selector (filter) xpath strings, can be NULL if
 *	       @replace is true. nb_notif_set_filters takes ownership of this
 *	       array and the contained darr strings.
 * @replace: true to replace existing set otherwise append.
 */
extern void nb_notif_set_filters(const char **selectors, bool replace);


/**
 * nb_notif_get_state() - request state dump be sent to mgmtd
 * @selectors: darr array of xpath strings to do get operations on returning
 *		the state as notification data.
 * @refer_id: send in the refer_id field of the returned notification data.
 */
extern void nb_notif_get_state(const char **selectors, uint64_t refer_id);

/**
 * nb_notif_enable_multi_thread() - enable use of multiple threads with nb_notif
 *
 * If the nb_notif_XXX calls will be made from multiple threads then locking is
 * required. Call this function to enable that functionality, prior to using the
 * nb_notif_XXX API.
 */
extern void nb_notif_enable_multi_thread(void);

extern void nb_notif_init(struct event_loop *loop);
extern void nb_notif_terminate(void);

/**
 * nb_notif_set_connected() - tell that the connection to mgmtd came or went
 * @connected: whether mgmtd is connected now.
 *
 * Without a connection the notification timer and the walk are cancelled, all
 * changes noted so far are discarded and further ones are not noted: a new
 * connection asks for the state (nb_notif_get_state()) and gets it as it is
 * then. The notification filters are left alone. Takes the notification lock.
 */
extern void nb_notif_set_connected(bool connected);

/**
 * nb_notif_cancel_walk() - end the oper-state notifications
 *
 * For the end of the client, which cancels all walks: as when the connection
 * went (nb_notif_set_connected()).
 */
extern void nb_notif_cancel_walk(void);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_NORTHBOUND_H_ */
