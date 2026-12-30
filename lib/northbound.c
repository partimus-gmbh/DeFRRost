// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2018  NetDEF, Inc.
 *                     Renato Westphal
 */

#include <zebra.h>

#include "darr.h"
#include "system_model.h"
#include "libfrr.h"
#include "log.h"
#include "lib_errors.h"
#include "model_driven.h"
#include "hash.h"
#include "command.h"
#include "debug.h"
#include "defaults_nb.h"
#include "defaults_yang.h"
#include "northbound.h"
#include "policy_hold.h"
#include "northbound_cli.h"
#include "frrstr.h"
#include "yang_enum.h"

DEFINE_MTYPE_STATIC(LIB, NB_NODE, "Northbound Node");
DEFINE_MTYPE_STATIC(LIB, NB_NODE_XPATH, "NB XPath");
DEFINE_MTYPE_STATIC(LIB, NB_CONFIG, "Northbound Config");
DEFINE_MTYPE_STATIC(LIB, NB_CONFIG_ENTRY, "Northbound Config Entry");
DEFINE_MTYPE_STATIC(LIB, NB_TRANS, "NB transaction");
DEFINE_MTYPE_STATIC(LIB, NB_EDIT_DATA, "Northbound Edit Data");

/* Running configuration - shouldn't be modified directly. */
struct nb_config *running_config;

/* Hash table of user pointers associated with configuration entries. */
static struct hash *running_config_entries;

/* Management lock for the running configuration. */
/* Knob to record config transaction */
/*
 * Global lock used to prevent multiple configuration transactions from
 * happening concurrently.
 */
static bool transaction_in_progress;
/* the number of the last transaction, see nb_transaction_open() */
static uint64_t transaction_seq;

DEFINE_HOOK(nb_transaction_end, (), ());
DEFINE_HOOK(nb_transaction_apply_begin, (), ());
DEFINE_HOOK(nb_transaction_apply_end, (), ());
DEFINE_HOOK(nb_transaction_applied, (const struct nb_transaction_applied_args *args), (args));

static int nb_callback_pre_validate(struct nb_context *context,
				    const struct nb_node *nb_node,
				    const struct lyd_node *dnode, char *errmsg,
				    size_t errmsg_len);
static int nb_callback_configuration(struct nb_context *context,
				     const enum nb_event event,
				     struct nb_config_change *change,
				     char *errmsg, size_t errmsg_len);
static struct nb_transaction *nb_transaction_new(struct nb_context context,
						 struct nb_config *config, bool replaces_running,
						 struct nb_config_cbs *changes, char *errmsg,
						 size_t errmsg_len);
static void nb_transaction_free(struct nb_transaction *transaction);
static int nb_transaction_prepare(struct nb_context context, struct nb_config_cbs changes,
				  struct nb_config *target, bool replaces_running,
				  struct nb_transaction **transaction, char *errmsg,
				  size_t errmsg_len);
static int nb_transaction_process(enum nb_event event,
				  struct nb_transaction *transaction,
				  char *errmsg, size_t errmsg_len);
static void nb_transaction_apply_finish(struct nb_transaction *transaction,
					char *errmsg, size_t errmsg_len);

static int nb_node_new_cb(const struct lysc_node *snode, void *arg)
{
	struct nb_node *nb_node;
	struct lysc_node *sparent, *sparent_list;
	struct frr_yang_module_info *module;
	char xpath[XPATH_MAXLEN];

	module = (struct frr_yang_module_info *)arg;
	nb_node = XCALLOC(MTYPE_NB_NODE, sizeof(*nb_node));
	yang_snode_get_path(snode, YANG_PATH_DATA, xpath, sizeof(xpath));
	nb_node->xpath = XSTRDUP(MTYPE_NB_NODE_XPATH, xpath);
	nb_node->priority = NB_DFLT_PRIORITY;
	sparent = yang_snode_real_parent(snode);
	if (sparent)
		nb_node->parent = sparent->priv;
	sparent_list = yang_snode_parent_list(snode);
	if (sparent_list)
		nb_node->parent_list = sparent_list->priv;

	/* Set flags. */
	if (CHECK_FLAG(snode->nodetype, LYS_LIST)) {
		if (yang_snode_num_keys(snode) == 0)
			SET_FLAG(nb_node->flags, F_NB_NODE_KEYLESS_LIST);
	}

	/*
	 * Link the northbound node and the libyang schema node with one
	 * another.
	 */
	nb_node->snode = snode;
	assert(snode->priv == NULL);
	((struct lysc_node *)snode)->priv = nb_node;

	if (module && module->ignore_cfg_cbs)
		SET_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS);
	if (module && module->get_tree_locked)
		SET_FLAG(nb_node->flags, F_NB_NODE_HAS_GET_TREE);

	return YANG_ITER_CONTINUE;
}

/* At or below an F_NB_CB_STATE_ELSEWHERE node: another process answers its state. */
static bool nb_node_state_elsewhere(const struct nb_node *nb_node)
{
	const struct lysc_node *snode;

	for (snode = nb_node->snode; snode; snode = snode->parent) {
		const struct nb_node *n = snode->priv;

		if (n && CHECK_FLAG(n->cbs.flags, F_NB_CB_STATE_ELSEWHERE))
			return true;
	}
	return false;
}

static void nb_node_set_config_only_subtree(const struct lysc_node *snode)
{
	const struct lysc_node *child;
	struct nb_node *nb_node = snode->priv;

	if (nb_node)
		SET_FLAG(nb_node->flags, F_NB_NODE_CONFIG_ONLY);
	if (!CHECK_FLAG(snode->nodetype, LYS_LEAF | LYS_LEAFLIST))
		LY_LIST_FOR (lysc_node_child(snode), child)
			nb_node_set_config_only_subtree(child);
}

/* Set the config only flags field accordingly */
static int nb_node_set_config_only(const struct lysc_node *snode)
{
	const struct lysc_node *child;
	struct nb_node *nb_node = snode->priv;
	bool have_oper_state;

	/* A node another module put here, and that module is not loaded as ours. */
	if (!nb_node)
		return false;

	/* The state of the subtree is not this process's to answer. */
	if (nb_node_state_elsewhere(nb_node)) {
		nb_node_set_config_only_subtree(snode);
		return false;
	}

	have_oper_state = (CHECK_FLAG(snode->flags, LYS_CONFIG_R) || nb_node->cbs.get ||
			   nb_node->cbs.get_elem || nb_node->cbs.get_next ||
			   nb_node->cbs.lookup_entry);

	/* post-order walk of tree (i.e., children first) */
	if (!CHECK_FLAG(snode->nodetype, LYS_LEAF | LYS_LEAFLIST)) {
		LY_LIST_FOR (lysc_node_child(snode), child)
			if (nb_node_set_config_only(child))
				have_oper_state = true;
	}

	if (!have_oper_state)
		SET_FLAG(nb_node->flags, F_NB_NODE_CONFIG_ONLY);

	DEBUGD(&nb_dbg_events, "%s: have-oper: %d xpath: %s", __func__, have_oper_state,
	       nb_node->xpath);

	return have_oper_state;
}

/*
 * The tops of a module's own nodes: its root level nodes, and the top nodes
 * of what it augments into the tree of another module. The nodes of an augment
 * get their flag here too, also when the daemon does not load the module they
 * are augmented into.
 */
static int nb_node_set_config_only_cb(const struct lysc_node *snode, void *arg)
{
	if (!snode->parent || snode->parent->module != snode->module)
		nb_node_set_config_only(snode);
	return YANG_ITER_CONTINUE;
}

static void nb_module_set_config_only(const struct lys_module *module)
{
	if (!module->implemented)
		return;
	yang_snodes_iterate(module, nb_node_set_config_only_cb, 0, NULL);
}

static int nb_node_del_cb(const struct lysc_node *snode, void *arg)
{
	struct nb_node *nb_node;

	nb_node = snode->priv;
	if (nb_node) {
		((struct lysc_node *)snode)->priv = NULL;
		XFREE(MTYPE_NB_NODE_XPATH, nb_node->xpath);
		XFREE(MTYPE_NB_NODE, nb_node);
	}

	return YANG_ITER_CONTINUE;
}

void nb_nodes_create(void)
{
	yang_snodes_iterate(NULL, nb_node_new_cb, 0, NULL);
}

void nb_nodes_delete(void)
{
	yang_snodes_iterate(NULL, nb_node_del_cb, 0, NULL);
}

struct nb_node *nb_node_find(const char *path)
{
	const struct lysc_node *snode;
	uint32_t llopts = 0;

	/*
	 * Use libyang to find the schema node associated to the path and get
	 * the northbound node from there (snode private pointer). We need to
	 * disable logging temporarily to avoid libyang from logging an error
	 * message when the node is not found.
	 */
	ly_temp_log_options(&llopts);

	snode = yang_find_snode(ly_native_ctx, path, 0);

	ly_temp_log_options(NULL);
	if (!snode)
		return NULL;

	return snode->priv;
}

struct nb_node **nb_nodes_find(const char *xpath)
{
	const struct lysc_node **snodes = NULL;
	struct nb_node **nb_nodes = NULL;
	bool simple;
	LY_ERR err;
	uint i;

	err = yang_resolve_snode_xpath(ly_native_ctx, xpath, &snodes, &simple);
	if (err)
		return NULL;

	darr_ensure_i(nb_nodes, darr_lasti(snodes));
	darr_foreach_i (snodes, i)
		nb_nodes[i] = snodes[i]->priv;
	darr_free(snodes);
	return nb_nodes;
}


void nb_node_set_dependency_cbs(const char *dependency_xpath,
				const char *dependant_xpath,
				struct nb_dependency_callbacks *cbs)
{
	struct nb_node *dependency = nb_node_find(dependency_xpath);
	struct nb_node *dependant = nb_node_find(dependant_xpath);

	if (!dependency || !dependant)
		return;

	dependency->dep_cbs.get_dependant_xpath = cbs->get_dependant_xpath;
	dependant->dep_cbs.get_dependency_xpath = cbs->get_dependency_xpath;
}

bool nb_node_has_dependency(struct nb_node *node)
{
	return node->dep_cbs.get_dependency_xpath != NULL;
}

static int nb_node_validate_cb(const struct nb_node *nb_node,
			       enum nb_cb_operation operation,
			       int callback_implemented, bool optional)
{
	bool valid;

	valid = nb_cb_operation_is_valid(operation, nb_node->snode);

	/*
	 * We allow oper-state callbacks for config true nodes, so only warn if
	 * we have config callbacks for config false nodes.
	 */
	if (!valid && callback_implemented &&
	    (operation == NB_CB_CREATE || operation == NB_CB_MODIFY || operation == NB_CB_DESTROY))
		flog_warn(EC_LIB_NB_CB_UNNEEDED, "unneeded '%s' callback for '%s'",
			  nb_cb_operation_name(operation), nb_node->xpath);

	if (!optional && valid && !callback_implemented) {
		flog_err(EC_LIB_NB_CB_MISSING, "missing '%s' callback for '%s'",
			 nb_cb_operation_name(operation), nb_node->xpath);
		return 1;
	}

	return 0;
}

/*
 * A node at or below an F_NB_CB_FINISH_OBJECT node: the object's
 * apply_finish rebuilds the object, so the node needs no create, modify
 * or destroy callback of its own.
 */
static bool nb_node_in_object(const struct nb_node *nb_node)
{
	const struct lysc_node *snode;

	for (snode = nb_node->snode; snode; snode = snode->parent) {
		const struct nb_node *n = snode->priv;

		if (n && CHECK_FLAG(n->cbs.flags, F_NB_CB_FINISH_OBJECT))
			return true;
	}
	return false;
}

/*
 * Check if the required callbacks were implemented for the given northbound
 * node.
 */
static unsigned int nb_node_validate_cbs(const struct nb_node *nb_node)

{
	unsigned int error = 0;
	bool elsewhere = nb_node_state_elsewhere(nb_node);
	bool state_optional = CHECK_FLAG(nb_node->flags, F_NB_NODE_HAS_GET_TREE) || elsewhere;
	bool config_optional;

	if (CHECK_FLAG(nb_node->flags, F_NB_NODE_REGISTERED_TWICE)) {
		flog_err(EC_LIB_NB_CBS_VALIDATION,
			 "callbacks for '%s' given twice by the callback tables of the process",
			 nb_node->xpath);
		error++;
	}

	/* A getter where the process says it answers no state. */
	if (elsewhere &&
	    (nb_node->cbs.get || nb_node->cbs.get_elem || nb_node->cbs.get_next ||
	     nb_node->cbs.get_keys || nb_node->cbs.lookup_entry || nb_node->cbs.lookup_next)) {
		flog_err(EC_LIB_NB_CBS_VALIDATION,
			 "state callback for '%s', whose state another process answers",
			 nb_node->xpath);
		error++;
	}

	/*
	 * An object without its reconciler would accept and drop config, also
	 * in a module with ignore_cfg_cbs, where only objects run.
	 */
	if (CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT) && !nb_node->cbs.apply_finish) {
		flog_err(EC_LIB_NB_CB_MISSING, "missing 'apply_finish' callback for object '%s'",
			 nb_node->xpath);
		error++;
	}

	if (CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS))
		return error;

	config_optional = nb_node_in_object(nb_node);
	error += nb_node_validate_cb(nb_node, NB_CB_CREATE, !!nb_node->cbs.create, config_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_MODIFY, !!nb_node->cbs.modify, config_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_DESTROY, !!nb_node->cbs.destroy,
				     config_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_PRE_VALIDATE,
				     !!nb_node->cbs.pre_validate, true);
	error += nb_node_validate_cb(nb_node, NB_CB_APPLY_FINISH,
				     !!nb_node->cbs.apply_finish, true);
	error += nb_node_validate_cb(nb_node, NB_CB_GET_ELEM,
				     (nb_node->cbs.get_elem || nb_node->cbs.get), state_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_GET_NEXT,
				     (nb_node->cbs.get_next ||
				      (nb_node->snode->nodetype == LYS_LEAFLIST && nb_node->cbs.get)),
				     state_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_GET_KEYS, !!nb_node->cbs.get_keys,
				     state_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_LIST_ENTRY_DONE, !!nb_node->cbs.list_entry_done,
				     true);
	error += nb_node_validate_cb(nb_node, NB_CB_LOOKUP_ENTRY, !!nb_node->cbs.lookup_entry,
				     state_optional);
	error += nb_node_validate_cb(nb_node, NB_CB_RPC, !!nb_node->cbs.rpc,
				     false);
	error += nb_node_validate_cb(nb_node, NB_CB_NOTIFY,
				     !!nb_node->cbs.notify, true);

	return error;
}

static unsigned int nb_node_validate_priority(const struct nb_node *nb_node)
{
	/* Top-level nodes can have any priority. */
	if (!nb_node->parent)
		return 0;

	if (nb_node->priority < nb_node->parent->priority) {
		flog_err(EC_LIB_NB_CB_INVALID_PRIO,
			 "node has higher priority than its parent [xpath %s]",
			 nb_node->xpath);
		return 1;
	}

	return 0;
}

static int nb_node_validate(const struct lysc_node *snode, void *arg)
{
	struct nb_node *nb_node = snode->priv;
	unsigned int *errors = arg;

	/* Validate callbacks and priority. */
	if (nb_node) {
		*errors += nb_node_validate_cbs(nb_node);
		*errors += nb_node_validate_priority(nb_node);
	}

	return YANG_ITER_CONTINUE;
}

struct nb_config *nb_config_new(struct lyd_node *dnode)
{
	struct nb_config *config;

	config = XCALLOC(MTYPE_NB_CONFIG, sizeof(*config));
	if (dnode)
		config->dnode = dnode;
	else
		config->dnode = yang_dnode_new(ly_native_ctx, true);
	config->version = 0;

	return config;
}

void nb_config_free(struct nb_config *config)
{
	if (config->dnode)
		yang_dnode_free(config->dnode);

	XFREE(MTYPE_NB_CONFIG, config);
}

struct nb_config *nb_config_dup(const struct nb_config *config)
{
	struct nb_config *dup;

	dup = XCALLOC(MTYPE_NB_CONFIG, sizeof(*dup));
	dup->dnode = yang_dnode_dup(lyd_first_sibling(config->dnode));
	dup->version = config->version;

	return dup;
}

void nb_config_replace(struct nb_config *config_dst,
		       struct nb_config *config_src, bool preserve_source)
{
	/* Update version. */
	if (config_src->version != 0)
		config_dst->version = config_src->version;

	/* Update dnode. */
	if (config_dst->dnode)
		yang_dnode_free(config_dst->dnode);
	if (preserve_source) {
		config_dst->dnode = yang_dnode_dup(lyd_first_sibling(config_src->dnode));
	} else {
		config_dst->dnode = config_src->dnode;
		config_src->dnode = NULL;
		nb_config_free(config_src);
	}
}

/* Generate the nb_config_cbs tree. */
static inline int nb_config_cb_compare(const struct nb_config_cb *a,
				       const struct nb_config_cb *b)
{
	/* a leaf that goes with its entry gets its default among the destroys */
	bool a_destroy = a->operation == NB_CB_DESTROY || a->deleted;
	bool b_destroy = b->operation == NB_CB_DESTROY || b->deleted;

	/*
	 * Sort by operation first. All "destroys" must come first, to correctly
	 * process the change of a "case" inside a "choice". The old "case" must
	 * be deleted before the new "case" is created.
	 */
	if (a_destroy && !b_destroy)
		return -1;
	if (!a_destroy && b_destroy)
		return 1;

	/*
	 * Then sort by priority. If the operation is "destroy", reverse the
	 * order, so that the dependants are deleted before the dependencies.
	 */
	if (a->nb_node->priority < b->nb_node->priority)
		return !a_destroy ? -1 : 1;
	if (a->nb_node->priority > b->nb_node->priority)
		return !a_destroy ? 1 : -1;

	/*
	 * Preserve the order of the configuration changes as told by libyang.
	 */
	if (a->seq < b->seq)
		return -1;
	if (a->seq > b->seq)
		return 1;

	/*
	 * All 'apply_finish' callbacks have their sequence number set to zero.
	 * In this case, compare them using their dnode pointers (the order
	 * doesn't matter for callbacks that have the same priority).
	 */
	if (a->dnode < b->dnode)
		return -1;
	if (a->dnode > b->dnode)
		return 1;

	return 0;
}
RB_GENERATE(nb_config_cbs, nb_config_cb, entry, nb_config_cb_compare);

static struct nb_config_change *nb_config_change_new(enum nb_cb_operation operation, uint32_t *seq,
						     const struct lyd_node *dnode)
{
	struct nb_config_change *change;

	change = XCALLOC(MTYPE_NB_CONFIG, sizeof(*change));
	change->cb.operation = operation;
	change->cb.seq = *seq;
	*seq = *seq + 1;
	change->cb.nb_node = dnode->schema->priv;
	change->cb.dnode = dnode;
	return change;
}

void nb_config_diff_add_change(struct nb_config_cbs *changes, enum nb_cb_operation operation,
			       uint32_t *seq, const struct lyd_node *dnode)
{
	struct nb_config_change *change;

	/* Ignore unimplemented nodes. */
	if (!dnode->schema->priv)
		return;

	change = nb_config_change_new(operation, seq, dnode);
	RB_INSERT(nb_config_cbs, changes, &change->cb);
}

void nb_config_diff_copy_change(struct nb_config_cbs *changes, const struct nb_config_cb *cb)
{
	struct nb_config_change *change;
	uint32_t seq = cb->seq;

	if (!cb->dnode->schema->priv)
		return;

	change = nb_config_change_new(cb->operation, &seq, cb->dnode);
	change->cb.deleted = cb->deleted;
	change->cb.same_value = cb->same_value;
	RB_INSERT(nb_config_cbs, changes, &change->cb);
}

void nb_config_diff_del_changes(struct nb_config_cbs *changes)
{
	while (!RB_EMPTY(nb_config_cbs, changes)) {
		struct nb_config_change *change;

		change = (struct nb_config_change *)RB_ROOT(nb_config_cbs,
							    changes);
		RB_REMOVE(nb_config_cbs, changes, &change->cb);
		lyd_free_all(change->owned);
		XFREE(MTYPE_NB_CONFIG, change);
	}
}

/*
 * Helper function used when calculating the delta between two different
 * configurations. Given a new subtree, calculate all new YANG data nodes,
 * excluding default leafs and leaf-lists. This is a recursive function.
 */
/*
 * A leaf-list instance became effective without being created explicitly:
 * the schema defaults came back because the last explicit instance was
 * removed. Report it like a newly created instance.
 */
static void nb_config_diff_leaflist_effective(const struct lyd_node *dnode, uint32_t *seq,
					      struct nb_config_cbs *changes)
{
	if (nb_cb_operation_is_valid(NB_CB_CREATE, dnode->schema))
		nb_config_diff_add_change(changes, NB_CB_CREATE, seq, dnode);
	else if (nb_cb_operation_is_valid(NB_CB_MODIFY, dnode->schema))
		nb_config_diff_add_change(changes, NB_CB_MODIFY, seq, dnode);
}

void nb_config_diff_created(const struct lyd_node *dnode, uint32_t *seq,
			    struct nb_config_cbs *changes)
{
	enum nb_cb_operation operation;
	struct lyd_node *child;

	/* Ignore unimplemented nodes. */
	if (!dnode->schema->priv)
		return;

	switch (dnode->schema->nodetype) {
	case LYS_LEAF:
	case LYS_LEAFLIST:
		/*
		 * Skip implicit defaults only. A node explicitly set to its
		 * default value is a value of the new parent: it gets its
		 * callback like any other value there.
		 */
		if (CHECK_FLAG(dnode->flags, LYD_DEFAULT))
			break;

		if (nb_cb_operation_is_valid(NB_CB_CREATE, dnode->schema))
			operation = NB_CB_CREATE;
		else if (nb_cb_operation_is_valid(NB_CB_MODIFY, dnode->schema))
			operation = NB_CB_MODIFY;
		else
			return;

		nb_config_diff_add_change(changes, operation, seq, dnode);
		break;
	case LYS_CONTAINER:
	case LYS_LIST:
		if (nb_cb_operation_is_valid(NB_CB_CREATE, dnode->schema))
			nb_config_diff_add_change(changes, NB_CB_CREATE, seq,
						  dnode);

		/* Process child nodes recursively. */
		LY_LIST_FOR (lyd_child(dnode), child) {
			nb_config_diff_created(child, seq, changes);
		}
		break;
	default:
		break;
	}
}

/*
 * A leaf that goes with its entry and has a schema default: deleted alone,
 * it would get its modify with the default value (nb_config_diff(), a
 * replace), or a change without callbacks when it held the default value
 * already (a change of the default flag only). It gets the same when its
 * entry goes, so an object that outlives its entry (an interface the kernel
 * still has) keeps nothing of it. A leaf that was never set has nothing to
 * undo.
 */
static bool nb_config_diff_leaf_to_reset(const struct lyd_node *dnode)
{
	return dnode->schema->nodetype == LYS_LEAF && !CHECK_FLAG(dnode->flags, LYD_DEFAULT) &&
	       yang_snode_get_default(dnode->schema) &&
	       !nb_cb_operation_is_valid(NB_CB_DESTROY, dnode->schema) &&
	       nb_cb_operation_is_valid(NB_CB_MODIFY, dnode->schema);
}

/*
 * Add the modifies that give the leaves in resets (all below entry) their
 * defaults. The default values are taken from a copy of entry that holds
 * its keys and the implicit defaults alone, the first change owns it.
 */
static void nb_config_diff_resets(const struct lyd_node *entry, const struct lyd_node **resets,
				  uint32_t *seq, struct nb_config_cbs *changes)
{
	struct nb_config_change *change, *owner = NULL;
	struct lyd_node *copy = NULL, *top;
	const struct lyd_node **leaf;
	const struct lyd_node *dflt;
	char xpath[XPATH_MAXLEN];

	if (!darr_len(resets))
		return;
	if (lyd_dup_single(entry, NULL, LYD_DUP_WITH_PARENTS, &copy) ||
	    lyd_new_implicit_tree(copy, LYD_IMPLICIT_NO_STATE, NULL)) {
		flog_err(EC_LIB_LIBYANG, "%s: cannot copy the defaults of %s", __func__,
			 yang_dnode_get_path(entry, xpath, sizeof(xpath)));
		lyd_free_all(copy);
		return;
	}
	for (top = copy; lyd_parent(top); top = lyd_parent(top))
		;

	darr_foreach_p (resets, leaf) {
		yang_dnode_get_path(*leaf, xpath, sizeof(xpath));
		dflt = yang_dnode_get(top, xpath);
		/* not reached through containers alone: its own node's destroy takes it */
		if (!dflt || !CHECK_FLAG(dflt->flags, LYD_DEFAULT))
			continue;
		change = nb_config_change_new(NB_CB_MODIFY, seq, dflt);
		change->cb.deleted = *leaf;
		change->cb.same_value = lyd_compare_single(*leaf, dflt, 0) == LY_SUCCESS;
		if (!owner) {
			owner = change;
			owner->owned = top;
		}
		RB_INSERT(nb_config_cbs, changes, &change->cb);
	}
	if (!owner)
		lyd_free_all(top);
}

/*
 * resets is NULL outside an entry whose nodes go with it, else where the
 * leaves to reset are collected for the nearest such entry.
 */
static void nb_config_diff_deleted_worker(const struct lyd_node *dnode, uint32_t *seq,
					  struct nb_config_cbs *changes,
					  const struct lyd_node ***resets)
{
	struct nb_node *nb_node = dnode->schema->priv;
	const struct lyd_node **own = NULL, **leaf;
	struct lyd_node *child;
	bool recursed = false;
	bool destroy;

	/* Ignore unimplemented nodes. */
	if (!nb_node)
		return;

	if (resets && nb_config_diff_leaf_to_reset(dnode)) {
		darr_push(*resets, dnode);
		return;
	}

	destroy = nb_cb_operation_is_valid(NB_CB_DESTROY, dnode->schema);

	/*
	 * If the CB structure indicates it (recurse flag set), call the destroy
	 * callbacks for the children of a containment node.
	 */
	if (CHECK_FLAG(dnode->schema->nodetype, LYS_CONTAINER | LYS_LIST) &&
	    CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_DESTROY_RECURSE)) {
		recursed = true;
		LY_LIST_FOR (lyd_child(dnode), child) {
			nb_config_diff_deleted_worker(child, seq, changes, &own);
		}
		/* the defaults come after the children's destroys, before this node's */
		if (destroy || !resets)
			nb_config_diff_resets(dnode, own, seq, changes);
		else
			darr_foreach_p (own, leaf)
				darr_push(*resets, *leaf);
		darr_free(own);
	}

	if (destroy)
		nb_config_diff_add_change(changes, NB_CB_DESTROY, seq, dnode);
	else if (CHECK_FLAG(dnode->schema->nodetype, LYS_CONTAINER) && !recursed) {
		/*
		 * If we didn't already above, call destroy on the children of
		 * this container (it's an NP container) as NP containers have
		 * no destroy CB themselves.
		 */
		LY_LIST_FOR (lyd_child(dnode), child) {
			nb_config_diff_deleted_worker(child, seq, changes, resets);
		}
	}
}

static void nb_config_diff_deleted(const struct lyd_node *dnode, uint32_t *seq,
				   struct nb_config_cbs *changes)
{
	nb_config_diff_deleted_worker(dnode, seq, changes, NULL);
}

static int nb_lyd_diff_get_op(const struct lyd_node *dnode)
{
	const struct lyd_meta *meta;
	LY_LIST_FOR (dnode->meta, meta) {
		if (strcmp(meta->name, "operation")
		    || strcmp(meta->annotation->module->name, "yang"))
			continue;
		return lyd_get_meta_value(meta)[0];
	}
	return 'n';
}

/*
 * Check whether an op "none" diff node records a default-flag-only change:
 * same value on both sides, but implicit default on one side and explicitly
 * configured on the other. lyd_diff() marks exactly this case (and only this
 * case, for op "none" term nodes) with an "orig-default" metadata annotation
 * when invoked with LYD_DIFF_DEFAULTS.
 */
static bool nb_lyd_diff_is_dflt_only_change(const struct lyd_node *dnode)
{
	const struct lyd_meta *meta;

	LY_LIST_FOR (dnode->meta, meta) {
		if (strcmp(meta->name, "orig-default") ||
		    strcmp(meta->annotation->module->name, "yang"))
			continue;
		return true;
	}
	return false;
}

/*
 * A change of the default flag only, of a leaf or of a leaf-list instance
 * that is in both configurations with the same value. Its entry takes the
 * change to the datastores and to mgmtd's backends: the commit is not
 * refused as having no changes, and running records the node as explicit
 * or implicit. The value is what the daemon has already, so no callback
 * runs for it (struct nb_config_cb.same_value).
 */
static void nb_config_diff_same_value(const struct lyd_node *dnode, uint32_t *seq,
				      struct nb_config_cbs *changes)
{
	struct nb_config_change *change;
	enum nb_cb_operation operation;

	operation = dnode->schema->nodetype == LYS_LEAFLIST ? NB_CB_CREATE : NB_CB_MODIFY;
	if (!dnode->schema->priv || !nb_cb_operation_is_valid(operation, dnode->schema))
		return;

	change = nb_config_change_new(operation, seq, dnode);
	change->cb.same_value = true;
	RB_INSERT(nb_config_cbs, changes, &change->cb);
}

#if 0 /* Used below in nb_config_diff inside normally disabled code */
static inline void nb_config_diff_dnode_log_path(const char *context,
						 const char *path,
						 const struct lyd_node *dnode)
{
	if (dnode->schema->nodetype & LYD_NODE_TERM)
		zlog_debug("nb_config_diff: %s: %s: %s", context, path,
			   lyd_get_value(dnode));
	else
		zlog_debug("nb_config_diff: %s: %s", context, path);
}

static inline void nb_config_diff_dnode_log(const char *context,
					    const struct lyd_node *dnode)
{
	if (!dnode) {
		zlog_debug("nb_config_diff: %s: NULL", context);
		return;
	}

	char *path = lyd_path(dnode, LYD_PATH_STD, NULL, 0);
	nb_config_diff_dnode_log_path(context, path, dnode);
	free(path);
}
#endif

/*
 * The instances of a list or leaf-list the user orders, below one parent,
 * whose order or membership changes. The callbacks and mgmtd's messages to
 * the daemons only know created, changed and deleted nodes, and a created
 * one is appended. So such a list is handed over whole: every old instance
 * deleted, then every new one created, in the new order.
 */
struct nb_diff_reordered {
	const struct lyd_node *parent; /* in the diff, NULL at the top level */
	const struct lysc_node *schema;
};

static bool nb_diff_is_reordered(const struct nb_diff_reordered *lists,
				 const struct lyd_node *dnode)
{
	const struct nb_diff_reordered *l;

	if (!lysc_is_userordered(dnode->schema))
		return false;
	darr_foreach_p (lists, l) {
		if (l->parent == lyd_parent(dnode) && l->schema == dnode->schema)
			return true;
	}
	return false;
}

/* The lists of the diff that nb_diff_is_reordered() describes. */
static struct nb_diff_reordered *nb_diff_reordered_lists(const struct lyd_node *diff)
{
	struct nb_diff_reordered *lists = NULL;
	const struct lyd_node *root, *dnode;

	LY_LIST_FOR (diff, root) {
		LYD_TREE_DFS_BEGIN (root, dnode) {
			int op = nb_lyd_diff_get_op(dnode);

			/*
			 * An instance created or moved. One deleted leaves
			 * the order of the others alone.
			 */
			if ((op == 'c' || op == 'r') && lysc_is_userordered(dnode->schema) &&
			    !nb_diff_is_reordered(lists, dnode)) {
				struct nb_diff_reordered *l = darr_append(lists);

				l->parent = lyd_parent(dnode);
				l->schema = dnode->schema;
			}
			/* what is below a created or deleted node comes with it */
			if (op == 'c' || op == 'd')
				LYD_TREE_DFS_continue = 1;
			LYD_TREE_DFS_END(root, dnode);
		}
	}

	/*
	 * A list inside an instance of another one of these comes with that
	 * instance: handing it over as well would create its entries twice,
	 * once of them before their parent.
	 */
	for (uint i = 0; i < darr_len(lists);) {
		const struct lyd_node *up;

		for (up = lists[i].parent; up; up = lyd_parent(up)) {
			if (nb_diff_is_reordered(lists, up))
				break;
		}
		if (up)
			darr_remove(lists, i);
		else
			i++;
	}
	return lists;
}

/* Hand a reordered list over: its old instances deleted, the new ones created. */
static void nb_config_diff_reordered(const struct nb_config *config1,
				     const struct nb_config *config2,
				     const struct nb_diff_reordered *list, uint32_t *seq,
				     struct nb_config_cbs *changes)
{
	const struct nb_config *configs[] = { config1, config2 };
	const struct lyd_node *first, *dnode;
	char *path = NULL;

	if (list->parent)
		path = lyd_path(list->parent, LYD_PATH_STD, NULL, 0);

	for (int i = 0; i < 2; i++) {
		first = configs[i]->dnode;
		if (path) {
			dnode = yang_dnode_get(configs[i]->dnode, path);
			first = dnode ? lyd_child(dnode) : NULL;
		}
		LY_LIST_FOR (first, dnode) {
			if (dnode->schema != list->schema)
				continue;
			if (i == 0)
				nb_config_diff_deleted(dnode, seq, changes);
			else if (dnode->schema->nodetype == LYS_LEAFLIST &&
				 CHECK_FLAG(dnode->flags, LYD_DEFAULT) && dnode->schema->priv)
				/* the schema defaults are back, as below */
				nb_config_diff_leaflist_effective(dnode, seq, changes);
			else
				nb_config_diff_created(dnode, seq, changes);
		}
	}
	free(path);
}

/*
 * Calculate the delta between two different configurations.
 *
 * NOTE: 'config1' is the reference DB, while 'config2' is
 * the DB being compared against 'config1'. Typically 'config1'
 * should be the Running DB and 'config2' is the Candidate DB.
 */
void nb_config_diff(const struct nb_config *config1,
		    const struct nb_config *config2,
		    struct nb_config_cbs *changes)
{
	struct lyd_node *diff = NULL;
	const struct lyd_node *root, *dnode;
	struct nb_diff_reordered *reordered, *list;
	struct lyd_node *target;
	int op;
	LY_ERR err;
	char *path;

#if 0 /* Useful (noisy) when debugging diff code, and for improving later */
	if (DEBUG_MODE_CHECK(&nb_dbg_cbs_config, DEBUG_MODE_ALL)) {
		LY_LIST_FOR(config1->dnode, root) {
			LYD_TREE_DFS_BEGIN(root, dnode) {
				nb_config_diff_dnode_log("from", dnode);
				LYD_TREE_DFS_END(root, dnode);
			}
		}
		LY_LIST_FOR(config2->dnode, root) {
			LYD_TREE_DFS_BEGIN(root, dnode) {
				nb_config_diff_dnode_log("to", dnode);
				LYD_TREE_DFS_END(root, dnode);
			}
		}
	}
#endif

	err = lyd_diff_siblings(lyd_first_sibling(config1->dnode),
				lyd_first_sibling(config2->dnode), LYD_DIFF_DEFAULTS, &diff);
	assert(!err);

	if (diff && DEBUG_MODE_CHECK(&nb_dbg_cbs_config, DEBUG_MODE_ALL)) {
		char *s;

		if (!lyd_print_mem(&s, diff, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_WD_ALL)) {
			zlog_debug("%s: %s", __func__, s);
			free(s);
		}
	}

	uint32_t seq = 0;

	reordered = nb_diff_reordered_lists(diff);

	LY_LIST_FOR (diff, root) {
		LYD_TREE_DFS_BEGIN (root, dnode) {
			if (nb_diff_is_reordered(reordered, dnode)) {
				/* handed over whole below, with all that is in it */
				LYD_TREE_DFS_continue = 1;
				op = 0;
				path = NULL;
			} else {
				op = nb_lyd_diff_get_op(dnode);
				path = lyd_path(dnode, LYD_PATH_STD, NULL, 0);
			}

#if 0 /* Useful (noisy) when debugging diff code, and for improving later */
			if (DEBUG_MODE_CHECK(&nb_dbg_cbs_config, DEBUG_MODE_ALL)) {
				char context[80];
				snprintf(context, sizeof(context),
					 "iterating diff: oper: %c seq: %u", op, seq);
				nb_config_diff_dnode_log_path(context, path, dnode);
			}
#endif
			switch (op) {
			case 'c': /* create */
				  /*
				   * This is rather inefficient, but when we use
				   * dnode from the diff instead of the
				   * candidate config node we get failures when
				   * looking up default values, etc, based on
				   * the diff tree.
				   */
				target = yang_dnode_get(config2->dnode, path);
				assert(target);
				/*
				 * A default leaf-list instance that appears in an
				 * existing parent is a change of the effective
				 * value: the last explicit instance was removed.
				 * nb_config_diff_created() skips it as an
				 * implicit default.
				 */
				if (target->schema->nodetype == LYS_LEAFLIST &&
				    CHECK_FLAG(target->flags, LYD_DEFAULT) && target->schema->priv)
					nb_config_diff_leaflist_effective(target, &seq, changes);
				else
					nb_config_diff_created(target, &seq, changes);

				/* Skip rest of sub-tree, move to next sibling
				 */
				LYD_TREE_DFS_continue = 1;
				break;
			case 'd': /* delete */
				target = yang_dnode_get(config1->dnode, path);
				assert(target);
				nb_config_diff_deleted(target, &seq, changes);

				/* Skip rest of sub-tree, move to next sibling
				 */
				LYD_TREE_DFS_continue = 1;
				break;
			case 'r': /* replace */
				/* either moving an entry or changing a value */
				target = yang_dnode_get(config2->dnode, path);
				assert(target);
				nb_config_diff_add_change(changes, NB_CB_MODIFY,
							  &seq, target);
				break;
			case 'n': /* none */
				/* only the default flag of a leaf or instance changed */
				if (!nb_lyd_diff_is_dflt_only_change(dnode))
					break;
				target = yang_dnode_get(config2->dnode, path);
				assert(target);
				nb_config_diff_same_value(target, &seq, changes);
				break;
			default:
				break;
			}
			free(path);
			LYD_TREE_DFS_END(root, dnode);
		}
	}

	darr_foreach_p (reordered, list)
		nb_config_diff_reordered(config1, config2, list, &seq, changes);
	darr_free(reordered);

	lyd_free_all(diff);
}

/**
 * dnode_create() - create a new node in the tree
 * @candidate: config tree to create node in.
 * @xpath: target node to create.
 * @value: value for the new if required.
 * @options: lyd_new_path options
 * @new_dnode: the newly created node. If options includes LYD_NEW_PATH_UPDATE,
 *             and the node exists (i.e., isn't create but updated), then
 *             new_node will be set to NULL not the existing node).
 *
 * Return: NB_OK or NB_ERR.
 */
static LY_ERR dnode_create(struct nb_config *candidate, const char *xpath, const char *value,
			   uint32_t options, struct lyd_node **new_dnode)
{
	struct lyd_node *dnode = NULL;
	LY_ERR err;

	err = yang_config_new_path(&candidate->dnode, xpath, value, options, &dnode);
	if (err) {
		flog_warn(EC_LIB_LIBYANG, "%s: lyd_new_path(%s) failed: %d",
			  __func__, xpath, err);
		return err;
	}
	if (new_dnode)
		*new_dnode = dnode;
	return LY_SUCCESS;
}

/*
 * Whether the schema can give the node, or a sibling in another case, where
 * nothing is set. Not a leaf-list's default instances: they come back with
 * validation, and the diff tells a backend which ones came back from the
 * removal of the last explicit instance (nb_config_diff_leaflist_effective()).
 */
static bool dnode_may_be_implicit(const struct lysc_node *snode)
{
	if (snode->parent && snode->parent->nodetype == LYS_CASE)
		return true;
	switch (snode->nodetype) {
	case LYS_CONTAINER:
		return lysc_is_np_cont(snode);
	case LYS_LEAF:
		return ((const struct lysc_node_leaf *)snode)->dflt.str != NULL;
	default:
		return false;
	}
}

/*
 * Free dnode and what depends on it in the tree. What the schema gives in
 * its place (a leaf's default, a container without presence) comes back,
 * as validation would give it, so a reader of the unvalidated candidate
 * finds it.
 */
static void dnode_destroy(struct nb_config *candidate, struct lyd_node *dnode)
{
	struct lyd_node *parent = lyd_parent(dnode);
	const struct lys_module *module = dnode->schema->module;
	bool implicit = dnode_may_be_implicit(dnode->schema);
	LY_ERR err;

	/* the tree is held by its first top-level node */
	if (candidate->dnode == dnode)
		candidate->dnode = dnode->next;
	lyd_free_tree(dnode);
	if (!implicit)
		return;
	if (parent)
		err = lyd_new_implicit_tree(parent, LYD_IMPLICIT_NO_STATE, NULL);
	else {
		err = lyd_new_implicit_module(&candidate->dnode, module, LYD_IMPLICIT_NO_STATE,
					      NULL);
		candidate->dnode = lyd_first_sibling(candidate->dnode);
	}
	if (err)
		flog_warn(EC_LIB_LIBYANG, "%s: the defaults were not put back: %d", __func__, err);
}

int nb_candidate_edit(struct nb_config *candidate, const struct nb_node *nb_node,
		      enum nb_operation operation, const char *xpath, const char *value)
{
	struct lyd_node *dnode, *dep_dnode, *old_dnode;
	char dep_xpath[XPATH_MAXLEN];
	struct lyd_node *parent = NULL;
	uint32_t options = 0;
	LY_ERR err;

	switch (operation) {
	case NB_OP_CREATE:
	case NB_OP_MODIFY:
		options = LYD_NEW_PATH_UPDATE;
		fallthrough;
	case NB_OP_CREATE_EXCL:
		err = dnode_create(candidate, xpath, value, options, &dnode);
		if (err) {
			return err;
		} else if (dnode) {
			/*
			 * create dependency
			 *
			 * dnode returned by the lyd_new_path may be from a
			 * different schema, so we need to update the nb_node
			 */
			nb_node = dnode->schema->priv;
			if (nb_node->dep_cbs.get_dependency_xpath) {
				nb_node->dep_cbs.get_dependency_xpath(
					dnode, dep_xpath);

				err = dnode_create(candidate, dep_xpath, NULL,
						   LYD_NEW_PATH_UPDATE, NULL);
				if (err) {
					lyd_free_tree(dnode);
					return err;
				}
			}
		}
		break;
	case NB_OP_DESTROY:
	case NB_OP_DELETE:
		dnode = yang_dnode_get(candidate->dnode, xpath);
		if (!dnode) {
			if (operation == NB_OP_DELETE)
				return NB_ERR;
			else
				return NB_OK;
		}
		/* destroy dependant */
		if (nb_node->dep_cbs.get_dependant_xpath) {
			nb_node->dep_cbs.get_dependant_xpath(dnode, dep_xpath);

			dep_dnode = yang_dnode_get(candidate->dnode, dep_xpath);
			if (dep_dnode)
				dnode_destroy(candidate, dep_dnode);
		}
		dnode_destroy(candidate, dnode);
		break;
	case NB_OP_REPLACE:
		old_dnode = yang_dnode_get(candidate->dnode, xpath);
		if (old_dnode) {
			parent = lyd_parent(old_dnode);
			lyd_unlink_tree(old_dnode);
		}
		err = dnode_create(candidate, xpath, value, options, &dnode);
		if (!err && dnode && !old_dnode) {
			/* create dependency if the node didn't exist */
			nb_node = dnode->schema->priv;
			if (nb_node->dep_cbs.get_dependency_xpath) {
				nb_node->dep_cbs.get_dependency_xpath(
					dnode, dep_xpath);

				err = dnode_create(candidate, dep_xpath, NULL,
						   LYD_NEW_PATH_UPDATE, NULL);
				if (err)
					lyd_free_tree(dnode);
			}
		}
		if (old_dnode) {
			/* restore original node on error, free it otherwise */
			if (err) {
				if (parent)
					lyd_insert_child(parent, old_dnode);
				else
					lyd_insert_sibling(candidate->dnode,
							   old_dnode, NULL);
				return err;
			}

			lyd_free_tree(old_dnode);
		}
		break;
	case NB_OP_MOVE:
		/* needs a place: nb_candidate_move() */
		return NB_ERR;
	}

	return NB_OK;
}

/*
 * The instance that xpath names, of a list or leaf-list the user orders.
 * NULL for another node, and for a value that only the schema gives:
 * nobody set it, so it has no place somebody chose.
 */
static struct lyd_node *nb_user_ordered_instance(const struct nb_config *config, const char *xpath)
{
	struct lyd_node *dnode = NULL;

	if (!xpath || !config->dnode || lyd_find_path(config->dnode, xpath, false, &dnode) ||
	    !dnode)
		return NULL;
	if (!lysc_is_userordered(dnode->schema) || CHECK_FLAG(dnode->flags, LYD_DEFAULT))
		return NULL;
	return dnode;
}

enum nb_error nb_candidate_move(struct nb_config *candidate, const char *xpath,
				enum nb_move_place place, const char *anchor)
{
	struct lyd_node *dnode, *at;
	LY_ERR err;

	dnode = nb_user_ordered_instance(candidate, xpath);
	if (!dnode)
		return NB_ERR_NOT_FOUND;

	/* the instances of one list are next to each other */
	at = dnode;
	switch (place) {
	case NB_MOVE_FIRST:
		/* the first sibling's prev is the last one, whose next is NULL */
		while (at->prev->next && at->prev->schema == dnode->schema)
			at = at->prev;
		break;
	case NB_MOVE_LAST:
		while (at->next && at->next->schema == dnode->schema)
			at = at->next;
		break;
	case NB_MOVE_BEFORE:
	case NB_MOVE_AFTER:
		at = nb_user_ordered_instance(candidate, anchor);
		if (!at)
			return NB_ERR_NOT_FOUND;
		if (at == dnode || at->schema != dnode->schema ||
		    lyd_parent(at) != lyd_parent(dnode))
			return NB_ERR;
		break;
	}
	if (at == dnode)
		return NB_OK;

	if (place == NB_MOVE_FIRST || place == NB_MOVE_BEFORE)
		err = lyd_insert_before(at, dnode);
	else
		err = lyd_insert_after(at, dnode);
	if (err)
		return NB_ERR;
	/* the tree is held by its first top-level node */
	candidate->dnode = lyd_first_sibling(candidate->dnode);
	return NB_OK;
}

/*
 * The journal of one edit of a tree: what the edit did to the candidate,
 * step by step. Undone from the last step to the first, the candidate is
 * what it was, its order, values and flags included. It costs what the
 * edit touches. Its entries point into the candidate, so nothing else may
 * change the candidate until nb_edit_journal_end().
 */
enum nb_edit_step {
	/* node was added, with what is below it */
	NB_EDIT_ADDED,
	/* node was taken out: the journal owns it */
	NB_EDIT_REMOVED,
	/* the leaf or anydata node may get another value: saved is the old one */
	NB_EDIT_VALUE,
	/* the inner node may get other flags: these are the old ones */
	NB_EDIT_FLAGS,
};

struct nb_edit_entry {
	enum nb_edit_step step;
	struct lyd_node *node;
	struct lyd_node *saved;
	uint32_t flags;
	/*
	 * The place of a removed node: its parent and, where the user orders
	 * the instances, the one after it or else the one before it.
	 */
	struct lyd_node *parent, *next, *prev;
};

struct nb_edit_journal {
	struct nb_config *config;
	struct nb_edit_entry *entries; /* darr */
};

static void dnode_free(struct nb_config *config, struct lyd_node *dnode)
{
	if (config->dnode == dnode)
		config->dnode = dnode->next;
	lyd_free_tree(dnode);
}

static struct nb_edit_entry *nb_edit_journal_add(struct nb_edit_journal *journal,
						 enum nb_edit_step step, struct lyd_node *node)
{
	struct nb_edit_entry *entry = darr_append(journal->entries);

	memset(entry, 0, sizeof(*entry));
	entry->step = step;
	entry->node = node;
	return entry;
}

static void nb_edit_journal_flags(struct nb_edit_journal *journal, struct lyd_node *node)
{
	nb_edit_journal_add(journal, NB_EDIT_FLAGS, node)->flags = node->flags;
}

/* Take dnode out of the candidate. */
static void nb_edit_journal_remove(struct nb_edit_journal *journal, struct lyd_node *dnode)
{
	struct nb_edit_entry *entry;
	struct lyd_node *up;

	/* putting it back may touch them */
	for (up = lyd_parent(dnode); up; up = lyd_parent(up))
		nb_edit_journal_flags(journal, up);

	entry = nb_edit_journal_add(journal, NB_EDIT_REMOVED, dnode);
	entry->parent = lyd_parent(dnode);
	if (lysc_is_userordered(dnode->schema)) {
		if (dnode->next && dnode->next->schema == dnode->schema)
			entry->next = dnode->next;
		/* the first sibling's prev is the last one */
		else if (dnode->prev->next && dnode->prev->schema == dnode->schema)
			entry->prev = dnode->prev;
	}
	if (journal->config->dnode == dnode)
		journal->config->dnode = dnode->next;
	lyd_unlink_tree(dnode);
}

/*
 * libyang's merge calls it for every node of the data: with the node of
 * the candidate it matches, before that one changes, or without src for a
 * node it just added.
 */
static LY_ERR nb_edit_journal_merge_cb(struct lyd_node *dnode, const struct lyd_node *src,
				       void *arg)
{
	struct nb_edit_journal *journal = arg;
	struct lyd_node *saved = NULL;
	LY_ERR err;

	if (!src) {
		nb_edit_journal_add(journal, NB_EDIT_ADDED, dnode);
		return LY_SUCCESS;
	}
	if (dnode->schema->nodetype & (LYS_LEAF | LYS_ANYDATA)) {
		err = lyd_dup_single(dnode, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &saved);
		if (err)
			return err;
		nb_edit_journal_add(journal, NB_EDIT_VALUE, dnode)->saved = saved;
	} else if (dnode->schema->nodetype == LYS_CONTAINER) {
		/* a container with implicit nodes only stops being a default */
		nb_edit_journal_flags(journal, dnode);
	}
	return LY_SUCCESS;
}

static void nb_edit_journal_take(struct lyd_node *dnode, void *arg)
{
	nb_edit_journal_remove(arg, dnode);
}

/*
 * yang_config_merge() of tree into the candidate. The merge copies what it
 * adds: a merge that consumes its source (LYD_MERGE_DESTRUCT, libyang
 * 5.11) keeps the sort nodes of a list's entries that were present already
 * and then sorts the next list it adds to, also one the user orders.
 *
 * A tree that holds two cases of a choice is an error, errmsg names them.
 */
static int nb_edit_journal_merge(struct nb_edit_journal *journal, const struct lyd_node *tree,
				 char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *top, *node, *one, *two;
	struct nb_config *config = journal->config;
	struct lyd_node *dflt;
	char xpath[XPATH_MAXLEN];

	/* the default instance of a value that the data holds, see yang.h */
	LY_LIST_FOR (tree, top) {
		LYD_TREE_DFS_BEGIN (top, node) {
			if (config->dnode && node->schema->nodetype == LYS_LEAFLIST) {
				lyd_path(node, LYD_PATH_STD, xpath, sizeof(xpath));
				dflt = yang_dnode_get(config->dnode, xpath);
				if (dflt && CHECK_FLAG(dflt->flags, LYD_DEFAULT))
					nb_edit_journal_remove(journal, dflt);
			}
			LYD_TREE_DFS_END(top, node);
		}
	}
	yang_cases_make_room(&config->dnode, tree, nb_edit_journal_take, journal);
	if (lyd_merge_module(&config->dnode, tree, NULL, nb_edit_journal_merge_cb, journal,
			     LYD_MERGE_WITH_FLAGS)) {
		yang_print_errors(ly_native_ctx, errmsg, errmsg_len);
		return NB_ERR;
	}
	if (yang_cases_settle(&config->dnode, tree, nb_edit_journal_take, journal, &one, &two))
		return NB_OK;
	lyd_path(one, LYD_PATH_STD, xpath, sizeof(xpath));
	snprintfrr(errmsg, errmsg_len, "The data holds two cases of one choice, %s and %s", xpath,
		   LYD_NAME(two));
	return NB_ERR;
}

/* Put the removed node, which is in no tree, into the candidate: it fits, it was there. */
static void nb_edit_journal_put(struct nb_config *config, const struct nb_edit_entry *entry)
{
	LY_ERR err;

	if (entry->next)
		err = lyd_insert_before(entry->next, entry->node);
	else if (entry->prev)
		err = lyd_insert_after(entry->prev, entry->node);
	else if (entry->parent)
		err = lyd_insert_child(entry->parent, entry->node);
	else
		err = lyd_insert_sibling(config->dnode, entry->node, &config->dnode);
	assert(!err);
}

/*
 * Give the node its old value back. The node itself stays: data that names
 * it twice has it in several entries, as added and as changed.
 */
static void nb_edit_journal_restore(struct nb_edit_entry *entry)
{
	struct lyd_node_term *leaf, *old;
	struct lyd_node_any *any;
	struct lyd_value value;
	LY_ERR err;

	if (entry->node->schema->nodetype == LYS_LEAF) {
		leaf = (struct lyd_node_term *)entry->node;
		old = (struct lyd_node_term *)entry->saved;
		value = leaf->value;
		leaf->value = old->value;
		old->value = value;
	} else {
		any = (struct lyd_node_any *)entry->saved;
		err = lyd_any_copy_value(entry->node, any->child, any->value, any->hints);
		assert(!err);
	}
	entry->node->flags = entry->saved->flags;
	lyd_free_tree(entry->saved);
}

static void nb_edit_journal_undo(struct nb_edit_journal *journal)
{
	struct nb_config *config = journal->config;
	struct nb_edit_entry *entry;

	for (size_t i = darr_len(journal->entries); i-- > 0;) {
		entry = &journal->entries[i];
		switch (entry->step) {
		case NB_EDIT_ADDED:
			dnode_free(config, entry->node);
			break;
		case NB_EDIT_REMOVED:
			nb_edit_journal_put(config, entry);
			break;
		case NB_EDIT_VALUE:
			nb_edit_journal_restore(entry);
			break;
		case NB_EDIT_FLAGS:
			entry->node->flags = entry->flags;
			break;
		}
	}
	if (config->dnode)
		config->dnode = lyd_first_sibling(config->dnode);
}

/* The edit stays or, without keep, goes. */
static void nb_edit_journal_end(struct nb_edit_journal *journal, bool keep)
{
	struct nb_edit_entry *entry;

	if (!keep)
		nb_edit_journal_undo(journal);
	else
		darr_foreach_p (journal->entries, entry) {
			if (entry->step == NB_EDIT_REMOVED)
				lyd_free_tree(entry->node);
			lyd_free_tree(entry->saved);
		}
	darr_free(journal->entries);
}

struct nb_edit_data {
	enum nb_operation operation;
	/* the edit is one of the root */
	bool root;
	/* the data below its parents, not in a candidate yet */
	struct lyd_node *tree;
	/* the first node of the data, empty for no data, which only the root takes */
	char xpath[XPATH_MAXLEN];
};

/*
 * Create the node at xpath, the parent of the data of an edit, in a tree of
 * its own. libyang's parsers take only a container or a list entry for it:
 * data without a node below any other node makes the JSON one use a list of
 * children that is not there.
 */
static int nb_edit_parent_new(const char *xpath, struct lyd_node **tree, struct lyd_node **parent,
			      char *errmsg, size_t errmsg_len)
{
	const struct lysc_node *snode = lys_find_path(ly_native_ctx, NULL, xpath, 0);

	if (snode && !(snode->nodetype & (LYS_CONTAINER | LYS_LIST))) {
		snprintfrr(errmsg, errmsg_len, "%s is a %s, no data has a place below it", xpath,
			   lys_nodetype2str(snode->nodetype));
		return NB_ERR;
	}
	if (yang_new_path2(NULL, ly_native_ctx, xpath, NULL, 0, 0, tree, parent)) {
		yang_print_errors(ly_native_ctx, errmsg, errmsg_len);
		return NB_ERR;
	}
	assert(*parent);
	return NB_OK;
}

/*
 * Whether the parsed data is what an edit of xpath takes. dnode is the first
 * node of it, tree holds it with parent, which the xpath made.
 */
static int nb_edit_data_check(enum nb_operation operation, const char *xpath, bool root,
			      const struct lyd_node *tree, const struct lyd_node *parent,
			      const struct lyd_node *dnode, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *child;

	/*
	 * RFC 8040 4.4.1 and 4.5: the data is an instance of the resource, an
	 * empty container is written as one. For the root it is all there is,
	 * and nothing is an answer to that, but no node to create.
	 */
	if (!dnode && (!root || operation == NB_OP_CREATE_EXCL)) {
		snprintfrr(errmsg, errmsg_len, "The data holds no node for %s", root ? "/" : xpath);
		return NB_ERR;
	}
	/* the xpath gave the keys of the parent */
	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, child) {
		if (!lysc_is_key(child->schema))
			break;
		if (child->next && child->next->schema == child->schema) {
			snprintfrr(errmsg, errmsg_len, "The data repeats the key %s of %s",
				   LYD_NAME(child), xpath);
			return NB_ERR;
		}
	}
	if (root || (operation != NB_OP_REPLACE && operation != NB_OP_MODIFY) ||
	    !lyd_find_path(tree, xpath, 0, NULL))
		return NB_OK;
	/*
	 * lyd_find_path fails for two distinct reasons: the xpath names a
	 * schema node that does not exist (typo), or the xpath resolves but
	 * its key predicates diverge from the keys carried in the payload.
	 * Distinguish them via a schema-only lookup so the operator sees which
	 * case happened.
	 *
	 * lys_find_path (not yang_resolve_snode_xpath) is intentional:
	 * edit-config xpaths are canonical instance-identifiers (vtysh,
	 * NETCONF, RESTCONF, gNMI), not arbitrary XPath expressions, so the
	 * two-step fallback in yang_resolve_snode_xpath is unnecessary here.
	 */
	if (!lys_find_path(ly_native_ctx, NULL, xpath, 0))
		snprintfrr(errmsg, errmsg_len, "Unknown schema node in xpath: %s", xpath);
	else
		snprintfrr(errmsg, errmsg_len, "List keys in xpath and data tree are different");
	return NB_ERR;
}

int nb_edit_data_parse(enum nb_operation operation, LYD_FORMAT format, const char *xpath,
		       const char *data, struct nb_edit_data **edit, char *errmsg,
		       size_t errmsg_len)
{
	struct lyd_node *tree = NULL;
	struct lyd_node *parent = NULL;
	struct lyd_node *dnode = NULL;
	char *parent_xpath = NULL;
	struct ly_in *in;
	LY_ERR err;
	bool root;
	int ret;

	*edit = NULL;
	root = nb_xpath_is_root(xpath);
	if (!data) {
		snprintfrr(errmsg, errmsg_len, "The edit of %s has no data", root ? "/" : xpath);
		return NB_ERR;
	}
	/* libyang takes a format it does not know for data without a node */
	if (format != LYD_JSON && format != LYD_XML && format != LYD_LYB) {
		snprintfrr(errmsg, errmsg_len, "The data is in no known format (%d)", (int)format);
		return NB_ERR;
	}
	err = ly_in_new_memory(data, &in);
	if (err) {
		yang_print_errors(ly_native_ctx, errmsg, errmsg_len);
		return NB_ERR;
	}

	/* get parent xpath if xpath is not root */
	if (!root) {
		/* NB_OP_CREATE_EXCT already expects parent xpath */
		parent_xpath = XSTRDUP(MTYPE_TMP, xpath);

		/* for other operations - pop one level */
		if (operation != NB_OP_CREATE_EXCL) {
			ret = yang_xpath_pop_node(parent_xpath);
			if (ret) {
				snprintfrr(errmsg, errmsg_len, "Invalid xpath");
				goto done;
			}

			/* root is not actually a parent */
			if (parent_xpath[0] == 0)
				XFREE(MTYPE_TMP, parent_xpath);
		}
	}

	/*
	 * Create parent if it's not root. We're creating a new tree here to be
	 * merged later with candidate.
	 */
	if (parent_xpath) {
		ret = nb_edit_parent_new(parent_xpath, &tree, &parent, errmsg, errmsg_len);
		if (ret)
			goto done;
	}

	/* parse data */
	err = lyd_parse_data(ly_native_ctx, parent, in, format,
			     LYD_PARSE_ONLY | LYD_PARSE_STRICT | LYD_PARSE_NO_STATE, 0, &dnode);
	/* set the tree if we created a top-level node */
	if (!err && !parent)
		tree = dnode;
	/* the parse validates nothing: an attribute is refused here */
	if (err || yang_config_holds_attribute(tree, "The data", errmsg, errmsg_len)) {
		if (err)
			yang_print_errors(ly_native_ctx, errmsg, errmsg_len);
		ret = NB_ERR;
		goto done;
	}

	ret = nb_edit_data_check(operation, xpath, root, tree, parent, dnode, errmsg, errmsg_len);
	if (ret)
		goto done;

	*edit = XCALLOC(MTYPE_NB_EDIT_DATA, sizeof(**edit));
	(*edit)->operation = operation;
	(*edit)->root = root;
	(*edit)->tree = tree;
	tree = NULL;
	/* save xpath of the created node */
	if (dnode)
		lyd_path(dnode, LYD_PATH_STD, (*edit)->xpath, sizeof((*edit)->xpath));
	ret = NB_OK;
done:
	if (tree)
		lyd_free_all(tree);
	XFREE(MTYPE_TMP, parent_xpath);
	ly_in_free(in, 0);

	return ret;
}

void nb_edit_data_free(struct nb_edit_data **edit)
{
	if (!*edit)
		return;
	lyd_free_all((*edit)->tree);
	XFREE(MTYPE_NB_EDIT_DATA, *edit);
}

unsigned int nb_edit_data_engines(const struct nb_edit_data *edit)
{
	const struct lyd_node *top;
	unsigned int engines = 0;

	LY_LIST_FOR (edit->tree, top)
		engines |= CLI_ENGINE_BIT(yang_dnode_engine(top));
	return engines;
}

bool nb_edit_data_outside(const struct nb_edit_data *edit, unsigned int engines, char *buf,
			  size_t size)
{
	const struct lyd_node *top;

	buf[0] = '\0';
	LY_LIST_FOR (edit->tree, top) {
		if (engines & CLI_ENGINE_BIT(yang_dnode_engine(top)))
			continue;
		snprintfrr(buf, size, "%s:%s", lyd_owner_module(top)->name, LYD_NAME(top));
		return true;
	}
	return false;
}

int nb_candidate_edit_data(struct nb_config *candidate, const struct nb_edit_data *edit,
			   bool *created, char *xpath_created, char *errmsg, size_t errmsg_len)
{
	struct nb_edit_journal journal = { .config = candidate };
	struct lyd_node *existing = NULL;
	int ret;

	strlcpy(xpath_created, edit->xpath, XPATH_MAXLEN);

	/* check if the node already exists in candidate */
	if (edit->xpath[0])
		existing = yang_dnode_get(candidate->dnode, edit->xpath);
	if (existing && (edit->operation == NB_OP_CREATE_EXCL || edit->operation == NB_OP_REPLACE)) {
		/* if the existing node is implicit default, ignore */
		/* Q: Is this correct for CREATE_EXCL which is supposed to error
		 * if the resouurce already exists? This is used by RESTCONF
		 * when processing the POST command, for example. RFC8040
		 * doesn't say POST fails if resource exists "unless it was a
		 * default".
		 */
		if (existing->flags & LYD_DEFAULT)
			existing = NULL;
		if (existing && edit->operation == NB_OP_CREATE_EXCL) {
			snprintf(errmsg, errmsg_len, "Data already exists");
			return NB_ERR_EXISTS;
		}
	}

	if (edit->operation == NB_OP_REPLACE && edit->root) {
		/* all of it goes, also when it does not hold the first of the data */
		while (candidate->dnode)
			nb_edit_journal_remove(&journal, candidate->dnode);
	} else if (edit->operation == NB_OP_REPLACE && existing) {
		nb_edit_journal_remove(&journal, existing);
	}
	ret = nb_edit_journal_merge(&journal, edit->tree, errmsg, errmsg_len);
	nb_edit_journal_end(&journal, ret == NB_OK);
	if (ret == NB_OK && !existing && edit->xpath[0])
		*created = true;
	return ret;
}

static int nb_candidate_edit_tree_del(struct nb_config *candidate,
				      enum nb_operation operation,
				      const char *xpath, char *errmsg,
				      size_t errmsg_len)
{
	struct lyd_node *dnode;

	/* deleting root - remove the whole config */
	if (nb_xpath_is_root(xpath)) {
		if (!candidate->dnode)
			return NB_ERR_NO_CHANGES;
		lyd_free_all(candidate->dnode);
		candidate->dnode = NULL;
		return NB_OK;
	}

	/* nothing to free: no node, an implicit default, or several nodes */
	dnode = yang_dnode_get(candidate->dnode, xpath);
	if (!dnode || (dnode->flags & LYD_DEFAULT)) {
		if (operation == NB_OP_DELETE) {
			snprintf(errmsg, errmsg_len, "Data missing");
			return NB_ERR_NOT_FOUND;
		}
		return NB_ERR_NO_CHANGES;
	}

	/* if it's the first top-level node, update candidate */
	if (candidate->dnode == dnode)
		candidate->dnode = candidate->dnode->next;

	lyd_free_tree(dnode);

	return NB_OK;
}

bool nb_xpath_is_root(const char *xpath)
{
	return xpath[0] == '\0' || (xpath[0] == '/' && xpath[1] == '\0');
}

int nb_candidate_edit_tree(struct nb_config *candidate,
			   enum nb_operation operation, LYD_FORMAT format,
			   const char *xpath, const char *data, bool *created,
			   char *xpath_created, char *errmsg, size_t errmsg_len)
{
	struct nb_edit_data *edit = NULL;
	int ret = NB_ERR;

	switch (operation) {
	case NB_OP_CREATE_EXCL:
	case NB_OP_CREATE:
	case NB_OP_MODIFY:
	case NB_OP_REPLACE:
		ret = nb_edit_data_parse(operation, format, xpath, data, &edit, errmsg, errmsg_len);
		if (!ret)
			ret = nb_candidate_edit_data(candidate, edit, created, xpath_created,
						     errmsg, errmsg_len);
		nb_edit_data_free(&edit);
		break;
	case NB_OP_DESTROY:
	case NB_OP_DELETE:
		ret = nb_candidate_edit_tree_del(candidate, operation, xpath,
						 errmsg, errmsg_len);
		break;
	case NB_OP_MOVE:
		/* not supported yet */
		break;
	}

	return ret;
}

const char *nb_operation_name(enum nb_operation operation)
{
	switch (operation) {
	case NB_OP_CREATE_EXCL:
		return "create exclusive";
	case NB_OP_CREATE:
		return "create";
	case NB_OP_MODIFY:
		return "modify";
	case NB_OP_DESTROY:
		return "destroy";
	case NB_OP_DELETE:
		return "delete";
	case NB_OP_REPLACE:
		return "replace";
	case NB_OP_MOVE:
		return "move";
	}

	assert(!"Reached end of function we should never hit");
	return "DEV ESCAPE";
}

bool nb_is_operation_allowed(struct nb_node *nb_node, enum nb_operation oper)
{
	if (lysc_is_key(nb_node->snode)) {
		if (oper == NB_OP_MODIFY || oper == NB_OP_DESTROY
		    || oper == NB_OP_DELETE || oper == NB_OP_REPLACE)
			return false;
	}
	return true;
}

/*
 * The policy roots: mgmtd sends a backend the whole subtree of a root it
 * subscribes to, and a process that loads a root loads every module that
 * augments it (nb_init()).
 */
static const char *const nb_policy_roots[] = {
	"/frr-filter:lib",
	"/frr-route-map:lib",
};

/* Whether xpath is a policy root or below one. */
static bool nb_xpath_in_policy_root(const char *xpath)
{
	size_t len;

	for (size_t i = 0; i < array_size(nb_policy_roots); i++) {
		len = strlen(nb_policy_roots[i]);
		if (!strncmp(xpath, nb_policy_roots[i], len) &&
		    (xpath[len] == '\0' || xpath[len] == '/'))
			return true;
	}
	return false;
}

enum nb_change_result nb_candidate_edit_config_change(struct nb_config *candidate_config,
						      enum nb_operation operation, const char *xpath,
						      const char *value, bool in_backend)
{
	struct nb_node *nb_node;
	enum nb_error ret;

	/* Find the northbound node associated to the data path. */
	nb_node = nb_node_find(xpath);
	if (!nb_node) {
		/*
		 * A backend gets the nodes of other daemons below the roots it
		 * subscribes to, but every node of a policy root is loaded.
		 */
		if (in_backend && !nb_xpath_in_policy_root(xpath)) {
			DEBUGD(&nb_dbg_cbs_config, "%s: ignoring non-handled path: %s", __func__,
			       xpath);
			return NB_CHANGE_OK;
		}
		flog_warn(EC_LIB_YANG_UNKNOWN_DATA_PATH, "%s: unknown data path: %s", __func__,
			  xpath);
		return NB_CHANGE_ERR_CONT;
	}

	/* Find if the node to be edited is not a key node */
	if (!nb_is_operation_allowed(nb_node, operation)) {
		zlog_err("xpath: %s points to key node", xpath);
		return NB_CHANGE_ERR;
	}

	/* If the value is not set, get the default if it exists. */
	/* XXX what about presence containers? */
	if (value == NULL)
		value = yang_snode_get_default(nb_node->snode);

	/*
	 * Ignore "not found" errors when editing the candidate configuration.
	 * [XXX chopps: why?, and then why not check for NB_ERR_NOTFOUND]
	 */
	ret = nb_candidate_edit(candidate_config, nb_node, operation, xpath, value);
	if (ret != NB_OK) {
		flog_warn(EC_LIB_NB_CANDIDATE_EDIT_ERROR,
			  "%s: failed to edit candidate configuration: operation [%s] xpath [%s]",
			  __func__, nb_operation_name(operation), xpath);
		return NB_CHANGE_ERR_CONT;
	}

	return NB_CHANGE_OK;
}

/* The path of a change, of its node or of its anchor, below xpath_base when it is relative. */
static void nb_change_xpath(const char *change_xpath, const char *xpath_base, char *xpath,
			    size_t len)
{
	xpath[0] = '\0';
	/* If change xpath is relative, prepend base xpath. */
	/* XXX shouldn't this be change_xpath[0] != '/'? */
	if (change_xpath[0] == '.') {
		strlcpy(xpath, xpath_base, len);
		change_xpath++; /* skip '.' */
	}
	strlcat(xpath, change_xpath, len);
}

/*
 * The ends of the node steps of xpath (each '/' outside a predicate and the
 * end of the string), at most max of them: their number.
 */
static unsigned int xpath_steps(const char *xpath, size_t ends[], unsigned int max)
{
	unsigned int n = 0, depth = 0;
	char quote = 0;
	size_t i;

	for (i = 1; xpath[i] && n < max; i++) {
		if (quote) {
			if (xpath[i] == quote)
				quote = 0;
		} else if (xpath[i] == '\'' || xpath[i] == '"') {
			quote = xpath[i];
		} else if (xpath[i] == '[') {
			depth++;
		} else if (xpath[i] == ']') {
			depth--;
		} else if (xpath[i] == '/' && !depth) {
			ends[n++] = i;
		}
	}
	if (!xpath[i] && n < max && i > 1)
		ends[n++] = i;
	return n;
}

/*
 * What a set of changes needs to be undone: the data at the deepest node
 * all of them are below (path), as it was before them. When that node did
 * not exist, undoing frees the first node on its path that did not exist
 * (created), the first node of the path when the tree is empty. A path
 * that ends at a leaf-list or a list without a predicate matches every
 * instance of it, and an instance of an ordered-by user leaf-list or list
 * has a place among its siblings that a copy put back would lose: the
 * node that holds them is kept then, as it is where another case of a
 * choice is beside a node of the path. Changes without a common node, or
 * with dependency callbacks that edit elsewhere, keep the top-level trees
 * of all modules instead.
 * Either way a failed set of changes leaves no edit behind, at the cost of
 * what it touches.
 */
#define NB_EDIT_UNDO_STEPS 64
struct nb_edit_undo {
	char path[XPATH_MAXLEN];
	char created[XPATH_MAXLEN];
	bool all;
	struct lyd_node *saved;
};

static void nb_edit_undo_add(struct nb_edit_undo *undo, const char *xpath, bool first)
{
	size_t ends[NB_EDIT_UNDO_STEPS], len = 0;
	const struct nb_node *nb_node;
	unsigned int n;

	nb_node = nb_node_find(xpath);
	if (nb_node && nb_node->dep_cbs.get_dependency_xpath)
		undo->all = true;
	if (first) {
		strlcpy(undo->path, xpath, sizeof(undo->path));
		return;
	}
	while (undo->path[len] && undo->path[len] == xpath[len])
		len++;
	/* the longest common run of whole steps */
	n = xpath_steps(undo->path, ends, NB_EDIT_UNDO_STEPS);
	while (n && (ends[n - 1] > len || (xpath[ends[n - 1]] && xpath[ends[n - 1]] != '/')))
		n--;
	undo->path[n ? ends[n - 1] : 0] = '\0';
}

/*
 * A path that names every instance of a leaf-list or list, or one instance
 * of an ordered-by user one: its parent, until neither holds.
 */
static void nb_edit_undo_scope(struct nb_edit_undo *undo)
{
	size_t ends[NB_EDIT_UNDO_STEPS], len;
	const struct nb_node *nb_node;
	const struct lysc_node *snode;
	unsigned int n;

	while ((len = strlen(undo->path))) {
		nb_node = nb_node_find(undo->path);
		if (!nb_node)
			return;
		snode = nb_node->snode;
		if (!(snode->nodetype & (LYS_LEAFLIST | LYS_LIST)) ||
		    (undo->path[len - 1] == ']' && !(snode->flags & LYS_ORDBY_USER)))
			return;
		n = xpath_steps(undo->path, ends, NB_EDIT_UNDO_STEPS);
		undo->path[n > 1 ? ends[n - 2] : 0] = '\0';
	}
}

/*
 * A node of a case that a change creates takes the nodes of the other cases
 * out, which are beside a step of the path: its parent is kept then.
 */
static void nb_edit_undo_cases(struct nb_edit_undo *undo, const struct nb_config *config)
{
	const struct nb_node *nb_node = undo->path[0] ? nb_node_find(undo->path) : NULL;
	const struct lysc_node *snode = nb_node ? nb_node->snode : NULL;
	size_t ends[NB_EDIT_UNDO_STEPS];
	unsigned int n = xpath_steps(undo->path, ends, NB_EDIT_UNDO_STEPS);
	const struct lyd_node *siblings, *up;
	char *parent;

	for (; snode && n && config->dnode; snode = lysc_data_parent(snode), n--) {
		if (!snode->parent || snode->parent->nodetype != LYS_CASE)
			continue;
		siblings = config->dnode;
		parent = XSTRDUP(MTYPE_TMP, undo->path);
		parent[n > 1 ? ends[n - 2] : 0] = '\0';
		if (n > 1) {
			up = yang_dnode_get(config->dnode, parent);
			siblings = up ? lyd_child(up) : NULL;
		}
		if (yang_dnode_other_case(siblings, snode))
			strlcpy(undo->path, parent, sizeof(undo->path));
		XFREE(MTYPE_TMP, parent);
	}
}

/*
 * Keep what the changes need to be undone. -1 when a copy fails: nothing is
 * kept then, and the changes must not be applied.
 */
static int nb_edit_undo_save(struct nb_edit_undo *undo, const struct nb_config *config)
{
	size_t ends[NB_EDIT_UNDO_STEPS];
	const struct lyd_node *node;
	struct lyd_node *dup;
	char *prefix;
	unsigned int n;

	undo->saved = NULL;
	undo->created[0] = '\0';
	nb_edit_undo_cases(undo, config);
	nb_edit_undo_scope(undo);
	if (!undo->path[0])
		undo->all = true;
	if (undo->all) {
		if (!config->dnode)
			return 0;
		LY_LIST_FOR (lyd_first_sibling(config->dnode), node) {
			dup = NULL;
			if (lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS,
					   &dup) ||
			    lyd_insert_sibling(undo->saved, dup, &undo->saved)) {
				lyd_free_tree(dup);
				lyd_free_all(undo->saved);
				undo->saved = NULL;
				return -1;
			}
		}
		return 0;
	}

	node = config->dnode ? yang_dnode_get(config->dnode, undo->path) : NULL;
	if (node) {
		if (lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &dup))
			return -1;
		undo->saved = dup;
		return 0;
	}
	/* the first step of path that does not exist */
	n = xpath_steps(undo->path, ends, NB_EDIT_UNDO_STEPS);
	prefix = XSTRDUP(MTYPE_TMP, undo->path);
	strlcpy(undo->created, undo->path, sizeof(undo->created));
	while (n > 1) {
		prefix[ends[n - 2]] = '\0';
		if (config->dnode && yang_dnode_get(config->dnode, prefix))
			break;
		strlcpy(undo->created, prefix, sizeof(undo->created));
		n--;
	}
	XFREE(MTYPE_TMP, prefix);
	return 0;
}

static void nb_edit_undo_restore(struct nb_edit_undo *undo, struct nb_config *config)
{
	struct lyd_node *node, *next, *parent;
	size_t ends[NB_EDIT_UNDO_STEPS];
	unsigned int n;

	if (undo->all) {
		for (node = config->dnode ? lyd_first_sibling(config->dnode) : NULL; node;
		     node = next) {
			next = node->next;
			lyd_free_tree(node);
		}
		config->dnode = undo->saved;
	} else if (undo->saved) {
		node = config->dnode ? yang_dnode_get(config->dnode, undo->path) : NULL;
		if (node)
			dnode_free(config, node);
		n = xpath_steps(undo->path, ends, NB_EDIT_UNDO_STEPS);
		parent = NULL;
		if (n > 1) {
			undo->path[ends[n - 2]] = '\0';
			parent = yang_dnode_get(config->dnode, undo->path);
		}
		if (parent)
			lyd_insert_child(parent, undo->saved);
		else
			lyd_insert_sibling(config->dnode, undo->saved, &config->dnode);
	} else {
		node = config->dnode ? yang_dnode_get(config->dnode, undo->created) : NULL;
		if (node)
			dnode_free(config, node);
	}
	undo->saved = NULL;
	if (config->dnode)
		config->dnode = lyd_first_sibling(config->dnode);
	lyd_new_implicit_all(&config->dnode, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
}

size_t nb_candidate_edit_config_changes(struct nb_config *candidate_config,
					struct nb_cfg_change cfg_changes[], size_t num_cfg_changes,
					const char *xpath_base, bool in_backend, char *err_buf,
					int err_bufsize, bool *error)
{
	enum nb_change_result result = NB_CHANGE_OK;
	struct nb_edit_undo undo = {};
	char xpath[XPATH_MAXLEN], anchor[XPATH_MAXLEN];
	size_t applied = 0;

	*error = false;

	if (xpath_base == NULL)
		xpath_base = "";

	for (size_t i = 0; i < num_cfg_changes; i++) {
		nb_change_xpath(cfg_changes[i].xpath, xpath_base, xpath, sizeof(xpath));
		nb_edit_undo_add(&undo, xpath, i == 0);
	}
	if (nb_edit_undo_save(&undo, candidate_config)) {
		snprintfrr(err_buf, err_bufsize,
			   "%% Failed to edit configuration.\n\nCould not copy the candidate to undo the changes.\n");
		*error = true;
		return 0;
	}

	/* Edit candidate configuration. */
	for (size_t i = 0; i < num_cfg_changes; i++) {
		struct nb_cfg_change *change = &cfg_changes[i];

		nb_change_xpath(change->xpath, xpath_base, xpath, sizeof(xpath));
		if (change->operation == NB_OP_MOVE && change->anchor)
			nb_change_xpath(change->anchor, xpath_base, anchor, sizeof(anchor));
		if (change->operation != NB_OP_MOVE)
			result = nb_candidate_edit_config_change(candidate_config,
								 change->operation, xpath,
								 change->value, in_backend);
		else if (nb_candidate_move(candidate_config, xpath, change->place,
					   change->anchor ? anchor : NULL) == NB_OK)
			result = NB_CHANGE_OK;
		else
			result = NB_CHANGE_ERR_CONT;
		if (result == NB_CHANGE_OK)
			applied++;
		else
			*error = true;
		if (result == NB_CHANGE_ERR)
			break;
	}
	if (*error) {
		char buf[BUFSIZ];

		snprintf(err_buf, err_bufsize, "%% Failed to edit configuration.\n\n%s",
			 yang_print_errors(ly_native_ctx, buf, sizeof(buf)));
		nb_edit_undo_restore(&undo, candidate_config);
	} else {
		lyd_free_all(undo.saved);
	}
	return applied;
}

bool nb_candidate_needs_update(const struct nb_config *candidate)
{
	if (candidate->version < running_config->version)
		return true;

	return false;
}

/*
 * Perform YANG syntactic and semantic validation.
 *
 * WARNING: lyd_validate() can change the configuration as part of the
 * validation process.
 */
int nb_candidate_validate_yang(struct nb_config *candidate, bool no_state,
			       char *errmsg, size_t errmsg_len)
{
	uint32_t options = 0;

#ifdef LYD_VALIDATE_MULTI_ERROR
	/* libyang 2.1.36+ */
	options |= LYD_VALIDATE_MULTI_ERROR;
#endif

	if (no_state)
		SET_FLAG(options, LYD_VALIDATE_NO_STATE);
	else
		SET_FLAG(options, LYD_VALIDATE_PRESENT);

	if (lyd_validate_all(&candidate->dnode, ly_native_ctx, options,
			     NULL) != 0) {
		yang_print_errors(ly_native_ctx, errmsg, errmsg_len);
		return NB_ERR_VALIDATION;
	}

	/* every commit of a daemon and of mgmtd passes here */
	if (yang_dnode_quoted_key(candidate->dnode, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;

	return NB_OK;
}

/*
 * Whether node is of module, or one of the nodes of paths
 * (frr_yang_module_info.validate_on) or below one of them: a path names a
 * node with everything in it, so an edit of only a leaf three levels below a
 * listed container runs the module's rules as an edit of the container does.
 * The module test stays on the node itself: a node of another module that
 * sits below one of this module's nodes is not a change of this module.
 */
static bool nb_node_validated_by(const struct lyd_node *node, const struct lys_module *module,
				 const char *const *paths)
{
	if (node->schema->module == module)
		return true;
	for (; paths && *paths; paths++) {
		const struct lysc_node *snode = lys_find_path(ly_native_ctx, NULL, *paths, 0);
		const struct lyd_node *up;

		if (!snode)
			continue;
		for (up = node; up; up = lyd_parent(up))
			if (up->schema == snode)
				return true;
	}
	return false;
}

/* Perform code-level validation using the northbound callbacks. */
static bool nb_changes_touch_module(const struct nb_config_cbs *changes,
				    const struct lys_module *module,
				    /* nodes of other modules */
				    const char *const *paths)
{
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		const struct lyd_node *node;

		if (nb_node_validated_by(cb->dnode, module, paths))
			return true;
		if (cb->operation != NB_CB_DESTROY)
			continue;
		/* a deletion is reported once, at the top of what goes */
		LYD_TREE_DFS_BEGIN (cb->dnode, node) {
			if (nb_node_validated_by(node, module, paths))
				return true;
			LYD_TREE_DFS_END(cb->dnode, node);
		}
	}
	return false;
}

enum nb_runtime nb_runtime_check(const struct nb_context *context, bool runtime_ok)
{
	if (runtime_ok)
		return NB_RUNTIME_APPLY;
	return context && context->snapshot ? NB_RUNTIME_INACTIVE : NB_RUNTIME_REFUSE;
}

/* the transaction of the validate_candidate hooks that run now */
static const struct nb_context *nb_validating;

const struct nb_context *nb_validate_candidate_context(void)
{
	return nb_validating;
}

int nb_candidate_validate_modules(const struct nb_context *context,
				  const struct nb_config *candidate,
				  const struct nb_config_cbs *changes, char *errmsg,
				  size_t errmsg_len)
{
	struct yang_module *module;
	int ret = NB_OK;

	nb_validating = context;
	RB_FOREACH (module, yang_modules, &yang_modules) {
		if (!module->frr_info || !module->frr_info->validate_candidate)
			continue;
		if (!nb_changes_touch_module(changes, module->info, module->frr_info->validate_on))
			continue;
		if (module->frr_info->validate_candidate(candidate, changes, errmsg, errmsg_len) !=
		    NB_OK) {
			ret = NB_ERR_VALIDATION;
			break;
		}
	}
	nb_validating = NULL;
	return ret;
}

int nb_candidate_validate_code(struct nb_context *context,
			       struct nb_config *candidate,
			       struct nb_config_cbs *changes, char *errmsg,
			       size_t errmsg_len)
{
	struct nb_config_cb *cb;
	struct lyd_node *root, *child;
	int ret;

	if (nb_candidate_validate_modules(context, candidate, changes, errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;

	/* First validate the candidate as a whole. */
	LY_LIST_FOR (candidate->dnode, root) {
		LYD_TREE_DFS_BEGIN (root, child) {
			struct nb_node *nb_node;

			nb_node = child->schema->priv;
			if (!nb_node || !nb_node->cbs.pre_validate)
				goto next;

			ret = nb_callback_pre_validate(context, nb_node, child,
						       errmsg, errmsg_len);
			if (ret != NB_OK)
				return NB_ERR_VALIDATION;

		next:
			LYD_TREE_DFS_END(root, child);
		}
	}

	/* Now validate the configuration changes. */
	RB_FOREACH (cb, nb_config_cbs, changes) {
		struct nb_config_change *change = (struct nb_config_change *)cb;

		ret = nb_callback_configuration(context, NB_EV_VALIDATE, change,
						errmsg, errmsg_len);
		if (ret != NB_OK)
			return NB_ERR_VALIDATION;
	}

	return NB_OK;
}

int nb_candidate_diff_and_validate_yang(struct nb_context *context,
					struct nb_config *candidate,
					struct nb_config_cbs *changes,
					char *errmsg, size_t errmsg_len)
{
	if (nb_candidate_validate_yang(candidate, true, errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;

	RB_INIT(nb_config_cbs, changes);
	nb_config_diff(running_config, candidate, changes);

	return NB_OK;
}

int nb_candidate_validate(struct nb_context *context,
			  struct nb_config *candidate, char *errmsg,
			  size_t errmsg_len)
{
	struct nb_config_cbs changes;
	int ret;

	ret = nb_candidate_diff_and_validate_yang(context, candidate, &changes,
						  errmsg, errmsg_len);
	if (ret != NB_OK)
		return ret;

	ret = nb_candidate_validate_code(context, candidate, &changes, errmsg,
					 errmsg_len);
	nb_config_diff_del_changes(&changes);

	return ret;
}

int nb_candidate_commit_prepare(struct nb_context context, struct nb_config *candidate,
				struct nb_transaction **transaction, bool skip_validate,
				bool ignore_zero_change, char *errmsg, size_t errmsg_len)
{
	struct nb_config_cbs changes;

	if (!skip_validate &&
	    nb_candidate_validate_yang(candidate, true, errmsg, errmsg_len) !=
		    NB_OK) {
		flog_warn(EC_LIB_NB_CANDIDATE_INVALID,
			  "%s: failed to validate candidate configuration",
			  __func__);
		return NB_ERR_VALIDATION;
	}

	RB_INIT(nb_config_cbs, &changes);
	nb_config_diff(running_config, candidate, &changes);
	if (!ignore_zero_change && RB_EMPTY(nb_config_cbs, &changes)) {
		snprintf(
			errmsg, errmsg_len,
			"No changes to apply were found during preparation phase");
		return NB_ERR_NO_CHANGES;
	}

	if (!skip_validate &&
	    nb_candidate_validate_code(&context, candidate, &changes, errmsg,
				       errmsg_len) != NB_OK) {
		flog_warn(EC_LIB_NB_CANDIDATE_INVALID,
			  "%s: failed to validate candidate configuration",
			  __func__);
		nb_config_diff_del_changes(&changes);
		return NB_ERR_VALIDATION;
	}

	return nb_transaction_prepare(context, changes, candidate, true, transaction, errmsg,
				      errmsg_len);
}

int nb_changes_commit_prepare(struct nb_context context, struct nb_config_cbs changes,
			      struct nb_config *target, struct nb_transaction **transaction,
			      char *errmsg, size_t errmsg_len)
{
	assert(target);
	return nb_transaction_prepare(context, changes, target, false, transaction, errmsg,
				      errmsg_len);
}

static int nb_transaction_prepare(struct nb_context context, struct nb_config_cbs changes,
				  struct nb_config *target, bool replaces_running,
				  struct nb_transaction **transaction, char *errmsg,
				  size_t errmsg_len)
{
	/*
	 * Re-use an existing transaction if provided. Else allocate a new one.
	 */
	if (!*transaction)
		*transaction = nb_transaction_new(context, target, replaces_running, &changes,
						  errmsg, errmsg_len);
	if (*transaction == NULL) {
		flog_warn(EC_LIB_NB_TRANSACTION_CREATION_FAILED,
			  "%s: failed to create transaction: %s", __func__,
			  errmsg);
		nb_config_diff_del_changes(&changes);
		return NB_ERR_LOCKED;
	}

	return nb_transaction_process(NB_EV_PREPARE, *transaction, errmsg,
				      errmsg_len);
}

void nb_candidate_commit_abort(struct nb_transaction *transaction, char *errmsg,
			       size_t errmsg_len)
{
	(void)nb_transaction_process(NB_EV_ABORT, transaction, errmsg,
				     errmsg_len);
	nb_transaction_free(transaction);
}

static void nb_transaction_apply_ahead(const struct nb_transaction *transaction)
{
	struct yang_module *module;

	RB_FOREACH (module, yang_modules, &yang_modules)
		if (module->frr_info && module->frr_info->apply_ahead &&
		    nb_changes_touch_module(&transaction->changes, module->info,
					    module->frr_info->validate_on))
			module->frr_info->apply_ahead(&transaction->changes,
						      transaction->config->dnode);
}

void nb_candidate_commit_apply(struct nb_transaction *transaction, char *errmsg, size_t errmsg_len)
{
	struct nb_transaction_applied_args args = {};

	/* the hooks of route-maps and lists wait for the whole transaction */
	policy_hold_begin();
	hook_call(nb_transaction_apply_begin);
	nb_transaction_apply_ahead(transaction);
	/*
	 * An apply is not refused any more: a callback that reports an error is
	 * logged and the others run, the new tree becomes the running one.
	 */
	(void)nb_transaction_process(NB_EV_APPLY, transaction, errmsg, errmsg_len);
	nb_transaction_apply_finish(transaction, errmsg, errmsg_len);

	args.context = &transaction->context;
	args.old_tree = running_config->dnode;
	args.new_tree = transaction->config->dnode;
	args.changes = &transaction->changes;
	hook_call(nb_transaction_applied, &args);
	hook_call(nb_transaction_apply_end);
	policy_hold_end(&transaction->changes, running_config->dnode);

	if (transaction->replaces_running) {
		/* Replace running by candidate. */
		transaction->config->version++;
		nb_config_replace(running_config, transaction->config, true);
	}

	nb_transaction_free(transaction);
}

int nb_candidate_commit(struct nb_context context, struct nb_config *candidate, char *errmsg,
			size_t errmsg_len)
{
	struct nb_transaction *transaction = NULL;
	int ret;

	ret = nb_candidate_commit_prepare(context, candidate, &transaction, false, false, errmsg,
					  errmsg_len);
	/*
	 * Apply the changes if the preparation phase succeeded. Otherwise abort
	 * the transaction.
	 */
	if (ret == NB_OK)
		nb_candidate_commit_apply(transaction, errmsg, errmsg_len);
	else if (transaction != NULL)
		nb_candidate_commit_abort(transaction, errmsg, errmsg_len);

	return ret;
}

static void nb_log_config_callback(const enum nb_event event,
				   enum nb_cb_operation operation,
				   const struct lyd_node *dnode)
{
	const char *value;
	char xpath[XPATH_MAXLEN];

	if (!DEBUG_MODE_CHECK(&nb_dbg_cbs_config, DEBUG_MODE_ALL))
		return;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	if (yang_snode_is_typeless_data(dnode->schema))
		value = "(none)";
	else
		value = yang_dnode_get_string(dnode, NULL);

	zlog_debug(
		"northbound callback: event [%s] op [%s] xpath [%s] value [%s]",
		nb_event_name(event), nb_cb_operation_name(operation), xpath,
		value);
}

static int nb_callback_create(struct nb_context *context,
			      const struct nb_node *nb_node,
			      enum nb_event event, const struct lyd_node *dnode,
			      union nb_resource *resource, char *errmsg,
			      size_t errmsg_len)
{
	struct nb_cb_create_args args = {};
	bool unexpected_error = false;
	int ret;

	assert(!CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS));

	/* Inside an F_NB_CB_FINISH_OBJECT node the object's apply_finish acts. */
	if (!nb_node->cbs.create)
		return NB_OK;

	nb_log_config_callback(event, NB_CB_CREATE, dnode);

	args.context = context;
	args.event = event;
	args.dnode = dnode;
	args.resource = resource;
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	ret = nb_node->cbs.create(&args);

	/* Detect and log unexpected errors. */
	switch (ret) {
	case NB_OK:
	case NB_ERR:
		break;
	case NB_ERR_VALIDATION:
		if (event != NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	case NB_ERR_RESOURCE:
		if (event != NB_EV_PREPARE)
			unexpected_error = true;
		break;
	case NB_ERR_INCONSISTENCY:
		if (event == NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	default:
		unexpected_error = true;
		break;
	}
	if (unexpected_error)
		DEBUGD(&nb_dbg_cbs_config,
		       "northbound callback: unexpected return value: %s",
		       nb_err_name(ret));

	return ret;
}

static int nb_callback_modify(struct nb_context *context,
			      const struct nb_node *nb_node,
			      enum nb_event event, const struct lyd_node *dnode,
			      union nb_resource *resource, char *errmsg,
			      size_t errmsg_len)
{
	struct nb_cb_modify_args args = {};
	bool unexpected_error = false;
	int ret;

	assert(!CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS));

	/* Inside an F_NB_CB_FINISH_OBJECT node the object's apply_finish acts. */
	if (!nb_node->cbs.modify)
		return NB_OK;

	nb_log_config_callback(event, NB_CB_MODIFY, dnode);

	args.context = context;
	args.event = event;
	args.dnode = dnode;
	args.resource = resource;
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	ret = nb_node->cbs.modify(&args);

	/* Detect and log unexpected errors. */
	switch (ret) {
	case NB_OK:
	case NB_ERR:
		break;
	case NB_ERR_VALIDATION:
		if (event != NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	case NB_ERR_RESOURCE:
		if (event != NB_EV_PREPARE)
			unexpected_error = true;
		break;
	case NB_ERR_INCONSISTENCY:
		if (event == NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	default:
		unexpected_error = true;
		break;
	}
	if (unexpected_error)
		DEBUGD(&nb_dbg_cbs_config,
		       "northbound callback: unexpected return value: %s",
		       nb_err_name(ret));

	return ret;
}

static int nb_callback_destroy(struct nb_context *context,
			       const struct nb_node *nb_node,
			       enum nb_event event,
			       const struct lyd_node *dnode, char *errmsg,
			       size_t errmsg_len)
{
	struct nb_cb_destroy_args args = {};
	bool unexpected_error = false;
	int ret;

	assert(!CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS));

	/* Inside an F_NB_CB_FINISH_OBJECT node the object's apply_finish acts. */
	if (!nb_node->cbs.destroy)
		return NB_OK;

	nb_log_config_callback(event, NB_CB_DESTROY, dnode);

	args.context = context;
	args.event = event;
	args.dnode = dnode;
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	ret = nb_node->cbs.destroy(&args);

	/* Detect and log unexpected errors. */
	switch (ret) {
	case NB_OK:
	case NB_ERR:
		break;
	case NB_ERR_VALIDATION:
		if (event != NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	case NB_ERR_INCONSISTENCY:
		if (event == NB_EV_VALIDATE)
			unexpected_error = true;
		break;
	default:
		unexpected_error = true;
		break;
	}
	if (unexpected_error)
		DEBUGD(&nb_dbg_cbs_config,
		       "northbound callback: unexpected return value: %s",
		       nb_err_name(ret));

	return ret;
}

static int nb_callback_pre_validate(struct nb_context *context,
				    const struct nb_node *nb_node,
				    const struct lyd_node *dnode, char *errmsg,
				    size_t errmsg_len)
{
	struct nb_cb_pre_validate_args args = {};
	bool unexpected_error = false;
	int ret;

	if (CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS))
		return 0;

	nb_log_config_callback(NB_EV_VALIDATE, NB_CB_PRE_VALIDATE, dnode);

	args.dnode = dnode;
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	ret = nb_node->cbs.pre_validate(&args);

	/* Detect and log unexpected errors. */
	switch (ret) {
	case NB_OK:
	case NB_ERR_VALIDATION:
		break;
	default:
		unexpected_error = true;
		break;
	}
	if (unexpected_error)
		DEBUGD(&nb_dbg_cbs_config,
		       "northbound callback: unexpected return value: %s",
		       nb_err_name(ret));

	return ret;
}

static void nb_callback_apply_finish(struct nb_context *context, const struct nb_node *nb_node,
				     const struct lyd_node *dnode, bool deleted,
				     const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct nb_cb_apply_finish_args args = {};
	char xpath[XPATH_MAXLEN];

	/* an object of a module the daemon does not own runs (ignore_cfg_cbs) */
	if (CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS) &&
	    !CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT))
		return;

	nb_log_config_callback(NB_EV_APPLY, NB_CB_APPLY_FINISH, dnode);

	args.context = context;
	args.dnode = dnode;
	args.deleted = deleted;
	args.tree = tree;
	if (deleted) {
		args.old_dnode = dnode;
	} else if (CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT)) {
		/* running_config is replaced only after the finish callbacks */
		yang_dnode_get_path(dnode, xpath, sizeof(xpath));
		args.old_dnode = yang_dnode_get(running_config->dnode, xpath);
	}
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	nb_node->cbs.apply_finish(&args);
}

struct yang_data *nb_callback_get_elem(const struct nb_node *nb_node,
				       const char *xpath,
				       const void *list_entry)
{
	struct nb_cb_get_elem_args args = {};

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (get_elem): xpath [%s] list_entry [%p]",
	       xpath, list_entry);

	if (nb_node->cbs.get_elem) {
		args.xpath = xpath;
		args.list_entry = list_entry;
		return nb_node->cbs.get_elem(&args);
	}
	return NULL;
}

const void *nb_callback_get_next(const struct nb_node *nb_node,
				 const void *parent_list_entry,
				 const void *list_entry)
{
	struct nb_cb_get_next_args args = {};

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (get_next): node [%s] parent_list_entry [%p] list_entry [%p]",
	       nb_node->xpath, parent_list_entry, list_entry);

	if (nb_node->cbs.get_next) {
		args.parent_list_entry = parent_list_entry;
		args.list_entry = list_entry;
		return nb_node->cbs.get_next(&args);
	}
	return NULL;
}

int nb_callback_get_keys(const struct nb_node *nb_node, const void *list_entry,
			 struct yang_list_keys *keys)
{
	struct nb_cb_get_keys_args args = {};

	if (!nb_node->cbs.get_keys)
		return NB_ERR;

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (get_keys): node [%s] list_entry [%p]",
	       nb_node->xpath, list_entry);

	args.list_entry = list_entry;
	args.keys = keys;
	return nb_node->cbs.get_keys(&args);
}

void nb_callback_list_entry_done(const struct nb_node *nb_node, const void *parent_list_entry,
				 const void *list_entry)
{
	if (!nb_node->cbs.list_entry_done)
		return;

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (list_entry_done): node [%s] parent_list_entry [%p] list_entry [%p]",
	       nb_node->xpath, parent_list_entry, list_entry);

	nb_node->cbs.list_entry_done(parent_list_entry, list_entry);
}

const void *nb_callback_lookup_entry(const struct nb_node *nb_node,
				     const void *parent_list_entry,
				     const struct yang_list_keys *keys)
{
	struct nb_cb_lookup_entry_args args = {};

	if (!nb_node->cbs.lookup_entry)
		return NULL;

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (lookup_entry): node [%s] parent_list_entry [%p]",
	       nb_node->xpath, parent_list_entry);

	args.parent_list_entry = parent_list_entry;
	args.keys = keys;
	return nb_node->cbs.lookup_entry(&args);
}

const void *nb_callback_lookup_node_entry(struct lyd_node *node,
					  const void *parent_list_entry)
{
	struct yang_list_keys keys;
	struct nb_cb_lookup_entry_args args = {};
	const struct nb_node *nb_node = node->schema->priv;

	if (!nb_node->cbs.lookup_entry)
		return NULL;

	if (yang_get_node_keys(node, &keys)) {
		flog_warn(EC_LIB_LIBYANG,
			  "%s: can't get keys for lookup from existing data node %s",
			  __func__, node->schema->name);
		return NULL;
	}

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (lookup_node_entry): node [%s] parent_list_entry [%p]",
	       nb_node->xpath, parent_list_entry);

	args.parent_list_entry = parent_list_entry;
	args.keys = &keys;
	return nb_node->cbs.lookup_entry(&args);
}

const void *nb_callback_lookup_next(const struct nb_node *nb_node,
				    const void *parent_list_entry,
				    const struct yang_list_keys *keys)
{
	struct nb_cb_lookup_entry_args args = {};

	if (!nb_node->cbs.lookup_next)
		return NULL;

	DEBUGD(&nb_dbg_cbs_state,
	       "northbound callback (lookup_entry): node [%s] parent_list_entry [%p]",
	       nb_node->xpath, parent_list_entry);

	args.parent_list_entry = parent_list_entry;
	args.keys = keys;
	return nb_node->cbs.lookup_next(&args);
}

int nb_callback_rpc(const struct nb_node *nb_node, const char *xpath,
		    const struct lyd_node *input, struct lyd_node *output,
		    char *errmsg, size_t errmsg_len)
{
	struct nb_cb_rpc_args args = {};

	DEBUGD(&nb_dbg_cbs_rpc, "northbound RPC: %s", xpath);

	args.xpath = xpath;
	args.input = input;
	args.output = output;
	args.errmsg = errmsg;
	args.errmsg_len = errmsg_len;
	return nb_node->cbs.rpc(&args);
}

void nb_callback_notify(const struct nb_node *nb_node, uint8_t op, const char *xpath,
			struct lyd_node *dnode)
{
	struct nb_cb_notify_args args = {};

	DEBUGD(&nb_dbg_cbs_notify, "northbound notify: %s", xpath);

	args.xpath = xpath;
	args.op = op;
	args.dnode = dnode;
	nb_node->cbs.notify(&args);
}

/*
 * Call the northbound configuration callback associated to a given
 * configuration change.
 */
static int nb_callback_configuration(struct nb_context *context,
				     const enum nb_event event,
				     struct nb_config_change *change,
				     char *errmsg, size_t errmsg_len)
{
	enum nb_cb_operation operation = change->cb.operation;
	char xpath[XPATH_MAXLEN];
	const struct nb_node *nb_node = change->cb.nb_node;
	const struct lyd_node *dnode = change->cb.dnode;
	union nb_resource *resource;
	int ret = NB_ERR;

	if (CHECK_FLAG(nb_node->flags, F_NB_NODE_IGNORE_CFG_CBS))
		return NB_OK;

	/* the daemon has the value already, in every phase */
	if (change->cb.same_value)
		return NB_OK;

	if (event == NB_EV_VALIDATE)
		resource = NULL;
	else
		resource = &change->resource;

	switch (operation) {
	case NB_CB_CREATE:
		ret = nb_callback_create(context, nb_node, event, dnode,
					 resource, errmsg, errmsg_len);
		break;
	case NB_CB_MODIFY:
		ret = nb_callback_modify(context, nb_node, event, dnode,
					 resource, errmsg, errmsg_len);
		break;
	case NB_CB_DESTROY:
		ret = nb_callback_destroy(context, nb_node, event, dnode,
					  errmsg, errmsg_len);
		break;
	case NB_CB_PRE_VALIDATE:
	case NB_CB_APPLY_FINISH:
	case NB_CB_GET_ELEM:
	case NB_CB_GET_NEXT:
	case NB_CB_GET_KEYS:
	case NB_CB_LIST_ENTRY_DONE:
	case NB_CB_LOOKUP_ENTRY:
	case NB_CB_RPC:
	case NB_CB_NOTIFY:
		yang_dnode_get_path(dnode, xpath, sizeof(xpath));
		flog_err(EC_LIB_DEVELOPMENT,
			 "%s: unknown operation (%u) [xpath %s]", __func__,
			 operation, xpath);
		exit(1);
	}

	if (ret != NB_OK) {
		yang_dnode_get_path(dnode, xpath, sizeof(xpath));

		switch (event) {
		case NB_EV_VALIDATE:
			flog_warn(EC_LIB_NB_CB_CONFIG_VALIDATE,
				  "error processing configuration change: error [%s] event [%s] operation [%s] xpath [%s]%s%s",
				  nb_err_name(ret), nb_event_name(event),
				  nb_cb_operation_name(operation), xpath,
				  errmsg[0] ? " message: " : "", errmsg);
			break;
		case NB_EV_PREPARE:
			flog_warn(EC_LIB_NB_CB_CONFIG_PREPARE,
				  "error processing configuration change: error [%s] event [%s] operation [%s] xpath [%s]%s%s",
				  nb_err_name(ret), nb_event_name(event),
				  nb_cb_operation_name(operation), xpath,
				  errmsg[0] ? " message: " : "", errmsg);
			break;
		case NB_EV_ABORT:
			flog_warn(EC_LIB_NB_CB_CONFIG_ABORT,
				  "error processing configuration change: error [%s] event [%s] operation [%s] xpath [%s]%s%s",
				  nb_err_name(ret), nb_event_name(event),
				  nb_cb_operation_name(operation), xpath,
				  errmsg[0] ? " message: " : "", errmsg);
			break;
		case NB_EV_APPLY:
			flog_err(EC_LIB_NB_CB_CONFIG_APPLY,
				 "error processing configuration change: error [%s] event [%s] operation [%s] xpath [%s]%s%s",
				 nb_err_name(ret), nb_event_name(event),
				 nb_cb_operation_name(operation), xpath,
				 errmsg[0] ? " message: " : "", errmsg);
			break;
		default:
			flog_err(EC_LIB_DEVELOPMENT,
				 "%s: unknown event (%u) [xpath %s]", __func__,
				 event, xpath);
			exit(1);
		}
	}

	return ret;
}

static struct nb_transaction *nb_transaction_new(struct nb_context context,
						 struct nb_config *config, bool replaces_running,
						 struct nb_config_cbs *changes, char *errmsg,
						 size_t errmsg_len)
{
	struct nb_transaction *transaction;

	if (transaction_in_progress) {
		strlcpy(errmsg,
			"there's already another transaction in progress",
			errmsg_len);
		return NULL;
	}
	transaction_in_progress = true;
	transaction_seq++;

	transaction = XCALLOC(MTYPE_NB_TRANS, sizeof(*transaction));
	transaction->context = context;
	transaction->config = config;
	transaction->replaces_running = replaces_running;
	transaction->changes = *changes;

	return transaction;
}

static void nb_transaction_free(struct nb_transaction *transaction)
{
	nb_config_diff_del_changes(&transaction->changes);
	XFREE(MTYPE_NB_TRANS, transaction);
	transaction_in_progress = false;
	hook_call(nb_transaction_end);
}

uint64_t nb_transaction_open(void)
{
	return transaction_in_progress ? transaction_seq : 0;
}

/* Process all configuration changes associated to a transaction. */
static int nb_transaction_process(enum nb_event event,
				  struct nb_transaction *transaction,
				  char *errmsg, size_t errmsg_len)
{
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, &transaction->changes) {
		struct nb_config_change *change = (struct nb_config_change *)cb;
		int ret;

		/*
		 * Only try to release resources that were allocated
		 * successfully.
		 */
		if (event == NB_EV_ABORT && !change->prepare_ok)
			break;

		/* Call the appropriate callback. */
		ret = nb_callback_configuration(&transaction->context, event,
						change, errmsg, errmsg_len);
		switch (event) {
		case NB_EV_PREPARE:
			if (ret != NB_OK)
				return ret;
			change->prepare_ok = true;
			break;
		case NB_EV_ABORT:
		case NB_EV_APPLY:
			/*
			 * At this point it's not possible to reject the
			 * transaction anymore, so any failure here can lead to
			 * inconsistencies and should be treated as a bug.
			 * Operations prone to errors, like validations and
			 * resource allocations, should be performed during the
			 * 'prepare' phase.
			 */
			break;
		case NB_EV_VALIDATE:
			break;
		}
	}

	return NB_OK;
}

/*
 * Deleted objects of the same priority run deepest first, so a child is
 * reconciled before its parent. Other 'apply_finish' entries use 0.
 */
static uint32_t nb_apply_finish_seq(enum nb_cb_operation operation, const struct lyd_node *dnode)
{
	uint32_t depth = 0;

	if (operation != NB_CB_DESTROY)
		return 0;
	for (; dnode; dnode = lyd_parent(dnode))
		depth++;
	return UINT32_MAX - depth;
}

/*
 * 'apply_finish' entries use NB_CB_APPLY_FINISH, or NB_CB_DESTROY for a
 * deleted F_NB_CB_FINISH_OBJECT node, which sorts those entries first and
 * children before parents.
 */
static struct nb_config_cb *nb_apply_finish_cb_new(struct nb_config_cbs *cbs,
						   enum nb_cb_operation operation,
						   const struct nb_node *nb_node,
						   const struct lyd_node *dnode)
{
	struct nb_config_cb *cb;

	cb = XCALLOC(MTYPE_NB_CONFIG, sizeof(*cb));
	cb->operation = operation;
	cb->seq = nb_apply_finish_seq(operation, dnode);
	cb->nb_node = nb_node;
	cb->dnode = dnode;
	RB_INSERT(nb_config_cbs, cbs, cb);

	return cb;
}

static struct nb_config_cb *nb_apply_finish_cb_find(struct nb_config_cbs *cbs,
						    enum nb_cb_operation operation,
						    const struct nb_node *nb_node,
						    const struct lyd_node *dnode)
{
	struct nb_config_cb s = {};

	s.operation = operation;
	s.seq = nb_apply_finish_seq(operation, dnode);
	s.nb_node = nb_node;
	s.dnode = dnode;
	return RB_FIND(nb_config_cbs, cbs, &s);
}

/* The nearest node at or above dnode that is an F_NB_CB_FINISH_OBJECT. */
static const struct lyd_node *nb_apply_finish_object(const struct lyd_node *dnode)
{
	for (; dnode; dnode = lyd_parent(dnode)) {
		const struct nb_node *nb_node = dnode->schema->priv;

		if (nb_node && nb_node->cbs.apply_finish &&
		    CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT))
			return dnode;
	}
	return NULL;
}

/*
 * Every object strictly inside gone, a node of the previous configuration
 * that is deleted, goes with it: each is reported as deleted. Its own diff
 * may hold gone alone (a list entry has a destroy of its own, its children
 * get none), so the objects inside are found in gone's subtree.
 */
static void nb_apply_finish_nested_gone(struct nb_config_cbs *cbs, const struct lyd_node *gone)
{
	struct lyd_node *dnode;

	LYD_TREE_DFS_BEGIN ((struct lyd_node *)gone, dnode) {
		const struct nb_node *nb_node = dnode->schema->priv;

		if (dnode != gone && nb_node && nb_node->cbs.apply_finish &&
		    CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT) &&
		    !nb_apply_finish_cb_find(cbs, NB_CB_DESTROY, nb_node, dnode))
			nb_apply_finish_cb_new(cbs, NB_CB_DESTROY, nb_node, dnode);
		LYD_TREE_DFS_END(gone, dnode);
	}
}

/* Call the 'apply_finish' callbacks. */
static void nb_transaction_apply_finish(struct nb_transaction *transaction,
					char *errmsg, size_t errmsg_len)
{
	struct nb_config *candidate_config = transaction->config;
	struct nb_config_cbs cbs;
	struct nb_config_cb *cb;

	/* Initialize tree of 'apply_finish' callbacks. */
	RB_INIT(nb_config_cbs, &cbs);

	/* Identify the 'apply_finish' callbacks that need to be called. */
	RB_FOREACH (cb, nb_config_cbs, &transaction->changes) {
		struct nb_config_change *change = (struct nb_config_change *)cb;
		/* a leaf that gets its default because its entry goes, goes too */
		bool gone = change->cb.operation == NB_CB_DESTROY || change->cb.deleted;
		const struct lyd_node *dnode = change->cb.deleted ?: change->cb.dnode;

		/* nothing to finish for a value the daemon has already */
		if (change->cb.same_value)
			continue;

		/*
		 * A deletion below an object, or of the object itself, is
		 * reported to that object: as a change if the object survives,
		 * as a deletion if it does not. The objects inside the deleted
		 * node are reported as deleted.
		 */
		if (gone) {
			const struct lyd_node *obj = nb_apply_finish_object(dnode);

			nb_apply_finish_nested_gone(&cbs, dnode);

			if (obj) {
				const struct nb_node *nb_node = obj->schema->priv;
				const struct lyd_node *cand;
				char xpath[XPATH_MAXLEN];

				yang_dnode_get_path(obj, xpath, sizeof(xpath));
				cand = yang_dnode_get(candidate_config->dnode, xpath);
				if (cand) {
					if (!nb_apply_finish_cb_find(&cbs, NB_CB_APPLY_FINISH,
								     nb_node, cand))
						nb_apply_finish_cb_new(&cbs, NB_CB_APPLY_FINISH,
								       nb_node, cand);
				} else if (!nb_apply_finish_cb_find(&cbs, NB_CB_DESTROY, nb_node,
								    obj)) {
					nb_apply_finish_cb_new(&cbs, NB_CB_DESTROY, nb_node, obj);
				}
				continue;
			}
		}

		/*
		 * Iterate up to the root of the data tree. When a node is being
		 * deleted, skip its 'apply_finish' callback if one is defined
		 * (the 'apply_finish' callbacks from the node ancestors should
		 * be called though).
		 */
		if (gone) {
			char xpath[XPATH_MAXLEN];

			dnode = lyd_parent(dnode);
			if (!dnode)
				continue;

			/*
			 * The dnode from 'delete' callbacks point to elements
			 * from the running configuration. Use yang_dnode_get()
			 * to get the corresponding dnode from the candidate
			 * configuration that is being committed. If it doesn't
			 * exist we fall through the below loop; however, there
			 * will then exist a destroy change for the deleted
			 * parent, and so we will repeat the process looking for
			 * the parent's parent here, and so on.
			 */
			yang_dnode_get_path(dnode, xpath, sizeof(xpath));
			dnode = yang_dnode_get(candidate_config->dnode, xpath);
		}
		while (dnode) {
			struct nb_node *nb_node;

			nb_node = dnode->schema->priv;
			if (!nb_node || !nb_node->cbs.apply_finish)
				goto next;

			/*
			 * Don't call the callback more than once for the same
			 * data node.
			 */
			if (!nb_apply_finish_cb_find(&cbs, NB_CB_APPLY_FINISH, nb_node, dnode))
				nb_apply_finish_cb_new(&cbs, NB_CB_APPLY_FINISH, nb_node, dnode);

			/* An object owns the change, its ancestors don't see it. */
			if (CHECK_FLAG(nb_node->cbs.flags, F_NB_CB_FINISH_OBJECT))
				break;

		next:
			dnode = lyd_parent(dnode);
		}
	}

	/*
	 * Call the 'apply_finish' callbacks: deleted objects first, then by
	 * priority.
	 */
	RB_FOREACH (cb, nb_config_cbs, &cbs)
		nb_callback_apply_finish(&transaction->context, cb->nb_node, cb->dnode,
					 cb->operation == NB_CB_DESTROY, candidate_config->dnode,
					 errmsg, errmsg_len);

	/* Release memory. */
	while (!RB_EMPTY(nb_config_cbs, &cbs)) {
		cb = RB_ROOT(nb_config_cbs, &cbs);
		RB_REMOVE(nb_config_cbs, &cbs, cb);
		XFREE(MTYPE_NB_CONFIG, cb);
	}
}

bool nb_cb_operation_is_valid(enum nb_cb_operation operation,
			      const struct lysc_node *snode)
{
	struct nb_node *nb_node = snode->priv;
	struct lysc_node_container *scontainer;
	struct lysc_node_leaf *sleaf;

	switch (operation) {
	case NB_CB_CREATE:
		if (!CHECK_FLAG(snode->flags, LYS_CONFIG_W))
			return false;

		switch (snode->nodetype) {
		case LYS_LEAF:
			sleaf = (struct lysc_node_leaf *)snode;
			if (sleaf->type->basetype != LY_TYPE_EMPTY)
				return false;
			break;
		case LYS_CONTAINER:
			if (snode->parent && snode->parent->nodetype == LYS_CASE)
				return true;
			scontainer = (struct lysc_node_container *)snode;
			if (!CHECK_FLAG(scontainer->flags, LYS_PRESENCE))
				return false;
			break;
		case LYS_LIST:
		case LYS_LEAFLIST:
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_MODIFY:
		if (!CHECK_FLAG(snode->flags, LYS_CONFIG_W))
			return false;

		switch (snode->nodetype) {
		case LYS_LEAF:
			sleaf = (struct lysc_node_leaf *)snode;
			if (sleaf->type->basetype == LY_TYPE_EMPTY)
				return false;

			/* List keys can't be modified. */
			if (lysc_is_key(sleaf))
				return false;
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_DESTROY:
		if (!CHECK_FLAG(snode->flags, LYS_CONFIG_W))
			return false;

		switch (snode->nodetype) {
		case LYS_LEAF:
			sleaf = (struct lysc_node_leaf *)snode;

			/* List keys can't be deleted. */
			if (lysc_is_key(sleaf))
				return false;

			/*
			 * Only optional leafs can be deleted, or leafs whose
			 * parent is a case statement.
			 */
			if (snode->parent && snode->parent->nodetype == LYS_CASE)
				return true;
			if (sleaf->when)
				return true;
			if (CHECK_FLAG(sleaf->flags, LYS_MAND_TRUE) || sleaf->dflt.str)
				return false;
			break;
		case LYS_CONTAINER:
			if (snode->parent && snode->parent->nodetype == LYS_CASE)
				return true;
			scontainer = (struct lysc_node_container *)snode;
			if (!CHECK_FLAG(scontainer->flags, LYS_PRESENCE))
				return false;
			break;
		case LYS_LIST:
		case LYS_LEAFLIST:
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_PRE_VALIDATE:
	case NB_CB_APPLY_FINISH:
		if (!CHECK_FLAG(snode->flags, LYS_CONFIG_W))
			return false;
		return true;
	case NB_CB_GET_ELEM:
		if (!CHECK_FLAG(snode->flags, LYS_CONFIG_R))
			return false;

		switch (snode->nodetype) {
		case LYS_LEAF:
		case LYS_LEAFLIST:
			break;
		case LYS_CONTAINER:
			scontainer = (struct lysc_node_container *)snode;
			if (!CHECK_FLAG(scontainer->flags, LYS_PRESENCE))
				return false;
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_GET_NEXT:
		switch (snode->nodetype) {
		case LYS_LIST:
			if (CHECK_FLAG(nb_node->flags, F_NB_NODE_CONFIG_ONLY))
				return false;
			break;
		case LYS_LEAFLIST:
			if (CHECK_FLAG(snode->flags, LYS_CONFIG_W))
				return false;
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_GET_KEYS:
	case NB_CB_LIST_ENTRY_DONE:
	case NB_CB_LOOKUP_ENTRY:
		switch (snode->nodetype) {
		case LYS_LIST:
			if (CHECK_FLAG(nb_node->flags, F_NB_NODE_CONFIG_ONLY))
				return false;
			if (CHECK_FLAG(nb_node->flags, F_NB_NODE_KEYLESS_LIST))
				return false;
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_RPC:
		if (CHECK_FLAG(snode->flags, LYS_CONFIG_W | LYS_CONFIG_R))
			return false;

		switch (snode->nodetype) {
		case LYS_RPC:
		case LYS_ACTION:
			break;
		default:
			return false;
		}
		return true;
	case NB_CB_NOTIFY:
		if (snode->nodetype != LYS_NOTIF)
			return false;
		return true;
	default:
		return false;
	}
}

int nb_notification_send(const char *xpath, struct list *arguments)
{
	struct lyd_node *root = NULL;
	struct lyd_node *dnode = NULL;
	struct yang_data *data = NULL;
	struct listnode *ln = NULL;
	LY_ERR err;
	int ret = 0;

	DEBUGD(&nb_dbg_notif, "northbound notification: %s", xpath);

	if (!hook_have_hooks(nb_notification_tree_send))
		goto done;
	/*
	 * Convert yang data arguments list to a libyang data tree for the hook
	 * functions.
	 */
	for (ALL_LIST_ELEMENTS_RO(arguments, ln, data)) {
		err = lyd_new_path(root, ly_native_ctx, data->xpath,
				   data->value, LYD_NEW_PATH_UPDATE, &dnode);
		if (err != LY_SUCCESS)
			goto lyerr;
		if (!root) {
			root = dnode;
			while (root->parent)
				root = lyd_parent(root);
		}
	}

	if (!root) {
		err = lyd_new_path(NULL, ly_native_ctx, xpath, "", 0, &root);
		if (err) {
lyerr:
			flog_err(EC_LIB_LIBYANG,
				 "%s: error creating notification data: %s",
				 __func__, ly_strerrcode(err));
			ret += 1;
			goto done;
		}
	}

	ret += nb_notification_tree_send(xpath, root);

done:
	if (root)
		lyd_free_all(root);
	if (arguments)
		list_delete(&arguments);

	return ret;
}

DEFINE_HOOK(nb_notification_tree_send,
	    (const char *xpath, const struct lyd_node *tree), (xpath, tree));

int nb_notification_tree_send(const char *xpath, const struct lyd_node *tree)
{
	int ret;

	assert(tree);

	DEBUGD(&nb_dbg_notif, "northbound tree notification: %s",
	       tree->schema->name);

	ret = hook_call(nb_notification_tree_send, xpath, tree);

	return ret;
}

/* Running configuration user pointers management. */
struct nb_config_entry {
	char xpath[XPATH_MAXLEN];
	void *entry;
};

static bool running_config_entry_cmp(const void *value1, const void *value2)
{
	const struct nb_config_entry *c1 = value1;
	const struct nb_config_entry *c2 = value2;

	return strmatch(c1->xpath, c2->xpath);
}

static unsigned int running_config_entry_key_make(const void *value)
{
	return string_hash_make(value);
}

static void *running_config_entry_alloc(void *p)
{
	struct nb_config_entry *new, *key = p;

	new = XCALLOC(MTYPE_NB_CONFIG_ENTRY, sizeof(*new));
	strlcpy(new->xpath, key->xpath, sizeof(new->xpath));

	return new;
}

static void running_config_entry_free(void *arg)
{
	XFREE(MTYPE_NB_CONFIG_ENTRY, arg);
}

void nb_running_set_entry(const struct lyd_node *dnode, void *entry)
{
	struct nb_config_entry *config, s;

	yang_dnode_get_path(dnode, s.xpath, sizeof(s.xpath));
	config = hash_get(running_config_entries, &s,
			  running_config_entry_alloc);
	config->entry = entry;
}

void nb_running_move_tree(const char *xpath_from, const char *xpath_to)
{
	struct nb_config_entry *entry;
	struct list *entries = hash_to_list(running_config_entries);
	struct listnode *ln;

	for (ALL_LIST_ELEMENTS_RO(entries, ln, entry)) {
		if (!frrstr_startswith(entry->xpath, xpath_from))
			continue;

		hash_release(running_config_entries, entry);

		char *newpath =
			frrstr_replace(entry->xpath, xpath_from, xpath_to);
		strlcpy(entry->xpath, newpath, sizeof(entry->xpath));
		XFREE(MTYPE_TMP, newpath);

		(void)hash_get(running_config_entries, entry,
			       hash_alloc_intern);
	}

	list_delete(&entries);
}

static void *nb_running_unset_entry_helper(const struct lyd_node *dnode)
{
	struct nb_config_entry *config, s;
	struct lyd_node *child;
	void *entry = NULL;

	yang_dnode_get_path(dnode, s.xpath, sizeof(s.xpath));
	config = hash_release(running_config_entries, &s);
	if (config) {
		entry = config->entry;
		running_config_entry_free(config);
	}

	/* Unset user pointers from the child nodes. */
	if (CHECK_FLAG(dnode->schema->nodetype, LYS_LIST | LYS_CONTAINER)) {
		LY_LIST_FOR (lyd_child(dnode), child) {
			(void)nb_running_unset_entry_helper(child);
		}
	}

	return entry;
}

void *nb_running_unset_entry(const struct lyd_node *dnode)
{
	void *entry;

	entry = nb_running_unset_entry_helper(dnode);
	assert(entry);

	return entry;
}

static void *nb_running_get_entry_worker(const struct lyd_node *dnode,
					 const char *xpath,
					 bool abort_if_not_found,
					 bool rec_search)
{
	const struct lyd_node *orig_dnode = dnode;
	char xpath_buf[XPATH_MAXLEN];
	bool rec_flag = true;

	assert(dnode || xpath);

	if (!dnode)
		dnode = yang_dnode_get(running_config->dnode, xpath);

	while (rec_flag && dnode) {
		struct nb_config_entry *config, s;

		yang_dnode_get_path(dnode, s.xpath, sizeof(s.xpath));
		config = hash_lookup(running_config_entries, &s);
		if (config)
			return config->entry;

		rec_flag = rec_search;

		dnode = lyd_parent(dnode);
	}

	if (!abort_if_not_found)
		return NULL;

	yang_dnode_get_path(orig_dnode, xpath_buf, sizeof(xpath_buf));
	flog_err(EC_LIB_YANG_DNODE_NOT_FOUND,
		 "%s: failed to find entry [xpath %s]", __func__, xpath_buf);
	zlog_backtrace(LOG_ERR);
	abort();
}

void *nb_running_get_entry(const struct lyd_node *dnode, const char *xpath,
			   bool abort_if_not_found)
{
	return nb_running_get_entry_worker(dnode, xpath, abort_if_not_found,
					   true);
}

void *nb_running_get_entry_non_rec(const struct lyd_node *dnode,
				   const char *xpath, bool abort_if_not_found)
{
	return nb_running_get_entry_worker(dnode, xpath, abort_if_not_found,
					   false);
}

/* Logging functions. */
const char *nb_event_name(enum nb_event event)
{
	switch (event) {
	case NB_EV_VALIDATE:
		return "validate";
	case NB_EV_PREPARE:
		return "prepare";
	case NB_EV_ABORT:
		return "abort";
	case NB_EV_APPLY:
		return "apply";
	}

	assert(!"Reached end of function we should never hit");
	return "DEV ESCAPE";
}

const char *nb_cb_operation_name(enum nb_cb_operation operation)
{
	switch (operation) {
	case NB_CB_CREATE:
		return "create";
	case NB_CB_MODIFY:
		return "modify";
	case NB_CB_DESTROY:
		return "destroy";
	case NB_CB_PRE_VALIDATE:
		return "pre_validate";
	case NB_CB_APPLY_FINISH:
		return "apply_finish";
	case NB_CB_GET_ELEM:
		return "get_elem";
	case NB_CB_GET_NEXT:
		return "get_next";
	case NB_CB_GET_KEYS:
		return "get_keys";
	case NB_CB_LIST_ENTRY_DONE:
		return "list_entry_done";
	case NB_CB_LOOKUP_ENTRY:
		return "lookup_entry";
	case NB_CB_RPC:
		return "rpc";
	case NB_CB_NOTIFY:
		return "notify";
	}

	assert(!"Reached end of function we should never hit");
	return "DEV ESCAPE";
}

const char *nb_err_name(enum nb_error error)
{
	switch (error) {
	case NB_OK:
		return "ok";
	case NB_ERR:
		return "generic error";
	case NB_ERR_NO_CHANGES:
		return "no changes";
	case NB_ERR_NOT_FOUND:
		return "element not found";
	case NB_ERR_EXISTS:
		return "element already exists";
	case NB_ERR_LOCKED:
		return "resource is locked";
	case NB_ERR_VALIDATION:
		return "validation";
	case NB_ERR_RESOURCE:
		return "failed to allocate resource";
	case NB_ERR_INCONSISTENCY:
		return "internal inconsistency";
	case NB_YIELD:
		return "should yield";
	}

	assert(!"Reached end of function we should never hit");
	return "DEV ESCAPE";
}

const char *nb_client_name(enum nb_client client)
{
	switch (client) {
	case NB_CLIENT_CLI:
		return "CLI";
	case NB_CLIENT_MGMTD_SERVER:
		return "MGMTD Server";
	case NB_CLIENT_MGMTD_BE:
		return "MGMT Backend";
	case NB_CLIENT_NONE:
		return "None";
	}

	assert(!"Reached end of function we should never hit");
	return "DEV ESCAPE";
}

static void nb_load_callbacks(const struct frr_yang_module_info *module)
{
	for (size_t i = 0; module->nodes[i].xpath; i++) {
		struct nb_node *nb_node;
		uint32_t priority;

		if (i > YANG_MODULE_MAX_NODES) {
			zlog_err(
				"%s: %s.yang has more than %u nodes. Please increase YANG_MODULE_MAX_NODES to fix this problem.",
				__func__, module->name, YANG_MODULE_MAX_NODES);
			exit(1);
		}

		nb_node = nb_node_find(module->nodes[i].xpath);
		if (!nb_node) {
			flog_warn(EC_LIB_YANG_UNKNOWN_DATA_PATH,
				  "%s: unknown data path: %s", __func__,
				  module->nodes[i].xpath);
			continue;
		}

		/* A second entry would replace the first one's callbacks. */
		if (CHECK_FLAG(nb_node->flags, F_NB_NODE_REGISTERED)) {
			SET_FLAG(nb_node->flags, F_NB_NODE_REGISTERED_TWICE);
			continue;
		}
		SET_FLAG(nb_node->flags, F_NB_NODE_REGISTERED);

		nb_node->cbs = module->nodes[i].cbs;
		priority = module->nodes[i].priority;
		if (priority != 0)
			nb_node->priority = priority;
	}
}

unsigned int nb_validate_callbacks_count(void)
{
	unsigned int errors = 0;

	yang_snodes_iterate(NULL, nb_node_validate, 0, &errors);
	return errors;
}

void nb_validate_callbacks(void)
{
	unsigned int errors = nb_validate_callbacks_count();

	if (errors > 0) {
		flog_err(
			EC_LIB_NB_CBS_VALIDATION,
			"%s: failed to validate northbound callbacks: %u error(s)",
			__func__, errors);
		exit(1);
	}
}

/*
 *Call this for unknown modules backend clients are talking about
 *
 * TODO: attempt to yang_module_load() the module and then yang_snode_iterate
 * with nb_node_new_cb, to initialize the module.
 */
int nb_assure_module(const char *module_name)
{
	struct yang_module *module = yang_module_find(module_name);

	if (module)
		return NB_OK;

	/* We need backend clients to be OK with loading */
	return NB_ERR_NOT_FOUND;
}

/*
 * The modules that augment a policy root with what other daemons apply:
 * the clauses of a route-map, the BGP lists. A process that loads a root
 * loads every augment of it, the ones it does not implement without
 * callbacks: the nodes are held, and an entry with a clause the process
 * does not apply never matches (lib/routemap_northbound.c).
 */
#define NB_AUGMENT_HELD(var, module)                                                              \
	static const struct frr_yang_module_info var = {                                          \
		.name = module,                                                                   \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}

/*
 * The BGP lists that frr-bgp-filter puts below /frr-filter:lib: no process
 * builds them, bgpd reads its lists from /frr-bgp-policy:bgp-policy. A
 * candidate that holds one is refused, in mgmtd before any backend sees
 * it.
 */
static int nb_bgp_filter_refuse(const struct nb_config *candidate,
				const struct nb_config_cbs *changes, char *errmsg,
				size_t errmsg_len)
{
	const struct lyd_node *lib, *child;

	lib = candidate->dnode ? yang_dnode_get(candidate->dnode, "/frr-filter:lib") : NULL;
	if (!lib)
		return NB_OK;
	LY_LIST_FOR (lyd_child(lib), child) {
		if (strcmp(child->schema->module->name, "frr-bgp-filter"))
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "frr-bgp-filter:%s below /frr-filter:lib is built by no daemon: configure BGP lists in /frr-bgp-policy:bgp-policy",
			   child->schema->name);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

static const struct frr_yang_module_info nb_bgp_filter_held = {
	.name = "frr-bgp-filter",
	.ignore_cfg_cbs = true,
	.validate_candidate = nb_bgp_filter_refuse,
	.nodes = { { .xpath = NULL } },
};

NB_AUGMENT_HELD(nb_bgp_route_map_held, "frr-bgp-route-map");
NB_AUGMENT_HELD(nb_ospf_route_map_held, "frr-ospf-route-map");
NB_AUGMENT_HELD(nb_ospf6_route_map_held, "frr-ospf6-route-map");
NB_AUGMENT_HELD(nb_pim_route_map_held, "frr-pim-route-map");
NB_AUGMENT_HELD(nb_zebra_route_map_held, "frr-zebra-route-map");

static const struct nb_policy_augment {
	const char *root;
	const struct frr_yang_module_info *held;
} nb_policy_augments[] = {
	{ "frr-filter", &nb_bgp_filter_held },
	{ "frr-route-map", &nb_bgp_route_map_held },
	{ "frr-route-map", &nb_ospf_route_map_held },
	{ "frr-route-map", &nb_ospf6_route_map_held },
	{ "frr-route-map", &nb_pim_route_map_held },
	{ "frr-route-map", &nb_zebra_route_map_held },
};

/*
 * Load the augments of the policy root just loaded that the process does
 * not load itself (modules[]). Right after the root: without explicit
 * compilation every load compiles the whole context again, which is small
 * here and holds every daemon schema once the process's modules are in.
 */
static size_t nb_load_policy_augments(const char *root,
				      const struct frr_yang_module_info *const modules[],
				      size_t nmodules, struct yang_module *loaded[])
{
	const struct nb_policy_augment *aug;
	size_t n = 0;
	bool own;

	for (size_t i = 0; i < array_size(nb_policy_augments); i++) {
		aug = &nb_policy_augments[i];
		if (strcmp(aug->root, root) || yang_module_find(aug->held->name))
			continue;
		own = false;
		for (size_t k = 0; k < nmodules && !own; k++)
			own = !strcmp(modules[k]->name, aug->held->name);
		if (own)
			continue;
		loaded[n] = yang_module_load(aug->held->name, NULL);
		loaded[n]->frr_info = aug->held;
		n++;
	}
	return n;
}

static void nb_enum_unknown(const struct lysc_node *leaf, const struct lysc_type *type,
			    enum yang_enum_numbers numbers, void *arg)
{
	char path[XPATH_MAXLEN];

	if (numbers != YANG_ENUM_UNKNOWN)
		return;
	lysc_path(leaf, LYSC_PATH_DATA, path, sizeof(path));
	flog_err(EC_LIB_YANG_MODULE_LOAD,
		 "%s: the enums of %s match definitions with and without values", __func__, path);
}

void nb_load_modules(const struct frr_yang_module_info *const modules[], size_t nmodules,
		     bool load_library)
{
	struct yang_module *loaded[nmodules + 3 + array_size(nb_policy_augments)];
	size_t nloaded = 0;

	/*
	 * Currently using this explicit compile feature in libyang2 leads to
	 * incorrect behavior in FRR. The functionality suppresses the compiling
	 * of modules until they have all been loaded into the context. This
	 * avoids multiple recompiles of the same modules as they are
	 * imported/augmented etc.
	 * (Done as a #define to make coverity happy)
	 */
#define explicit_compile false

	yang_init(true, explicit_compile, load_library);

	/* needed for frr-system */
	assert(yang_module_load("ietf-syslog-types", NULL));

	/* Load YANG modules into libyang */
	for (size_t i = 0; i < nmodules; i++) {
		DEBUGD(&nb_dbg_events, "northbound: loading %s.yang",
		       modules[i]->name);
		loaded[nloaded] = yang_module_load(modules[i]->name, modules[i]->features);
		loaded[nloaded]->frr_info = modules[i];
		nloaded++;
		nloaded += nb_load_policy_augments(modules[i]->name, modules, nmodules,
						   &loaded[nloaded]);
	}
	nmodules = nloaded;

	/* Load the profile of defaults if it is not already. */
	if (!yang_module_find("frr-defaults")) {
		loaded[nmodules] = yang_module_load("frr-defaults", NULL);
		loaded[nmodules]->frr_info = &frr_defaults_nb_info;
		nmodules++;
	}
	frr_defaults_nb_init();

	/* Load the module of this router as a whole if it is not already. */
	if (!yang_module_find("frr-system")) {
		loaded[nmodules] = yang_module_load("frr-system", NULL);
		loaded[nmodules]->frr_info = &frr_system_nb_info;
		nmodules++;
	}

	if (explicit_compile)
		yang_init_loading_complete();

	/* the getters of an enum's number rely on it */
	if (yang_enum_check(ly_native_ctx, nb_enum_unknown, NULL))
		flog_err(EC_LIB_YANG_MODULE_LOAD,
			 "%s: an enumeration's numbers are not known, its getters refuse it",
			 __func__);

	/* the profile blocks of every loaded module and the daemon's keys */
	if (frr_profile_load(NULL, NULL)) {
		flog_err(EC_LIB_YANG_MODULE_LOAD,
			 "%s: the profile defaults of the loaded modules are not sound", __func__);
		exit(1);
	}

	/* Create nb_node schema tree */
	for (size_t i = 0; i < nmodules; i++)
		yang_snodes_iterate(loaded[i]->info, nb_node_new_cb, 0,
				    (void *)loaded[i]->frr_info);

	/* Load callbacks into nb_node's */
	for (size_t i = 0; i < nmodules; i++)
		nb_load_callbacks(loaded[i]->frr_info);

	/* Set config / oper-state flag in nb_nodes based on type and callbacks */
	for (size_t i = 0; i < nmodules; i++)
		nb_module_set_config_only(loaded[i]->info);
}

void nb_init(struct event_loop *tm, const struct frr_yang_module_info *const modules[],
	     size_t nmodules, bool load_library)
{
	nb_load_modules(modules, nmodules, load_library);

	/* Validate northbound callbacks. */
	nb_validate_callbacks();

	/* Create an empty running configuration. */
	running_config = nb_config_new(NULL);
	running_config_entries = hash_create(running_config_entry_key_make,
					     running_config_entry_cmp,
					     "Running Configuration Entries");

	/* Initialize the northbound CLI. */
	nb_cli_init(tm);

	/* Initialize oper-state */
	nb_oper_init(tm);

	/* Initialize notification-state */
	nb_notif_init(tm);
}

void nb_terminate(void)
{
	nb_notif_terminate();

	nb_oper_terminate();

	/* Terminate the northbound CLI. */
	nb_cli_terminate();

	/* Delete all nb_node's from all YANG modules. */
	nb_nodes_delete();

	/* Delete the running configuration. */
	hash_clean_and_free(&running_config_entries, running_config_entry_free);
	nb_config_free(running_config);
}
