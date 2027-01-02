// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Datastores
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#include <zebra.h>
#include "md5.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_memory.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_history.h"
#include "mgmtd/mgmt_startup.h"
#include "mgmtd/mgmt_txn.h"
#include "libyang/libyang.h"
#include "model_driven.h"

#define _dbg(fmt, ...)	   DEBUGD(&mgmt_debug_ds, "DS: %s: " fmt, __func__, ##__VA_ARGS__)
#define _log_warn(fmt, ...) zlog_warn("%s: ERROR: " fmt, __func__, ##__VA_ARGS__)
#define _log_err(fmt, ...) zlog_err("%s: ERROR: " fmt, __func__, ##__VA_ARGS__)

struct mgmt_ds_ctx {
	enum mgmt_ds_id ds_id;

	bool config_ds;

	union {
		struct nb_config *cfg_root;
		struct lyd_node *dnode_root;
	} root;
};

const char *mgmt_ds_names[MGMTD_DS_MAX_ID + 1] = {
	MGMTD_DS_NAME_NONE,	/* MGMTD_DS_NONE */
	MGMTD_DS_NAME_RUNNING,     /* MGMTD_DS_RUNNING */
	MGMTD_DS_NAME_CANDIDATE,   /* MGMTD_DS_CANDIDATE */
	MGMTD_DS_NAME_OPERATIONAL, /* MGMTD_DS_OPERATIONAL */
	"Unknown/Invalid",	 /* MGMTD_DS_ID_MAX */
};

/* Make sure that the datastore IDs match with the ones in mgmt_msg_native.h */
_Static_assert(MGMTD_DS_NONE == MGMT_MSG_DATASTORE_NONE, "Datastore ID mismatch");
_Static_assert(MGMTD_DS_RUNNING == MGMT_MSG_DATASTORE_RUNNING, "Datastore ID mismatch");
_Static_assert(MGMTD_DS_CANDIDATE == MGMT_MSG_DATASTORE_CANDIDATE, "Datastore ID mismatch");
_Static_assert(MGMTD_DS_OPERATIONAL == MGMT_MSG_DATASTORE_OPERATIONAL, "Datastore ID mismatch");


static struct mgmt_master *mgmt_ds_mm;
static struct mgmt_ds_ctx running, candidate, oper;

/* Who may write the candidate and running */
static struct mgmt_owner owner;

struct lyd_node *mgmt_ds_exact_data(struct lyd_node *tree, const char *xpath,
				    struct lyd_node **copy)
{
	struct lyd_node *node = NULL;
	struct ly_set *set = NULL;

	*copy = NULL;
	if (!tree || lyd_find_xpath(tree, xpath, &set))
		return NULL;
	if (set->count == 1)
		node = set->dnodes[0];
	else if (set->count > 1 && !yang_dnode_select(tree, xpath, copy))
		node = *copy;
	ly_set_free(set, NULL);
	return node;
}

/* Dump the data tree of the specified format in the file pointed by the path */
static int mgmt_ds_dump_in_memory(struct mgmt_ds_ctx *ds_ctx,
				  const char *base_xpath, LYD_FORMAT format,
				  struct ly_out *out)
{
	struct lyd_node *tree = ds_ctx->config_ds ? ds_ctx->root.cfg_root->dnode
						  : ds_ctx->root.dnode_root;
	struct lyd_node *node, *copy = NULL;

	/*
	 * WD_EXPLICIT for config datastores too: a leaf explicitly set to its
	 * default value is configuration and must survive the dump; only
	 * implicit defaults are omitted. WD_TRIM would drop both.
	 */
	if (base_xpath[0] == '\0') {
		if (!tree)
			return -1;
		lyd_print_all(out, tree, format, LYD_PRINT_WD_EXPLICIT);
		return 0;
	}

	/* the node the xpath selects, or every one of several with their parents */
	node = mgmt_ds_exact_data(tree, base_xpath, &copy);
	if (!node)
		return -1;
	if (copy)
		lyd_print_all(out, copy, format, LYD_PRINT_WD_EXPLICIT);
	else
		lyd_print_tree(out, node, format, LYD_PRINT_WD_EXPLICIT);
	lyd_free_all(copy);
	return 0;
}

int mgmt_ds_init(struct mgmt_master *m)
{
	if (mgmt_ds_mm || m->running_ds || m->candidate_ds || m->oper_ds)
		assert(!"MGMTD: Call ds_init only once!");

	/* Use Running DS from NB module??? */
	if (!running_config)
		assert(!"MGMTD: Call ds_init after frr_init only!");

	running.root.cfg_root = running_config;
	running.config_ds = true;
	running.ds_id = MGMTD_DS_RUNNING;

	candidate.root.cfg_root = nb_config_dup(running.root.cfg_root);
	candidate.config_ds = true;
	candidate.ds_id = MGMTD_DS_CANDIDATE;

	/*
	 * Redirect lib/vty candidate-config datastore to the global candidate
	 * config Ds on the MGMTD process.
	 */
	vty_mgmt_candidate_config = candidate.root.cfg_root;

	oper.root.dnode_root = yang_dnode_new(ly_native_ctx, true);
	oper.config_ds = false;
	oper.ds_id = MGMTD_DS_OPERATIONAL;

	/* nothing is admitted until mgmtd's own files are read */
	mgmt_owner_init(&owner);

	m->running_ds = &running;
	m->candidate_ds = &candidate;
	m->oper_ds = &oper;
	mgmt_ds_mm = m;

	return 0;
}

void mgmt_ds_destroy(void)
{
	nb_config_free(candidate.root.cfg_root);
	candidate.root.cfg_root = NULL;

	yang_dnode_free(oper.root.dnode_root);
	oper.root.dnode_root = NULL;
}

struct mgmt_ds_ctx *mgmt_ds_get_ctx_by_id(struct mgmt_master *m, enum mgmt_ds_id ds_id)
{
	switch (ds_id) {
	case MGMTD_DS_CANDIDATE:
		return (m->candidate_ds);
	case MGMTD_DS_RUNNING:
		return (m->running_ds);
	case MGMTD_DS_OPERATIONAL:
		return (m->oper_ds);
	case MGMTD_DS_NONE:
		return 0;
	}

	return 0;
}

bool mgmt_ds_is_config(struct mgmt_ds_ctx *ds_ctx)
{
	if (!ds_ctx)
		return false;

	return ds_ctx->config_ds;
}

static const char *const owner_events[MGMT_OWNER_EVENT_COUNT] = {
	[MGMT_OWNER_LOCK] = "LOCK",
	[MGMT_OWNER_UNLOCK] = "UNLOCK",
	[MGMT_OWNER_EDIT] = "EDIT",
	[MGMT_OWNER_EDIT_DONE] = "EDIT_DONE",
	[MGMT_OWNER_COMMIT] = "COMMIT",
	[MGMT_OWNER_PREPARED] = "PREPARED",
	[MGMT_OWNER_END] = "END",
	[MGMT_OWNER_SESSION_END] = "SESSION_END",
	[MGMT_OWNER_INIT_BEGIN] = "INIT_BEGIN",
	[MGMT_OWNER_INIT_END] = "INIT_END",
	[MGMT_OWNER_TERMINATE] = "TERMINATE",
	[MGMT_OWNER_CLEAN] = "CLEAN",
};

_Static_assert(MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_LEGACY) == CLI_ENGINE_BIT(CLI_ENGINE_LEGACY) &&
		       MGMT_OWNER_ENGINE_BIT(MGMT_OWNER_MD) == CLI_ENGINE_BIT(CLI_ENGINE_MD),
	       "mgmt_owner's engines are the CLI engines");

static bool owner_data_effects(const struct mgmt_owner_effects *fx)
{
	return fx->accept || fx->set_running || fx->discard || fx->restore_backup ||
	       fx->restore_running;
}

void mgmt_ds_owner_step(const struct mgmt_owner_event *event, struct mgmt_owner_answer *answer,
			struct mgmt_owner_effects *effects)
{
	struct mgmt_owner_effects none;
	struct mgmt_owner_effects *fx = effects ?: &none;

	mgmt_owner_step(&owner, event, answer, fx);
	_dbg("owner %s session-id %" PRIu64 " txn-id %" PRIu64
	     " origin %u ds %u engine %u engines 0x%x changed 0x%x: verdict %u holder %u id %" PRIu64
	     " reason %u, taken 0x%x released 0x%x, accept 0x%x running %u discard 0x%x backup 0x%x put back 0x%x, readers %u",
	     event->type < MGMT_OWNER_EVENT_COUNT ? owner_events[event->type] : "?",
	     event->session, event->txn, event->origin, event->ds, event->engine, event->engines,
	     event->changed, answer->verdict, answer->holder, answer->holder_id, answer->reason,
	     fx->taken, fx->released, fx->accept, fx->set_running, fx->discard, fx->restore_backup,
	     fx->restore_running, owner.init_readers);
	if (answer->verdict == MGMT_OWNER_REFUSED && answer->reason == MGMT_OWNER_PROTOCOL) {
		_log_err("owner refused %s of session-id %" PRIu64 ": the event does not fit",
			 event->type < MGMT_OWNER_EVENT_COUNT ? owner_events[event->type] : "?",
			 event->session);
		assert(!"an event that does not fit mgmt_owner's state");
	}
	/* a caller that asks for no effects gets none on the data */
	assert(effects || !owner_data_effects(fx));
}

void mgmt_ds_owner_apply(const struct mgmt_owner_effects *effects, struct nb_config *target,
			 bool record, const struct nb_config *backup)
{
	struct nb_config *run = running.root.cfg_root;

	if (effects->accept) {
		assert(target);
		mgmt_ds_copy_engines(&candidate, target, effects->accept);
	}
	if (effects->set_running) {
		assert(target);
		mgmt_ds_set_config(&running, target, record);
	}
	if (effects->discard)
		mgmt_ds_copy_engines(&candidate, run, effects->discard);
	if (effects->restore_backup) {
		assert(backup);
		mgmt_ds_copy_engines(&candidate, backup, effects->restore_backup);
	}
	if (effects->restore_running)
		mgmt_ds_copy_engines(&candidate, run, effects->restore_running);
}

const struct mgmt_owner *mgmt_ds_owner(void)
{
	return &owner;
}

bool mgmt_ds_md_candidate_may_differ(void)
{
	return owner.differ & CLI_ENGINE_BIT(CLI_ENGINE_MD);
}

/* A candidate that cannot be compared counts as different. */
unsigned int mgmt_ds_candidate_differs(unsigned int engines)
{
	struct mgmt_owner_event clean = { .type = MGMT_OWNER_CLEAN };
	struct mgmt_owner_answer answer;
	struct lyd_node *run, *cand, *diff;
	enum cli_engine engine;
	unsigned int differ = 0;

	FOREACH_CLI_ENGINE (engine) {
		if (!(engines & owner.differ & CLI_ENGINE_BIT(engine)))
			continue;
		run = yang_dnode_dup_engine(running.root.cfg_root->dnode, engine);
		cand = yang_dnode_dup_engine(candidate.root.cfg_root->dnode, engine);
		diff = NULL;
		if (lyd_diff_siblings(run, cand, 0, &diff) != LY_SUCCESS || diff)
			differ |= CLI_ENGINE_BIT(engine);
		else
			clean.engines |= CLI_ENGINE_BIT(engine);
		ly_err_clean(ly_native_ctx, NULL);
		lyd_free_all(diff);
		lyd_free_all(run);
		lyd_free_all(cand);
	}
	if (clean.engines)
		mgmt_ds_owner_step(&clean, &answer, NULL);
	return differ;
}

bool mgmt_ds_md_candidate_differs(void)
{
	return mgmt_ds_candidate_differs(CLI_ENGINE_BIT(CLI_ENGINE_MD)) != 0;
}

static enum mgmt_edit_kind edit_kind(enum nb_operation op)
{
	switch (op) {
	case NB_OP_DELETE:
		return MGMT_EDIT_DELETE;
	case NB_OP_DESTROY:
		return MGMT_EDIT_REMOVE;
	case NB_OP_CREATE_EXCL:
	case NB_OP_CREATE:
	case NB_OP_MODIFY:
		return MGMT_EDIT_DATA;
	case NB_OP_REPLACE:
		return MGMT_EDIT_REPLACE;
	case NB_OP_MOVE:
		break;
	}
	return MGMT_EDIT_OTHER;
}

/* data: the parsed data of an edit that has some */
static struct mgmt_edit_way_answer edit_way(const struct nb_config *config,
					    const struct mgmt_ds_edit *edit,
					    const struct nb_edit_data *data)
{
	struct mgmt_edit_way_ask ask = {
		.kind = edit_kind(edit->op),
		.root = nb_xpath_is_root(edit->xpath),
		.data_engines = data ? nb_edit_data_engines(data) : 0,
		.admitted = owner.edit.engines,
		.backup_outlives = edit->backup_outlives,
	};
	const struct lyd_node *dnode;
	enum cli_engine engine;

	assert(owner.edit.session);
	if (!ask.root && yang_xpath_engine(edit->xpath, &engine)) {
		ask.xpath_known = true;
		ask.xpath_engine = (enum mgmt_owner_engine)engine;
	}
	/* the node a delete frees, as lib finds it: an implicit default is none */
	if (ask.xpath_known && !data && config->dnode) {
		dnode = yang_dnode_get(config->dnode, edit->xpath);
		if (dnode && !(dnode->flags & LYD_DEFAULT)) {
			ask.found = true;
			ask.found_engine = (enum mgmt_owner_engine)yang_dnode_engine(dnode);
		}
	}
	return mgmt_edit_way(&ask);
}

int mgmt_ds_edit_apply(struct mgmt_ds_edit *edit, char *errmsg, size_t errmsg_len)
{
	struct nb_config *config = candidate.root.cfg_root;
	enum mgmt_edit_kind kind = edit_kind(edit->op);
	struct mgmt_edit_way_answer way;
	struct nb_edit_data *data = NULL;
	int ret;

	edit->created = false;
	edit->xpath_created[0] = '\0';
	edit->changed = 0;
	edit->backup = NULL;
	edit->outside[0] = '\0';

	if (kind == MGMT_EDIT_DATA || kind == MGMT_EDIT_REPLACE) {
		ret = nb_edit_data_parse(edit->op, edit->format, edit->xpath, edit->data, &data,
					 errmsg, errmsg_len);
		if (ret)
			return ret;
	}
	way = edit_way(config, edit, data);
	if (way.way == MGMT_EDIT_WAY_REFUSE) {
		if (data)
			nb_edit_data_outside(data, owner.edit.engines, edit->outside,
					     sizeof(edit->outside));
		strlcpy(errmsg, "The edit reaches modules outside the engines it is admitted for",
			errmsg_len);
		nb_edit_data_free(&data);
		return NB_ERR;
	}
	if (way.copy)
		edit->backup = nb_config_dup(config);
	if (data)
		ret = nb_candidate_edit_data(config, data, &edit->created, edit->xpath_created,
					     errmsg, errmsg_len);
	else
		ret = nb_candidate_edit_tree(config, edit->op, edit->format, edit->xpath, NULL,
					     &edit->created, edit->xpath_created, errmsg,
					     errmsg_len);
	nb_edit_data_free(&data);
	if (way.way == MGMT_EDIT_WAY_COMPARE)
		edit->changed = yang_dnode_engines_differ(edit->backup->dnode, config->dnode);
	else if (ret == NB_OK)
		edit->changed = way.engines;
	return ret;
}

enum mgmt_owner_ds mgmt_ds_owner_id(enum mgmt_ds_id ds_id)
{
	assert(ds_id == MGMTD_DS_CANDIDATE || ds_id == MGMTD_DS_RUNNING);
	return ds_id == MGMTD_DS_RUNNING ? MGMT_OWNER_RUNNING : MGMT_OWNER_CANDIDATE;
}

uint64_t mgmt_ds_holder(enum mgmt_ds_id ds_id, enum cli_engine engine)
{
	return owner.cell[MGMT_OWNER_CELL(mgmt_ds_owner_id(ds_id), engine)];
}

const char *mgmt_ds_holder_text(const struct mgmt_owner_answer *answer, char *buf, size_t size)
{
	const char *op;

	switch (answer->holder) {
	case MGMT_OWNER_HOLDER_SESSION:
		snprintfrr(buf, size, "session %" PRIu64, answer->holder_id);
		return buf;
	case MGMT_OWNER_HOLDER_OP:
		op = answer->holder_origin == MGMT_OWNER_LOAD ? "load" : "commit";
		if (answer->holder_session)
			snprintfrr(buf, size, "the %s txn-id %" PRIu64 " of session %" PRIu64, op,
				   answer->holder_id, answer->holder_session);
		else
			snprintfrr(buf, size, "the %s txn-id %" PRIu64, op, answer->holder_id);
		return buf;
	case MGMT_OWNER_HOLDER_INIT:
		return "mgmtd for the initial configuration of a backend";
	case MGMT_OWNER_HOLDER_NONE:
		break;
	}
	return NULL;
}

enum mgmt_ds_id mgmt_ds_holder_ds(const struct mgmt_owner_answer *answer, enum mgmt_ds_id dflt)
{
	if (answer->holder_cell >= MGMT_OWNER_CELLS)
		return dflt;
	return answer->holder_cell / MGMT_OWNER_ENGINE_COUNT == MGMT_OWNER_RUNNING
		       ? MGMTD_DS_RUNNING
		       : MGMTD_DS_CANDIDATE;
}

void mgmt_ds_set_config(struct mgmt_ds_ctx *ds_ctx, struct nb_config *config, bool updt_cmt_rec)
{
	assert(ds_ctx->config_ds);
	nb_config_replace(ds_ctx->root.cfg_root, config, true);
	if (updt_cmt_rec && ds_ctx->ds_id == MGMTD_DS_RUNNING)
		mgmt_history_new_record(ds_ctx);
}

void mgmt_ds_copy_engines(struct mgmt_ds_ctx *dst, const struct nb_config *src,
			  unsigned int engines)
{
	assert(dst->config_ds);
	nb_config_copy_engines(dst->root.cfg_root, src, engines);
}

int mgmt_ds_dump_ds_to_file(char *file_name, struct mgmt_ds_ctx *ds_ctx)
{
	struct ly_out *out = NULL;
	int ret = 0;

	if (ly_out_new_filepath(file_name, &out) == LY_SUCCESS) {
		ret = mgmt_ds_dump_in_memory(ds_ctx, "", LYD_JSON, out);
		ly_out_free(out, NULL, 0);
	}

	return ret;
}

struct nb_config *mgmt_ds_get_nb_config(struct mgmt_ds_ctx *ds_ctx)
{
	if (!ds_ctx)
		return NULL;

	return ds_ctx->config_ds ? ds_ctx->root.cfg_root : NULL;
}

static int mgmt_walk_ds_nodes(
	struct nb_config *root, const char *base_xpath,
	struct lyd_node *base_dnode,
	void (*mgmt_ds_node_iter_fn)(const char *xpath, struct lyd_node *node,
				     struct nb_node *nb_node, void *ctx),
	void *ctx)
{
	/* this is 1k per recursion... */
	char xpath[MGMTD_MAX_XPATH_LEN];
	struct lyd_node *dnode;
	struct nb_node *nbnode;
	int ret = 0;

	assert(mgmt_ds_node_iter_fn);

	_dbg(" -- START: base xpath: '%s'", base_xpath);

	if (!base_dnode)
		/*
		 * This function only returns the first node of a possible set
		 * of matches issuing a warning if more than 1 matches
		 */
		base_dnode = yang_dnode_get(root->dnode, base_xpath);
	if (!base_dnode)
		return -1;

	xpath[0] = '\0';
	_dbg("           search base schema: '%s'",
	     lysc_path(base_dnode->schema, LYSC_PATH_LOG, xpath, sizeof(xpath)));

	nbnode = (struct nb_node *)base_dnode->schema->priv;
	(*mgmt_ds_node_iter_fn)(base_xpath, base_dnode, nbnode, ctx);

	/*
	 * If the base_xpath points to a leaf node we can skip the tree walk.
	 */
	if (base_dnode->schema->nodetype & LYD_NODE_TERM)
		return 0;

	/*
	 * at this point the xpath matched this container node (or some parent
	 * and we're wildcard descending now) so by walking it's children we
	 * continue to change the meaning of an xpath regex to rather be a
	 * prefix matching path
	 */

	LY_LIST_FOR (lyd_child(base_dnode), dnode) {
		assert(dnode->schema && dnode->schema->priv);

		(void)lyd_path(dnode, LYD_PATH_STD, xpath, sizeof(xpath));

		_dbg(" -- Child xpath: %s", xpath);

		ret = mgmt_walk_ds_nodes(root, xpath, dnode,
					 mgmt_ds_node_iter_fn, ctx);
		if (ret != 0)
			break;
	}

	_dbg(" -- END: base xpath: '%s'", base_xpath);

	return ret;
}

struct lyd_node *mgmt_ds_find_data_node_by_xpath(struct mgmt_ds_ctx *ds_ctx,
						 const char *xpath)
{
	if (!ds_ctx)
		return NULL;

	return yang_dnode_get(ds_ctx->config_ds ? ds_ctx->root.cfg_root->dnode
						 : ds_ctx->root.dnode_root,
			      xpath);
}

int mgmt_ds_delete_data_nodes(struct mgmt_ds_ctx *ds_ctx, const char *xpath)
{
	struct nb_node *nb_node;
	struct lyd_node *dnode, *dep_dnode;
	char dep_xpath[XPATH_MAXLEN];

	if (!ds_ctx)
		return -1;

	nb_node = nb_node_find(xpath);

	dnode = yang_dnode_get(ds_ctx->config_ds
				       ? ds_ctx->root.cfg_root->dnode
				       : ds_ctx->root.dnode_root,
			       xpath);

	if (!dnode)
		/*
		 * Return a special error code so the caller can choose
		 * whether to ignore it or not.
		 */
		return NB_ERR_NOT_FOUND;
	/* destroy dependant */
	if (nb_node && nb_node->dep_cbs.get_dependant_xpath) {
		dep_xpath[0] = '\0';
		nb_node->dep_cbs.get_dependant_xpath(dnode, dep_xpath);

		dep_dnode = yang_dnode_get(
			ds_ctx->config_ds ? ds_ctx->root.cfg_root->dnode
					  : ds_ctx->root.dnode_root,
			dep_xpath);
		if (dep_dnode)
			lyd_free_tree(dep_dnode);
	}
	lyd_free_tree(dnode);

	return 0;
}

int mgmt_ds_iter_data(enum mgmt_ds_id ds_id, struct nb_config *root, const char *base_xpath,
		      void (*mgmt_ds_node_iter_fn)(const char *xpath, struct lyd_node *node,
						   struct nb_node *nb_node, void *ctx),
		      void *ctx)
{
	int ret = 0;
	char xpath[MGMTD_MAX_XPATH_LEN];
	struct lyd_node *base_dnode = NULL;
	struct lyd_node *node;

	if (!root)
		return -1;

	xpath[0] = '\0';
	strlcpy(xpath, base_xpath, sizeof(xpath));
	mgmt_remove_trailing_separator(xpath, '/');

	/*
	 * mgmt_ds_iter_data is the only user of mgmt_walk_ds_nodes other than
	 * mgmt_walk_ds_nodes itself, so we can modify the API if we would like.
	 * Oper-state should be kept in mind though for the prefix walk
	 */

	_dbg(" -- START DS walk for DSid: %d", ds_id);

	/* If the base_xpath is empty then crawl the sibblings */
	if (xpath[0] == 0) {
		base_dnode = root->dnode;

		/* get first top-level sibling */
		while (base_dnode->parent)
			base_dnode = lyd_parent(base_dnode);

		while (base_dnode->prev->next)
			base_dnode = base_dnode->prev;

		LY_LIST_FOR (base_dnode, node) {
			ret = mgmt_walk_ds_nodes(root, xpath, node,
						 mgmt_ds_node_iter_fn, ctx);
		}
	} else
		ret = mgmt_walk_ds_nodes(root, xpath, base_dnode,
					 mgmt_ds_node_iter_fn, ctx);

	return ret;
}

void mgmt_ds_dump_tree(struct vty *vty, struct mgmt_ds_ctx *ds_ctx,
		       const char *xpath, FILE *f, LYD_FORMAT format)
{
	struct ly_out *out = NULL;
	char *str = NULL;
	char base_xpath[MGMTD_MAX_XPATH_LEN];

	if (!ds_ctx) {
		vty_out(vty, "    >>>>> Datastore Not Initialized!\n");
		return;
	}

	base_xpath[0] = '\0';
	if (xpath) {
		strlcpy(base_xpath, xpath, MGMTD_MAX_XPATH_LEN);
		mgmt_remove_trailing_separator(base_xpath, '/');
	}

	if (f)
		ly_out_new_file(f, &out);
	else
		ly_out_new_memory(&str, 0, &out);

	mgmt_ds_dump_in_memory(ds_ctx, base_xpath, format, out);

	if (!f)
		vty_out(vty, "%s\n", str);

	ly_out_free(out, NULL, 0);
	free(str);
}

void mgmt_ds_status_write_one(struct vty *vty, struct mgmt_ds_ctx *ds_ctx)
{
	enum cli_engine engine;
	uint64_t session_id;
	bool init;

	if (!ds_ctx) {
		vty_out(vty, "    >>>>> Datastore Not Initialized!\n");
		return;
	}

	vty_out(vty, "  DS: %s\n", mgmt_ds_id2name(ds_ctx->ds_id));
	vty_out(vty, "    DS-Hndl: \t\t\t%p\n", ds_ctx);
	vty_out(vty, "    Config: \t\t\t%s\n",
		ds_ctx->config_ds ? "True" : "False");
	/* mgmtd holds running for the first configurations: session 0 */
	init = ds_ctx->ds_id == MGMTD_DS_RUNNING && owner.init_readers;
	FOREACH_CLI_ENGINE (engine) {
		session_id = ds_ctx->config_ds ? mgmt_ds_holder(ds_ctx->ds_id, engine) : 0;
		vty_out(vty,
			"    Locked: \t\t\t%s Session-ID: %" PRIu64 " Txn-ID: %" PRIu64
			" Engine: %s\n",
			session_id || init || (ds_ctx->config_ds && owner.op.txn) ? "True"
										  : "False",
			session_id, ds_ctx->config_ds ? owner.op.txn : 0, cli_engine_name(engine));
	}
}

void mgmt_ds_status_write(struct vty *vty)
{
	vty_out(vty, "MGMTD Datastores\n");

	mgmt_ds_status_write_one(vty, mgmt_ds_mm->running_ds);

	mgmt_ds_status_write_one(vty, mgmt_ds_mm->candidate_ds);

	mgmt_ds_status_write_one(vty, mgmt_ds_mm->oper_ds);
}
