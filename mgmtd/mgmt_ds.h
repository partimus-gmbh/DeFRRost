// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * MGMTD Datastores
 *
 * Copyright (C) 2021  Vmware, Inc.
 *		       Pushpasis Sarkar <spushpasis@vmware.com>
 */

#ifndef _FRR_MGMTD_DS_H_
#define _FRR_MGMTD_DS_H_

#include "mgmt_fe_client.h"
#include "northbound.h"
#include "mgmt_defines.h"

#include "mgmtd/mgmt_be_adapter.h"
#include "mgmtd/mgmt_fe_adapter.h"
#include "mgmtd/mgmt_edit_way.h"
#include "mgmtd/mgmt_owner.h"

#define MGMTD_MAX_NUM_DSNODES_PER_BATCH 128

#define MGMTD_DS_NAME_MAX_LEN 32
#define MGMTD_DS_NAME_NONE "none"
#define MGMTD_DS_NAME_RUNNING "running"
#define MGMTD_DS_NAME_CANDIDATE "candidate"
#define MGMTD_DS_NAME_OPERATIONAL "operational"

#define FOREACH_MGMTD_DS_ID(id)                                                \
	for ((id) = MGMTD_DS_NONE; (id) < MGMTD_DS_MAX_ID; (id)++)

#define MGMTD_MAX_COMMIT_LIST 10

#define MGMTD_COMMIT_FILE_PATH(id)   "%s/commit-%s.json", frr_libstatedir, id
#define MGMTD_COMMIT_INDEX_FILE_PATH "%s/commit-index.dat", frr_libstatedir

extern struct nb_config *running_config;

struct mgmt_master;
struct mgmt_ds_ctx;

/***************************************************************
 * Global data exported
 ***************************************************************/

extern const char *mgmt_ds_names[MGMTD_DS_MAX_ID + 1];

/*
 * Convert datastore ID to datastore name.
 *
 * id
 *    Datastore ID.
 *
 * Returns:
 *    Datastore name.
 */
static inline const char *mgmt_ds_id2name(enum mgmt_ds_id id)
{
	if (id > MGMTD_DS_MAX_ID)
		id = MGMTD_DS_MAX_ID;
	return mgmt_ds_names[id];
}

/*
 * Convert datastore name to datastore ID.
 *
 * id
 *    Datastore name.
 *
 * Returns:
 *    Datastore ID.
 */
static inline enum mgmt_ds_id mgmt_ds_name2id(const char *name)
{
	enum mgmt_ds_id id;

	FOREACH_MGMTD_DS_ID (id) {
		if (!strncmp(mgmt_ds_names[id], name, MGMTD_DS_NAME_MAX_LEN))
			return id;
	}

	return MGMTD_DS_NONE;
}

/*
 * Convert datastore ID to datastore name.
 *
 * similar to above function.
 */
static inline enum mgmt_ds_id mgmt_get_ds_id_by_name(const char *ds_name)
{
	if (!strncmp(ds_name, "candidate", sizeof("candidate")))
		return MGMTD_DS_CANDIDATE;
	else if (!strncmp(ds_name, "running", sizeof("running")))
		return MGMTD_DS_RUNNING;
	else if (!strncmp(ds_name, "operational", sizeof("operational")))
		return MGMTD_DS_OPERATIONAL;
	return MGMTD_DS_NONE;
}

/*
 * Appends trail wildcard '/' '*' to a given xpath.
 *
 * xpath
 *     YANG xpath.
 *
 * path_len
 *     xpath length.
 */
static inline void mgmt_xpath_append_trail_wildcard(char *xpath,
						    size_t *xpath_len)
{
	if (!xpath || !xpath_len)
		return;

	if (!*xpath_len)
		*xpath_len = strlen(xpath);

	if (*xpath_len > 2 && *xpath_len < MGMTD_MAX_XPATH_LEN - 2) {
		if (xpath[*xpath_len - 1] == '/') {
			xpath[*xpath_len] = '*';
			xpath[*xpath_len + 1] = 0;
			(*xpath_len)++;
		} else if (xpath[*xpath_len - 1] != '*') {
			xpath[*xpath_len] = '/';
			xpath[*xpath_len + 1] = '*';
			xpath[*xpath_len + 2] = 0;
			(*xpath_len) += 2;
		}
	}
}

/*
 * Removes trail wildcard '/' '*' from a given xpath.
 *
 * xpath
 *     YANG xpath.
 *
 * path_len
 *     xpath length.
 */
static inline void mgmt_xpath_remove_trail_wildcard(char *xpath,
						    size_t *xpath_len)
{
	if (!xpath || !xpath_len)
		return;

	if (!*xpath_len)
		*xpath_len = strlen(xpath);

	if (*xpath_len > 2 && xpath[*xpath_len - 2] == '/'
	    && xpath[*xpath_len - 1] == '*') {
		xpath[*xpath_len - 2] = 0;
		(*xpath_len) -= 2;
	}
}

/* Initialise datastore */
extern int mgmt_ds_init(struct mgmt_master *cm);

/* Destroy datastore */
extern void mgmt_ds_destroy(void);

/*
 * Get datastore handler by ID
 *
 * mm
 *    Management master structure.
 *
 * ds_id
 *    Datastore ID.
 *
 * Returns:
 *    Datastore context (Holds info about ID, lock, root node etc).
 */
extern struct mgmt_ds_ctx *mgmt_ds_get_ctx_by_id(struct mgmt_master *mm, enum mgmt_ds_id ds_id);

/*
 * Check if a given datastore is config ds
 */
extern bool mgmt_ds_is_config(struct mgmt_ds_ctx *ds_ctx);

/*
 * Who may write the candidate and running: one owner, mgmt_owner (mgmtd/mgmt_owner.h).
 * Every writer asks it before it changes them and tells it the end of what
 * it started. The step logs the event and its answer: a refusal for a fault
 * of the caller's protocol aborts. The caller does the effects of the answer
 * on the data (mgmt_ds_owner_apply()).
 */
extern void mgmt_ds_owner_step(const struct mgmt_owner_event *event,
			       struct mgmt_owner_answer *answer,
			       struct mgmt_owner_effects *effects);

/*
 * The effects of mgmt_owner's answer on the data, in their order: the op's
 * target into the candidate and into running (a commit record if record),
 * running over the candidate after an abort, the backup of an edit, running
 * over the candidate after a failure. A caller that passes no effects to
 * mgmt_ds_owner_step() expects none on the data. target and backup are
 * what the operation has: the owner asks for no effect without them.
 * Where target becomes running, running has its tree afterwards and target
 * has none. Else target keeps it. The caller frees target in both cases.
 */
extern void mgmt_ds_owner_apply(const struct mgmt_owner_effects *effects, struct nb_config *target,
				bool record, const struct nb_config *backup);
extern const struct mgmt_owner *mgmt_ds_owner(void);

/*
 * Whether the model-driven part of the candidate may differ from running's:
 * the owner's mark, no comparison. For what is shown, not for a decision.
 */
extern bool mgmt_ds_md_candidate_may_differ(void);

/*
 * The engines of @engines (CLI_ENGINE_BIT) whose part of the candidate
 * differs from running's, for a decision that needs the real difference.
 * An engine's trees are compared (implicit defaults left out) only while
 * the owner's mark says they may differ; found equal, its mark is cleared.
 * Not between an edit and its end.
 */
extern unsigned int mgmt_ds_candidate_differs(unsigned int engines);

/* mgmt_ds_candidate_differs() of the model-driven engine */
extern bool mgmt_ds_md_candidate_differs(void);

/*
 * The data an exact read of xpath in tree gives: the one node it selects
 * or, when it selects several (the entries of a list path without keys),
 * yang_dnode_select()'s copy of them with their parents in *copy, which
 * the caller frees. NULL for none.
 */
extern struct lyd_node *mgmt_ds_exact_data(struct lyd_node *tree, const char *xpath,
					   struct lyd_node **copy);

/* An edit of the candidate by an XPath, admitted by mgmt_owner. */
struct mgmt_ds_edit {
	enum nb_operation op;
	LYD_FORMAT format;
	const char *xpath;
	const char *data;
	/* the caller needs backup after the edit's end: an edit with its commit */
	bool backup_outlives;

	/* what mgmt_ds_edit_apply() answers */
	bool created;
	char xpath_created[XPATH_MAXLEN];
	/* the engines (CLI_ENGINE_BIT) for mgmt_owner's EDIT_DONE, see changed there */
	unsigned int changed;
	/*
	 * The candidate before the edit, the caller frees it. NULL when
	 * nothing will have to be put back.
	 */
	struct nb_config *backup;
	/* the first root of the data, as module:name, of an engine the edit
	 * is not admitted for: the edit is refused. Else empty.
	 */
	char outside[256];
};

/*
 * Make the edit, between mgmt_owner's admission and its EDIT_DONE. It goes
 * the way mgmt_edit_way.h decides. The result of nb_candidate_edit_tree(),
 * and NB_ERR for an edit that reaches outside the engines it is admitted
 * for. An edit that fails changes nothing.
 */
extern int mgmt_ds_edit_apply(struct mgmt_ds_edit *edit, char *errmsg, size_t errmsg_len);

/* mgmt_owner's name of a configuration datastore. */
extern enum mgmt_owner_ds mgmt_ds_owner_id(enum mgmt_ds_id ds_id);

/*
 * The session that holds the part of engine of the configuration datastore
 * ds_id, by its lock or for an operation. 0 when no session holds it.
 */
extern uint64_t mgmt_ds_holder(enum mgmt_ds_id ds_id, enum cli_engine engine);

/*
 * The holder an answer of mgmt_owner names, as text for a refusal: "session
 * 7", "the load txn-id 3 of session 7", "mgmtd for the initial configuration
 * of a backend". NULL when the answer names nobody.
 */
extern const char *mgmt_ds_holder_text(const struct mgmt_owner_answer *answer, char *buf,
				       size_t size);

/* The datastore of the cell an answer names held: dflt when it names no cell. */
extern enum mgmt_ds_id mgmt_ds_holder_ds(const struct mgmt_owner_answer *answer,
					 enum mgmt_ds_id dflt);

/*
 * Fetch northbound configuration for a given datastore context.
 */
extern struct nb_config *mgmt_ds_get_nb_config(struct mgmt_ds_ctx *ds_ctx);

/*
 * Give a config datastore the tree of config itself, and record running in the
 * commit history if updt_cmt_rec. The datastore has the tree afterwards, config
 * has none (nb_config_take()) and is still its owner's to free.
 */
extern void mgmt_ds_set_config(struct mgmt_ds_ctx *ds_ctx, struct nb_config *config,
			       bool updt_cmt_rec);

/*
 * Replace the modules of the engines in the set engines (CLI_ENGINE_BIT) of a
 * config datastore with those of src.
 */
extern void mgmt_ds_copy_engines(struct mgmt_ds_ctx *dst, const struct nb_config *src,
				 unsigned int engines);


/*
 * Find YANG data node given a datastore handle YANG xpath.
 */
extern struct lyd_node *
mgmt_ds_find_data_node_by_xpath(struct mgmt_ds_ctx *ds_ctx,
				const char *xpath);

/*
 * Delete YANG data node given a datastore handle and YANG xpath.
 */
extern int mgmt_ds_delete_data_nodes(struct mgmt_ds_ctx *ds_ctx,
				     const char *xpath);

/*
 * Iterate over datastore data.
 *
 * ds_id
 *    Datastore ID..
 *
 * root
 *    The root of the tree to iterate over.
 *
 * base_xpath
 *    Base YANG xpath from where needs to be iterated.
 *
 * iter_fn
 *    function that will be called during each iteration.
 *
 * ctx
 *    User defined opaque value normally used to pass
 *    reference to some user private context that will
 *    be passed to the iterator function provided in
 *    'iter_fn'.
 *
 * Returns:
 *    0 on success, -1 on failure.
 */
extern int mgmt_ds_iter_data(enum mgmt_ds_id ds_id, struct nb_config *root, const char *base_xpath,
			     void (*mgmt_ds_node_iter_fn)(const char *xpath, struct lyd_node *node,
							  struct nb_node *nb_node, void *ctx),
			     void *ctx);

/*
 * Dump the data tree to a file with JSON/XML format.
 *
 * vty
 *    VTY context.
 *
 * ds_ctx
 *    Datastore context.
 *
 * xpath
 *    Base YANG xpath from where data needs to be dumped.
 *
 * f
 *    File pointer to where data to be dumped.
 *
 * format
 *    JSON/XML
 */
extern void mgmt_ds_dump_tree(struct vty *vty, struct mgmt_ds_ctx *ds_ctx,
			      const char *xpath, FILE *f, LYD_FORMAT format);

/*
 * Dump the complete data tree to a file with JSON format.
 *
 * file_name
 *    File path to where data to be dumped.
 *
 * ds
 *    Datastore context.
 *
 * Returns:
 *    0 on success, -1 on failure.
 */
extern int mgmt_ds_dump_ds_to_file(char *file_name,
				   struct mgmt_ds_ctx *ds_ctx);

/*
 * Dump information about specific datastore.
 */
extern void mgmt_ds_status_write_one(struct vty *vty,
				     struct mgmt_ds_ctx *ds_ctx);

/*
 * Dump information about all the datastores.
 */
extern void mgmt_ds_status_write(struct vty *vty);

#endif /* _FRR_MGMTD_DS_H_ */
