// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI: whole trees into the candidate.
 *
 *   edit <create|delete|merge|replace|remove> <xpath> [json|xml] [data]
 *               a YANG data tree at an xpath, as the NETCONF and RESTCONF
 *               edits do it
 *   edit move <xpath> <first|last|before <xpath>|after <xpath>>
 *               an entry of a list the user orders to another place
 *   load <merge|replace> <file>
 *               a JSON file, read by mgmtd
 *   rollback <slot>
 *               a record of mgmtd's commit history (show mgmt
 *               commit-history), slot 0 the newest
 *
 * Each changes the model-driven roots of the candidate and nothing else.
 * The user compares and commits as after any other change.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "model_driven.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_history.h"
#include "mgmtd/mgmt_mdcli.h"

/*
 * A change of the candidate, admitted by mgmt_owner: begin() keeps a copy,
 * end() tells mgmt_owner what the change changed. A change that failed, or
 * that changed the modules of the legacy CLI, is undone from the copy.
 */
static struct nb_config *change_begin(struct mdcli_session *s, bool replace, bool destructive)
{
	if (!mdcli_change_begin(s, replace, destructive))
		return NULL;
	return nb_config_dup(mdcli_candidate());
}

/* The end of a change that changed the engines changed, see mdcli_change_end() */
static int change_done(struct mdcli_session *s, unsigned int changed,
		       const struct nb_config *backup, const char *errmsg)
{
	bool stays = mdcli_change_end(s, !errmsg, changed, backup);

	if (errmsg)
		vty_out(s->vty, "%% %s\n", errmsg);
	return stays ? CMD_SUCCESS : CMD_WARNING;
}

static int change_end(struct mdcli_session *s, struct nb_config *backup, const char *errmsg)
{
	unsigned int changed = yang_dnode_engines_differ(backup->dnode, mdcli_candidate()->dnode);
	int ret = change_done(s, changed, backup, errmsg);

	nb_config_free(backup);
	return ret;
}

/*
 * edit
 */

/* The next word of args into out: white space ends it, except inside the
 * brackets and quotes of an xpath's predicates. False when there is none
 * or it does not fit.
 */
static bool next_word(const char **args, char *out, size_t size)
{
	const char *p = *args;
	size_t len = 0;
	char quote = 0;
	int depth = 0;

	while (isspace((unsigned char)*p))
		p++;
	for (; *p; p++) {
		if (quote) {
			if (*p == quote)
				quote = 0;
		} else if (*p == '\'' || *p == '"') {
			if (depth)
				quote = *p;
		} else if (*p == '[') {
			depth++;
		} else if (*p == ']') {
			depth--;
		} else if (!depth && isspace((unsigned char)*p)) {
			break;
		}
		if (len + 1 >= size)
			return false;
		out[len++] = *p;
	}
	out[len] = '\0';
	*args = p;
	return len > 0;
}

static const struct {
	const char *name;
	enum nb_operation op;
	bool data;
} edit_ops[] = {
	{ "create", NB_OP_CREATE_EXCL, true }, { "delete", NB_OP_DELETE, false },
	{ "merge", NB_OP_MODIFY, true },       { "replace", NB_OP_REPLACE, true },
	{ "remove", NB_OP_DESTROY, false },    { "move", NB_OP_MOVE, false },
};

/* The xpath must name a node below a model-driven root. */
static bool edit_xpath_ok(struct vty *vty, const char *xpath)
{
	enum cli_engine engine;
	char root[256];

	if (!yang_xpath_engine(xpath, &engine)) {
		vty_out(vty, "%% edit needs the xpath of a node below a model-driven root: %s\n",
			xpath);
		return false;
	}
	if (engine != CLI_ENGINE_MD) {
		vty_out(vty, "%% %s is not model-driven, the legacy CLI configures it\n",
			yang_xpath_top_name(xpath, root, sizeof(root)));
		return false;
	}
	return true;
}

/*
 * create names the parent of its data. A list path without its key values
 * names the list instead: the entry goes below the list's parent, the root
 * for a root list, and the data must be one entry of that list and nothing
 * else. *parent is the xpath the edit takes, xpath itself for any other
 * path. False, with a message, for data that is not one entry.
 */
static bool create_parent(struct vty *vty, const char *xpath, LYD_FORMAT format, const char *data,
			  char *parent, size_t size)
{
	struct lyd_node *scratch = NULL, *at = NULL, *first = NULL;
	const struct lyd_node *n;
	const struct lysc_node *list;
	char errmsg[BUFSIZ], name[XPATH_MAXLEN];
	unsigned int entries = 0, others = 0;
	struct ly_in *in = NULL;
	LY_ERR err;

	strlcpy(parent, xpath, size);
	if (xpath[strlen(xpath) - 1] == ']')
		return true;
	list = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	if (!list || list->nodetype != LYS_LIST)
		return true;
	if (yang_xpath_pop_node(parent) || !parent[0])
		strlcpy(parent, "/", size);

	err = parent[1] ? yang_new_path2(NULL, ly_native_ctx, parent, NULL, 0, 0, &scratch, &at)
			: LY_SUCCESS;
	if (!err)
		err = ly_in_new_memory(data, &in);
	if (!err)
		err = yang_lyd_parse_data(ly_native_ctx, at, in, format,
					  LYD_PARSE_ONLY | LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
					  0, &first);
	ly_in_free(in, 0);
	if (err) {
		vty_out(vty, "%% %s\n", yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		lyd_free_all(scratch ?: first);
		return false;
	}
	/* below a parent its keys are no data of the edit */
	LY_LIST_FOR (at ? lyd_child(at) : lyd_first_sibling(first), n) {
		if (at && lysc_is_key(n->schema))
			continue;
		if (n->schema == list)
			entries++;
		else
			others++;
	}
	lyd_free_all(scratch ?: first);
	if (entries == 1 && !others)
		return true;
	lysc_path(list, LYSC_PATH_DATA, name, sizeof(name));
	vty_out(vty, "%% edit create of %s takes one entry of it\n", name + 1);
	return false;
}

/* Whether xpath names one entry of a list or leaf-list the user orders. */
static bool edit_move_xpath_ok(struct vty *vty, const char *xpath)
{
	const struct lysc_node *snode;

	if (!edit_xpath_ok(vty, xpath))
		return false;
	snode = lys_find_path(ly_native_ctx, NULL, xpath, 0);
	if (snode && lysc_is_userordered(snode) && xpath[strlen(xpath) - 1] == ']')
		return true;
	vty_out(vty, "%% %s is no entry of a list the user orders\n", xpath);
	return false;
}

/*
 * edit move: RFC 8072's operation of that name (section 2.5). args is what
 * follows the xpath of the entry: its place, with the xpath of the entry it
 * is counted from.
 */
static int edit_move(struct mdcli_session *s, const char *xpath, const char *args)
{
	char word[16], anchor[XPATH_MAXLEN];
	enum nb_move_place place;
	bool counted, ok;

	ok = next_word(&args, word, sizeof(word)) && mdcli_move_place(word, &place);
	counted = ok && (place == NB_MOVE_BEFORE || place == NB_MOVE_AFTER);
	if (counted)
		ok = next_word(&args, anchor, sizeof(anchor));
	while (isspace((unsigned char)*args))
		args++;
	if (!ok || *args) {
		vty_out(s->vty, "%% edit move XPATH first|last|before XPATH|after XPATH\n");
		return CMD_WARNING;
	}
	if (!mdcli_may_change(s) || !edit_move_xpath_ok(s->vty, xpath) ||
	    (counted && !edit_move_xpath_ok(s->vty, anchor)))
		return CMD_WARNING;
	return mdcli_move_entry(s, xpath, xpath, place, counted ? anchor : NULL,
				counted ? anchor : NULL);
}

int mdcli_cmd_edit(struct mdcli_session *s, const char *args)
{
	char word[16], xpath[XPATH_MAXLEN], at[XPATH_MAXLEN];
	LYD_FORMAT format = LYD_JSON;
	const char *data, *rest;
	struct mgmt_ds_edit edit;
	char errmsg[BUFSIZ] = "";
	size_t k;
	int ret;

	if (!next_word(&args, word, sizeof(word))) {
		vty_out(s->vty,
			"%% edit create|delete|merge|replace|remove XPATH [json|xml] [DATA]\n"
			"%% edit move XPATH first|last|before XPATH|after XPATH\n");
		return CMD_WARNING;
	}
	for (k = 0; k < array_size(edit_ops); k++)
		if (!strcmp(word, edit_ops[k].name))
			break;
	if (k == array_size(edit_ops)) {
		vty_out(s->vty,
			"%% Unknown edit %s, the edits are create, delete, merge, replace, remove and move\n",
			word);
		return CMD_WARNING;
	}
	if (!next_word(&args, xpath, sizeof(xpath))) {
		vty_out(s->vty, "%% edit %s needs an xpath\n", edit_ops[k].name);
		return CMD_WARNING;
	}
	if (edit_ops[k].op == NB_OP_MOVE)
		return edit_move(s, xpath, args);

	rest = args;
	if (next_word(&rest, word, sizeof(word)) &&
	    (!strcmp(word, "json") || !strcmp(word, "xml"))) {
		format = word[0] == 'x' ? LYD_XML : LYD_JSON;
		args = rest;
	}
	while (isspace((unsigned char)*args))
		args++;
	data = args;

	if (edit_ops[k].data && !*data) {
		vty_out(s->vty, "%% edit %s needs data\n", edit_ops[k].name);
		return CMD_WARNING;
	}
	if (!edit_ops[k].data && *data) {
		vty_out(s->vty, "%% edit %s takes no data\n", edit_ops[k].name);
		return CMD_WARNING;
	}
	if (!mdcli_may_change(s) || !edit_xpath_ok(s->vty, xpath))
		return CMD_WARNING;
	strlcpy(at, xpath, sizeof(at));
	if (edit_ops[k].op == NB_OP_CREATE_EXCL &&
	    !create_parent(s->vty, xpath, format, data, at, sizeof(at)))
		return CMD_WARNING;

	if (!mdcli_change_begin(s, false, false))
		return CMD_WARNING;
	edit = (struct mgmt_ds_edit){
		.op = edit_ops[k].op,
		.format = format,
		.xpath = at,
		.data = data,
	};
	ret = mgmt_ds_edit_apply(&edit, errmsg, sizeof(errmsg));
	if (edit.outside[0])
		snprintfrr(errmsg, sizeof(errmsg),
			   "The data holds configuration of %s, which is not model-driven, the legacy CLI configures it",
			   edit.outside);
	else if (ret == NB_OK || ret == NB_ERR_NO_CHANGES)
		errmsg[0] = '\0';
	else if (!errmsg[0])
		strlcpy(errmsg, "The edit failed", sizeof(errmsg));
	ret = change_done(s, edit.changed, edit.backup, errmsg[0] ? errmsg : NULL);
	if (edit.backup)
		nb_config_free(edit.backup);
	return ret;
}

/*
 * load
 */

static char *read_file(struct vty *vty, const char *path, size_t *lenp)
{
	char *data;
	FILE *fp;

	fp = fopen(path, "r");
	if (!fp) {
		vty_out(vty, "%% Cannot read %s: %s\n", path, safe_strerror(errno));
		return NULL;
	}
	data = yang_config_read(fp, lenp);
	if (!data)
		vty_out(vty, "%% Cannot read %s: %s\n", path, safe_strerror(errno));
	fclose(fp);
	return data;
}

int mdcli_cmd_load(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	struct nb_config *candidate = mdcli_candidate(), *backup;
	struct lyd_node *tree;
	char errmsg[BUFSIZ];
	bool merge;
	char *data;
	size_t len;
	int ret;

	if (n != 2 || w[0].quoted || (strcmp(w[0].s, "merge") && strcmp(w[0].s, "replace"))) {
		vty_out(s->vty, "%% load merge|replace FILE\n");
		return CMD_WARNING;
	}
	merge = w[0].s[0] == 'm';
	if (!mdcli_may_change(s))
		return CMD_WARNING;

	data = read_file(s->vty, w[1].s, &len);
	if (!data)
		return CMD_WARNING;
	ret = mgmt_md_config_parse(data, len, w[1].s, &tree, errmsg, sizeof(errmsg));
	XFREE(MTYPE_TMP, data);
	if (ret) {
		vty_out(s->vty, "%% %s\n", errmsg);
		return CMD_WARNING;
	}

	/* a replace takes the pending changes: refused on a candidate with some */
	backup = change_begin(s, !merge, !merge);
	if (!backup) {
		lyd_free_all(tree);
		return CMD_WARNING;
	}
	if (!merge) {
		yang_dnode_replace_engine(&candidate->dnode, tree, CLI_ENGINE_MD);
	} else if (tree) {
		/* a destructive merge consumes tree, also when it fails */
		if (yang_config_merge(&candidate->dnode, tree, LYD_MERGE_DESTRUCT))
			return change_end(s, backup,
					  yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		if (lyd_new_implicit_all(&candidate->dnode, ly_native_ctx, LYD_IMPLICIT_NO_STATE,
					 NULL))
			return change_end(s, backup,
					  yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
	}
	return change_end(s, backup, NULL);
}

/*
 * rollback
 */

int mdcli_cmd_rollback(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	struct nb_config *candidate = mdcli_candidate(), *backup;
	struct lyd_node *tree = NULL;
	const char *path, *cmtid;
	char errmsg[BUFSIZ], what[64];
	unsigned long slot;
	char *end;

	if (n != 1 || w[0].quoted || !isdigit((unsigned char)w[0].s[0])) {
		vty_out(s->vty, "%% rollback SLOT, show mgmt commit-history lists the slots\n");
		return CMD_WARNING;
	}
	slot = strtoul(w[0].s, &end, 10);
	path = *end ? NULL : mgmt_history_record_file(slot, &cmtid);
	if (!path) {
		vty_out(s->vty,
			"%% There is no commit in slot %s, show mgmt commit-history lists them\n",
			w[0].s);
		return CMD_WARNING;
	}
	if (!mdcli_may_change(s))
		return CMD_WARNING;

	/* the record holds the modules of every engine */
	if (lyd_parse_data_path(ly_native_ctx, path, LYD_JSON,
				LYD_PARSE_ONLY | LYD_PARSE_STRICT | LYD_PARSE_NO_STATE, 0, &tree)) {
		lyd_free_all(tree);
		vty_out(s->vty, "%% The commit %s does not parse:\n%s\n", cmtid,
			yang_print_errors(ly_native_ctx, errmsg, sizeof(errmsg)));
		return CMD_WARNING;
	}
	snprintfrr(what, sizeof(what), "The commit %s", cmtid);
	if (yang_config_holds_attribute(tree, what, errmsg, sizeof(errmsg))) {
		lyd_free_all(tree);
		vty_out(s->vty, "%% %s\n", errmsg);
		return CMD_WARNING;
	}

	/* it replaces the pending changes: refused on a candidate with some */
	backup = change_begin(s, true, true);
	if (!backup) {
		lyd_free_all(tree);
		return CMD_WARNING;
	}
	/* a record has no defaults */
	yang_dnode_replace_engine(&candidate->dnode, yang_dnode_dup_engine(tree, CLI_ENGINE_MD),
				  CLI_ENGINE_MD);
	lyd_free_all(tree);
	return change_end(s, backup, NULL);
}
