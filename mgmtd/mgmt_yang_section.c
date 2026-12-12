// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The YANG section of the configuration file.
 *
 * "write terminal" and "write file" end with the line "yang-config json"
 * and the running configuration of the model-driven modules as JSON,
 * explicit values only. Without model-driven configuration there is no
 * section, so such a configuration prints as it did before the section
 * existed.
 *
 * Loading merges the section into the configuration of the model-driven
 * modules, or replaces it with the section (startup, frr-reload; the
 * sections of the per-daemon files of one start add up), after the
 * text part is applied, in a commit of its own: a section that does not
 * parse or does not validate changes nothing and the text part stays. A
 * file without a section leaves the model-driven modules alone. While a
 * global MD-CLI session has changes in the candidate that are not committed,
 * the section is refused.
 *
 * Two ways in:
 * - the integrated configuration: vtysh -b and -f read the file, send the
 *   section in base64 chunks (XFRR_yang_section_data) and ask mgmtd to load
 *   it (XFRR_yang_section_load). mgmtd may not be able to read the file
 *   itself, as it runs as the frr user. vtysh does that before it leaves
 *   the configuration mode, while the file holds the legacy CLI's locks
 *   ("configure terminal file-lock"): the initial configuration of a
 *   backend needs the locks of every engine, so it cannot take running
 *   between the text part and the section.
 * - mgmtd's own file in the per-daemon configuration, read at startup.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "base64.h"
#include "command.h"
#include "model_driven.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_memory.h"

#define SECTION "The YANG section"

static int yang_section_write(struct vty *vty)
{
	struct lyd_node *root;
	char *json = NULL;
	size_t len;

	root = yang_dnode_dup_engine(running_config->dnode, CLI_ENGINE_MD);
	/*
	 * Printing a valid tree to memory fails only when memory does: a
	 * configuration written without its section would lose the
	 * model-driven configuration at the next start, so mgmtd stops as on
	 * any other allocation failure.
	 */
	if (root) {
		LY_ERR err = lyd_print_mem(&json, root, LYD_JSON,
					   LYD_PRINT_SIBLINGS | LYD_PRINT_WD_EXPLICIT);

		assert(!err);
	}
	lyd_free_all(root);

	len = json ? strlen(json) : 0;
	while (len && isspace((unsigned char)json[len - 1]))
		len--;

	/* a tree without an explicit value prints as nothing or as "{\n}" */
	if (len && memchr(json, '"', len))
		vty_out(vty, "%s\n%.*s\n", YANG_CONFIG_SECTION_DIVIDER, (int)len, json);

	free(json);
	return 0;
}

/*
 * A value marked as a default (RFC 6243's annotation, which the parser
 * turns into libyang's default flag) is what the schema or the profile
 * gives where nothing is set, as get-data with tagged defaults shows it: no
 * configuration. Taken, it would be a value to mgmtd and a reset to its
 * backends, and a value shown for an unset profile leaf would stay when the
 * profile changes. The first such value of tree, NULL where there is none.
 * Only a value counts: libyang marks a non-presence container whose
 * children are all defaults too, an empty one among them.
 */
static const struct lyd_node *default_marked(const struct lyd_node *tree)
{
	const struct lyd_node *top, *node;

	LY_LIST_FOR (tree, top) {
		LYD_TREE_DFS_BEGIN (top, node) {
			if ((node->schema->nodetype & LYD_NODE_TERM) &&
			    ((node->flags & LYD_DEFAULT) ||
			     lyd_find_meta(node->meta, NULL, "ietf-netconf-with-defaults:default")))
				return node;
			LYD_TREE_DFS_END(top, node);
		}
	}
	return NULL;
}

int mgmt_md_config_parse(const char *data, size_t len, const char *what, struct lyd_node **tree,
			 char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *node;
	char buf[BUFSIZ];

	*tree = NULL;
	/* a NUL byte would end the data early, the rest unseen */
	if (memchr(data, '\0', len)) {
		snprintfrr(errmsg, errmsg_len, "%s holds a NUL byte", what);
		return -1;
	}
	/* no data is no configuration, libyang refuses an empty document */
	while (yang_config_json_ws(*data))
		data++;
	if (!*data)
		return 0;
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON,
			       LYD_PARSE_ONLY | LYD_PARSE_STRICT | LYD_PARSE_NO_STATE, 0, tree)) {
		snprintfrr(errmsg, errmsg_len, "%s does not parse:\n%s", what,
			   yang_print_errors(ly_native_ctx, buf, sizeof(buf)));
		lyd_free_all(*tree);
		*tree = NULL;
		return -1;
	}

	LY_LIST_FOR (*tree, node) {
		if (yang_dnode_engine(node) == CLI_ENGINE_MD)
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "%s holds configuration of %s, which is not model-driven", what,
			   lyd_owner_module(node)->name);
		lyd_free_all(*tree);
		*tree = NULL;
		return -1;
	}

	node = default_marked(*tree);
	if (node) {
		snprintfrr(errmsg, errmsg_len,
			   "%s holds the default of %s, which is not configuration", what,
			   lyd_path(node, LYD_PATH_STD, buf, sizeof(buf)));
		lyd_free_all(*tree);
		*tree = NULL;
		return -1;
	}
	return 0;
}

/*
 * The section that XFRR_yang_section_data gathered, parsed and printed back as
 * "write" prints running: frr-reload compares a file's section with running
 * in this one form, which only the schema gives (an identity named with or
 * without its module, numbers and lists as libyang keeps them). Nothing is
 * loaded. "{}" for a section without data.
 */
DEFUN_HIDDEN(yang_section_print, yang_section_print_cmd,
	     "XFRR_yang_section_print",
	     "Print the YANG section sent before in the form of the running configuration\n")
{
	struct lyd_node *tree;
	char errmsg[BUFSIZ];
	char *json = NULL;
	int ret;

	ret = mgmt_md_config_parse(vty->mgmt_yang_section ? vty->mgmt_yang_section : "",
				   vty->mgmt_yang_section_len, SECTION, &tree, errmsg,
				   sizeof(errmsg));
	mgmt_yang_section_free(vty);
	if (ret) {
		vty_out(vty, "%% %s\n", errmsg);
		return CMD_WARNING;
	}
	if (tree &&
	    lyd_print_mem(&json, tree, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_WD_EXPLICIT)) {
		lyd_free_all(tree);
		vty_out(vty, "%% %s could not be printed\n", SECTION);
		return CMD_WARNING;
	}
	lyd_free_all(tree);
	vty_out(vty, "%s\n", json && memchr(json, '"', strlen(json)) ? json : "{}");
	free(json);
	return CMD_SUCCESS;
}

void mgmt_yang_section_free(struct vty *vty)
{
	XFREE(MTYPE_MGMTD, vty->mgmt_yang_section);
	vty->mgmt_yang_section_len = 0;
}

DEFUN_HIDDEN(yang_section_data, yang_section_data_cmd,
	     "XFRR_yang_section_data WORD",
	     "Part of the YANG section of a configuration file\n"
	     "The part, base64 encoded\n")
{
	const char *code = argv[1]->arg;
	size_t clen = strlen(code);
	struct base64_decodestate state;
	int n;

	vty->mgmt_yang_section = XREALLOC(MTYPE_MGMTD, vty->mgmt_yang_section,
					  vty->mgmt_yang_section_len + clen + 1);
	base64_init_decodestate(&state);
	n = base64_decode_block(code, clen, vty->mgmt_yang_section + vty->mgmt_yang_section_len,
				&state);
	vty->mgmt_yang_section_len += n;
	vty->mgmt_yang_section[vty->mgmt_yang_section_len] = '\0';
	return CMD_SUCCESS;
}

/* dst with a copy of src merged into it, -1 when it does not merge */
static int merge_copy(struct lyd_node **dst, const struct lyd_node *src)
{
	if (!src)
		return 0;
	return yang_config_merge(dst, yang_dnode_dup(src), LYD_MERGE_DESTRUCT) ? -1 : 0;
}

DEFUN_HIDDEN(yang_section_load, yang_section_load_cmd,
	     "XFRR_yang_section_load [replace]",
	     "Load the YANG section of a configuration file\n"
	     "Replace the model-driven configuration instead of merging into it\n")
{
	bool replace = argc > 1;
	struct nb_config *candidate;
	struct lyd_node *tree, *target;
	char errmsg[BUFSIZ];
	int ret;

	ret = mgmt_md_config_parse(vty->mgmt_yang_section ? vty->mgmt_yang_section : "",
				   vty->mgmt_yang_section_len, SECTION, &tree, errmsg,
				   sizeof(errmsg));
	mgmt_yang_section_free(vty);
	if (ret) {
		vty_out(vty, "%% %s\n", errmsg);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (vty_mgmt_lock_for_change(vty, CLI_ENGINE_MD)) {
		lyd_free_all(tree);
		return CMD_WARNING_CONFIG_FAILED;
	}

	/*
	 * The load commits the whole model-driven part of the candidate. Changes
	 * a global MD-CLI session has not committed would go along, or be lost
	 * when the load fails: the load waits until they are committed or
	 * discarded.
	 */
	candidate = mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	if (yang_dnode_engines_differ(candidate->dnode, running_config->dnode) &
	    CLI_ENGINE_BIT(CLI_ENGINE_MD)) {
		vty_out(vty,
			"%% The candidate holds model-driven changes that are not committed, commit or discard them and load the file again\n");
		ret = -1;
	}

	/* what running becomes: running with the section merged in, or the section */
	target = NULL;
	if (!ret && replace) {
		target = tree;
	} else if (!ret) {
		target = yang_dnode_dup_engine(running_config->dnode, CLI_ENGINE_MD);
		if (merge_copy(&target, tree)) {
			vty_out(vty, "%% %s does not merge into the configuration\n", SECTION);
			ret = -1;
		}
	}
	if (!replace || ret)
		lyd_free_all(tree);
	if (ret) {
		if (target != tree)
			lyd_free_all(target);
		vty_mgmt_unlock_for_change(vty, CLI_ENGINE_MD);
		return CMD_WARNING_CONFIG_FAILED;
	}

	/*
	 * One commit of the model-driven modules, recorded in the commit
	 * history. A refusal puts running back over the candidate.
	 */
	yang_dnode_replace_engine(&candidate->dnode, target, CLI_ENGINE_MD);
	if (vty_mgmt_send_commit_config(vty, CLI_ENGINE_MD, VTY_MGMT_COMMIT_LOAD)) {
		yang_dnode_copy_engine(&candidate->dnode, running_config->dnode, CLI_ENGINE_MD);
		vty_mgmt_unlock_for_change(vty, CLI_ENGINE_MD);
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

/* Save a section that was not loaded next to the file it came from, so that
 * a later "write file" cannot lose it, behind the divider the file had.
 */
static void yang_section_save_rejected(const char *path, bool replace, const char *data, size_t len)
{
	char rejected[MAXPATHLEN];
	FILE *fp;

	snprintfrr(rejected, sizeof(rejected), "%s.yang-rejected", path);
	fp = fopen(rejected, "w");
	if (!fp) {
		zlog_err("Could not save the refused YANG section to %s: %s", rejected,
			 safe_strerror(errno));
		return;
	}
	fprintf(fp, "%s%s%s\n", YANG_CONFIG_SECTION_DIVIDER, replace ? " " : "",
		replace ? YANG_CONFIG_SECTION_REPLACE : "");
	if (fwrite(data, 1, len, fp) != len)
		zlog_err("Could not save the refused YANG section to %s", rejected);
	fclose(fp);
	zlog_err("The YANG section of %s was not loaded, it is saved in %s", path, rejected);
}

/*
 * The section of a per-daemon configuration file, fp at its first line. The
 * text part of the file is in vty's candidate and not committed yet: the
 * section goes into the same candidate when the result validates, so the
 * one commit at the end of the file applies both. The files of one start
 * describe one configuration together: the section merges into what the
 * files read before it gave, as their text does, and the start replaces
 * the model-driven configuration with the sum. A section that does not
 * validate is left out and saved next to the file. Whether the section went
 * into the candidate.
 */
bool mgmt_yang_section_read_file(struct vty *vty, FILE *fp, const char *path, bool replace)
{
	struct nb_context context = { .client = NB_CLIENT_CLI, .user = vty };
	struct nb_config *check;
	struct lyd_node *tree, *md;
	char errmsg[BUFSIZ] = "";
	char *data;
	size_t len;
	int ret;

	/* the file still has the section, a part of it would be no sidecar */
	data = yang_config_read(fp, &len);
	if (!data) {
		zlog_err("Could not read the YANG section of %s: %s", path, safe_strerror(errno));
		return false;
	}

	ret = mgmt_md_config_parse(data, len, SECTION, &tree, errmsg, sizeof(errmsg));
	if (!ret) {
		check = nb_config_dup(vty->candidate_config);
		md = yang_dnode_dup_engine(check->dnode, CLI_ENGINE_MD);
		ret = merge_copy(&md, tree);
		lyd_free_all(tree);
		if (ret) {
			snprintfrr(errmsg, sizeof(errmsg),
				   "%s does not merge into the sections read before it", SECTION);
			lyd_free_all(md);
			nb_config_free(check);
		} else {
			yang_dnode_replace_engine(&check->dnode, md, CLI_ENGINE_MD);
		}
	}
	if (!ret) {
		ret = nb_candidate_validate(&context, check, errmsg, sizeof(errmsg));
		if (ret == NB_OK)
			nb_config_replace(vty->candidate_config, check, false);
		else
			nb_config_free(check);
	}
	if (ret) {
		for (char *p = errmsg; *p; p++)
			if (*p == '\n')
				*p = ' ';
		zlog_err("%s: %s", path, errmsg);
		yang_section_save_rejected(path, replace, data, len);
	}
	XFREE(MTYPE_TMP, data);
	return !ret;
}

void mgmt_yang_section_init(void)
{
	hook_register(cmd_config_write_tail, yang_section_write);

	install_element(ENABLE_NODE, &yang_section_data_cmd);
	install_element(ENABLE_NODE, &yang_section_load_cmd);
	install_element(ENABLE_NODE, &yang_section_print_cmd);
	/* a file load sends its section before "end", under the file's lock */
	install_element(CONFIG_NODE, &yang_section_data_cmd);
	install_element(CONFIG_NODE, &yang_section_load_cmd);
}
