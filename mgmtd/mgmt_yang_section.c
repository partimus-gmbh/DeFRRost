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
 * modules, or replaces it with the section (startup, frr-reload), after the
 * text part is applied, in a commit of its own: a section that does not
 * parse or does not validate changes nothing and the text part stays. A
 * file without a section leaves the model-driven modules alone. Changes a
 * global MD-CLI session has not committed stay in the candidate and are not
 * committed with the section.
 *
 * Two ways in:
 * - the integrated configuration: vtysh -b and -f read the file, send the
 *   section in base64 chunks (XFRR_yang_section_data) and ask mgmtd to load
 *   it (XFRR_yang_section_load). mgmtd may not be able to read the file
 *   itself, as it runs as the frr user.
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
	if (root)
		lyd_print_mem(&json, root, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_WD_EXPLICIT);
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

int mgmt_md_config_parse(const char *data, const char *what, struct lyd_node **tree, char *errmsg,
			 size_t errmsg_len)
{
	const struct lyd_node *node;
	char buf[BUFSIZ];

	*tree = NULL;
	/* no data is no configuration, libyang refuses an empty document */
	while (isspace((unsigned char)*data))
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
	return 0;
}

void mgmt_yang_section_free(struct vty *vty)
{
	XFREE(MTYPE_MGMTD, vty->mgmt_yang_section);
	vty->mgmt_yang_section_len = 0;
	vty->mgmt_yang_section_loading = false;
	lyd_free_all(vty->mgmt_yang_section_before);
	vty->mgmt_yang_section_before = NULL;
	lyd_free_all(vty->mgmt_yang_section_after);
	vty->mgmt_yang_section_after = NULL;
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

static struct lyd_node *dup_all(const struct lyd_node *tree)
{
	struct lyd_node *dup = NULL;

	if (tree && lyd_dup_siblings(tree, NULL, LYD_DUP_RECURSIVE, &dup))
		return NULL;
	return dup;
}

/* dst with a copy of src merged into it, -1 when it does not merge */
static int merge_copy(struct lyd_node **dst, const struct lyd_node *src)
{
	struct lyd_node *dup = dup_all(src);

	if (dup && yang_config_merge(dst, dup, LYD_MERGE_DESTRUCT))
		return -1;
	return 0;
}

/*
 * The model-driven part of the candidate after a load of the section tree
 * that took, from before (the candidate's part) and run (running's part):
 * the changes not committed yet stay. A merge merges the section into the
 * candidate as into running, a replacement applies them to what running
 * becomes (target). NULL when there are none, the candidate then is what
 * running becomes. -1 when they do not fit.
 */
static int section_rebase(const struct lyd_node *before, const struct lyd_node *run,
			  const struct lyd_node *tree, const struct lyd_node *target, bool replace,
			  struct lyd_node **after)
{
	struct lyd_node *diff = NULL;
	int ret = 0;

	*after = NULL;
	if (!(yang_dnode_engines_differ(before, run) & CLI_ENGINE_BIT(CLI_ENGINE_MD)))
		return 0;

	if (!replace) {
		*after = dup_all(before);
		ret = merge_copy(after, tree);
	} else {
		*after = dup_all(target);
		if (lyd_diff_siblings(run, before, 0, &diff) ||
		    (diff && lyd_diff_apply_all(after, diff)))
			ret = -1;
		lyd_free_all(diff);
	}
	if (ret) {
		lyd_free_all(*after);
		*after = NULL;
	}
	return ret;
}

DEFUN_HIDDEN(yang_section_load, yang_section_load_cmd,
	     "XFRR_yang_section_load [replace]",
	     "Load the YANG section of a configuration file\n"
	     "Replace the model-driven configuration instead of merging into it\n")
{
	bool replace = argc > 1;
	struct nb_config *candidate;
	struct lyd_node *tree, *before, *run, *target, *after = NULL;
	char errmsg[BUFSIZ];
	int ret;

	ret = mgmt_md_config_parse(vty->mgmt_yang_section ? vty->mgmt_yang_section : "", SECTION,
				   &tree, errmsg, sizeof(errmsg));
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
	 * What running becomes: running's model-driven part with the section
	 * merged into it, or the section. It goes into the candidate for the
	 * commit, the changes a global MD-CLI session has not committed come
	 * back over it with the reply.
	 */
	candidate = mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	before = yang_dnode_dup_engine(candidate->dnode, CLI_ENGINE_MD);
	run = yang_dnode_dup_engine(running_config->dnode, CLI_ENGINE_MD);
	target = dup_all(replace ? tree : run);
	if (!replace && merge_copy(&target, tree)) {
		vty_out(vty, "%% %s does not merge into the configuration\n", SECTION);
		ret = -1;
	} else if (section_rebase(before, run, tree, target, replace, &after)) {
		vty_out(vty,
			"%% The changes a global MD-CLI session has not committed do not fit %s, commit or discard them first\n",
			SECTION);
		ret = -1;
	}
	lyd_free_all(tree);
	lyd_free_all(run);
	if (ret) {
		lyd_free_all(before);
		lyd_free_all(target);
		vty_mgmt_unlock_for_change(vty, CLI_ENGINE_MD);
		return CMD_WARNING_CONFIG_FAILED;
	}

	yang_dnode_replace_engine(&candidate->dnode, target, CLI_ENGINE_MD);
	vty->mgmt_yang_section_loading = true;
	vty->mgmt_yang_section_before = before;
	vty->mgmt_yang_section_after = after;

	/*
	 * One commit of the model-driven modules, recorded in the commit
	 * history. The reply puts the candidate's own changes back,
	 * mgmt_yang_section_commit_reply().
	 */
	if (vty_mgmt_send_commit_config(vty, CLI_ENGINE_MD, VTY_MGMT_COMMIT_LOAD)) {
		mgmt_yang_section_commit_reply(vty, false);
		vty_mgmt_unlock_for_change(vty, CLI_ENGINE_MD);
		return CMD_WARNING_CONFIG_FAILED;
	}
	return CMD_SUCCESS;
}

void mgmt_yang_section_commit_reply(struct vty *vty, bool success)
{
	struct nb_config *candidate;
	struct lyd_node **keep;

	if (!vty->mgmt_yang_section_loading)
		return;
	candidate = mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	keep = success ? &vty->mgmt_yang_section_after : &vty->mgmt_yang_section_before;
	if (!success || *keep) {
		yang_dnode_replace_engine(&candidate->dnode, *keep, CLI_ENGINE_MD);
		*keep = NULL;
	}
	mgmt_yang_section_free(vty);
}

/* Save a section that was not loaded next to the file it came from, so that
 * a later "write file" cannot lose it.
 */
static void yang_section_save_rejected(const char *path, const char *data, size_t len)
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
	fprintf(fp, "%s\n", YANG_CONFIG_SECTION_DIVIDER);
	if (fwrite(data, 1, len, fp) != len)
		zlog_err("Could not save the refused YANG section to %s", rejected);
	fclose(fp);
	zlog_err("The YANG section of %s was not loaded, it is saved in %s", path, rejected);
}

/*
 * The section of a per-daemon configuration file, fp at its first line. The
 * text part of the file is in vty's candidate and not committed yet: the
 * section goes into the same candidate when the result validates, so the
 * one commit at the end of the file applies both. A section that does not
 * validate is left out and saved next to the file.
 */
void mgmt_yang_section_read_file(struct vty *vty, FILE *fp, const char *path)
{
	struct nb_context context = { .client = NB_CLIENT_CLI, .user = vty };
	struct nb_config *check;
	struct lyd_node *tree;
	char errmsg[BUFSIZ] = "";
	char *data = NULL;
	size_t len = 0, size = 0, n;
	int ret;

	do {
		if (len + 4096 > size) {
			size = size * 2 + 4096;
			data = XREALLOC(MTYPE_TMP, data, size + 1);
		}
		n = fread(data + len, 1, size - len, fp);
		len += n;
	} while (n > 0);
	data[len] = '\0';

	ret = mgmt_md_config_parse(data, SECTION, &tree, errmsg, sizeof(errmsg));
	if (!ret) {
		check = nb_config_dup(vty->candidate_config);
		yang_dnode_replace_engine(&check->dnode, tree, CLI_ENGINE_MD);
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
		yang_section_save_rejected(path, data, len);
	}
	XFREE(MTYPE_TMP, data);
}

void mgmt_yang_section_init(void)
{
	hook_register(cmd_config_write_tail, yang_section_write);

	install_element(ENABLE_NODE, &yang_section_data_cmd);
	install_element(ENABLE_NODE, &yang_section_load_cmd);
}
