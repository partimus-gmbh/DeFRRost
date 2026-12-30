// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The YANG section of the configuration file.
 *
 * "write terminal" and "write file" end with the line "yang-config json"
 * and the running configuration of the model-driven roots as JSON,
 * explicit values only. Without model-driven configuration there is no
 * section, so such a configuration prints as it did before the section
 * existed.
 *
 * A file's section is loaded as a part of its load request
 * (mgmtd/mgmt_load_rx.c). Here: the section printed back in the form of
 * running, for frr-reload, which compares a file's section with running.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "base64.h"
#include "command.h"
#include "model_driven.h"
#include "northbound.h"
#include "policy_file.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt.h"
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
 * Nodes that a file of an older version can hold, with what is written now. libyang
 * says no more of them than that it does not know the name.
 */
static const struct {
	const char *name;
	const char *now;
} gone_nodes[] = {
	{ "resolve-gateway-ip",
	  "Write \"gateway-ip-resolution\": {\"mode\": \"disabled\"} for disable and {\"mode\": \"strict\"} for enable. Without it the mode is extended." },
};

/* Whether data, one JSON object, has a member of this name, with a module in front or not */
static bool section_has_member(const char *data, size_t len, const char *name)
{
	const size_t name_len = strlen(name);
	const char *end = data + len, *at = data, *behind;

	while ((at = memmem(at, end - at, name, name_len))) {
		behind = at + name_len;
		/* a quote inside of a value has a backslash, a value has no colon behind it */
		if (behind < end && *behind == '"' && (at[-1] == '"' || at[-1] == ':')) {
			do
				behind++;
			while (behind < end && yang_config_json_ws(*behind));
			if (behind < end && *behind == ':')
				return true;
		}
		at++;
	}
	return false;
}

/*
 * A line for each node of an older version that the section has. libyang does not name
 * all of them: it stops at an error in front of one, and what it says can be cut.
 */
static size_t say_gone_nodes(char *buf, size_t size, const char *data, size_t len)
{
	size_t at = 0;

	for (size_t i = 0; i < array_size(gone_nodes) && at < size; i++)
		if (section_has_member(data, len, gone_nodes[i].name))
			at += snprintfrr(buf + at, size - at, "%s is gone. %s\n",
					 gone_nodes[i].name, gone_nodes[i].now);
	return MIN(at, size);
}

int mgmt_md_config_parse(const char *data, size_t len, const char *what, struct lyd_node **tree,
			 char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *node;
	struct policy_file_old old;
	char buf[BUFSIZ];
	size_t at;

	*tree = NULL;
	/* a NUL byte would end the data early, the rest unseen */
	if (memchr(data, '\0', len)) {
		snprintfrr(errmsg, errmsg_len, "%s holds a NUL byte", what);
		return -1;
	}
	/* libyang reads the first value and not the bytes behind it */
	if (!yang_config_json_is_section(data, len)) {
		snprintfrr(errmsg, errmsg_len, "%s is not one JSON object", what);
		return -1;
	}
	/* libyang says of an old policy that it does not know the name */
	if (policy_reader_ask(POLICY_TEXT_SECTION, data, len, &old) == POLICY_FILE_OLD_FORMAT) {
		policy_file_say(errmsg, errmsg_len, what, "FILE", &old);
		return -1;
	}
	/* no data is no configuration, libyang refuses an empty document */
	while (len && yang_config_json_ws(*data)) {
		data++;
		len--;
	}
	if (!len)
		return 0;
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON,
			       LYD_PARSE_ONLY | LYD_PARSE_STRICT | LYD_PARSE_NO_STATE, 0, tree)) {
		at = snprintfrr(errmsg, errmsg_len, "%s does not parse:\n", what);
		at = MIN(at, errmsg_len);
		at += say_gone_nodes(errmsg + at, errmsg_len - at, data, len);
		snprintfrr(errmsg + at, errmsg_len - at, "%s",
			   yang_print_errors(ly_native_ctx, buf, sizeof(buf)));
		lyd_free_all(*tree);
		*tree = NULL;
		return -1;
	}
	LY_LIST_FOR (*tree, node) {
		if (yang_dnode_engine(node) == CLI_ENGINE_MD)
			continue;
		snprintfrr(errmsg, errmsg_len,
			   "%s holds configuration of %s:%s, which is not model-driven", what,
			   lyd_owner_module(node)->name, LYD_NAME(node));
		lyd_free_all(*tree);
		*tree = NULL;
		return -1;
	}

	if (yang_config_holds_attribute(*tree, what, errmsg, errmsg_len)) {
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

void mgmt_yang_section_init(void)
{
	hook_register(cmd_config_write_tail, yang_section_write);

	install_element(ENABLE_NODE, &yang_section_data_cmd);
	install_element(ENABLE_NODE, &yang_section_print_cmd);
}
