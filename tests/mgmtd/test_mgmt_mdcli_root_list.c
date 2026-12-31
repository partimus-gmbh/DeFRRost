// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI on a model-driven root list beside a classic container of the
 * same module (tests/helpers/c/root_list_module.h), through mgmtd's own
 * command entry, without its event loop and frontend:
 *
 * - /configure offers the root list and not the classic container.
 * - A list without its key values at the end of a path: navigation,
 *   delete and discard refuse it and change nothing, completion offers
 *   the keys the candidate has, info shows every entry with its word and
 *   key, key-only entries included, in text, flat, full-context, JSON and
 *   XML, for three entries, one entry and none, for a root list and for a
 *   nested one. A keyed path keeps showing what is below its entry.
 * - An exact read, the datastore dump and GET with exact: a path that
 *   selects one node gives that node, one that selects several a copy of
 *   them all with their parents, one that selects none nothing.
 * - edit create of a list path without its key values creates the one
 *   entry its payload holds, at the root for a root list: an entry that
 *   exists, a payload of another root, of two entries or that does not
 *   parse is refused and the candidate stays as it was. A refusal of a
 *   classic root names the root.
 * - info of /state at a list without its key values asks for the list's
 *   path and shows the entries of the reply. A reply with a partial error
 *   shows its data and one line that the state is incomplete.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/base64.h"
#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/debug.h"
#include "lib/ferr.h"
#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/lib_vty.h"
#include "lib/model_driven.h"
#include "lib/northbound.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_mdcli.h"

#include "root_list_module.h"

/* what mgmtd's main defines, the libraries reach it */
struct frr_daemon_info *mgmt_daemon_info;
static struct frr_daemon_info test_di = { .name = "mgmtd", .progname = "mgmtd" };

static const struct frr_yang_module_info *const modules[] = {
	&frr_cli_info,
	ROOT_LIST_MODULE_INFOS,
};

static int failed;
static struct vty *vty;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the vty printed since the last call, to free with XFREE(MTYPE_TMP) */
static char *output(void)
{
	char *out = buffer_getstr(vty->obuf);

	buffer_reset(vty->obuf);
	return out;
}

/* A hidden command of the MD-CLI with line in base64, as vtysh sends it */
static int mdcli(const char *what, const char *line)
{
	struct base64_encodestate state;
	size_t len = strlen(line);
	char *cmd = XMALLOC(MTYPE_TMP, strlen(what) + 32 + len * 2);
	int w, ret;

	w = sprintf(cmd, "XFRR_mdcli %s x", what);
	base64_init_encodestate(&state);
	w += base64_encode_block(line, len, cmd + w, &state);
	w += base64_encode_blockend(cmd + w, &state);
	cmd[w] = '\0';
	ret = cmd_execute(vty, cmd, NULL, 0);
	XFREE(MTYPE_TMP, cmd);
	return ret;
}

/* Run line, its output compared with want (NULL: not compared) */
static bool run(const char *line, int want_ret, const char *want)
{
	int ret = mdcli("exec", line);
	char *out = output();
	bool ok = ret == want_ret && (!want || !strcmp(out, want));

	if (!ok)
		printf("   \"%s\": result %d (want %d), output:\n%s---\n", line, ret, want_ret,
		       out);
	XFREE(MTYPE_TMP, out);
	return ok;
}

/* Run line, its output parsed as data in format: the number of entries at xpath */
static int run_data(const char *line, LYD_FORMAT format, const char *xpath)
{
	struct lyd_node *tree = NULL;
	struct ly_set *set = NULL;
	int ret = mdcli("exec", line);
	char *out = output();
	int n = -1;

	if (ret == CMD_SUCCESS &&
	    !lyd_parse_data_mem(ly_native_ctx, out, format, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
				&tree) &&
	    !lyd_find_xpath(tree, xpath, &set))
		n = set->count;
	if (n < 0)
		printf("   \"%s\": result %d, output:\n%s---\n", line, ret, out);
	ly_set_free(set, NULL);
	lyd_free_all(tree);
	XFREE(MTYPE_TMP, out);
	return n;
}

/* The candidate and running become json */
static void config(const char *json)
{
	struct nb_config *candidate =
		mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	struct lyd_node *tree = NULL;

	if (*json && lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
					LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
					LYD_VALIDATE_NO_STATE, &tree)) {
		printf("   the data does not parse: %s\n", ly_last_errmsg());
		exit(1);
	}
	lyd_free_all(running_config->dnode);
	running_config->dnode = tree;
	lyd_free_all(candidate->dnode);
	candidate->dnode = yang_dnode_dup(tree);
}

static unsigned int count(const char *xpath)
{
	struct nb_config *candidate =
		mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	struct ly_set *set = NULL;
	unsigned int n = 0;

	if (candidate->dnode && !lyd_find_xpath(candidate->dnode, xpath, &set))
		n = set->count;
	ly_set_free(set, NULL);
	return n;
}

/* clang-format off */
#define THREE								\
	"{\"frr-test-mixed:lib\":{\"item\":[{\"name\":\"i\",\"v\":1}]},"	\
	"\"frr-test-mixed:misc\":{\"x\":3},"				\
	"\"frr-test-mixed:entry\":["					\
	"{\"name\":\"blue\"},"						\
	"{\"name\":\"green\",\"label\":\"g\"},"				\
	"{\"name\":\"red\",\"kind\":\"tenant\",\"label\":\"r\","	\
	"\"sub\":[{\"id\":1,\"v\":10},{\"id\":2}],"			\
	"\"frr-test-mixed-aug:ext\":{\"x\":4}}"				\
	"]}"

#define ONE								\
	"{\"frr-test-mixed:misc\":{\"x\":3},"				\
	"\"frr-test-mixed:entry\":["					\
	"{\"name\":\"red\",\"kind\":\"tenant\",\"label\":\"r\","	\
	"\"sub\":[{\"id\":1,\"v\":10},{\"id\":2}],"			\
	"\"frr-test-mixed-aug:ext\":{\"x\":4}}"				\
	"]}"

#define NONE "{\"frr-test-mixed:misc\":{\"x\":3}}"

#define RED_TREE							\
	"    entry \"red\" {\n"						\
	"        kind tenant\n"						\
	"        label r\n"						\
	"        sub 1 {\n"						\
	"            v 10\n"						\
	"        }\n"							\
	"        sub 2 {\n"						\
	"        }\n"							\
	"        ext {\n"						\
	"            x 4\n"						\
	"        }\n"							\
	"    }\n"

#define RED_FLAT(p)							\
	"    " p "entry \"red\" kind tenant\n"				\
	"    " p "entry \"red\" label r\n"				\
	"    " p "entry \"red\" sub 1 v 10\n"				\
	"    " p "entry \"red\" sub 2\n"				\
	"    " p "entry \"red\" ext x 4\n"

static const char three_tree[] =
	"    entry \"blue\" {\n"
	"    }\n"
	"    entry \"green\" {\n"
	"        label g\n"
	"    }\n"
	RED_TREE;

static const char three_flat[] =
	"    entry \"blue\"\n"
	"    entry \"green\" label g\n"
	RED_FLAT("");

static const char three_full[] =
	"    /configure entry \"blue\"\n"
	"    /configure entry \"green\" label g\n"
	RED_FLAT("/configure ");

static const char subs_tree[] =
	"    sub 1 {\n"
	"        v 10\n"
	"    }\n"
	"    sub 2 {\n"
	"    }\n";

static const char subs_full[] =
	"    /configure entry \"red\" sub 1 v 10\n"
	"    /configure entry \"red\" sub 2\n";

static const char red_children[] =
	"    kind tenant\n"
	"    label r\n"
	"    sub 1 {\n"
	"        v 10\n"
	"    }\n"
	"    sub 2 {\n"
	"    }\n"
	"    ext {\n"
	"        x 4\n"
	"    }\n";
/* clang-format on */

static void refusals(void)
{
	char *out;

	config(THREE);
	mdcli("complete", "/configure ");
	out = output();
	check("configure: the root list is offered, the classic container is not",
	      strstr(out, "entry\t") && !strstr(out, "lib\t") && !strstr(out, "misc\t"));
	XFREE(MTYPE_TMP, out);

	check("enter the global mode", run("edit-config global", CMD_SUCCESS, NULL));
	check("navigation: the list without its key is refused, the place stays",
	      run("/configure entry", CMD_WARNING, "% entry needs 1 key value\n") &&
		      run("pwd", CMD_SUCCESS, "/\n"));
	check("delete: the list without its key is refused, nothing is deleted",
	      run("delete /configure entry", CMD_WARNING, "% entry needs 1 key value\n") &&
		      count(RLM_ENTRIES) == 3);
	check("delete: a nested list without its key is refused, nothing is deleted",
	      run("delete /configure entry red sub", CMD_WARNING, "% sub needs 1 key value\n") &&
		      count(RLM_ENTRY("red") "/sub") == 2);
	check("discard: the list without its key is refused",
	      run("discard /configure entry", CMD_WARNING, "% entry needs 1 key value\n") &&
		      count(RLM_ENTRIES) == 3);
	check("the classic container is no element of /configure",
	      run("/configure lib", CMD_WARNING, "% lib is no element of /configure\n"));
	check("leave the global mode", run("quit-config", CMD_SUCCESS, NULL));

	mdcli("complete", "/configure entry ");
	out = output();
	check("completion: the list without its key offers the keys the candidate has",
	      !strcmp(out, "blue\tan entry of entry\n"
			   "green\tan entry of entry\n"
			   "red\tan entry of entry\n"));
	if (strcmp(out,
		   "blue\tan entry of entry\ngreen\tan entry of entry\nred\tan entry of entry\n"))
		printf("   completion:\n%s---\n", out);
	XFREE(MTYPE_TMP, out);
}

/*
 * An XPath literal has no escapes [XPath 1.0 3.7]: no path names an entry
 * whose key or value has both quotes.
 */
#define BOTH_KEY   "\"a'b\\\"c\""
#define NO_PATH(w) "% " w ": no path can name a value with both ' and \", as a'b\"c\n"

static void both_quotes(void)
{
	config(THREE);
	/* a session of its own: mgmt_owner admits the edits of a session */
	vty->mgmt_session_id = 1;
	check("quotes: enter the global mode", run("edit-config global", CMD_SUCCESS, NULL));
	check("quotes: a key with both is refused, nothing is created, the place stays",
	      run("/configure entry " BOTH_KEY, CMD_WARNING, NO_PATH("name")) &&
		      run("/configure entry " BOTH_KEY " label x", CMD_WARNING, NO_PATH("name")) &&
		      run("pwd", CMD_SUCCESS, "/\n") && count(RLM_ENTRIES) == 3);
	check("quotes: delete, discard and info refuse a key with both",
	      run("delete /configure entry " BOTH_KEY, CMD_WARNING, NO_PATH("name")) &&
		      run("discard /configure entry " BOTH_KEY, CMD_WARNING, NO_PATH("name")) &&
		      run("info /configure entry " BOTH_KEY, CMD_WARNING, NO_PATH("name")));
	check("quotes: a leaf-list value with both is refused, nothing is created",
	      run("/configure entry red tag " BOTH_KEY, CMD_WARNING, NO_PATH("tag")) &&
		      run("/configure entry red tag [ x " BOTH_KEY " ]", CMD_WARNING,
			  NO_PATH("tag")) &&
		      count(RLM_ENTRY("red") "/tag") == 0);
	check("quotes: a leaf has a value with both",
	      run("/configure entry red label " BOTH_KEY, CMD_SUCCESS, NULL) &&
		      count(RLM_ENTRY("red") "/label[contains(., 'b\"c')]") == 1);
	check("quotes: a leaf-list value with one kind is set and deleted",
	      run("/configure entry red tag [ \"a'b\" \"c\\\"d\" ]", CMD_SUCCESS, NULL) &&
		      count(RLM_ENTRY("red") "/tag") == 2 &&
		      run("delete /configure entry red tag \"a'b\"", CMD_SUCCESS, NULL) &&
		      run("delete /configure entry red tag \"c\\\"d\"", CMD_SUCCESS, NULL) &&
		      count(RLM_ENTRY("red") "/tag") == 0);

	config("{\"frr-test-mixed:entry\":[{\"name\":\"red\",\"tag\":[\"a'b\\\"c\"]}]}");
	check("quotes: a leaf-list that has a value with both is not replaced",
	      run("/configure entry red tag [ x ]", CMD_WARNING, NO_PATH("tag")) &&
		      count(RLM_ENTRY("red") "/tag") == 1);
	check("quotes: a leaf-list that has a value with both is not deleted as a whole",
	      run("delete /configure entry red tag", CMD_WARNING, NO_PATH("tag")) &&
		      count(RLM_ENTRY("red") "/tag") == 1);
	config("{\"frr-test-mixed:entry\":[{\"name\":\"red\",\"tag\":"
	       "[\"a'b\\\"c\",\"x\",\"d'e\\\"f\",\"y\"]},{\"name\":\"blue\",\"tag\":[\"x\"]}]}");
	check("quotes: nor one that has several among others, none of them goes",
	      run("delete /configure entry red tag", CMD_WARNING, NO_PATH("tag")) &&
		      count(RLM_ENTRY("red") "/tag") == 4);
	check("quotes: the entry with such a leaf-list is deleted, the others stay",
	      run("delete /configure entry red", CMD_SUCCESS, NULL) && count(RLM_ENTRIES) == 1 &&
		      count(RLM_ENTRY("blue") "/tag") == 1);
	config(THREE);
	check("quotes: leave the global mode", run("quit-config", CMD_SUCCESS, NULL));
	vty->mgmt_session_id = 0;
}

static void show_info(void)
{
	config(THREE);
	check("info: three entries in text", run("info /configure entry", CMD_SUCCESS, three_tree));
	check("info: three entries flat",
	      run("info flat /configure entry", CMD_SUCCESS, three_flat));
	check("info: three entries in full context",
	      run("info full-context /configure entry", CMD_SUCCESS, three_full));
	check("info: three entries in JSON, the key-only one included",
	      run_data("info json /configure entry", LYD_JSON, RLM_ENTRIES) == 3 &&
		      run_data("info json /configure entry", LYD_JSON, RLM_ENTRY("blue") "/*") ==
			      1);
	check("info: three entries in XML",
	      run_data("info xml /configure entry", LYD_XML, RLM_ENTRIES) == 3);
	check("info: an entry by its key shows what is below it",
	      run("info /configure entry red", CMD_SUCCESS, red_children));
	check("info: a nested list without its key shows its entries",
	      run("info /configure entry red sub", CMD_SUCCESS, subs_tree) &&
		      run("info full-context /configure entry red sub", CMD_SUCCESS, subs_full));
	check("info: a nested list in JSON", run_data("info json /configure entry red sub",
						      LYD_JSON, RLM_ENTRY("red") "/sub") == 2);

	config(ONE);
	check("info: one entry in text, flat and full context",
	      run("info /configure entry", CMD_SUCCESS, RED_TREE) &&
		      run("info flat /configure entry", CMD_SUCCESS, RED_FLAT("")) &&
		      run("info full-context /configure entry", CMD_SUCCESS,
			  RED_FLAT("/configure ")));
	check("info: one entry in JSON and XML",
	      run_data("info json /configure entry", LYD_JSON, RLM_ENTRIES) == 1 &&
		      run_data("info xml /configure entry", LYD_XML, RLM_ENTRIES) == 1);

	config(NONE);
	check("info: no entry in text, flat and full context",
	      run("info /configure entry", CMD_SUCCESS, "") &&
		      run("info flat /configure entry", CMD_SUCCESS, "") &&
		      run("info full-context /configure entry", CMD_SUCCESS, ""));
	check("info: no entry in JSON and XML",
	      run("info json /configure entry", CMD_SUCCESS, "{\n}\n") &&
		      run("info xml /configure entry", CMD_SUCCESS, ""));
}

/* The datastore dump of xpath in running, as show mgmt datastore-contents prints it */
static char *dump(const char *xpath)
{
	mgmt_ds_dump_tree(vty, mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_RUNNING), xpath, NULL, LYD_JSON);
	return output();
}

static int entries_in(const char *json, const char *xpath)
{
	struct lyd_node *tree = NULL;
	struct ly_set *set = NULL;
	int n = -1;

	if (!lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT,
				0, &tree) &&
	    !lyd_find_xpath(tree, xpath, &set))
		n = set->count;
	if (n < 0)
		printf("   does not parse:\n%s---\n", json);
	ly_set_free(set, NULL);
	lyd_free_all(tree);
	return n;
}

static void reads(void)
{
	struct lyd_node *node, *copy;
	char *out, *want = NULL;
	const char *ext = RLM_ENTRY("red") "/frr-test-mixed-aug:ext";

	config(THREE);
	out = dump(RLM_ENTRIES);
	check("dump: a list path without keys shows every entry, the key-only one too",
	      entries_in(out, RLM_ENTRIES) == 3 && entries_in(out, RLM_ENTRY("blue")) == 1);
	XFREE(MTYPE_TMP, out);

	out = dump(ext);
	lyd_print_mem(&want, yang_dnode_get(running_config->dnode, ext), LYD_JSON,
		      LYD_PRINT_WD_EXPLICIT);
	check("dump: a path of one node shows that node alone",
	      want && !strncmp(out, want, strlen(want)) && !strcmp(out + strlen(want), "\n"));
	if (!want || strncmp(out, want, strlen(want)))
		printf("   dump:\n%s---\nwant:\n%s---\n", out, want);
	free(want);
	XFREE(MTYPE_TMP, out);

	node = mgmt_ds_exact_data(running_config->dnode, RLM_ENTRY("green"), &copy);
	check("exact: one node is the node itself, no copy",
	      node == yang_dnode_get(running_config->dnode, RLM_ENTRY("green")) && !copy);
	node = mgmt_ds_exact_data(running_config->dnode, RLM_ENTRIES, &copy);
	check("exact: several nodes are one copy of all of them with their parents",
	      node && node == copy && yang_dnode_exists(copy, RLM_ENTRY("blue")) &&
		      yang_dnode_exists(copy, RLM_ENTRY("red") "/sub[id='2']") &&
		      !yang_dnode_exists(copy, RLM_MISC));
	lyd_free_all(copy);
	node = mgmt_ds_exact_data(running_config->dnode, RLM_ENTRY("none"), &copy);
	check("exact: no node is nothing", !node && !copy);
	node = mgmt_ds_exact_data(running_config->dnode, RLM_ENTRY("red") "/sub", &copy);
	check("exact: the entries of a nested list come below their one parent",
	      node && node == copy && !lyd_parent(node) && !node->next &&
		      yang_dnode_exists(copy, RLM_ENTRY("red") "/sub[id='1']/v"));
	lyd_free_all(copy);
}

/* The candidate as JSON, to compare a refused edit's before and after */
static char *candidate_json(void)
{
	struct nb_config *candidate =
		mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
	char *json = NULL;

	lyd_print_mem(&json, candidate->dnode, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_WD_ALL);
	return json;
}

/* An edit refused with a message that starts with want, the candidate unchanged */
static bool refused(const char *line, const char *want)
{
	char *before = candidate_json(), *after, *out;
	int ret = mdcli("exec", line);
	bool ok;

	out = output();
	after = candidate_json();
	ok = ret != CMD_SUCCESS && !strncmp(out, want, strlen(want)) && before && after &&
	     !strcmp(before, after);
	if (!ok)
		printf("   \"%s\": result %d, output:\n%s---\n", line, ret, out);
	free(before);
	free(after);
	XFREE(MTYPE_TMP, out);
	return ok;
}

#define EDIT_ENTRY "edit create /frr-test-mixed:entry json "
#define EDIT_RED   "edit create /frr-test-mixed:entry[name='red'] json "
#define EDIT_SUB   "edit create /frr-test-mixed:entry[name='red']/sub json "

static void edits(void)
{
	struct nb_config *candidate =
		mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));

	config(THREE);
	/* a session of its own: mgmt_owner admits the edits of a session */
	vty->mgmt_session_id = 1;
	check("edit: enter the global mode", run("edit-config global", CMD_SUCCESS, NULL));

	check("edit create: a list path without keys creates the entry of its payload",
	      run(EDIT_ENTRY "{\"frr-test-mixed:entry\":[{\"name\":\"yellow\",\"label\":\"y\"}]}",
		  CMD_SUCCESS, "") &&
		      count(RLM_ENTRIES) == 4 &&
		      !strcmp(yang_dnode_get_string(candidate->dnode, RLM_ENTRY("yellow") "/label"),
			      "y"));
	check("edit create: a key-only entry is created",
	      run(EDIT_ENTRY "{\"frr-test-mixed:entry\":[{\"name\":\"white\"}]}", CMD_SUCCESS, "") &&
		      count(RLM_ENTRY("white")) == 1);
	check("edit create: an entry that exists is refused, nothing changes",
	      refused(EDIT_ENTRY
		      "{\"frr-test-mixed:entry\":[{\"name\":\"yellow\",\"label\":\"z\"}]}",
		      "% Data already exists"));
	check("edit create: a payload of another root is refused, nothing changes",
	      refused(EDIT_ENTRY "{\"frr-test-md:cfg\":{\"a\":7}}",
		      "% edit create of frr-test-mixed:entry takes one entry of it") &&
		      refused(EDIT_ENTRY "{\"frr-test-mixed:misc\":{\"x\":9}}",
			      "% edit create of frr-test-mixed:entry takes one entry of it"));
	check("edit create: a payload with two entries is refused, nothing changes",
	      refused(EDIT_ENTRY "{\"frr-test-mixed:entry\":[{\"name\":\"a\"},{\"name\":\"b\"}]}",
		      "% edit create of frr-test-mixed:entry takes one entry of it"));
	check("edit create: an entry beside another root is refused, nothing changes",
	      refused(EDIT_ENTRY
		      "{\"frr-test-mixed:entry\":[{\"name\":\"a\"}],\"frr-test-md:cfg\":{\"a\":7}}",
		      "% edit create of frr-test-mixed:entry takes one entry of it"));
	check("edit create: a payload that does not parse is refused, nothing changes",
	      refused(EDIT_ENTRY "{\"frr-test-mixed:entry\":[{\"name\":\"a\",\"kind\":\"x\"}]}",
		      "% "));
	check("edit create: a nested list path without keys creates one entry below its parent",
	      run(EDIT_SUB "{\"frr-test-mixed:sub\":[{\"id\":3,\"v\":30}]}", CMD_SUCCESS, "") &&
		      count(RLM_ENTRY("red") "/sub") == 3 &&
		      count(RLM_ENTRY("red") "/sub[id='3'][v='30']") == 1);
	check("edit create: a nested payload of two entries is refused, nothing changes",
	      refused(EDIT_SUB "{\"frr-test-mixed:sub\":[{\"id\":4},{\"id\":5}]}",
		      "% edit create of frr-test-mixed:entry/sub takes one entry of it"));
	check("edit create: a keyed path is the parent of the data, as before",
	      run(EDIT_RED "{\"frr-test-mixed:sub\":[{\"id\":6}]}", CMD_SUCCESS, "") &&
		      count(RLM_ENTRY("red") "/sub[id='6']") == 1);
	check("edit: the classic container of the module is refused by its root",
	      refused("edit create /frr-test-mixed:lib json {\"frr-test-mixed:item\":[{\"name\":\"j\"}]}",
		      "% frr-test-mixed:lib is not model-driven, the legacy CLI configures it"));
	check("edit: a root the module does not have is refused",
	      refused("edit create /frr-test-mixed:nothing json {}",
		      "% edit needs the xpath of a node below a model-driven root"));
	check("edit: leave the global mode", run("quit-config", CMD_SUCCESS, NULL));
	vty->mgmt_session_id = 0;
}

/* clang-format off */
static const char state_reply[] =
	"{\"frr-test-mixed:entry\":[\n"
	"{\"name\":\"blue\",\"oper\":1},\n"
	"{\"name\":\"red\",\"label\":\"r\",\"oper\":2}\n"
	"]}\n";

#define STATE_TREE							\
	"    entry \"blue\" {\n"						\
	"        oper 1\n"						\
	"    }\n"							\
	"    entry \"red\" {\n"						\
	"        label r\n"						\
	"        oper 2\n"						\
	"    }\n"

#define INCOMPLETE "% The state is incomplete, a part of it could not be read\n"
/* clang-format on */

/* The reply rendered as info of /state at pos shows it */
static bool state_shows(const struct mdcli_pos *pos, const char *reply, int partial_error,
			int want_ret, const char *want)
{
	int ret = mdcli_render_state(vty, LYD_JSON, reply, partial_error, pos, MDCLI_FMT_TREE,
				     false);
	char *out = output();
	bool ok = ret == want_ret && !strcmp(out, want);

	if (!ok)
		printf("   state reply: result %d (want %d), output:\n%s---\n", ret, want_ret, out);
	XFREE(MTYPE_TMP, out);
	return ok;
}

static void state_rows(void)
{
	struct mdcli_session s = { .vty = vty };
	struct mdcli_word w[MDCLI_WORDS];
	char line[] = "/state entry", buf[64];
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	enum mdcli_walk r;
	int i = 0, n;

	n = mdcli_tokenize(line + 1, buf, w, MDCLI_WORDS);
	mdcli_pos_root(&pos);
	r = mdcli_walk(&s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_LIST);
	check("state: info of the list without its key asks for the list's path",
	      r == MDCLI_WALK_SELECT && pos.select && !strcmp(pos.xpath, RLM_ENTRIES));
	check("state: a reply shows every entry",
	      state_shows(&pos, state_reply, 0, CMD_SUCCESS, STATE_TREE));
	check("state: a partial reply shows its data and that the state is incomplete",
	      state_shows(&pos, state_reply, -EIO, CMD_WARNING, STATE_TREE INCOMPLETE));
	check("state: an empty partial reply shows that the state is incomplete",
	      state_shows(&pos, "{}", -EIO, CMD_WARNING, INCOMPLETE));
}

int main(int argc, char **argv)
{
	struct event_loop *master;

	mgmt_daemon_info = &test_di;
	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	log_ref_init();
	lib_error_init();
	root_list_module_embed();
	nb_init(master, modules, array_size(modules), true);
	mgmt_master_init(master, 0);
	mgmt_ds_init(mm);
	mgmt_mdcli_init();
	/* the vtys of this program open no frontend session */
	vty_new_mgmt_cb = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);
	vty = vty_new();
	vty->type = VTY_FILE;
	vty->wfd = -1;
	vty->node = VIEW_NODE;
	vty->vty_buf_threshold = SIZE_MAX;

	refusals();
	both_quotes();
	show_info();
	reads();
	edits();
	state_rows();
	return failed;
}
