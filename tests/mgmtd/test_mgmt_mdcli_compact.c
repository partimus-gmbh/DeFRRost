// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI on nodes with a compact form (frr-cli:compact-form), on the
 * schemas of frr-policy and frr-services, through mgmtd's own command
 * entry, without its event loop and frontend:
 *
 * - One word, its parts one behind the other and the word behind the name
 *   of its type make the same data, and every one of them is shown as the
 *   word that reads back to it.
 * - What info and compare print as lines is taken again and gives the same
 *   candidate. JSON and XML have the parts.
 * - A value with a part missing, in the middle of an edit, is shown part by
 *   part.
 * - A word that is no value is refused with the forms that the node takes,
 *   and nothing changes.
 * - Completion offers the words that the candidate has and the forms as
 *   hints, for a half word those that it can still become.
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

/* what mgmtd's main defines, the libraries reach it */
struct frr_daemon_info *mgmt_daemon_info;
static struct frr_daemon_info test_di = { .name = "mgmtd", .progname = "mgmtd" };

static const struct frr_yang_module_info policy_info = {
	.name = "frr-policy",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info services_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info vrf_info = {
	.name = "frr-vrf",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
static const struct frr_yang_module_info *const modules[] = {
	&frr_cli_info,
	&vrf_info,
	&policy_info,
	&services_info,
};

#define C_LINE "/configure policy community-list \"C\""
#define L_LINE "/configure policy large-community-list \"L\""
#define E_LINE "/configure policy extended-community-list \"E\""
#define F_LINE "/configure policy policy-statement \"P\" entry \"e\" from evpn"
#define V_LINE "/configure services vpls \"A\" domain \"dc\" evpn"
#define T_LINE "/configure vrf \"T\" l3vpn domain \"dc\""

#define C_PATH "/frr-policy:policy/community-list[name='C']"
#define L_PATH "/frr-policy:policy/large-community-list[name='L']"
#define E_PATH "/frr-policy:policy/extended-community-list[name='E']"
#define F_PATH "/frr-policy:policy/policy-statement[name='P']/entry[name='e']/from/evpn"
#define V_PATH "/frr-services:services/vpls[name='A']/domain[name='dc']/evpn"
#define T_PATH "/frr-vrf:vrf[name='T']/frr-services:l3vpn/domain[name='dc']"

#define KEYS(g, l)  "[global-admin='" g "'][local-admin='" l "']"
#define PARTS(g, l) "[global-admin='" g "' and local-admin='" l "']"
#define RD(a, n)    "[administrator='" a "' and assigned-number='" n "']"

/* Ways to type one value: every line gives the data at xpath and is shown as shown. */
static const struct value_case {
	const char *name;
	const char *place;
	const char *typed[4];
	const char *xpath;
	const char *shown;
} value_cases[] = {
	{ "community",
	  C_LINE,
	  { "community 64500:100", "community 64500 100", "community \"64500:100\"" },
	  C_PATH "/community" KEYS("64500", "100"),
	  "community 64500:100" },
	{ "community, the highest value",
	  C_LINE,
	  { "community 65535:65535", "community 65535 65535" },
	  C_PATH "/community" KEYS("65535", "65535"),
	  "community 65535:65535" },
	{ "large community",
	  L_LINE,
	  { "large-community 64500:1:4294967295", "large-community 64500 1 4294967295" },
	  L_PATH "/large-community[global-admin='64500'][local-data-1='1']"
		 "[local-data-2='4294967295']",
	  "large-community 64500:1:4294967295" },
	{ "route target with a small AS",
	  E_LINE,
	  { "route-target 64500:100", "route-target as2 64500 100", "route-target as2 64500:100" },
	  E_PATH "/route-target/as2" KEYS("64500", "100"),
	  "route-target 64500:100" },
	{ "route target with a small AS and a large number",
	  E_LINE,
	  { "route-target 64500:70000", "route-target as2 64500 70000" },
	  E_PATH "/route-target/as2" KEYS("64500", "70000"),
	  "route-target 64500:70000" },
	{ "route target with a small AS as four octets",
	  E_LINE,
	  { "route-target as4 64500:100", "route-target as4 64500 100" },
	  E_PATH "/route-target/as4" KEYS("64500", "100"),
	  "route-target as4 64500:100" },
	{ "route target with a large AS",
	  E_LINE,
	  { "route-target 70000:100", "route-target as4 70000 100", "route-target as4 70000:100" },
	  E_PATH "/route-target/as4" KEYS("70000", "100"),
	  "route-target 70000:100" },
	{ "route origin with an address",
	  E_LINE,
	  { "route-origin 192.0.2.1:5", "route-origin ipv4 192.0.2.1 5",
	    "route-origin ipv4 192.0.2.1:5" },
	  E_PATH "/route-origin/ipv4" KEYS("192.0.2.1", "5"),
	  "route-origin 192.0.2.1:5" },
	{ "imported route target of any AS",
	  V_LINE,
	  { "route-target import *:100", "route-target import any-global-admin 100",
	    "route-target import any-global-admin *:100" },
	  V_PATH "/route-target/import/any-global-admin[local-admin='100']",
	  "route-target import *:100" },
	{ "exported route target",
	  V_LINE,
	  { "route-target export 64500:100", "route-target export as2 64500 100" },
	  V_PATH "/route-target/export/as2" KEYS("64500", "100"),
	  "route-target export 64500:100" },
	{ "route distinguisher with an address",
	  V_LINE,
	  { "rd 192.0.2.1:7", "rd ipv4 192.0.2.1:7" },
	  V_PATH "/rd/ipv4" RD("192.0.2.1", "7"),
	  "rd 192.0.2.1:7" },
	{ "route distinguisher with a small AS",
	  V_LINE,
	  { "rd 64500:100", "rd as2 64500:100" },
	  V_PATH "/rd/as2" RD("64500", "100"),
	  "rd 64500:100" },
	{ "route distinguisher with a small AS as four octets",
	  V_LINE,
	  { "rd as4 64500:100" },
	  V_PATH "/rd/as4" RD("64500", "100"),
	  "rd as4 64500:100" },
	{ "route distinguisher in a container with presence",
	  F_LINE,
	  { "route-distinguisher 70000:1", "route-distinguisher as4 70000:1" },
	  F_PATH "/route-distinguisher/as4" RD("70000", "1"),
	  "route-distinguisher 70000:1" },
	{ "domain path id",
	  T_LINE,
	  { "domain-path-id 4200000000:101" },
	  T_PATH "/domain-path-id" PARTS("4200000000", "101"),
	  "domain-path-id 4200000000:101" },
};

#define RT_FORMS                                                                                  \
	"<0-65535>:<0-4294967295>, <ipv4-address-no-zone>:<0-65535> or <0-4294967295>:<0-65535>\n"
#define COMMUNITY_NO(w) "% " w " is no value of community, it takes <0-65535>:<0-65535>\n"
#define RT_NO(w)	"% " w " is no value of route-target, it takes " RT_FORMS

/* Lines that are refused, with what is printed. */
static const struct refused_case {
	const char *line;
	const char *want;
} refused_cases[] = {
	{ C_LINE " community 64500:65536", COMMUNITY_NO("64500:65536") },
	{ C_LINE " community 65536:1", COMMUNITY_NO("65536:1") },
	{ C_LINE " community 64500:1:2", COMMUNITY_NO("64500:1:2") },
	{ C_LINE " community 64500:", COMMUNITY_NO("64500:") },
	{ C_LINE " community :100", COMMUNITY_NO(":100") },
	{ C_LINE " community 064500:100", COMMUNITY_NO("064500:100") },
	{ C_LINE " community \"64500: 100\"", COMMUNITY_NO("64500: 100") },
	{ C_LINE " community 64500", COMMUNITY_NO("64500") },
	{ C_LINE " community no-export", COMMUNITY_NO("no-export") },
	{ C_LINE " community", "% community needs a value: <0-65535>:<0-65535>\n" },
	{ "delete " C_LINE " community", "% community needs a value: <0-65535>:<0-65535>\n" },
	{ E_LINE " route-target 70000:70000", RT_NO("70000:70000") },
	{ E_LINE " route-target 192.0.2.1:70000", RT_NO("192.0.2.1:70000") },
	{ E_LINE " route-target *:100", RT_NO("*:100") },
	{ E_LINE " route-target 64500", RT_NO("64500") },
	{ E_LINE " route-target as2 70000:1",
	  "% 70000:1 is no value of as2, it takes <0-65535>:<0-4294967295>\n" },
	{ V_LINE " rd 70000:70000", "% 70000:70000 is no value of rd, it takes " RT_FORMS },
	{ V_LINE " rd 64500:100 7", "% Unexpected after rd: 7\n" },
	{ V_LINE " rd nothing", "% nothing is no element of " V_LINE " rd\n" },
	{ "delete " V_LINE " rd 64500:100", "% delete takes no value for rd\n" },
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

/* Run a command of the MD-CLI, its output compared with want (NULL: not compared) */
static bool ask(const char *what, const char *line, int want_ret, const char *want)
{
	int ret = mdcli(what, line);
	char *out = output();
	bool ok = ret == want_ret && (!want || !strcmp(out, want));

	if (!ok)
		printf("   \"%s\": result %d (want %d), output:\n%s---\n", line, ret, want_ret,
		       out);
	XFREE(MTYPE_TMP, out);
	return ok;
}

static bool run(const char *line, int want_ret, const char *want)
{
	return ask("exec", line, want_ret, want);
}

static struct nb_config *candidate(void)
{
	return mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
}

/* Nothing configured, in running and in the candidate */
static void empty(void)
{
	lyd_free_all(running_config->dnode);
	running_config->dnode = NULL;
	lyd_free_all(candidate()->dnode);
	candidate()->dnode = NULL;
}

static unsigned int count(const char *xpath)
{
	struct ly_set *set = NULL;
	unsigned int n = 0;

	if (candidate()->dnode && !lyd_find_xpath(candidate()->dnode, xpath, &set))
		n = set->count;
	ly_set_free(set, NULL);
	return n;
}

/* The lines of info full-context run on an empty candidate give the same one. */
static bool reads_back(void)
{
	struct lyd_node *before;
	char *out, *line, *rest;
	bool ok = true;

	if (!candidate()->dnode)
		return false;
	before = yang_dnode_dup(candidate()->dnode);
	mdcli("exec", "info full-context /configure");
	out = output();
	empty();
	for (rest = out; (line = strsep(&rest, "\n"));)
		if (*line)
			ok = run(line, CMD_SUCCESS, "") && ok;
	XFREE(MTYPE_TMP, out);
	ok = ok && !lyd_compare_siblings(before, candidate()->dnode,
					 LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS);
	lyd_free_all(before);
	return ok;
}

static void values(void)
{
	char line[512], want[512], name[128];
	bool ok;

	for (size_t i = 0; i < array_size(value_cases); i++) {
		const struct value_case *c = &value_cases[i];

		ok = true;
		for (size_t k = 0; k < array_size(c->typed) && c->typed[k]; k++) {
			empty();
			snprintf(line, sizeof(line), "%s %s", c->place, c->typed[k]);
			ok = run(line, CMD_SUCCESS, "") && ok;
			run("top", CMD_SUCCESS, NULL);
			if (count(c->xpath) != 1) {
				printf("   \"%s\" gives no %s\n", line, c->xpath);
				ok = false;
			}
			snprintf(want, sizeof(want), "    %s\n", c->shown);
			snprintf(line, sizeof(line), "info flat %s", c->place);
			ok = run(line, CMD_SUCCESS, want) && ok;
			ok = reads_back() && count(c->xpath) == 1 && ok;
			run("top", CMD_SUCCESS, NULL);
		}
		snprintf(name, sizeof(name), "%s: typed, shown and read back", c->name);
		check(name, ok);
	}
}

static void refusals(void)
{
	char name[256];

	empty();
	for (size_t i = 0; i < array_size(refused_cases); i++) {
		const struct refused_case *c = &refused_cases[i];

		snprintf(name, sizeof(name), "refused: %s", c->line);
		check(name, run(c->line, CMD_WARNING, c->want) && !candidate()->dnode);
	}
}

static void show(void)
{
	bool ok;

	empty();
	run(C_LINE " community 64500:100", CMD_SUCCESS, NULL);
	run("/configure policy", CMD_SUCCESS, NULL);
	check("info: the tree has a value in a line of its own", run("info", CMD_SUCCESS,
								     "    community-list \"C\" {\n"
								     "        community 64500:100\n"
								     "    }\n"));
	check("info json: the parts", run("info json " C_LINE " community 64500:100", CMD_SUCCESS,
					  "{\n"
					  "  \"frr-policy:policy\": {\n"
					  "    \"community-list\": [\n"
					  "      {\n"
					  "        \"name\": \"C\",\n"
					  "        \"community\": [\n"
					  "          {\n"
					  "            \"global-admin\": 64500,\n"
					  "            \"local-admin\": 100\n"
					  "          }\n"
					  "        ]\n"
					  "      }\n"
					  "    ]\n"
					  "  }\n"
					  "}\n"));

	run(C_LINE " community 64500 100", CMD_SUCCESS, NULL);
	check("pwd: the word of an entry, however it was typed",
	      run("pwd", CMD_SUCCESS, C_LINE " community 64500:100\n"));
	run(E_LINE " route-target as2 64500 100", CMD_SUCCESS, NULL);
	ok = run("pwd", CMD_SUCCESS, E_LINE " route-target 64500:100\n");
	run("exit", CMD_SUCCESS, NULL);
	check("pwd: an entry below the names of its types is one level",
	      run("pwd", CMD_SUCCESS, E_LINE " route-target\n") && ok);
	check("a word is taken in the container of its value",
	      run("70000:1", CMD_SUCCESS, "") &&
		      run("pwd", CMD_SUCCESS, E_LINE " route-target 70000:1\n"));

	run("top", CMD_SUCCESS, NULL);
	run(V_LINE " rd 64500:100", CMD_SUCCESS, NULL);
	check("a value of several leafs moves nobody, like a leaf", run("pwd", CMD_SUCCESS, "/\n"));
	run(V_LINE " route-target export 64500:100", CMD_SUCCESS, NULL);
	check("info: a tree of a value of several leafs and of types",
	      run("info " V_LINE, CMD_SUCCESS,
		  "    rd 64500:100\n"
		  "    route-target {\n"
		  "        export {\n"
		  "            64500:100\n"
		  "        }\n"
		  "    }\n"));
	check("info: the place of a value itself",
	      run("info " V_LINE " rd", CMD_SUCCESS, "    64500:100\n") &&
		      run("info full-context " V_LINE " rd", CMD_SUCCESS,
			  "    " V_LINE " rd 64500:100\n"));
	check("delete: a value of several leafs goes whole",
	      run("delete " V_LINE " rd", CMD_SUCCESS, "") && !count(V_PATH "/rd/as2/*"));
	check("delete: an entry by its word",
	      run("delete " V_LINE " route-target export 64500:100", CMD_SUCCESS, "") &&
		      !count(V_PATH "/route-target/export/as2"));

	run(V_LINE " rd as2 administrator 64500", CMD_SUCCESS, NULL);
	check("info: a value with a part missing is shown part by part",
	      run("info flat " V_LINE, CMD_SUCCESS, "    rd as2 administrator 64500\n"));
	run(V_LINE " rd as2 assigned-number 7", CMD_SUCCESS, NULL);
	check("info: with its last part it is a word",
	      run("info flat " V_LINE, CMD_SUCCESS, "    rd 64500:7\n"));
	run(V_LINE " rd 192.0.2.1:7", CMD_SUCCESS, NULL);
	check("another type takes the place of the one before",
	      run("info flat " V_LINE, CMD_SUCCESS, "    rd 192.0.2.1:7\n") &&
		      !count(V_PATH "/rd/as2/*"));
	run(V_LINE " rd auto-index 5", CMD_SUCCESS, NULL);
	check("info: a node beside the types is shown as before",
	      run("info flat " V_LINE, CMD_SUCCESS, "    rd auto-index 5\n"));
}

static void compare(void)
{
	empty();
	run(C_LINE " community 64500:100", CMD_SUCCESS, NULL);
	run(V_LINE " rd 64500:100", CMD_SUCCESS, NULL);
	run(V_LINE " route-target export 64500:100", CMD_SUCCESS, NULL);
	run("top", CMD_SUCCESS, NULL);
	if (candidate()->dnode)
		running_config->dnode = yang_dnode_dup(candidate()->dnode);

	run("delete " C_LINE " community 64500:100", CMD_SUCCESS, NULL);
	run(C_LINE " community 64500:200", CMD_SUCCESS, NULL);
	run(V_LINE " route-target export as4 64500:100", CMD_SUCCESS, NULL);
	run(V_LINE " rd 64500:101", CMD_SUCCESS, NULL);
	run("top", CMD_SUCCESS, NULL);
	check("compare: values as words, a changed one as the old and the new",
	      run("compare full-context", CMD_SUCCESS,
		  "-   " C_LINE " community 64500:100\n"
		  "+   " C_LINE " community 64500:200\n"
		  "-   " V_LINE " rd 64500:100\n"
		  "+   " V_LINE " rd 64500:101\n"
		  "+   " V_LINE " route-target export as4 64500:100\n"));
	check("compare summary: a changed value counts once",
	      run("compare summary", CMD_SUCCESS, "Added 2, deleted 1, modified 1\n"));

	run(V_LINE " rd 192.0.2.1:7", CMD_SUCCESS, NULL);
	run(V_LINE, CMD_SUCCESS, NULL);
	check("compare: a value of another type is a changed value",
	      run("compare", CMD_SUCCESS,
		  "-   rd 64500:100\n"
		  "+   rd 192.0.2.1:7\n"
		  "    route-target {\n"
		  "        export {\n"
		  "+           as4 64500:100\n"
		  "        }\n"
		  "    }\n"));
	run("top", CMD_SUCCESS, NULL);
	run("delete " V_LINE " rd", CMD_SUCCESS, NULL);
	run(V_LINE, CMD_SUCCESS, NULL);
	check("discard: a value of several leafs comes back whole",
	      run("discard rd", CMD_SUCCESS, "") &&
		      run("info flat rd", CMD_SUCCESS, "    64500:100\n"));
	run("top", CMD_SUCCESS, NULL);
}

#define HINT_COMMUNITY "\t<0-65535>:<0-65535>\tOne value: the two numbers of 64500:100.\n"
#define HINT_AS2       "\t<0-65535>:<0-4294967295>\t2-octet AS specific values.\n"
#define HINT_IPV4      "\t<ipv4-address-no-zone>:<0-65535>\tIPv4 address specific values.\n"
#define HINT_AS4       "\t<0-4294967295>:<0-65535>\t4-octet AS specific values (RFC 5668).\n"
#define NAMES                                                                                     \
	"as2\t2-octet AS specific values.\n"                                                      \
	"ipv4\tIPv4 address specific values.\n"                                                   \
	"as4\t4-octet AS specific values (RFC 5668).\n"

static void completion(void)
{
	empty();
	run(C_LINE " community 64500:100", CMD_SUCCESS, NULL);
	run(C_LINE " community 65000:1", CMD_SUCCESS, NULL);
	run(E_LINE " route-target 64500:100", CMD_SUCCESS, NULL);
	run(E_LINE " route-target as4 64500:100", CMD_SUCCESS, NULL);
	run("top", CMD_SUCCESS, NULL);

	check("completion: the form and the words the candidate has",
	      ask("complete", C_LINE " community ", CMD_SUCCESS,
		  HINT_COMMUNITY "64500:100\tan entry of community\n"
				 "65000:1\tan entry of community\n"));
	check("completion: a half word", ask("complete", C_LINE " community 645", CMD_SUCCESS,
					     HINT_COMMUNITY "64500:100\tan entry of community\n"));
	check("completion: a half word that is not there yet",
	      ask("complete", C_LINE " community 100:", CMD_SUCCESS, HINT_COMMUNITY));
	check("completion: a half word that becomes no value",
	      ask("complete", C_LINE " community 70000:", CMD_SUCCESS, "") &&
		      ask("complete", C_LINE " community 64500:1:", CMD_SUCCESS, "") &&
		      ask("complete", C_LINE " community no", CMD_SUCCESS, ""));
	check("completion: the names of the types, a form for each and the words",
	      ask("complete", E_LINE " route-target ", CMD_SUCCESS,
		  NAMES HINT_AS2 HINT_IPV4 HINT_AS4 "64500:100\tan entry of route-target\n"));
	check("completion: a half word of one type alone",
	      ask("complete", E_LINE " route-target 70000:", CMD_SUCCESS, HINT_AS4));
	check("completion: behind the name of a type",
	      ask("complete", E_LINE " route-target as4 ", CMD_SUCCESS,
		  HINT_AS4 "64500:100\tan entry of as4\n"));
	check("completion: a value of several leafs",
	      ask("complete", V_LINE " rd 192.0.2.1:", CMD_SUCCESS,
		  "\t<ipv4-address-no-zone>:<0-65535>\tType 1: IPv4 address administrator, 2-octet assigned number.\n"));
	check("completion: nothing follows a whole value",
	      ask("complete", V_LINE " rd 192.0.2.1:7 ", CMD_SUCCESS, ""));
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

	/* mgmt_owner admits the edits of a session */
	vty->mgmt_session_id = 1;
	run("edit-config global", CMD_SUCCESS, NULL);
	values();
	refusals();
	show();
	compare();
	completion();
	return failed;
}
