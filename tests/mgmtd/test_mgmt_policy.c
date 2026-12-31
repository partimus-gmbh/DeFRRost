// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * /policy in mgmtd: the MD-CLI on the live module, and what a commit refuses
 * (mgmtd/mgmt_policy.c), as mgmtd validates a commit:
 *
 * - the policies are entered, shown and compared, and an entry goes before or
 *   after another one;
 * - a policy that a strict reference names is not deleted, and the refusal has
 *   the place that names it;
 * - a wrong policy at a place is refused by a commit that changes the place
 *   alone and by one that changes the policy alone;
 * - a circle, too many calls in one another and an expression that does not
 *   compile are refused without a place that binds them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/base64.h"
#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/ferr.h"
#include "lib/filter.h"
#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/lib_vty.h"
#include "lib/model_driven.h"
#include "lib/monotime.h"
#include "lib/northbound.h"
#include "lib/policy_statement.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_mdcli.h"
#include "mgmtd/mgmt_policy.h"

/* what mgmtd's main defines, the libraries reach it */
struct frr_daemon_info *mgmt_daemon_info;
static struct frr_daemon_info test_di = { .name = "mgmtd", .progname = "mgmtd" };

/* a module that binds policies, without the rules of its daemon */
#define BINDS(var, module)                                                                        \
	static const struct frr_yang_module_info var = {                                          \
		.name = module,                                                                   \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}

BINDS(vrf_info, "frr-vrf");
BINDS(router_info, "frr-router");
BINDS(services_info, "frr-services");
BINDS(isis_info, "frr-isisd");
BINDS(bgp_info, "frr-bgp");

static const struct frr_yang_module_info *const modules[] = {
	&frr_cli_info, &frr_filter_cli_info, &vrf_info,	 &frr_policy_cli_info,
	&router_info,  &services_info,	     &isis_info, &bgp_info,
};

static int failed;
static struct vty *vty;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A line of the MD-CLI in base64, as vtysh sends it, and what it printed */
static int mdcli(const char *what, const char *line, char **out)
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
	*out = buffer_getstr(vty->obuf);
	buffer_reset(vty->obuf);
	return ret;
}

/* Run line. want is in the output, NULL: the output is empty. */
static bool run(const char *line, int want_ret, const char *want)
{
	char *out;
	int ret = mdcli("exec", line, &out);
	bool ok = ret == want_ret && (want ? strstr(out, want) != NULL : !*out);

	if (!ok)
		printf("   \"%s\": result %d (want %d), output:\n%s---\n", line, ret, want_ret,
		       out);
	XFREE(MTYPE_TMP, out);
	return ok;
}

static bool runs(const char *const *lines, size_t count)
{
	for (size_t i = 0; i < count; i++)
		if (!run(lines[i], CMD_SUCCESS, NULL))
			return false;
	return true;
}

static struct nb_config *candidate(void)
{
	return mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
}

/*
 * What mgmtd's commit of target says: want NULL for taken, else a part of the
 * refusal. A target that is taken is running then.
 */
static bool commits(struct nb_config *target, const char *want)
{
	struct nb_config_cbs changes = {};
	char errmsg[BUFSIZ] = "";
	bool taken, ok;

	taken = nb_candidate_validate_yang(target, true, errmsg, sizeof(errmsg)) == NB_OK;
	if (taken) {
		nb_config_diff(running_config, target, &changes);
		taken = nb_candidate_validate_modules(NULL, target, &changes, errmsg,
						      sizeof(errmsg)) == NB_OK;
		nb_config_diff_del_changes(&changes);
	}
	ok = want ? !taken && strstr(errmsg, want) : taken;
	if (!ok)
		printf("   %s, want %s\n", taken ? "taken" : errmsg, want ?: "taken");
	if (taken)
		nb_config_replace(running_config, target, true);
	return ok;
}

static bool commit(const char *want)
{
	struct nb_config *target = nb_config_dup(candidate());
	bool ok = commits(target, want);

	nb_config_free(target);
	return ok;
}

/* The commit of json, on top of nothing. */
static bool commit_json(const char *json, const char *want)
{
	struct nb_config *target = nb_config_new(NULL);
	bool ok;

	lyd_free_all(target->dnode);
	target->dnode = NULL;
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT | LYD_PARSE_ONLY, 0,
			       &target->dnode)) {
		printf("   no tree: %s\n   %s\n", ly_last_errmsg(), json);
		nb_config_free(target);
		return false;
	}
	ok = commits(target, want);
	nb_config_free(target);
	return ok;
}

#define P "/configure policy policy-statement "

static void cli_cases(void)
{
	static const char *const enter[] = {
		"/configure policy prefix-list V4 prefix 198.51.100.0/24 exact",
		P "IN entry a from prefix-list V4",
		P "IN entry a action type accept",
		P "IN entry b action type next-entry",
		P "IN entry b action local-preference set 200",
		P "IN entry c action type reject",
	};
	static const char *const bind[] = {
		"/configure vrf default bgp autonomous-system 65000",
		"/configure vrf default bgp neighbor 192.0.2.1 remote-as 65000",
		"/configure vrf default bgp neighbor 192.0.2.1 address-family ipv4-unicast import-policy IN",
	};
	char *out;

	mdcli("complete", "/configure ", &out);
	check("cli: /configure offers policy, and no route-map",
	      strstr(out, "policy\t") && !strstr(out, "route-map\t"));
	XFREE(MTYPE_TMP, out);

	check("cli: the global mode", run("edit-config global", CMD_SUCCESS, "Global mode"));
	check("cli: a policy is entered", runs(enter, array_size(enter)));
	check("cli: a policy is shown",
	      run("info flat /configure policy policy-statement IN", CMD_SUCCESS,
		  "entry \"b\" action local-preference set 200"));
	check("cli: compare has the policy",
	      run("top", CMD_SUCCESS, NULL) &&
		      run("compare", CMD_SUCCESS, "policy-statement \"IN\""));
	check("cli: the policy is committed", commit(NULL));

	check("cli: an entry goes before another one",
	      run("insert " P "IN entry c before a", CMD_SUCCESS, NULL) &&
		      yang_dnode_exists(
			      candidate()->dnode,
			      "/frr-policy:policy/policy-statement[name='IN']/entry[1][name='c']"));
	check("cli: compare has the new place",
	      run("compare flat", CMD_SUCCESS, "policy-statement \"IN\" entry \"c\""));
	check("cli: an entry goes after another one",
	      run("insert " P "IN entry c after b", CMD_SUCCESS, NULL) &&
		      yang_dnode_exists(
			      candidate()->dnode,
			      "/frr-policy:policy/policy-statement[name='IN']/entry[3][name='c']"));
	check("cli: an entry that is not there is no place",
	      run("insert " P "IN entry c before x", CMD_WARNING, "is not set"));

	check("cli: the policy is bound", runs(bind, array_size(bind)) && commit(NULL));
	check("a policy that is bound is not deleted, the refusal has the place",
	      run("delete " P "IN", CMD_SUCCESS, NULL) &&
		      commit("neighbor[address='192.0.2.1']/address-family/ipv4-unicast/import-policy"));
	check("with its last binding the policy is deleted",
	      run("delete /configure vrf default bgp neighbor 192.0.2.1 address-family ipv4-unicast import-policy",
		  CMD_SUCCESS, NULL) &&
		      commit(NULL));
}

#define TREE(policy, rest) "{\"frr-policy:policy\":{" policy "}" rest "}"
#define STATEMENTS(inside) "\"policy-statement\":[" inside "]"
#define ASKS(name, asked)                                                                         \
	"{\"name\":\"" name "\",\"entry\":[{\"name\":\"e\",\"from\":{\"policy\":\"" asked         \
	"\"},\"action\":{\"type\":\"accept\"}}]}"
#define END(name) "{\"name\":\"" name "\",\"default-action\":{\"type\":\"accept\"}}"
#define PREFERENCE(name)                                                                          \
	"{\"name\":\"" name "\",\"entry\":[{\"name\":\"e\",\"action\":{\"type\":\"accept\","      \
	"\"local-preference\":{\"set\":200}}}]}"
#define FILTERS(name)                                                                             \
	",\"frr-vrf:vrf\":[{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":65000,"   \
	"\"address-family\":{\"ipv4-unicast\":{\"rib-policy\":[\"" name "\"]}}}}]"
#define LIST(kind, inside) "\"" kind "\":[{\"name\":\"L\"," inside "}]"
#define AS_PATH(regex)                                                                            \
	LIST("as-path-list", "\"entry\":[{\"name\":\"e\",\"action\":\"permit\","                  \
			     "\"regular-expression\":\"" regex "\"}]")
#define PATTERN(kind, regex) LIST(kind, "\"regular-expression\":[\"^65\",\"" regex "\"]")
#define NUMBERS(name, member) "\"as-number-list\":[{\"name\":\"" name "\"," member "}]"
#define FROM_ORIGIN(name)                                                                         \
	STATEMENTS("{\"name\":\"P\",\"entry\":[{\"name\":\"e\",\"from\":{\"as-path\":{"           \
		   "\"origin\":{\"as-number-list\":\"" name "\"}}},"                              \
		   "\"action\":{\"type\":\"accept\"}}]}")
#define ONE_ALIAS(name, value) "{\"name\":\"" name "\",\"value\":{" value "}}"
#define COMMUNITY(local)     "\"community\":[{\"global-admin\":65001,\"local-admin\":" local "}]"
#define LARGE(local)                                                                              \
	"\"large-community\":[{\"global-admin\":65001,\"local-data-1\":1,\"local-data-2\":" local \
	"}]"
#define ALIASES(of_communities, of_large_communities)                                             \
	"\"community-alias\":[" of_communities                                                    \
	"],\"large-community-alias\":[" of_large_communities "]"

static void place_cases(void)
{
	check("place: a policy is right at its place",
	      commit_json(TREE(STATEMENTS(END("P") "," PREFERENCE("Q")), FILTERS("P")), NULL));
	/* nothing of /policy changes */
	check("place: a commit that binds another policy checks it",
	      commit_json(TREE(STATEMENTS(END("P") "," PREFERENCE("Q")), FILTERS("Q")),
			  "/rib-policy"));
	/* nothing but /policy changes */
	check("place: a commit that changes the policy checks its place",
	      commit_json(TREE(STATEMENTS(PREFERENCE("P") "," PREFERENCE("Q")), FILTERS("P")),
			  "/rib-policy"));
}

/* Statements A, B, C and so on, each asks the next one, calls calls in all. */
static char *way_of(unsigned int calls)
{
	char *json = NULL;

	darr_in_strcat(json, "{\"frr-policy:policy\":{\"policy-statement\":[");
	for (unsigned int i = 0; i < calls; i++)
		darr_in_strcatf(json,
				"{\"name\":\"%c\",\"entry\":[{\"name\":\"e\",\"from\":{\"policy\":\"%c\"},"
				"\"action\":{\"type\":\"accept\"}}]},",
				'A' + i, 'B' + i);
	darr_in_strcatf(json, "{\"name\":\"%c\"}]}}", 'A' + calls);
	return json;
}

/* As many aliases as a table of customers has, count of each kind. */
static char *many_aliases(unsigned int count)
{
	char *json = NULL;
	unsigned int i;

	darr_in_strcat(json, "{\"frr-policy:policy\":{\"community-alias\":[");
	for (i = 0; i < count; i++)
		darr_in_strcatf(json,
				"%s{\"name\":\"C%u\",\"value\":{\"community\":["
				"{\"global-admin\":%u,\"local-admin\":%u}]}}",
				i ? "," : "", i, i / 1000 + 1, i % 1000);
	darr_in_strcat(json, "],\"large-community-alias\":[");
	for (i = 0; i < count; i++)
		darr_in_strcatf(json,
				"%s{\"name\":\"L%u\",\"value\":{\"large-community\":["
				"{\"global-admin\":1,\"local-data-1\":1,\"local-data-2\":%u}]}}",
				i ? "," : "", i, i);
	darr_in_strcat(json, "]}}");
	return json;
}

/* MANY_LIMIT seconds are far above what a walk needs, and far below each beside each. */
#define MANY	   20000
#define MANY_LIMIT 30

/* An alias has one community, and what a show prints for it says which one. */
static void alias_cases(void)
{
	struct timeval start;
	char *json;
	bool ok;

	check("alias: one for each community is taken",
	      commit_json(TREE(ALIASES(ONE_ALIAS("GOLD",
						 COMMUNITY("7")) "," ONE_ALIAS("SILVER",
									       COMMUNITY("8")),
				       ONE_ALIAS("BIG", LARGE("7")) "," ONE_ALIAS("SMALL",
										  LARGE("8"))),
			       ""),
			  NULL));
	/* the container with the value is there without a word of it, and its must is asked */
	check("alias: one without a value is refused",
	      commit_json(TREE(ALIASES("{\"name\":\"GOLD\"}", ""), ""),
			  "An alias stands for exactly one value"));
	check("alias: one for a large community without a value is refused",
	      commit_json(TREE(ALIASES("", "{\"name\":\"GOLD\"}"), ""),
			  "An alias stands for exactly one value"));
	check("alias: the name of a well-known community is refused",
	      commit_json(TREE(ALIASES(ONE_ALIAS("no-export", COMMUNITY("7")), ""), ""),
			  "The alias no-export reads as a community"));
	check("alias: a name that reads as a community is refused",
	      commit_json(TREE(ALIASES("", ONE_ALIAS("65001:9", LARGE("7"))), ""),
			  "The alias 65001:9 reads as a community"));
	check("alias: one name for a community and a large community is refused",
	      commit_json(TREE(ALIASES(ONE_ALIAS("GOLD", COMMUNITY("7")),
				       ONE_ALIAS("GOLD", LARGE("7"))),
			       ""),
			  "The alias GOLD names a community and a large community"));
	check("alias: two names for one community are refused",
	      commit_json(TREE(ALIASES(ONE_ALIAS("GOLD",
						 COMMUNITY("7")) "," ONE_ALIAS("SILVER",
									       COMMUNITY("7")),
				       ""),
			       ""),
			  "The aliases GOLD and SILVER name one community"));
	check("alias: two names for one large community are refused",
	      commit_json(TREE(ALIASES("", ONE_ALIAS("BIG", LARGE("7")) "," ONE_ALIAS("SMALL",
										      LARGE("7"))),
			       ""),
			  "The aliases BIG and SMALL name one community"));
	json = many_aliases(MANY);
	monotime(&start);
	ok = commit_json(json, NULL);
	printf("   %d aliases of each kind: %" PRId64 " ms\n", MANY,
	       monotime_since(&start, NULL) / 1000);
	check("alias: thousands of each are taken in time",
	      ok && monotime_since(&start, NULL) < MANY_LIMIT * 1000000LL);
	darr_free(json);
	check("alias: a well-known community by its name and by its number is one",
	      commit_json(TREE(ALIASES(ONE_ALIAS("GOLD", "\"well-known\":[\"blackhole\"]") "," ONE_ALIAS(
					       "SILVER", "\"community\":[{\"global-admin\":65535,"
							 "\"local-admin\":666}]"),
				       ""),
			       ""),
			  "The aliases GOLD and SILVER name one community"));
}

static void object_cases(void)
{
	const char *circle = TREE(STATEMENTS(ASKS("A", "B") "," ASKS("B", "C") "," ASKS("C", "B")),
				  "");
	char *json;

	check("object: a circle that nothing binds is refused",
	      commit_json(circle, "\"C\", \"B\", \"C\": each asks the next one, a circle"));
	check("object: a policy that asks itself is refused",
	      commit_json(TREE(STATEMENTS(ASKS("A", "A")), ""), "\"A\", \"A\""));
	json = way_of(POLICY_DEPTH_MAX);
	check("object: as many calls in one another as the engine follows are taken",
	      commit_json(json, NULL));
	darr_free(json);
	json = way_of(POLICY_DEPTH_MAX + 1);
	check("object: one more is refused with the policies on the way",
	      commit_json(json, "\"A\", \"B\", \"C\", \"D\""));
	darr_free(json);

	check("object: an AS path expression that compiles is taken",
	      commit_json(TREE(AS_PATH("^65001_"), ""), NULL));
	check("object: one that does not is refused with its list",
	      commit_json(TREE(AS_PATH("^(65001"), ""), "as-path-list \"L\""));
	check("object: one with a letter is refused",
	      commit_json(TREE(AS_PATH("^AS65001"), ""), "as-path-list \"L\""));
	check("object: an expression for communities that compiles is taken",
	      commit_json(TREE(PATTERN("community-regex-list", "^65001:.*$"), ""), NULL));
	check("object: one that does not is refused",
	      commit_json(TREE(PATTERN("community-regex-list", "(65001"), ""),
			  "community-regex-list \"L\""));
	check("object: one for large communities that does not is refused",
	      commit_json(TREE(PATTERN("large-community-regex-list", "[65001"), ""),
			  "large-community-regex-list \"L\""));
	check("object: one for extended communities that does not is refused",
	      commit_json(TREE(PATTERN("extended-community-regex-list", "(65001"), ""),
			  "extended-community-regex-list \"L\""));

	check("object: a list of AS numbers is named",
	      commit_json(TREE(NUMBERS("L", "\"as-number\":[64510]") "," FROM_ORIGIN("L"), ""),
			  NULL));
	check("object: a list that is named is not removed, the refusal has the place",
	      commit_json(TREE(FROM_ORIGIN("L"), ""), "from/as-path/origin/as-number-list"));
	check("object: a list of AS numbers without a member is refused",
	      commit_json(TREE(NUMBERS("L", "\"description\":\"x\""), ""),
			  "give it an as-number, a range or a well-known word"));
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
	/* a session of its own: mgmt_owner admits the edits of a session */
	vty->mgmt_session_id = 1;

	cli_cases();
	place_cases();
	object_cases();
	alias_cases();
	return failed;
}
