// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a daemon asks again of a commit that mgmtd has asked
 * (lib/yang_constraints.h).
 *
 * The final constraints of a tree that the MD-CLI owns are not asked again,
 * unless one of them looks into a tree of the daemon's own lines or a module
 * of the daemon's own lines has nodes in it. Everything that makes the tree
 * or refers to a node of it is done and asked as ever. In a development build
 * the daemon asks the rest too, and says so when its answer is another one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"
#include "yang_constraints.h"

/* clang-format off */
static struct yang_module_embed embeds[] = {
	{ .mod_name = "test-classic", .mod_rev = "2026-12-30", .format = LYS_IN_YANG, .data =
"module test-classic {\n"
"  yang-version 1.1; namespace \"urn:test-classic\"; prefix c;\n"
"  revision 2026-12-30;\n"
"  container classic {\n"
"    leaf on { type boolean; }\n"
"    leaf needs-on { type string; must \"../on = 'true'\" { error-message \"needs on\"; } }\n"
"  }\n"
"}\n" },
	{ .mod_name = "test-own", .mod_rev = "2026-12-30", .format = LYS_IN_YANG, .data =
"module test-own {\n"
"  yang-version 1.1; namespace \"urn:test-own\"; prefix o;\n"
"  import frr-cli { prefix frr-cli; }\n"
"  revision 2026-12-30;\n"
"  frr-cli:model-driven;\n"
"  container own {\n"
"    leaf a { type string; }\n"
"    leaf needs-a { type string; must \"../a\" { error-message \"needs a\"; } }\n"
"    leaf made { type uint8; default 3; }\n"
"    leaf when-a { when \"../a\"; type uint8; default 4; }\n"
"    list item { key name; leaf name { type string; }\n"
"      leaf value { type string; } leaf wanted { type string; mandatory true; } unique value; }\n"
"    container pair { presence \"a pair\"; leaf-list two { type string; min-elements 2; } }\n"
"    leaf-list one { type string; max-elements 1; }\n"
"    leaf strict { type leafref { path \"../item/name\"; } }\n"
"  }\n"
"}\n" },
	{ .mod_name = "test-looks", .mod_rev = "2026-12-30", .format = LYS_IN_YANG, .data =
"module test-looks {\n"
"  yang-version 1.1; namespace \"urn:test-looks\"; prefix l;\n"
"  import frr-cli { prefix frr-cli; }\n"
"  import test-classic { prefix c; }\n"
"  revision 2026-12-30;\n"
"  frr-cli:model-driven;\n"
"  container looks {\n"
"    leaf x { type string; must \"/c:classic/c:on = 'true'\" { error-message \"x needs on\"; } }\n"
"  }\n"
"}\n" },
	{ .mod_name = "test-guest", .mod_rev = "2026-12-30", .format = LYS_IN_YANG, .data =
"module test-guest {\n"
"  yang-version 1.1; namespace \"urn:test-guest\"; prefix g;\n"
"  import frr-cli { prefix frr-cli; }\n"
"  revision 2026-12-30;\n"
"  frr-cli:model-driven;\n"
"  container host { leaf h { type string; } }\n"
"}\n" },
	{ .mod_name = "test-guest-line", .mod_rev = "2026-12-30", .format = LYS_IN_YANG, .data =
"module test-guest-line {\n"
"  yang-version 1.1; namespace \"urn:test-guest-line\"; prefix gl;\n"
"  import test-guest { prefix g; }\n"
"  revision 2026-12-30;\n"
"  augment \"/g:host\" {\n"
"    leaf guest { type string; must \"../g:h\" { error-message \"needs h\"; } }\n"
"  }\n"
"}\n" },
};
/* clang-format on */

#define INFO(var, name_)                                                                          \
	static const struct frr_yang_module_info var = {                                          \
		.name = name_,                                                                    \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}
INFO(info_frr_cli, "frr-cli");
INFO(info_test_classic, "test-classic");
INFO(info_test_own, "test-own");
INFO(info_test_looks, "test-looks");
INFO(info_test_guest, "test-guest");
INFO(info_test_guest_line, "test-guest-line");
INFO(info_frr_filter, "frr-filter");
INFO(info_frr_interface, "frr-interface");
INFO(info_frr_vrf, "frr-vrf");
INFO(info_frr_policy, "frr-policy");

static const struct frr_yang_module_info *const modules[] = {
	&info_frr_cli,	  &info_test_classic,	 &info_test_own,   &info_test_looks,
	&info_test_guest, &info_test_guest_line, &info_frr_filter, &info_frr_interface,
	&info_frr_vrf,	  &info_frr_policy,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("constraints: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What the daemon says to data after a commit that mgmtd asked: "" for yes. */
static const char *asked(const char *data, struct lyd_node **result)
{
	static char errmsg[BUFSIZ];
	struct nb_config *config = nb_config_new(NULL);
	struct lyd_node *tree = NULL;

	errmsg[0] = '\0';
	if (lyd_parse_data_mem(ly_native_ctx, data, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &tree)) {
		printf("   not parsed: %s\n", data);
		exit(1);
	}
	lyd_free_all(config->dnode);
	config->dnode = tree;
	if (nb_candidate_validate_yang_asked(config, errmsg, sizeof(errmsg)) == NB_OK)
		errmsg[0] = '\0';
	if (result) {
		*result = config->dnode;
		config->dnode = NULL;
	}
	nb_config_free(config);
	return errmsg;
}

static bool refused(const char *data, const char *why)
{
	const char *said = asked(data, NULL);

	if (strstr(said, why) && !strstr(said, "mgmtd took"))
		return true;
	printf("   %s: \"%s\", expected \"%s\"\n", data, said, why);
	return false;
}

/* Left to mgmtd, and a development build tells that the two disagree. */
static bool left_out(const char *data)
{
	const char *said = asked(data, NULL);

#ifdef DEV_BUILD
	if (strstr(said, "mgmtd took"))
		return true;
#else
	if (!said[0])
		return true;
#endif
	printf("   %s: \"%s\"\n", data, said);
	return false;
}

static bool by_mgmtd(const char *name)
{
	const struct lys_module *module = ly_ctx_get_module_implemented(ly_native_ctx, name);

	if (!module) {
		printf("   not loaded: %s\n", name);
		exit(1);
	}
	return yang_constraints_asked_by_mgmtd(module);
}

static bool holds(const struct lyd_node *tree, const char *path, const char *value)
{
	const struct lyd_node *node = yang_dnode_get(tree, path);

	return value ? node && !strcmp(lyd_get_value(node), value) : !node;
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	struct lyd_node *tree;
	bool ok;

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (size_t at = 0; at < array_size(embeds); at++)
		yang_module_embed(&embeds[at]);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	check("a tree of the MD-CLI is mgmtd's to ask", by_mgmtd("test-own"));
	check("/policy is mgmtd's to ask", by_mgmtd("frr-policy"));
	check("a tree of the daemon's lines is not",
	      !by_mgmtd("test-classic") && !by_mgmtd("frr-interface"));
	check("nor a module with roots of both", !by_mgmtd("frr-vrf"));
	check("nor one with a must that looks into such a tree", !by_mgmtd("test-looks"));
	check("nor one in which a module of the daemon's lines has nodes", !by_mgmtd("test-guest"));

	ok = left_out("{\"test-own:own\":{\"needs-a\":\"1\"}}");
	ok = left_out("{\"test-own:own\":{\"item\":[{\"name\":\"n\"}]}}") && ok;
	ok = left_out("{\"test-own:own\":{\"pair\":{\"two\":[\"x\"]}}}") && ok;
	ok = left_out("{\"test-own:own\":{\"one\":[\"x\",\"y\"]}}") && ok;
	ok = left_out("{\"test-own:own\":{\"item\":["
		      "{\"name\":\"n\",\"value\":\"v\",\"wanted\":\"w\"},"
		      "{\"name\":\"m\",\"value\":\"v\",\"wanted\":\"w\"}]}}") &&
	     ok;
	check("must, mandatory, the number of elements and unique are left to mgmtd", ok);

	ok = refused("{\"test-classic:classic\":{\"needs-on\":\"1\"}}", "needs on");
	check("a must between the daemon's own lines is asked", ok);
	ok = refused("{\"test-looks:looks\":{\"x\":\"1\"}}", "x needs on");
	ok = refused("{\"test-looks:looks\":{\"x\":\"1\"},"
		     "\"test-classic:classic\":{\"on\":false}}",
		     "x needs on") &&
	     ok;
	check("a must that looks at the daemon's own lines is asked", ok);
	check("a must in a node of the daemon's lines is asked",
	      refused("{\"test-guest:host\":{\"test-guest-line:guest\":\"1\"}}", "needs h"));
	check("a leafref without its target is refused",
	      refused("{\"test-own:own\":{\"strict\":\"n\"}}", "strict"));
	check("a refusal tells every error of the tree",
	      refused("{\"test-own:own\":{\"needs-a\":\"1\"},"
		      "\"test-classic:classic\":{\"needs-on\":\"1\"}}",
		      "needs a") &&
		      refused("{\"test-own:own\":{\"needs-a\":\"1\"},"
			      "\"test-classic:classic\":{\"needs-on\":\"1\"}}",
			      "needs on"));

	ok = !asked("{\"test-own:own\":{\"a\":\"1\"}}", &tree)[0];
	ok = holds(tree, "/test-own:own/made", "3") && ok;
	ok = holds(tree, "/test-own:own/when-a", "4") && ok;
	lyd_free_all(tree);
	check("the implicit nodes are made, those with a when too", ok);
	ok = !asked("{\"test-own:own\":{}}", &tree)[0];
	ok = holds(tree, "/test-own:own/when-a", NULL) && ok;
	lyd_free_all(tree);
	check("none is made whose when is false", ok);

	return failed;
}
