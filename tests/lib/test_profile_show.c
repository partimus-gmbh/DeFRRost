// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The unset profile leaves as default nodes of a copy for display
 * (lib/defaults_show.h) on a module of its own: both profiles, nested
 * lists, a grouping's leaf under both of its paths, a `when` that is false
 * on a leaf and on a container, presence containers, the cases of a
 * choice, a set leaf, a copy of one entry, the profile a configuration holds,
 * and that the tree given does not change and a diff does not see the
 * added nodes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <libyang/libyang.h>

#include "defaults.h"
#include "defaults_show.h"
#include "defaults_yang.h"
#include "yang.h"

#define BLOCKS(trad, dc)                                                                          \
	"      d:profile \"d:traditional\" { d:value \"" trad "\"; }\n"                           \
	"      d:profile \"d:datacenter\" { d:value \"" dc "\"; }\n"

static const char test_module[] =
	"module frr-test-profile-show {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr:test-profile-show\";\n"
	"  prefix ts;\n"
	"  import frr-defaults { prefix d; }\n"
	"  grouping timers {\n"
	"    leaf timer {\n"
	"      type uint16;\n" BLOCKS(
		"180",
		"9") "    }\n"
		     "  }\n"
		     "  container top {\n"
		     "    uses timers;\n"
		     "    leaf mode {\n"
		     "      type string;\n"
		     "    }\n"
		     "    leaf flag {\n"
		     "      type boolean;\n" BLOCKS(
			     "false",
			     "true") "    }\n"
				     "    leaf gated {\n"
				     "      when \"../mode = 'on'\";\n"
				     "      type boolean;\n" BLOCKS(
					     "true",
					     "false") "    }\n"
						      "    container gated-box {\n"
						      "      when \"../mode = 'on'\";\n"
						      "      leaf boxed {\n"
						      "        type uint8;\n" BLOCKS(
							      "1",
							      "2") "      }\n"
								   "    }\n"
								   "    container present {\n"
								   "      presence \"on when there\";\n"
								   "      leaf inside {\n"
								   "        type uint8;\n" BLOCKS(
									   "3",
									   "4") "      }\n"
										"    }\n"
										"    container plain {\n"
										"      leaf nothing {\n"
										"        type uint8;\n"
										"      }\n"
										"    }\n"
										"    choice kind {\n"
										"      default one;\n"
										"      case one {\n"
										"        leaf one-leaf {\n"
										"          type uint8;\n" BLOCKS(
											"5",
											"6") "        }\n"
											     "      }\n"
											     "      case two {\n"
											     "        leaf two-leaf {\n"
											     "          type uint8;\n" BLOCKS(
												     "7",
												     "8") "        }\n"
													  "        leaf two-set {\n"
													  "          type string;\n"
													  "        }\n"
													  "      }\n"
													  "    }\n"
													  "    list item {\n"
													  "      key name;\n"
													  "      leaf name {\n"
													  "        type string;\n"
													  "      }\n"
													  "      container inner {\n"
													  "        leaf depth {\n"
													  "          type uint8;\n" BLOCKS(
														  "10",
														  "20") "        }\n"
															"      }\n"
															"      list sub {\n"
															"        key id;\n"
															"        leaf id {\n"
															"          type uint8;\n"
															"        }\n"
															"        uses timers;\n"
															"      }\n"
															"    }\n"
															"  }\n"
															"  container other {\n"
															"    uses timers;\n"
															"  }\n"
															"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-profile-show",
	.data = test_module,
	.format = LYS_IN_YANG,
};

#define TOP   "/frr-test-profile-show:top"
#define OTHER "/frr-test-profile-show:other"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct lyd_node *parse(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, 0, LYD_VALIDATE_NO_STATE, &tree)) {
		printf("the data is refused: %s\n%s\n", ly_last_errmsg(), json);
		exit(1);
	}
	return tree;
}

/* The value at xpath as a default node, NULL when no such node is a default. */
static const char *dflt(const struct lyd_node *tree, const char *xpath)
{
	const struct lyd_node *node = tree ? yang_dnode_get(tree, xpath) : NULL;

	if (!node || !(node->flags & LYD_DEFAULT))
		return NULL;
	return lyd_get_value(node);
}

static bool is(const struct lyd_node *tree, const char *xpath, const char *value)
{
	const char *got = dflt(tree, xpath);

	return got && !strcmp(got, value);
}

static bool none(const struct lyd_node *tree, const char *xpath)
{
	return !tree || !yang_dnode_get(tree, xpath);
}

static char *print(const struct lyd_node *tree, uint32_t options)
{
	char *out = NULL;

	if (tree)
		lyd_print_mem(&out, tree, LYD_JSON, LYD_PRINT_SIBLINGS | options);
	return out ? out : strdup("");
}

static void empty_cases(void)
{
	struct lyd_node *trad = frr_profile_defaults_dup(NULL, "traditional");
	struct lyd_node *dc = frr_profile_defaults_dup(NULL, "datacenter");

	check("empty: the leaves below non-presence containers, traditional",
	      is(trad, TOP "/timer", "180") && is(trad, TOP "/flag", "false") &&
		      is(trad, OTHER "/timer", "180"));
	check("empty: the leaves below non-presence containers, datacenter",
	      is(dc, TOP "/timer", "9") && is(dc, TOP "/flag", "true") &&
		      is(dc, OTHER "/timer", "9"));
	check("empty: the containers made for them are defaults",
	      dc && (yang_dnode_get(dc, TOP)->flags & LYD_DEFAULT) &&
		      (yang_dnode_get(dc, OTHER)->flags & LYD_DEFAULT));
	check("empty: the default case of a choice, not the other",
	      is(trad, TOP "/one-leaf", "5") && none(trad, TOP "/two-leaf") &&
		      is(dc, TOP "/one-leaf", "6"));
	check("empty: no leaf under a when that is false, on a leaf or a container",
	      none(trad, TOP "/gated") && none(trad, TOP "/gated-box") && none(dc, TOP "/gated"));
	check("empty: nothing in a presence container that is not there",
	      none(trad, TOP "/present") && none(dc, TOP "/present"));
	check("empty: no container without a profile leaf", none(trad, TOP "/plain"));
	lyd_free_all(trad);
	lyd_free_all(dc);
}

static const char data[] =
	"{\"frr-test-profile-show:top\": {"
	"  \"mode\": \"on\","
	"  \"flag\": true,"
	"  \"present\": {},"
	"  \"two-set\": \"x\","
	"  \"item\": ["
	"    {\"name\": \"a\", \"sub\": [{\"id\": 1}, {\"id\": 2, \"timer\": 180}]},"
	"    {\"name\": \"b\", \"inner\": {\"depth\": 20}}"
	"  ]"
	"}}";

static void tree_cases(void)
{
	struct lyd_node *tree = parse(data), *trad, *dc, *diff = NULL;
	char *before = print(tree, LYD_PRINT_WD_ALL), *after, *explicit_src, *explicit_dup;

	trad = frr_profile_defaults_dup(tree, "traditional");
	dc = frr_profile_defaults_dup(tree, "datacenter");

	check("lists: every entry of nested lists, traditional",
	      is(trad, TOP "/item[name='a']/inner/depth", "10") &&
		      is(trad, TOP "/item[name='a']/sub[id='1']/timer", "180"));
	check("lists: every entry of nested lists, datacenter",
	      is(dc, TOP "/item[name='a']/inner/depth", "20") &&
		      is(dc, TOP "/item[name='a']/sub[id='1']/timer", "9"));
	check("grouping: the leaf under both of its paths",
	      is(dc, TOP "/timer", "9") && is(dc, OTHER "/timer", "9") &&
		      is(dc, TOP "/item[name='a']/sub[id='1']/timer", "9"));
	check("set: a leaf set to another value stays set",
	      !dflt(dc, TOP "/flag") && !strcmp(yang_dnode_get_string(dc, TOP "/flag"), "true") &&
		      !dflt(trad, TOP "/flag") &&
		      !strcmp(yang_dnode_get_string(trad, TOP "/flag"), "true"));
	check("set: a leaf set to the profile's value stays set",
	      !dflt(trad, TOP "/item[name='a']/sub[id='2']/timer") &&
		      yang_dnode_get_uint16(trad, TOP "/item[name='a']/sub[id='2']/timer") == 180 &&
		      !dflt(dc, TOP "/item[name='b']/inner/depth") &&
		      yang_dnode_get_uint8(dc, TOP "/item[name='b']/inner/depth") == 20);
	check("set: a container with a set leaf is no default",
	      !(yang_dnode_get(dc, TOP "/item[name='b']/inner")->flags & LYD_DEFAULT));
	check("when: a when that is true shows the leaf and the container",
	      is(trad, TOP "/gated", "true") && is(dc, TOP "/gated", "false") &&
		      is(trad, TOP "/gated-box/boxed", "1") && is(dc, TOP "/gated-box/boxed", "2"));
	check("presence: the leaves of a presence container that is there",
	      is(trad, TOP "/present/inside", "3") && is(dc, TOP "/present/inside", "4"));
	check("choice: the case that has data, not the default case",
	      is(trad, TOP "/two-leaf", "7") && none(trad, TOP "/one-leaf") &&
		      is(dc, TOP "/two-leaf", "8"));

	after = print(tree, LYD_PRINT_WD_ALL);
	check("tree: the tree given does not change",
	      !strcmp(before, after) && none(tree, TOP "/timer") && none(tree, TOP "/two-leaf"));
	explicit_src = print(tree, LYD_PRINT_WD_EXPLICIT);
	explicit_dup = print(dc, LYD_PRINT_WD_EXPLICIT);
	check("tree: what is configured prints the same", !strcmp(explicit_src, explicit_dup));
	check("tree: a diff against the tree sees no added node",
	      !lyd_diff_siblings(tree, dc, 0, &diff) && !diff);

	free(before);
	free(after);
	free(explicit_src);
	free(explicit_dup);
	lyd_free_all(diff);
	lyd_free_all(trad);
	lyd_free_all(dc);
	lyd_free_all(tree);
}

static void part_cases(void)
{
	struct lyd_node *tree = parse(data), *part = NULL;
	const struct lyd_node *entry = yang_dnode_get(tree, TOP "/item[name='a']");

	/* a copy of one list entry with its parents, as a get of one path */
	lyd_dup_single(entry, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS | LYD_DUP_WITH_PARENTS,
		       &part);
	while (lyd_parent(part))
		part = lyd_parent(part);
	frr_profile_defaults_add(&part, "datacenter");
	check("part: the leaves below the entry and its parents",
	      is(part, TOP "/item[name='a']/inner/depth", "20") &&
		      is(part, TOP "/item[name='a']/sub[id='1']/timer", "9") &&
		      is(part, TOP "/timer", "9"));
	check("part: no entry that is not in the copy", none(part, TOP "/item[name='b']"));
	lyd_free_all(part);

	/*
	 * a copy of one entry without its parents: a container at the top is
	 * refused beside it, and what was made for it does not stay
	 */
	part = NULL;
	lyd_dup_single(entry, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &part);
	frr_profile_defaults_add(&part, "datacenter");
	check("part: nothing at the top beside a copy without parents",
	      part && !part->parent && !part->next && part->prev == part);
	lyd_free_all(part);
	lyd_free_all(tree);
}

static void profile_cases(void)
{
	struct lyd_node *dc = parse("{\"frr-defaults:defaults\": {\"profile\": "
				    "\"frr-defaults:datacenter\"}}");
	struct lyd_node *trad = parse("{\"frr-defaults:defaults\": {\"profile\": "
				      "\"frr-defaults:traditional\"}}");
	struct lyd_node *unset = parse(data);

	check("profile: the profile a configuration holds",
	      !strcmp(frr_profile_of_config(dc), "datacenter") &&
		      !strcmp(frr_profile_of_config(trad), "traditional"));
	check("profile: traditional for a configuration without the leaf",
	      !strcmp(frr_profile_of_config(unset), "traditional") &&
		      !strcmp(frr_profile_of_config(NULL), "traditional"));
	lyd_free_all(dc);
	lyd_free_all(trad);
	lyd_free_all(unset);
}

int main(int argc, char **argv)
{
	yang_module_embed(&test_embed);
	yang_init(true, true, false);
	yang_module_load("frr-defaults", NULL);
	yang_module_load("frr-test-profile-show", NULL);
	yang_init_loading_complete();
	if (frr_profile_load(NULL, NULL)) {
		printf("the profile blocks do not load\n");
		return 1;
	}
	/* the active profile does not matter: the profile is named */
	frr_defaults_profile_set("datacenter");

	empty_cases();
	tree_cases();
	part_cases();
	profile_cases();

	printf("end.\n");
	yang_terminate();
	return failed;
}
