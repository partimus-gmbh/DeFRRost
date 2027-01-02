// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The engine of configuration decided per top-level node, and the
 * selection of every node an xpath names, on a module that holds a
 * classic container and a model-driven root list side by side
 * (tests/helpers/c/root_list_module.h):
 *
 * - a data node, a schema node and an xpath belong to the engine of their
 *   top-level node: an entry of the root list and what is below it, an
 *   augment included, are model-driven, the classic container of the same
 *   module is not. A module of one kind decides for each of its roots,
 *   one it does not have included. A root a module with both kinds does
 *   not have belongs to no engine.
 * - the split, the replace and the comparison by engine follow the
 *   top-level nodes.
 * - a copy from one datastore to another (yang_dnode_copy_engine()) is what
 *   the source has, its defaults and its flags included, and asks libyang for
 *   no default again: that costs more than the copy itself, for every entry
 *   the datastore has.
 * - yang_dnode_select() copies every node an xpath selects with its
 *   parents: every entry of a list for its path without keys, key-only
 *   entries included, one entry for a keyed path, nothing for none, the
 *   entries of a nested list below their one parent. yang_dnode_get()
 *   keeps its contract: nothing when an xpath selects several nodes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "model_driven.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "root_list_module.h"

static struct event_loop *master;
static int failed;

static const struct frr_yang_module_info *const modules[] = {
	ROOT_LIST_MODULE_INFOS,
};

/* the top-level trees that libyang was asked to add the defaults to */
static size_t completed;

LY_ERR lyd_new_implicit_all(struct lyd_node **tree, const struct ly_ctx *ctx, uint32_t options,
			    struct lyd_node **diff)
{
	static LY_ERR (*real)(struct lyd_node **, const struct ly_ctx *, uint32_t,
			      struct lyd_node **);
	struct lyd_node *node;

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_new_implicit_all");
	LY_LIST_FOR (*tree, node)
		completed++;
	return real(tree, ctx, options, diff);
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* clang-format off */
static const char data[] =
	"{\n"
	"\"frr-test-mixed:lib\":{\"item\":[{\"name\":\"i\",\"v\":1,\"frr-test-mixed-aug:y\":2}]},\n"
	"\"frr-test-mixed:misc\":{\"x\":3},\n"
	"\"frr-test-mixed:entry\":[\n"
	"{\"name\":\"red\",\"kind\":\"tenant\",\"label\":\"r\",\n"
	"\"sub\":[{\"id\":1,\"v\":10},{\"id\":2}],\n"
	"\"frr-test-mixed-aug:ext\":{\"x\":4}},\n"
	"{\"name\":\"blue\"},\n"
	"{\"name\":\"green\",\"label\":\"g\"}\n"
	"],\n"
	"\"frr-test-md:cfg\":{\"a\":5},\n"
	"\"frr-test-classic:top\":{\"b\":6}\n"
	"}\n";
/* clang-format on */

static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
			       LYD_VALIDATE_NO_STATE, &tree)) {
		printf("   the data does not parse: %s\n", ly_last_errmsg());
		return NULL;
	}
	return tree;
}

static bool has(const struct lyd_node *tree, const char *xpath)
{
	return tree && yang_dnode_exists(tree, xpath);
}

static unsigned int count(const struct lyd_node *tree, const char *xpath)
{
	struct ly_set *set = NULL;
	unsigned int n = 0;

	if (tree && !lyd_find_xpath(tree, xpath, &set))
		n = set->count;
	ly_set_free(set, NULL);
	return n;
}

static enum cli_engine dnode_engine(const struct lyd_node *tree, const char *xpath)
{
	const struct lyd_node *dnode = yang_dnode_get(tree, xpath);

	return dnode ? yang_dnode_engine(dnode) : CLI_ENGINE_COUNT;
}

static bool xpath_is(const char *xpath, enum cli_engine want)
{
	enum cli_engine engine;

	return yang_xpath_engine(xpath, &engine) && engine == want;
}

static unsigned int top_count(const struct lyd_node *tree)
{
	const struct lyd_node *n;
	unsigned int k = 0;

	LY_LIST_FOR (tree, n)
		k++;
	return k;
}

static void engines(struct lyd_node *tree)
{
	struct lyd_node *md, *legacy, *other;
	const struct lysc_node *snode;
	enum cli_engine engine;
	char buf[256];

	check("engine: an entry of the root list is model-driven",
	      dnode_engine(tree, RLM_ENTRY("red")) == CLI_ENGINE_MD &&
		      dnode_engine(tree, RLM_ENTRY("blue")) == CLI_ENGINE_MD);
	check("engine: a nested entry and an augmented node of the root list are model-driven",
	      dnode_engine(tree, RLM_ENTRY("red") "/sub[id='1']/v") == CLI_ENGINE_MD &&
		      dnode_engine(tree, RLM_ENTRY("red") "/frr-test-mixed-aug:ext/x") ==
			      CLI_ENGINE_MD);
	check("engine: the classic container of the same module stays classic, its augment too",
	      dnode_engine(tree, RLM_ITEM("i")) == CLI_ENGINE_LEGACY &&
		      dnode_engine(tree, RLM_ITEM("i") "/frr-test-mixed-aug:y") ==
			      CLI_ENGINE_LEGACY &&
		      dnode_engine(tree, RLM_MISC "/x") == CLI_ENGINE_LEGACY);
	check("engine: a module of one kind gives its kind to its roots",
	      dnode_engine(tree, RLM_MD_CFG "/a") == CLI_ENGINE_MD &&
		      dnode_engine(tree, RLM_CLASSIC_TOP "/b") == CLI_ENGINE_LEGACY);
	snode = yang_find_snode(ly_native_ctx, RLM_ENTRIES "/sub/v", 0);
	check("engine: a schema node below the root list is model-driven",
	      snode && yang_snode_engine(snode) == CLI_ENGINE_MD);
	snode = yang_find_snode(ly_native_ctx, "/frr-test-mixed:lib/item/v", 0);
	check("engine: a schema node below the classic container is classic",
	      snode && yang_snode_engine(snode) == CLI_ENGINE_LEGACY);

	check("xpath: the root list without keys is model-driven",
	      xpath_is(RLM_ENTRIES, CLI_ENGINE_MD));
	check("xpath: an entry and a node below it are model-driven",
	      xpath_is(RLM_ENTRY("red"), CLI_ENGINE_MD) &&
		      xpath_is(RLM_ENTRY("red") "/sub[id='1']/v", CLI_ENGINE_MD) &&
		      xpath_is("frr-test-mixed:entry[name='a b/c']/label", CLI_ENGINE_MD));
	check("xpath: the classic container of the same module is classic",
	      xpath_is("/frr-test-mixed:lib", CLI_ENGINE_LEGACY) &&
		      xpath_is(RLM_ITEM("i") "/v", CLI_ENGINE_LEGACY) &&
		      xpath_is(RLM_MISC, CLI_ENGINE_LEGACY));
	check("xpath: an unknown root of a module with both kinds belongs to no engine",
	      !yang_xpath_engine("/frr-test-mixed:nothing", &engine) &&
		      !yang_xpath_engine("/frr-test-mixed:*", &engine) &&
		      !yang_xpath_engine("/frr-test-mixed:entr", &engine));
	check("xpath: a module of one kind decides for every root, an unknown one too",
	      xpath_is(RLM_MD_CFG, CLI_ENGINE_MD) &&
		      xpath_is("/frr-test-md:nothing", CLI_ENGINE_MD) &&
		      xpath_is(RLM_CLASSIC_TOP, CLI_ENGINE_LEGACY) &&
		      xpath_is("/frr-test-classic:nothing", CLI_ENGINE_LEGACY));
	check("xpath: the root and a module that is not loaded belong to no engine",
	      !yang_xpath_engine("/", &engine) && !yang_xpath_engine("/frr-nothing:top", &engine));
	check("top name: an xpath names its first node with its module",
	      yang_xpath_top_name(RLM_ENTRY("x/y") "/label", buf, sizeof(buf)) &&
		      !strcmp(buf, "frr-test-mixed:entry") &&
		      yang_xpath_top_name("/frr-test-mixed:lib/item", buf, sizeof(buf)) &&
		      !strcmp(buf, "frr-test-mixed:lib") &&
		      !yang_xpath_top_name("/", buf, sizeof(buf)));

	md = yang_dnode_dup_engine(tree, CLI_ENGINE_MD);
	legacy = yang_dnode_dup_engine(tree, CLI_ENGINE_LEGACY);
	check("split: the model-driven copy holds the entries and not the classic container",
	      count(md, RLM_ENTRIES) == 3 && has(md, RLM_MD_CFG) && !has(md, RLM_ITEM("i")) &&
		      !has(md, RLM_MISC) && !has(md, RLM_CLASSIC_TOP));
	check("split: the classic copy holds the classic containers and not the entries",
	      has(legacy, RLM_ITEM("i")) && has(legacy, RLM_MISC) && has(legacy, RLM_CLASSIC_TOP) &&
		      count(legacy, RLM_ENTRIES) == 0 && !has(legacy, RLM_MD_CFG));
	lyd_free_all(md);
	lyd_free_all(legacy);

	other = yang_dnode_dup(tree);
	yang_dnode_replace_engine(&other, NULL, CLI_ENGINE_MD);
	check("replace: emptying the model-driven engine keeps the classic containers",
	      has(other, RLM_ITEM("i")) && has(other, RLM_MISC "/x") &&
		      count(other, RLM_ENTRIES) == 0 && !has(other, RLM_MD_CFG "/a"));
	lyd_free_all(other);

	other = yang_dnode_dup(tree);
	lyd_change_term(yang_dnode_get(other, RLM_ENTRY("green") "/label"), "h");
	check("differ: a change of an entry differs in the model-driven engine only",
	      yang_dnode_engines_differ(tree, other) == CLI_ENGINE_BIT(CLI_ENGINE_MD));
	lyd_change_term(yang_dnode_get(other, RLM_ITEM("i") "/v"), "9");
	check("differ: a change of the classic container differs in the classic engine too",
	      yang_dnode_engines_differ(tree, other) == CLI_ENGINE_ALL);
	lyd_free_all(other);
}

static bool same(const struct lyd_node *a, const struct lyd_node *b)
{
	return !lyd_compare_siblings(a, b, LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS);
}

/* entries more beside those of the tree, as a datastore has them: with their defaults */
static struct lyd_node *datastore(const struct lyd_node *tree, unsigned int entries)
{
	struct lyd_node *store = yang_dnode_dup(tree), *entry;
	char xpath[XPATH_MAXLEN], name[16];
	unsigned int i;

	for (i = 0; i < entries; i++) {
		snprintfrr(name, sizeof(name), "n%u", i);
		snprintfrr(xpath, sizeof(xpath), RLM_ENTRIES "[name=%pSX]/label", name);
		if (lyd_new_path(store, ly_native_ctx, xpath, "x", 0, &entry)) /* dflt-ok */
			return NULL;
	}
	if (lyd_new_implicit_all(&store, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL))
		return NULL;
	return store;
}

static void copies(const struct lyd_node *tree)
{
	struct lyd_node *src = datastore(tree, 100), *dst = yang_dnode_dup(tree), *node;
	struct lyd_node *classic = yang_dnode_dup_engine(dst, CLI_ENGINE_LEGACY), *part;

	check("copy: a datastore with 100 entries more", count(src, RLM_ENTRIES) == 103);
	node = yang_dnode_get(src, RLM_ENTRY("n7") "/label");
	node->flags |= LYD_NEW;
	yang_dnode_get(src, RLM_ENTRY("n8") "/label")->flags &= ~LYD_NEW;

	completed = 0;
	yang_dnode_copy_engine(&dst, src, CLI_ENGINE_MD);
	printf("   %zu top-level trees asked for their defaults\n", completed);
	check("copy: no entry is asked for its defaults again", completed == 0);
	check("copy: the model-driven engine is that of the source",
	      yang_dnode_engines_differ(src, dst) == 0 && count(dst, RLM_ENTRIES) == 103);
	check("copy: a node keeps its flags",
	      yang_dnode_get(dst, RLM_ENTRY("n7") "/label")->flags & LYD_NEW &&
		      !(yang_dnode_get(dst, RLM_ENTRY("n8") "/label")->flags & LYD_NEW));
	part = yang_dnode_dup_engine(dst, CLI_ENGINE_LEGACY);
	check("copy: the classic engine is what it was", same(part, classic));
	lyd_free_all(part);
	lyd_free_all(dst);

	dst = NULL;
	yang_dnode_copy_engine(&dst, src, CLI_ENGINE_MD);
	part = yang_dnode_dup_engine(src, CLI_ENGINE_MD);
	check("copy: into nothing, the engine alone", dst && same(dst, part));
	lyd_free_all(part);
	yang_dnode_copy_engine(&dst, NULL, CLI_ENGINE_MD);
	check("copy: of nothing, the engine is empty", count(dst, RLM_ENTRIES) == 0);
	lyd_free_all(dst);

	/* data that comes from a file has no defaults: a replace adds them */
	dst = yang_dnode_dup(tree);
	part = NULL;
	check("replace: an entry without its defaults",
	      !lyd_new_path(NULL, ly_native_ctx, RLM_ENTRY("file") "/label", "f", 0, /* dflt-ok */
			    &part));
	yang_dnode_replace_engine(&dst, part, CLI_ENGINE_MD);
	check("replace: the entry has them",
	      count(dst, RLM_ENTRIES) == 1 && has(dst, RLM_ENTRY("file") "/kind"));
	lyd_free_all(dst);
	lyd_free_all(src);
	lyd_free_all(classic);
}

static void selection(struct lyd_node *tree)
{
	struct lyd_node *sel = NULL;
	LY_ERR err;

	err = yang_dnode_select(tree, RLM_ENTRIES, &sel);
	check("select: a list path without keys selects every entry, the key-only one too",
	      !err && top_count(sel) == 3 && has(sel, RLM_ENTRY("red") "/sub[id='2']") &&
		      has(sel, RLM_ENTRY("blue")) && has(sel, RLM_ENTRY("green") "/label") &&
		      !has(sel, RLM_MISC) && !has(sel, RLM_MD_CFG));
	lyd_free_all(sel);

	err = yang_dnode_select(tree, RLM_ENTRY("green"), &sel);
	check("select: a keyed path selects its entry alone",
	      !err && top_count(sel) == 1 && has(sel, RLM_ENTRY("green") "/label"));
	lyd_free_all(sel);

	err = yang_dnode_select(tree, RLM_ENTRY("none"), &sel);
	check("select: nothing selected is no tree and no error", !err && !sel);

	err = yang_dnode_select(tree, RLM_ENTRY("red") "/sub", &sel);
	check("select: a nested list without keys selects its entries below their one parent",
	      !err && top_count(sel) == 1 && count(sel, RLM_ENTRY("red") "/sub") == 2 &&
		      !has(sel, RLM_ENTRY("red") "/label"));
	lyd_free_all(sel);

	err = yang_dnode_select(tree, "/frr-test-mixed:entry[", &sel);
	check("select: an xpath that does not parse is an error", err && !sel);

	check("get: an xpath that selects several nodes still finds none",
	      !yang_dnode_get(tree, RLM_ENTRIES) && yang_dnode_get(tree, RLM_ENTRY("blue")));
}

int main(int argc, char **argv)
{
	struct lyd_node *tree;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	root_list_module_embed();
	nb_init(master, modules, array_size(modules), false);

	tree = tree_of(data);
	check("the data parses", tree != NULL);
	if (tree) {
		engines(tree);
		copies(tree);
		selection(tree);
	}
	lyd_free_all(tree);

	nb_terminate();
	yang_terminate();
	cmd_terminate();
	vty_terminate();
	event_master_free(master);
	return failed;
}
