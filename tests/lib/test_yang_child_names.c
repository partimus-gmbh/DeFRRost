// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Finding a node by the names below another one, held against the answer of
 * libyang's XPath:
 *
 * - on the configurations of tests/lib/vrf_model_data and a route map, from
 *   every node: every path of up to three names its schema allows, with and
 *   without the module, from the node and from its parents, names that do
 *   not exist and paths that are no paths of names. yang_dnode_get(),
 *   yang_dnode_exists(), yang_dnode_count() and yang_dnode_iterate() answer
 *   what lyd_find_xpath() finds.
 * - the same on two small modules that hold what the configurations do not:
 *   one name in two modules, choices, operations, opaque nodes, nodes
 *   whose condition is false, a subtree that hangs nowhere.
 * - a name is found without an XPath evaluation, among 4,000 siblings too.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <glob.h>

#include "yang.h"

/* clang-format off */
static const char names_module[] =
	"module frr-test-names {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-names\";\n"
	"  prefix n;\n"
	"  container top {\n"
	"    leaf both { type string; }\n"
	"    leaf own { type string; default \"d\"; }\n"
	"    leaf-list values { type string; }\n"
	"    list item {\n"
	"      key \"name\";\n"
	"      leaf name { type string; }\n"
	"      container box { leaf in { type string; } }\n"
	"      container seen { presence \"seen\"; leaf in { type string; } }\n"
	"      action poke { input { leaf in { type string; } } }\n"
	"      action prod { input { leaf in { type string; } } }\n"
	"    }\n"
	"    choice kind {\n"
	"      case one { leaf c1 { type string; } }\n"
	"      case two { container c2 { leaf in { type string; } } }\n"
	"    }\n"
	"    notification rang { leaf both { type string; } }\n"
	"  }\n"
	"  rpc act {\n"
	"    input { leaf both { type string; } leaf only-in { type string; } }\n"
	"    output { leaf both { type string; } leaf only-out { type string; } }\n"
	"  }\n"
	"}\n";

static const char names_aug_module[] =
	"module frr-test-names-aug {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-names-aug\";\n"
	"  prefix a;\n"
	"  import frr-test-names { prefix n; }\n"
	"  augment \"/n:top\" {\n"
	"    leaf both { type string; }\n"
	"    leaf-list values { type string; }\n"
	"    leaf far { type string; }\n"
	"    container item { leaf in { type string; } }\n"
	"  }\n"
	"  augment \"/n:top/n:item/n:box\" { leaf in { type string; } leaf far { type string; } }\n"
	"}\n";

static const char list_data[] =
	"{\"frr-filter:lib\":{\"access-list\":[\n"
	"{\"type\":\"ipv4\",\"name\":\"a\",\"remark\":\"d\",\"entry\":[\n"
	"{\"sequence\":10,\"action\":\"permit\",\"ipv4-prefix\":\"10.0.0.0/8\"},\n"
	"{\"sequence\":20,\"action\":\"deny\",\"ipv4-prefix\":\"10.1.0.0/16\"}]},\n"
	"{\"type\":\"ipv4\",\"name\":\"b\",\"entry\":[\n"
	"{\"sequence\":5,\"action\":\"deny\",\"ipv4-prefix\":\"10.0.0.0/8\"}]}]}}";
/* clang-format on */

static struct yang_module_embed names_embed = {
	.mod_name = "frr-test-names",
	.data = names_module,
	.format = LYS_IN_YANG,
};
static struct yang_module_embed names_aug_embed = {
	.mod_name = "frr-test-names-aug",
	.data = names_aug_module,
	.format = LYS_IN_YANG,
};

static const char *const models[] = {
	"frr-vrf",
	"frr-services",
	"frr-bgp",
	"frr-bgp-bmp",
	"frr-bgp-rpki",
	"frr-static",
	"frr-router",
	"frr-bfd",
	"frr-filter",
	"frr-test-names",
	"frr-test-names-aug",
};

static int fail;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		fail = 1;
}

/* every XPath evaluation of lib goes through here: this one is found before libyang's */
static uint32_t evaluations;

LY_ERR lyd_find_xpath(const struct lyd_node *ctx_node, const char *xpath, struct ly_set **set)
{
	evaluations++;
	return lyd_find_xpath3(ctx_node, ctx_node, xpath, LY_VALUE_JSON, NULL, NULL, set);
}

/* one comparison: the readers of lib against libyang */
struct tally {
	const char *what;
	uint32_t compared;
	uint32_t found;
	uint32_t wrong;
	/* paths that took an evaluation */
	uint32_t evaluated;
	/* paths that yang_dnode_find_by_names() leaves to XPath */
	uint32_t left;
};

struct seen {
	const struct ly_set *set;
	uint32_t at;
	bool same;
};

static int iterate_one(const struct lyd_node *dnode, void *arg)
{
	struct seen *seen = arg;

	if (seen->at >= seen->set->count || seen->set->dnodes[seen->at] != dnode)
		seen->same = false;
	seen->at++;
	return YANG_ITER_CONTINUE;
}

static void compare(struct tally *tally, const struct lyd_node *node, const char *path)
{
	struct ly_set *set = NULL;
	struct yang_dnode_hits hits;
	struct seen seen;
	struct lyd_node *want = NULL;
	uint32_t before, count;
	bool ok;

	/* these two drop a leading "./" */
	if (lyd_find_xpath3(node, node, strncmp(path, "./", 2) ? path : path + 2, LY_VALUE_JSON,
			    NULL, NULL, &set))
		set = NULL;
	count = set ? set->count : 0;
	if (count == 1)
		want = set->dnodes[0];

	before = evaluations;
	ok = yang_dnode_get(node, path) == want;
	if (evaluations != before)
		tally->evaluated++;
	ok = ok && yang_dnode_exists(node, path) == !!count;
	ly_set_free(set, NULL);

	/* and these two do not */
	if (lyd_find_xpath3(node, node, path, LY_VALUE_JSON, NULL, NULL, &set))
		set = NULL;
	if (set) {
		seen = (struct seen){ .set = set, .same = true };
		yang_dnode_iterate(iterate_one, &seen, node, "%s", path);
		ok = ok && seen.same && seen.at == set->count;
		ok = ok && yang_dnode_count(node, "%s", path) == set->count;
	}

	/* it says so when it does not know, and what is an error it does not know */
	if (yang_dnode_find_by_names(node, path, UINT32_MAX, &hits))
		ok = ok && set && hits.count == set->count &&
		     hits.first == (set->count ? set->dnodes[0] : NULL);
	else
		tally->left++;

	tally->compared++;
	if (want)
		tally->found++;
	if (!ok && tally->wrong++ < 10) {
		char at[XPATH_MAXLEN];

		printf("   %s: '%s' from %s: %u by XPath\n", tally->what, path,
		       yang_dnode_get_path(node, at, sizeof(at)), count);
	}
	ly_set_free(set, NULL);
}

/* every path of up to depth names below the schema node, each behind prefix */
static void compare_names(struct tally *tally, const struct lyd_node *node, const char *prefix,
			  const struct lysc_node *schema, int depth)
{
	const struct lysc_node *child = NULL;
	char path[XPATH_MAXLEN];

	if (!CHECK_FLAG(schema->nodetype, LYS_CONTAINER | LYS_LIST))
		return;
	while ((child = lys_getnext(child, schema, NULL, 0))) {
		snprintfrr(path, sizeof(path), "%s%s", prefix, child->name);
		compare(tally, node, path);
		if (depth > 1) {
			strlcat(path, "/", sizeof(path));
			compare_names(tally, node, path, child, depth - 1);
		}
		snprintfrr(path, sizeof(path), "%s%s:%s", prefix, child->module->name, child->name);
		compare(tally, node, path);
	}
	snprintfrr(path, sizeof(path), "%sno-such-name", prefix);
	compare(tally, node, path);
	strlcat(path, "/none", sizeof(path));
	compare(tally, node, path);
}

/* paths that are none of names, and the ones with a dot */
/* clang-format off */
static const char *const others[] = {
	".", "..", "...", "./.", "../..", "../.", "./..", "", "/", "./", "name/",
	"name//name", "//name", "name/.", "name/..", "name/../name", "*", "../*", "name[1]",
	".[1]", "nosuch:name", "none/x:y", " name", "name ", "node()", "text()", "node",
	"text", "div", "and", "-name", "1name", "name | name", "self::name", "@name", "a:b:c",
	":name", "name:", "count(name)", "/frr-vrf:vrf", "../../none", "none/../name",
	"none/..", "frr-vrf:name", "frr-test-names:both", "both", "own/..", "item/box",
	"item/box/in", "item/seen/in", "values/.", "item/.", "item/..", "item/name",
	"item/in", "poke", "../../prod", "../../poke", "../prod", "item/poke", "rang",
	"only-in", "only-out", "in", "far", "c1", "c2/in", "kind", "one/c1", "kind/one/c1",
	"../both", "../far", "../../both", "../item/in", "../box/in", "../box/far",
	"../values", "../frr-test-names-aug:values",
};
/* clang-format on */

/* three names deep from the first node of a schema node, two from the next ones, then one */
static int depth_of(const struct lysc_node *schema)
{
	static struct {
		const struct lysc_node *schema;
		uint32_t nodes;
	} seen[4000];
	size_t i;

	for (i = 0; i < array_size(seen) && seen[i].schema && seen[i].schema != schema; i++)
		;
	assert(i < array_size(seen));
	seen[i].schema = schema;
	seen[i].nodes++;
	return seen[i].nodes == 1 ? 3 : seen[i].nodes <= 4 ? 2 : 1;
}

static void compare_tree(struct tally *tally, const struct lyd_node *tree, int depth)
{
	const struct lyd_node *top, *node;
	bool all = depth;

	LY_LIST_FOR (tree, top) {
		LYD_TREE_DFS_BEGIN (top, node) {
			if (node->schema) {
				if (!all)
					depth = depth_of(node->schema);
				compare_names(tally, node, "", node->schema, depth);
				compare_names(tally, node, "./", node->schema, 1);
			}
			if (node->parent && node->parent->schema) {
				compare_names(tally, node, "../", node->parent->schema,
					      MIN(depth, 2));
				if (node->parent->parent)
					compare_names(tally, node, "../../",
						      node->parent->parent->schema, 1);
			}
			for (size_t i = 0; i < array_size(others); i++)
				compare(tally, node, others[i]);
			LYD_TREE_DFS_END(top, node);
		}
	}
}

/* compare, and name the first paths that took an XPath evaluation */
static void compare_named(struct tally *tally, const struct lyd_node *node, const char *path)
{
	uint32_t before = tally->evaluated;
	char at[XPATH_MAXLEN];

	compare(tally, node, path);
	if (tally->evaluated != before && before < 10)
		printf("   %s: an XPath evaluation for '%s' from %s\n", tally->what, path,
		       yang_dnode_get_path(node, at, sizeof(at)));
}

static bool tally_result(const struct tally *tally)
{
	printf("   %s: %u paths, %u found, %u with an XPath evaluation, %u wrong\n", tally->what,
	       tally->compared, tally->found, tally->evaluated, tally->wrong);
	return tally->found && !tally->wrong;
}

/* the top-level node of a module, others may hold defaults */
static struct lyd_node *top_of(struct lyd_node *tree, const char *module)
{
	struct lyd_node *top;

	LY_LIST_FOR (lyd_first_sibling(tree), top)
		if (!strcmp(top->schema->module->name, module))
			return top;
	printf("   the tree has no node of %s\n", module);
	exit(1);
}

static struct lyd_node *tree_of(const char *json, uint32_t parse, uint32_t validate)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, parse | LYD_PARSE_STRICT, validate,
			       &tree)) {
		printf("   the data does not parse: %s\n", ly_last_errmsg());
		exit(1);
	}
	return tree;
}

static void compare_documents(void)
{
	struct tally tally = { .what = "configurations" }, names = { .what = "one name" };
	struct lyd_node *tree, *top, *node;
	size_t trees = 0;
	glob_t files;

	if (glob(VRF_MODEL_DATA "/valid/*.json", 0, NULL, &files))
		files.gl_pathc = 0;
	for (size_t i = 0; i <= files.gl_pathc; i++) {
		tree = NULL;
		if (i == files.gl_pathc)
			tree = tree_of(list_data, LYD_PARSE_NO_STATE, LYD_VALIDATE_NO_STATE);
		else if (lyd_parse_data_path(ly_native_ctx, files.gl_pathv[i], LYD_JSON,
					     LYD_PARSE_STRICT | LYD_PARSE_NO_STATE,
					     LYD_VALIDATE_NO_STATE, &tree))
			continue;
		trees++;
		compare_tree(&tally, tree, 0);

		/* a child without its module is a child: every node from its parent */
		LY_LIST_FOR (tree, top) {
			LYD_TREE_DFS_BEGIN (top, node) {
				if (node->parent &&
				    strcmp(top->schema->module->name, "frr-test-names"))
					compare_named(&names, lyd_parent(node), node->schema->name);
				LYD_TREE_DFS_END(top, node);
			}
		}
		lyd_free_all(tree);
	}
	result("configurations: every tree was read", trees == files.gl_pathc + 1 && trees > 20);
	globfree(&files);
	result("configurations: the readers answer what XPath finds", tally_result(&tally));
	result("configurations: a name takes no XPath evaluation",
	       tally_result(&names) && !names.evaluated);
}

static void case_result(const struct tally *tally)
{
	char title[128];

	snprintfrr(title, sizeof(title), "small modules: %s", tally->what);
	result(title, tally_result(tally));
}

static void one_case(const char *name, const struct lyd_node *tree)
{
	struct tally tally = { .what = name };

	compare_tree(&tally, tree, 3);
	case_result(&tally);
}

#define ITEMS                                                                                     \
	"\"item\":[{\"name\":\"i\",\"box\":{\"in\":\"x\",\"frr-test-names-aug:in\":\"y\",\n"      \
	"\"frr-test-names-aug:far\":\"z\"}},{\"name\":\"j\",\"seen\":{}},{\"name\":\"k\"}]"

static void small_modules(void)
{
	/* clang-format off */
	static const struct {
		const char *name;
		const char *json;
	} cases[] = {
		{ "each name in its own module",
		  "{\"frr-test-names:top\":{\"both\":\"b\",\"values\":[\"1\",\"2\"]," ITEMS "}}" },
		{ "each name in the other module",
		  "{\"frr-test-names:top\":{\"frr-test-names-aug:both\":\"b\",\n"
		  "\"frr-test-names-aug:values\":[\"1\"],\"frr-test-names-aug:far\":\"f\",\n"
		  "\"frr-test-names-aug:item\":{\"in\":\"x\"}}}" },
		{ "one name in both modules",
		  "{\"frr-test-names:top\":{\"both\":\"b\",\"frr-test-names-aug:both\":\"c\",\n"
		  "\"values\":[\"1\"],\"frr-test-names-aug:values\":[\"1\",\"2\"]," ITEMS ",\n"
		  "\"frr-test-names-aug:item\":{\"in\":\"x\"}}}" },
		{ "the first case of a choice", "{\"frr-test-names:top\":{\"c1\":\"x\"}}" },
		{ "the second case of a choice",
		  "{\"frr-test-names:top\":{\"c2\":{\"in\":\"x\"},\"item\":[{\"name\":\"i\"}]}}" },
	};
	/* clang-format on */
	struct tally condition = { .what = "a condition that is false" };
	struct tally nowhere = { .what = "a subtree that hangs nowhere" };
	struct lyd_node *tree, *top, *node, *copy;

	for (size_t i = 0; i < array_size(cases); i++) {
		tree = tree_of(cases[i].json, 0, 0);
		one_case(cases[i].name, tree);
		lyd_free_all(tree);
	}

	/* a node whose condition is false is not there, unless one stands on it */
	tree = tree_of(cases[2].json, 0, 0);
	top = top_of(tree, "frr-test-names");
	LY_LIST_FOR (lyd_child(top), node) {
		SET_FLAG(node->flags, LYD_WHEN_FALSE);
		compare_tree(&condition, tree, 3);
		UNSET_FLAG(node->flags, LYD_WHEN_FALSE);
	}
	case_result(&condition);
	SET_FLAG(top->flags, LYD_WHEN_FALSE);
	one_case("a false condition of the parent", tree);
	UNSET_FLAG(top->flags, LYD_WHEN_FALSE);

	/* the copy of a list entry without its parents */
	LY_LIST_FOR (lyd_child(top), node)
		if (node->schema->nodetype == LYS_LIST)
			break;
	if (!node || lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE, &copy)) {
		printf("   no copy of a list entry: %s\n", node ? ly_last_errmsg() : "no entry");
		exit(1);
	}
	compare_tree(&nowhere, copy, 2);
	tally_result(&nowhere);
	result("small modules: XPath finds nothing in a subtree that hangs nowhere",
	       nowhere.compared && !nowhere.found && !nowhere.wrong);
	lyd_free_all(copy);
	lyd_free_all(tree);

	/* opaque nodes, of a name of the schema and of another one */
	tree = tree_of(cases[4].json, 0, 0);
	top = top_of(tree, "frr-test-names");
	if (lyd_new_opaq(top, NULL, "both", "o", NULL, "frr-test-names", NULL) ||
	    lyd_new_opaq(top, NULL, "none", "o", NULL, "frr-test-names", NULL))
		exit(1);
	one_case("opaque nodes", tree);
	lyd_free_all(tree);
}

static struct lyd_node *new_node(struct lyd_node *parent, const char *path, uint32_t options)
{
	struct lyd_node *node = NULL;

	if (yang_new_path2(parent, ly_native_ctx, path, "v", 0, options, NULL, &node) || !node) {
		printf("   no node %s: %s\n", path, ly_last_errmsg());
		exit(1);
	}
	return node;
}

static void operations(void)
{
	struct lyd_node *tree;

	tree = new_node(NULL, "/frr-test-names:act", 0);
	new_node(tree, "both", 0);
	new_node(tree, "only-in", 0);
	one_case("the input of an RPC", tree);
	lyd_free_all(tree);

	tree = new_node(NULL, "/frr-test-names:act", 0);
	new_node(tree, "both", LYD_NEW_VAL_OUTPUT);
	new_node(tree, "only-out", LYD_NEW_VAL_OUTPUT);
	one_case("the output of an RPC", tree);
	lyd_free_all(tree);

	tree = tree_of("{\"frr-test-names:top\":{\"item\":[{\"name\":\"i\"}]}}", 0, 0);
	new_node(tree, "/frr-test-names:top/item[name='i']/poke/in", 0);
	new_node(tree, "/frr-test-names:top/item[name='i']/prod/in", 0);
	new_node(tree, "/frr-test-names:top/rang/both", 0);
	one_case("an action and a notification below configuration", tree);
	lyd_free_all(tree);
}

#define SIBLINGS 4000

static struct lyd_node *many_tenants(void)
{
	struct lyd_node *tree;
	char *json;
	size_t size;
	FILE *f = open_memstream(&json, &size);

	fprintf(f, "{\"frr-vrf:vrf\":[");
	for (uint32_t i = 0; i < SIBLINGS; i++)
		fprintf(f, "%s{\"name\":\"t%u\",\"type\":\"tenant\"}", i ? "," : "", i);
	fprintf(f, "],\"frr-services:services\":{\"vpls\":[");
	for (uint32_t i = 0; i < SIBLINGS; i++)
		fprintf(f, "%s{\"name\":\"b%u\"}", i ? "," : "", i);
	fprintf(f, "],\"domain\":[{\"name\":\"dc\"}]}}");
	fclose(f);
	tree = tree_of(json, LYD_PARSE_ONLY, 0);
	free(json);
	return tree;
}

/* the data nodes looked at for a path that finds count nodes, more than all when it differs */
static uint32_t looks(const struct lyd_node *node, const char *path, uint32_t limit, uint32_t count)
{
	struct yang_dnode_hits hits;

	if (!yang_dnode_find_by_names(node, path, limit, &hits) || hits.count != count)
		return UINT32_MAX;
	return hits.looked_at;
}

/* a limit of 0 gives no node, whatever the path names */
static bool none_found(const struct lyd_node *node, const char *path)
{
	struct yang_dnode_hits hits;

	return yang_dnode_find_by_names(node, path, 0, &hits) && !hits.count && !hits.first;
}

static void many_siblings(void)
{
	struct lyd_node *tree = many_tenants(), *services, *vrf, *node;
	uint32_t entries = 0, bad = 0;

	services = top_of(tree, "frr-services");

	evaluations = 0;
	LY_LIST_FOR (lyd_first_sibling(tree), vrf) {
		if (strcmp(vrf->schema->name, "vrf"))
			continue;
		entries++;
		if (strcmp(yang_dnode_get_string(vrf, "type"), "tenant") ||
		    yang_dnode_exists(vrf, "frr-bgp:bgp") ||
		    yang_dnode_get(vrf, "frr-services:l3vpn/vni"))
			bad++;
	}
	printf("   %u entries, %u XPath evaluations\n", entries, evaluations);
	result("4,000 top-level siblings: read right", entries == SIBLINGS && !bad);
	result("4,000 top-level siblings: no XPath evaluation", !evaluations);

	evaluations = 0;
	entries = 0;
	LY_LIST_FOR (lyd_child(services), node) {
		if (strcmp(node->schema->name, "vpls"))
			continue;
		entries++;
		if (!yang_dnode_exists(node, "name") || yang_dnode_get(node, "vrf") ||
		    !yang_dnode_exists(node, "../vpls") ||
		    yang_dnode_exists(node, "../no-such-name"))
			bad++;
	}
	bad += yang_dnode_count(services, "vpls") != SIBLINGS;
	printf("   %u entries, %u XPath evaluations\n", entries, evaluations);
	result("4,000 siblings below one node: read right", entries == SIBLINGS && !bad);
	result("4,000 siblings below one node: no XPath evaluation", !evaluations);
	/* no node is looked at but those found */
	node = top_of(tree, "frr-vrf");
	result("4,000 top-level siblings: one look for a name",
	       looks(node, "type", UINT32_MAX, 1) == 1 && looks(node, "../type", 1, 1) > 1 &&
		       looks(node, "linux-vrf", UINT32_MAX, 0) == 0);
	node = lyd_child(services);
	result("4,000 siblings below one node: one look for a name",
	       looks(services, "domain", UINT32_MAX, 1) == 1 &&
		       looks(services, "domain/name", 1, 1) == 2 &&
		       looks(node, "../domain/name", 1, 1) == 2 &&
		       looks(services, "vpls", 1, 1) == 1 &&
		       looks(services, "vpls", UINT32_MAX, SIBLINGS) == SIBLINGS &&
		       looks(services, "no-such-name", 1, 0) == 0);
	result("none is asked for: none is found",
	       none_found(services, ".") && none_found(services, "vpls") &&
		       none_found(services, "domain/name") && none_found(services, "no-such-name"));
	lyd_free_all(tree);
}

int main(int argc, char **argv)
{
	static const char *const all_features[] = { "*", NULL };

	/* a path that finds several nodes is warned about, and here are many of them */
	zlog_aux_init("NONE: ", LOG_ERR);
	setvbuf(stdout, NULL, _IOLBF, 0);

	yang_module_embed(&names_embed);
	yang_module_embed(&names_aug_embed);
	yang_init(true, false, false);
	for (size_t i = 0; i < array_size(models); i++)
		yang_module_load(models[i], (const char **)all_features);
	/* half of the paths are errors on purpose */
	ly_log_options(LY_LOSTORE_LAST);

	compare_documents();
	small_modules();
	operations();
	many_siblings();

	yang_terminate();
	return fail;
}
