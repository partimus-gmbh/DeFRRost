// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The comparison of the trees of one engine (yang_dnode_engine_differs()) and
 * the target of a commit (nb_config_dup_engines()), and what they copy.
 *
 * Every pair out of a set of small trees is compared, in both engines, with
 * the implicit defaults and without. The answer is that of libyang over copies
 * of the trees of the engine alone. Two that are the same are compared without
 * a copy, and the target of a commit has each tree copied once, from where it
 * comes. The counters stand in front of libyang's own copy functions.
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
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static unsigned int copied;

LY_ERR lyd_dup_single(const struct lyd_node *node, struct lyd_node *parent, uint32_t options,
		      struct lyd_node **dup)
{
	static LY_ERR (*real)(const struct lyd_node *, struct lyd_node *, uint32_t,
			      struct lyd_node **);

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_dup_single");
	/* a difference that is found is a copy of the node, not of its tree */
	if (!lyd_parent(node))
		copied++;
	return real(node, parent, options, dup);
}

LY_ERR lyd_dup_siblings(const struct lyd_node *node, struct lyd_node *parent, uint32_t options,
			struct lyd_node **dup)
{
	static LY_ERR (*real)(const struct lyd_node *, struct lyd_node *, uint32_t,
			      struct lyd_node **);
	const struct lyd_node *each;

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_dup_siblings");
	LY_LIST_FOR (lyd_parent(node) ? NULL : node, each)
		copied++;
	return real(node, parent, options, dup);
}

static unsigned int differences;

LY_ERR lyd_diff_tree(const struct lyd_node *first, const struct lyd_node *second, uint16_t options,
		     struct lyd_node **diff)
{
	static LY_ERR (*real)(const struct lyd_node *, const struct lyd_node *, uint16_t,
			      struct lyd_node **);

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_diff_tree");
	differences++;
	return real(first, second, options, diff);
}

/* clang-format off */
static struct yang_module_embed embeds[] = {
	{ .mod_name = "test-line", .format = LYS_IN_YANG, .data =
"module test-line {\n"
"  yang-version 1.1; namespace \"urn:test-line\"; prefix l;\n"
"  container line { leaf a { type string; } leaf d { type uint8; default 3; } }\n"
"  list user { key name; ordered-by user; leaf name { type string; } leaf v { type string; } }\n"
"}\n" },
	{ .mod_name = "test-tree", .format = LYS_IN_YANG, .data =
"module test-tree {\n"
"  yang-version 1.1; namespace \"urn:test-tree\"; prefix t;\n"
"  import frr-cli { prefix frr-cli; }\n"
"  frr-cli:model-driven;\n"
"  container box { leaf a { type string; } leaf d { type uint8; default 3; }\n"
"    container p { presence \"p\"; }\n"
"    list in { key name; ordered-by user; leaf name { type string; } leaf v { type string; } }\n"
"    leaf-list set { type string; } anydata any; }\n"
"  list sys { key name; leaf name { type string; } leaf v { type string; } }\n"
"  list usr { key name; ordered-by user; leaf name { type string; } leaf v { type string; } }\n"
"}\n" },
};

/* Each tree is one of these, or two of them side by side. */
static const char *const parts[] = {
	"\"test-line:line\":{\"a\":\"1\"}",
	"\"test-line:line\":{\"d\":3}",
	"\"test-line:user\":[{\"name\":\"a\"},{\"name\":\"b\"}]",
	"\"test-line:user\":[{\"name\":\"b\"},{\"name\":\"a\"}]",
	"\"test-tree:box\":{\"a\":\"1\"}",
	"\"test-tree:box\":{\"a\":\"2\"}",
	"\"test-tree:box\":{\"d\":3}",
	"\"test-tree:box\":{\"d\":4}",
	"\"test-tree:box\":{\"p\":{}}",
	"\"test-tree:box\":{\"set\":[\"x\",\"y\"]}",
	"\"test-tree:box\":{\"set\":[\"y\",\"x\"]}",
	"\"test-tree:box\":{\"in\":[{\"name\":\"a\"},{\"name\":\"b\"}]}",
	"\"test-tree:box\":{\"in\":[{\"name\":\"b\"},{\"name\":\"a\"}]}",
	"\"test-tree:sys\":[{\"name\":\"a\"},{\"name\":\"b\"}]",
	"\"test-tree:sys\":[{\"name\":\"b\"},{\"name\":\"a\"}]",
	"\"test-tree:sys\":[{\"name\":\"a\"},{\"name\":\"c\"}]",
	"\"test-tree:sys\":[{\"name\":\"a\",\"v\":\"1\"},{\"name\":\"b\"}]",
	"\"test-tree:usr\":[{\"name\":\"a\"},{\"name\":\"b\"}]",
	"\"test-tree:usr\":[{\"name\":\"b\"},{\"name\":\"a\"}]",
	"\"test-tree:usr\":[{\"name\":\"a\"},{\"name\":\"b\"},{\"name\":\"c\"}]",
	"\"test-tree:usr\":[{\"name\":\"a\"},{\"name\":\"c\"},{\"name\":\"b\"}]",
};
/* clang-format on */

#define INFO(var, name_)                                                                          \
	static const struct frr_yang_module_info var = {                                          \
		.name = name_,                                                                    \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}
INFO(info_frr_cli, "frr-cli");
INFO(info_test_line, "test-line");
INFO(info_test_tree, "test-tree");

static const struct frr_yang_module_info *const modules[] = {
	&info_frr_cli,
	&info_test_line,
	&info_test_tree,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("engine compare: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The tree of json without its implicit nodes (bare) or with them, NULL if json is none. */
static struct lyd_node *tree_of(const char *json, bool bare)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &tree)) {
		ly_err_clean(ly_native_ctx, NULL);
		lyd_free_all(tree);
		return NULL;
	}
	if (!bare && lyd_validate_all(&tree, ly_native_ctx, LYD_VALIDATE_NO_STATE, NULL)) {
		/* two containers of one name */
		ly_err_clean(ly_native_ctx, NULL);
		lyd_free_all(tree);
		return NULL;
	}
	return tree;
}

/* What libyang says of copies of the trees of engine alone. */
static bool differs_by_copies(const struct lyd_node *a, const struct lyd_node *b,
			      enum cli_engine engine, bool defaults)
{
	struct lyd_node *pa = yang_dnode_dup_engine(a, engine);
	struct lyd_node *pb = yang_dnode_dup_engine(b, engine);
	struct lyd_node *diff = NULL;
	bool differs;

	if (defaults)
		differs = (!pa) != (!pb) ||
			  (pa && lyd_compare_siblings(pa, pb,
						      LYD_COMPARE_FULL_RECURSION |
							      LYD_COMPARE_DEFAULTS));
	else
		differs = lyd_diff_siblings(pa, pb, 0, &diff) || diff;
	ly_err_clean(ly_native_ctx, NULL);
	lyd_free_all(diff);
	lyd_free_all(pa);
	lyd_free_all(pb);
	return differs;
}

/* The trees of parts. */
static struct lyd_node **all_trees(size_t *count)
{
	static struct lyd_node *trees[2 * (array_size(parts) * array_size(parts) + 1)];
	struct lyd_node *tree;
	char json[1024];

	*count = 0;
	trees[(*count)++] = NULL;
	for (size_t a = 0; a < array_size(parts); a++) {
		for (size_t b = a; b < array_size(parts); b++) {
			/* two values of one node are no tree */
			if (a != b && !strncmp(parts[a], parts[b], strcspn(parts[a], "{[")))
				continue;
			if (a == b)
				snprintfrr(json, sizeof(json), "{%s}", parts[a]);
			else
				snprintfrr(json, sizeof(json), "{%s,%s}", parts[a], parts[b]);
			for (int bare = 0; bare < 2; bare++) {
				tree = tree_of(json, bare);
				if (tree)
					trees[(*count)++] = tree;
			}
		}
	}
	return trees;
}

static void test_compare(void)
{
	unsigned int asked = 0, wrong = 0, differ = 0;
	struct lyd_node **trees;
	enum cli_engine engine;
	bool copies = false;
	size_t count;
	bool says;

	trees = all_trees(&count);
	for (size_t a = 0; a < count; a++) {
		for (size_t b = 0; b < count; b++) {
			for (engine = 0; engine < CLI_ENGINE_COUNT; engine++) {
				for (int defaults = 0; defaults < 2; defaults++) {
					copied = 0;
					says = yang_dnode_engine_differs(trees[a], trees[b],
									 engine, defaults);
					copies = copies || (!says && copied);
					asked++;
					differ += says;
					if (says == differs_by_copies(trees[a], trees[b], engine,
								      defaults))
						continue;
					if (wrong++ < 5)
						printf("   trees %zu and %zu, %s, %s defaults: %s\n",
						       a, b, cli_engine_name(engine),
						       defaults ? "with" : "without",
						       says ? "differ" : "same");
				}
			}
		}
	}
	printf("   %zu trees, %u comparisons, %u differ, %u wrong\n", count, asked, differ, wrong);
	check("the answer is that of libyang over copies, for every pair",
	      count > 100 && differ && differ < asked && !wrong);
	check("a comparison of two that are the same copies nothing", !copies);
	while (count--)
		lyd_free_all(trees[count]);
}

/* The whole difference is not made where one node says it. */
static void test_plain(void)
{
	static const char *const pairs[][2] = {
		{ "{\"test-tree:box\":{\"a\":\"1\"}}", "{\"test-tree:box\":{\"a\":\"2\"}}" },
		{ "{\"test-tree:box\":{\"a\":\"1\"}}", "{\"test-tree:box\":{}}" },
		{ "{\"test-tree:box\":{\"d\":4}}", "{\"test-tree:box\":{\"d\":5}}" },
		{ "{\"test-tree:box\":{\"set\":[\"x\",\"z\"]}}",
		  "{\"test-tree:box\":{\"set\":[\"x\",\"y\",\"z\"]}}" },
		{ "{\"test-tree:box\":{\"in\":[{\"name\":\"a\"},{\"name\":\"b\"}]}}",
		  "{\"test-tree:box\":{\"in\":[{\"name\":\"a\"},{\"name\":\"b\",\"v\":\"1\"}]}}" },
		{ "{\"test-tree:box\":{\"in\":[{\"name\":\"a\"},{\"name\":\"c\"}]}}",
		  "{\"test-tree:box\":{\"in\":[{\"name\":\"a\"},{\"name\":\"b\"},{\"name\":\"c\"}]}}" },
	};
	bool ok = true;

	differences = 0;
	for (size_t at = 0; at < array_size(pairs); at++) {
		struct lyd_node *a = tree_of(pairs[at][0], false);
		struct lyd_node *b = tree_of(pairs[at][1], false);

		if (!yang_dnode_engine_differs(a, b, CLI_ENGINE_MD, false) ||
		    !yang_dnode_engine_differs(b, a, CLI_ENGINE_MD, false) || differences) {
			printf("   pair %zu: %u differences made\n", at, differences);
			differences = 0;
			ok = false;
		}
		lyd_free_all(a);
		lyd_free_all(b);
	}
	check("a value or an entry that differs is found without the whole difference", ok);
}

/* Whether a and b with their siblings are the same nodes in one order, their flags too. */
static bool same_state(const struct lyd_node *a, const struct lyd_node *b)
{
	for (; a && b; a = a->next, b = b->next)
		if (a->schema != b->schema || a->flags != b->flags ||
		    (CHECK_FLAG(a->schema->nodetype, LYS_LEAF | LYS_LEAFLIST)
			     ? strcmp(lyd_get_value(a), lyd_get_value(b)) != 0
			     : !same_state(lyd_child(a), lyd_child(b))))
			return false;
	return !a && !b;
}

/* A datastore takes the trees of an engine from another one. */
static void test_take_over(void)
{
	unsigned int wrong = 0, wasted = 0, kept = 0;
	struct lyd_node *dst, *want, *part;
	struct lyd_node **trees;
	enum cli_engine engine;
	bool rest = true;
	size_t count;

	trees = all_trees(&count);
	for (size_t a = 0; a < count; a++) {
		for (size_t b = 0; b < count; b++) {
			for (engine = 0; engine < CLI_ENGINE_COUNT; engine++) {
				dst = trees[a] ? yang_dnode_dup(trees[a]) : NULL;
				want = yang_dnode_dup_engine(trees[b], engine);
				part = yang_dnode_dup_engine(trees[a], !engine);
				copied = 0;
				yang_dnode_copy_engine(&dst, trees[b], engine);
				kept += !copied;
				if (a == b && copied && wasted++ < 5)
					printf("   tree %zu copied, %s\n", a,
					       cli_engine_name(engine));
				if (dst && dst != lyd_first_sibling(dst))
					wrong++;
				rest = rest && !differs_by_copies(dst, part, !engine, true);
				lyd_free_all(part);
				part = yang_dnode_dup_engine(dst, engine);
				if (!same_state(part, want) && wrong++ < 5)
					printf("   tree %zu takes %s from %zu\n", a,
					       cli_engine_name(engine), b);
				lyd_free_all(part);
				lyd_free_all(want);
				lyd_free_all(dst);
			}
		}
	}
	printf("   %zu trees, %u taken over without a copy, %u wrong\n", count, kept, wrong);
	check("the trees taken over are those of the source, their flags too", !wrong);
	check("the trees of the other engine stay", rest);
	check("what is there already is not copied", !wasted && kept > count);
	while (count--)
		lyd_free_all(trees[count]);
}

/* The flags inside of an anydata are not those of the tree, so it is copied. */
static void test_payload(void)
{
	static const char json[] =
		"{\"test-tree:box\":{\"any\":{\"test-tree:box\":{\"a\":\"1\"}}}}";
	struct lyd_node *src = tree_of(json, false), *dst = yang_dnode_dup(src);

	copied = 0;
	yang_dnode_copy_engine(&dst, src, CLI_ENGINE_MD);
	check("a tree with an anydata is copied", copied > 0);
	lyd_free_all(src);
	lyd_free_all(dst);
}

static void test_target(void)
{
	static const char base_json[] = "{\"test-line:line\":{\"a\":\"1\"},"
					"\"test-line:user\":[{\"name\":\"a\"},{\"name\":\"b\"}],"
					"\"test-tree:box\":{\"a\":\"1\"},"
					"\"test-tree:sys\":[{\"name\":\"a\"},{\"name\":\"b\"}]}";
	static const char src_json[] = "{\"test-line:line\":{\"a\":\"2\"},"
				       "\"test-tree:box\":{\"a\":\"2\"},"
				       "\"test-tree:sys\":[{\"name\":\"c\"}],"
				       "\"test-tree:usr\":[{\"name\":\"d\"},{\"name\":\"c\"}]}";
	struct nb_config *base = nb_config_new(tree_of(base_json, false));
	struct nb_config *src = nb_config_new(tree_of(src_json, false));
	const struct lyd_node *node;
	struct nb_config *target;
	bool ok = true, once = true;
	unsigned int trees;

	base->version = 3;
	src->version = 4;
	for (unsigned int engines = 0; engines <= CLI_ENGINE_ALL; engines++) {
		copied = 0;
		target = nb_config_dup_engines(base, src, engines);
		trees = 0;
		LY_LIST_FOR (target->dnode, node)
			trees++;
		once = once && copied == trees;
		for (enum cli_engine engine = 0; engine < CLI_ENGINE_COUNT; engine++)
			ok = ok &&
			     !differs_by_copies(target->dnode,
						engines & CLI_ENGINE_BIT(engine) ? src->dnode
										 : base->dnode,
						engine, true);
		ok = ok && target->version == src->version &&
		     target->dnode == lyd_first_sibling(target->dnode);
		nb_config_free(target);
	}
	check("a target has the trees of the engines from the candidate, the others from running",
	      ok);
	check("a target copies each of its trees once", once);
	nb_config_free(base);
	nb_config_free(src);
}

int main(int argc, char **argv)
{
	struct event_loop *master;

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

	test_compare();
	test_plain();
	test_take_over();
	test_payload();
	test_target();

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
