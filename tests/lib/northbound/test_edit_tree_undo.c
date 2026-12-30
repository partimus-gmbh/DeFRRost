// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_candidate_edit_tree() with data is all or none: an edit that fails
 * leaves the candidate as it was.
 *
 * Every edit of the table (operation, XPath, data) runs on every starting
 * tree, once for each step k of its merge with the merge failing right
 * after step k, until it runs through. The merge is libyang's:
 * the two entry points of it below take the place of libyang's for libfrr
 * and fail by a merge callback. After a failure the
 * candidate must be the tree from before, node by node: the order, the
 * values and the flags (an implicit default stays one, a node that was
 * validated does not become new). A merge that runs through must give what
 * libyang's merge of a source it leaves alone gives, and a replace of the
 * root its data alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-tree-undo {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-tree-undo\";\n"
	"  prefix u;\n"
	"  container a {\n"
	"    leaf n { type uint8; }\n"
	"    leaf d { type uint8; default 5; }\n"
	"    leaf-list ds { type uint8; default 1; default 2; }\n"
	"    leaf-list du { type string; ordered-by user; default x; default y; }\n"
	"    leaf-list ll { type uint8; }\n"
	"    choice c {\n"
	"      case one { leaf one { type uint8; } }\n"
	"      case two { container two { leaf t { type uint8; } } }\n"
	"      case three { leaf-list cu { type string; ordered-by user; } leaf cv { type uint8; } }\n"
	"    }\n"
	"    anydata any;\n"
	"    container in {\n"
	"      leaf i { type uint8; default 1; }\n"
	"      list l {\n"
	"        key name;\n"
	"        leaf name { type string; }\n"
	"        leaf v { type uint8; }\n"
	"        container deep { leaf z { type uint8; default 9; } }\n"
	"      }\n"
	"      list o {\n"
	"        key name;\n"
	"        ordered-by user;\n"
	"        leaf name { type string; }\n"
	"        leaf v { type uint8; }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  container b { leaf s { type string; } }\n"
	"  list t { key name; leaf name { type string; } leaf v { type uint8; } }\n"
	"  leaf top { type string; }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-tree-undo",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_tree_undo_info = {
	.name = "frr-test-tree-undo",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_tree_undo_info,
};

/*
 * The merge that fails after its step fail_at (-1: none). Each match and
 * each node added is a step, the end is the last one. A top-level node
 * just added from a source the merge consumes is none: libyang frees it
 * when the callback fails right there, though the tree holds it by then.
 */
static int fail_at = -1, steps;
static bool merging, consumed;
static lyd_merge_cb inner_cb;

static LY_ERR step_cb(struct lyd_node *trg, const struct lyd_node *src, void *data)
{
	LY_ERR err = inner_cb ? inner_cb(trg, src, data) : LY_SUCCESS;

	if (err || (consumed && !src && !trg->parent))
		return err;
	return steps++ == fail_at ? LY_EMEM : LY_SUCCESS;
}

LY_ERR lyd_merge_module(struct lyd_node **target, const struct lyd_node *source,
			const struct lys_module *mod, lyd_merge_cb merge_cb, void *cb_data,
			uint16_t options)
{
	static LY_ERR (*real)(struct lyd_node **, const struct lyd_node *,
			      const struct lys_module *, lyd_merge_cb, void *, uint16_t);
	LY_ERR err;

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_merge_module");
	inner_cb = merge_cb;
	merging = true;
	consumed = options & LYD_MERGE_DESTRUCT;
	steps = 0;
	err = real(target, source, mod, step_cb, cb_data, options);
	if (!err && steps == fail_at)
		err = LY_EMEM;
	return err;
}

/* clang-format off */
LY_ERR lyd_merge_siblings(struct lyd_node **target, /* dflt-ok */
			  const struct lyd_node *source, uint16_t options)
/* clang-format on */
{
	return lyd_merge_module(target, source, NULL, NULL, NULL, options);
}

#define M "frr-test-tree-undo:"

struct start {
	const char *name;
	const char *json; /* NULL: implicit nodes only */
	bool none;	  /* no data tree at all */
};

static const struct start starts[] = {
	{ "no tree", NULL, true },
	{ "implicit nodes only", NULL, false },
	{ "other data", "{\"" M "b\":{\"s\":\"x\"},\"" M "a\":{\"in\":{\"i\":3}}}", false },
	{ "the data, with other values",
	  "{\"" M "a\":{\"n\":1,\"d\":6,\"ds\":[7],\"du\":[\"y\",\"q\"],\"ll\":[3],\"one\":1,"
	  "\"any\":{\"k\":1},\"in\":{\"i\":3,"
	  "\"l\":[{\"name\":\"a\",\"v\":1},{\"name\":\"k\",\"v\":1,\"deep\":{\"z\":1}},{\"name\":\"z\"}],"
	  "\"o\":[{\"name\":\"z\",\"v\":1},{\"name\":\"k\",\"v\":2},{\"name\":\"a\",\"v\":3}]}},"
	  "\"" M "b\":{\"s\":\"x\"},"
	  "\"" M "t\":[{\"name\":\"a\"},{\"name\":\"k\",\"v\":1},{\"name\":\"z\"}],"
	  "\"" M "top\":\"old\"}",
	  false },
	{ "the last user-ordered entry",
	  "{\"" M "a\":{\"in\":{\"o\":[{\"name\":\"z\",\"v\":1},{\"name\":\"k\",\"v\":2}]}}}",
	  false },
	{ "a case with values in the order of the user",
	  "{\"" M "a\":{\"n\":1,\"cu\":[\"z\",\"k\",\"a\"],\"cv\":3}}", false },
};

struct shape {
	const char *name, *xpath, *data;
	LYD_FORMAT format; /* 0: JSON */
};

static LYD_FORMAT format_of(const struct shape *shape)
{
	return shape->format ? shape->format : LYD_JSON;
}

#define IN "/" M "a/in"

#define A(content) "<a xmlns=\"urn:frr-test-tree-undo\">" content "</a>"

static const struct shape shapes[] = {
	{ "one leaf", "/" M "a/n", "{\"" M "n\":7}" },
	{ "a leaf over a default", "/" M "a/d", "{\"" M "d\":7}" },
	{ "a leaf-list value over the default of it", "/" M "a", "{\"" M "a\":{\"ds\":[2,1,8]}}" },
	{ "a user-ordered leaf-list value over the default of it", "/" M "a",
	  "{\"" M "a\":{\"du\":[\"x\",\"new\",\"y\"]}}" },
	{ "a leaf-list value", "/" M "a", "{\"" M "a\":{\"ll\":[1,3,5]}}" },
	{ "the other case of a choice", "/" M "a", "{\"" M "a\":{\"two\":{\"t\":1}}}" },
	{ "anydata", "/" M "a", "{\"" M "a\":{\"any\":{\"k\":2}}}" },
	{ "a list entry", IN "/l[name='k']",
	  "{\"" M "l\":[{\"name\":\"k\",\"v\":9,\"deep\":{\"z\":2}}]}" },
	{ "a user-ordered list entry", IN "/o[name='k']",
	  "{\"" M "o\":[{\"name\":\"k\",\"v\":9}]}" },
	{ "nested entries, new and present", "/" M "a",
	  "{\"" M "a\":{\"n\":2,\"in\":{\"i\":4,\"l\":[{\"name\":\"b\"},{\"name\":\"k\",\"v\":4},"
	  "{\"name\":\"m\",\"deep\":{\"z\":3}}],\"o\":[{\"name\":\"n\"},{\"name\":\"k\",\"v\":5}]}}}" },
	{ "an entry of a root list", "/" M "t[name='k']",
	  "{\"" M "t\":[{\"name\":\"k\",\"v\":9}]}" },
	{ "a root leaf", "/" M "top", "{\"" M "top\":\"new\"}" },
	{ "several top-level trees", "/" M "a",
	  "{\"" M "a\":{\"n\":3},\"" M "b\":{\"s\":\"new\"},\"" M "t\":[{\"name\":\"b\"}],"
	  "\"" M "top\":\"new\"}" },
	{ "the root", "/",
	  "{\"" M "a\":{\"n\":3,\"ds\":[1],\"in\":{\"l\":[{\"name\":\"k\",\"v\":8}]}},"
	  "\"" M "t\":[{\"name\":\"k\",\"v\":2}],\"" M "top\":\"new\"}" },
	/*
	 * Data that names one node twice: the parse takes it, only a
	 * validation refuses it. The merge matches the node twice, also one
	 * it has just added.
	 */
	{ "a leaf given twice", "/" M "a", A("<n>7</n><n>8</n>"), LYD_XML },
	{ "a leaf given twice in JSON", "/" M "a", "{\"" M "a\":{\"n\":7,\"n\":8}}" },
	{ "a leaf over a default given three times", "/" M "a", A("<d>7</d><d>5</d><d>8</d>"),
	  LYD_XML },
	{ "a root leaf given twice", "/",
	  "<top xmlns=\"urn:frr-test-tree-undo\">new</top>"
	  "<top xmlns=\"urn:frr-test-tree-undo\">newer</top>",
	  LYD_XML },
	{ "anydata given twice", "/" M "a",
	  A("<any><k xmlns=\"urn:x\">2</k></any><any><k xmlns=\"urn:x\">3</k></any>"), LYD_XML },
	{ "a list entry given twice", "/" M "a",
	  "{\"" M "a\":{\"in\":{\"l\":[{\"name\":\"k\",\"v\":8},"
	  "{\"name\":\"k\",\"v\":9,\"deep\":{\"z\":2}}]}}}" },
	{ "a user-ordered list entry given twice", "/" M "a",
	  "{\"" M "a\":{\"in\":{\"o\":[{\"name\":\"k\",\"v\":8},{\"name\":\"k\",\"v\":9}]}}}" },
	{ "a leaf-list value given twice", "/" M "a",
	  "{\"" M "a\":{\"ds\":[2,2],\"du\":[\"x\",\"x\"],\"ll\":[3,3]}}" },
	{ "a container given twice", "/" M "a",
	  A("<in><i>7</i></in><in><i>8</i><l><name>k</name><v>9</v></l></in>"), LYD_XML },
};

static const enum nb_operation ops[] = { NB_OP_CREATE_EXCL, NB_OP_CREATE, NB_OP_MODIFY,
					 NB_OP_REPLACE };

static struct nb_config *start_make(const struct start *start)
{
	struct lyd_node *dnode = NULL;
	struct nb_config *config;

	if (start->json && lyd_parse_data_mem(ly_native_ctx, start->json, LYD_JSON,
					      LYD_PARSE_STRICT, LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", start->json, ly_last_errmsg());
		exit(1);
	}
	config = nb_config_new(dnode);
	if (start->none) {
		lyd_free_all(config->dnode);
		config->dnode = NULL;
	}
	return config;
}

static struct lyd_node *copy_of(const struct lyd_node *tree)
{
	struct lyd_node *copy = NULL;

	if (tree && lyd_dup_siblings(tree, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &copy))
		exit(1);
	return copy;
}

/* The same nodes with the same values and flags in the same order. */
static bool same(const struct lyd_node *a, const struct lyd_node *b)
{
	for (; a && b; a = a->next, b = b->next) {
		if (a->schema != b->schema || a->flags != b->flags)
			return false;
		if (a->schema->nodetype & LYD_NODE_TERM) {
			if (strcmp(lyd_get_value(a), lyd_get_value(b)))
				return false;
		} else if (a->schema->nodetype & LYD_NODE_ANY) {
			if (lyd_compare_single(a, b, LYD_COMPARE_FULL_RECURSION))
				return false;
		} else if (!same(lyd_child(a), lyd_child(b))) {
			return false;
		}
	}
	return !a && !b;
}

static int edit(struct nb_config *candidate, enum nb_operation op, const struct shape *shape)
{
	char errmsg[BUFSIZ] = "", xpath_created[XPATH_MAXLEN] = "";
	/* CREATE_EXCL takes the parent of its data */
	char xpath[XPATH_MAXLEN];
	bool created = false;

	strlcpy(xpath, shape->xpath, sizeof(xpath));
	if (op == NB_OP_CREATE_EXCL && !nb_xpath_is_root(xpath) &&
	    (yang_xpath_pop_node(xpath) || !xpath[0]))
		strlcpy(xpath, "/", sizeof(xpath));
	return nb_candidate_edit_tree(candidate, op, format_of(shape), xpath, shape->data,
				      &created, xpath_created, errmsg, sizeof(errmsg));
}

/* A replace of the root leaves its data and nothing else. */
static bool replaces_root(const char *json, const struct start *start)
{
	const struct shape shape = { "", "/", json };
	struct nb_config *candidate = start_make(start);
	struct lyd_node *want = NULL;
	bool ok;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0,
			       &want))
		exit(1);
	ok = edit(candidate, NB_OP_REPLACE, &shape) == NB_OK && same(want, candidate->dnode);
	lyd_free_all(want);
	nb_config_free(candidate);
	return ok;
}

static unsigned int runs, failures;

/* One edit on one start: false when a failed step is not undone. */
static bool undone(enum nb_operation op, const struct shape *shape, const struct start *start)
{
	bool ok = true;

	for (int k = 0;; k++) {
		struct nb_config *candidate = start_make(start);
		struct lyd_node *before = copy_of(candidate->dnode);
		int ret;

		fail_at = k;
		merging = false;
		ret = edit(candidate, op, shape);
		fail_at = -1;
		runs++;
		if (ret != NB_OK) {
			failures++;
			if (!same(before, candidate->dnode)) {
				printf("   %s of %s on %s, step %d: not undone\n",
				       nb_operation_name(op), shape->name, start->name, k);
				ok = false;
			}
		}
		lyd_free_all(before);
		nb_config_free(candidate);
		/* it ran through, or it was refused before its merge */
		if (ret == NB_OK || !merging)
			return ok;
		/* no step was made to fail: the edit itself is refused */
		if (k > steps) {
			printf("   %s of %s on %s: refused\n", nb_operation_name(op), shape->name,
			       start->name);
			return false;
		}
	}
}

/*
 * A merge that runs through against libyang's own on a copy. That one must
 * not consume its source (LYD_MERGE_DESTRUCT): with a source that holds
 * entries of a sorted list the candidate has, it sorts user-ordered lists.
 */
static bool as_libyang(const struct shape *shape, const struct start *start)
{
	struct nb_config *candidate = start_make(start);
	struct lyd_node *want = copy_of(candidate->dnode), *tree = NULL;
	bool ok;

	if (lyd_parse_data_mem(ly_native_ctx, shape->data, format_of(shape),
			       LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree) ||
	    yang_config_merge(&want, tree, LYD_MERGE_WITH_FLAGS))
		exit(1);
	lyd_free_all(tree);
	ok = edit(candidate, NB_OP_MODIFY, shape) == NB_OK &&
	     same(want ? lyd_first_sibling(want) : NULL, candidate->dnode);
	lyd_free_all(want);
	nb_config_free(candidate);
	return ok;
}

int main(int argc, char **argv)
{
	int status = 0;
	bool ok;

	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);
	ly_log_options(LY_LOSTORE);

	for (size_t i = 0; i < array_size(shapes); i++) {
		for (size_t o = 0; o < array_size(ops); o++) {
			ok = true;
			for (size_t s = 0; s < array_size(starts); s++)
				ok &= undone(ops[o], &shapes[i], &starts[s]);
			printf("undone, %s of %s: %s\n", nb_operation_name(ops[o]), shapes[i].name,
			       ok ? "OK" : "failed");
			status |= !ok;
		}
		/* data that names its top-level node: a merge of the bare data */
		if (strcmp(shapes[i].xpath, "/" M "a") && strcmp(shapes[i].xpath, "/"))
			continue;
		ok = true;
		for (size_t s = 0; s < array_size(starts); s++)
			ok &= as_libyang(&shapes[i], &starts[s]);
		printf("merged as libyang merges, %s: %s\n", shapes[i].name, ok ? "OK" : "failed");
		status |= !ok;
	}
	ok = true;
	for (size_t s = 0; s < array_size(starts); s++) {
		/* data the start has, data it does not have, none */
		ok &= replaces_root("{\"" M "a\":{\"n\":3}}", &starts[s]);
		ok &= replaces_root("{\"" M "t\":[{\"name\":\"new\"}]}", &starts[s]);
		ok &= replaces_root("{}", &starts[s]);
	}
	printf("a replace of the root leaves just its data: %s\n", ok ? "OK" : "failed");
	status |= !ok;

	ok = runs >= 500 && failures >= 300;
	printf("enough runs that fail: %s\n", ok ? "OK" : "failed");
	printf("runs %u, failed on purpose %u\n", runs, failures);
	status |= !ok;

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return status;
}
