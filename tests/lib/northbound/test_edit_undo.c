// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_candidate_edit_config_changes() is all or none: a set of changes that
 * fails leaves the candidate as it was, whole.
 *
 * Each case prints the candidate before, whether the changes failed, and
 * the candidate after them. The enumeration at the end refuses every
 * change of a set of edits on every kind of starting tree, an empty one
 * included, and compares the trees before and after. Some cases make the copy of the undo snapshot
 * fail (lyd_dup_single() below, which takes the place of libyang's for
 * libfrr, by the name of the top-level node it copies): such a set of
 * changes must fail before its first edit.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-undo {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-undo\";\n"
	"  prefix u;\n"
	"  container a {\n"
	"    leaf-list engine {\n"
	"      type enumeration {\n"
	"        enum x;\n"
	"        enum y;\n"
	"      }\n"
	"      ordered-by user;\n"
	"    }\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"  container b {\n"
	"    leaf-list m {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"  container c {\n"
	"    list l {\n"
	"      key name;\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"      leaf-list ll {\n"
	"        type uint8;\n"
	"      }\n"
	"      list sub {\n"
	"        key id;\n"
	"        leaf id {\n"
	"          type uint8;\n"
	"        }\n"
	"        leaf w {\n"
	"          type uint8;\n"
	"        }\n"
	"      }\n"
	"    }\n"
	"    list o {\n"
	"      key name;\n"
	"      ordered-by user;\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"      leaf s {\n"
	"        type string;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  container p {\n"
	"    presence p;\n"
	"    leaf v {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"  list t {\n"
	"    key name;\n"
	"    leaf name {\n"
	"      type string;\n"
	"    }\n"
	"    leaf v {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-undo",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_undo_info = {
	.name = "frr-test-undo",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_undo_info,
};

/* The copy that fails: of the top-level node of frr-test-undo of this name. */
static const char *dup_fail_name;

LY_ERR lyd_dup_single(const struct lyd_node *node, struct lyd_node *parent, uint32_t options,
		      struct lyd_node **dup)
{
	static LY_ERR (*real)(const struct lyd_node *, struct lyd_node *, uint32_t,
			      struct lyd_node **);

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_dup_single");
	if (dup_fail_name && !node->parent &&
	    !strcmp(node->schema->module->name, "frr-test-undo") &&
	    !strcmp(node->schema->name, dup_fail_name)) {
		if (dup)
			*dup = NULL;
		return LY_EMEM;
	}
	return real(node, parent, options, dup);
}

static struct nb_config *config_parse(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return nb_config_new(dnode);
}

/* What is configured explicitly, without implicit defaults. */
static char *config_print(const struct nb_config *config)
{
	char *out = NULL;

	lyd_print_mem(&out, config->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	return out ? out : strdup("");
}

#define CH(op, x, v) { .xpath = x, .operation = NB_OP_##op, .value = v }

static void run(const char *name, const char *from, struct nb_cfg_change changes[], size_t num,
		const char *fail_copy)
{
	struct nb_config *candidate = config_parse(from);
	char errmsg[BUFSIZ];
	char *before, *after;
	bool error;

	before = config_print(candidate);
	printf("== %s\n   before %s\n", name, before);

	dup_fail_name = fail_copy;
	nb_candidate_edit_config_changes(candidate, changes, num, NULL, false, errmsg,
					 sizeof(errmsg), &error);
	dup_fail_name = NULL;

	after = config_print(candidate);
	printf("   %s\n", error ? "failed" : "applied");
	if (strcmp(before, after))
		printf("   after  %s\n", after);
	else
		printf("   after  unchanged\n");
	free(before);
	free(after);
	nb_config_free(candidate);
}

#define ENGINE "/frr-test-undo:a/engine"

/*
 * The enumeration: every edit below runs on every starting tree, once for
 * each of its changes k, with change k replaced by one that is refused.
 * The tree after the refused edit must not differ from the tree before
 * it, by the comparison mgmtd decides on (lyd_diff_siblings(), implicit
 * defaults ignored).
 */
struct start {
	const char *name;
	const char *json; /* NULL: implicit nodes only */
	bool none;	  /* no data tree at all */
	bool parents;	  /* it holds what the edits marked "parents" need */
};

static const struct start starts[] = {
	{ "no tree", NULL, true },
	{ "implicit nodes only", NULL, false },
	{ "unrelated data", "{\"frr-test-undo:b\":{\"s\":\"x\"}}", false },
	{ "the parent entries",
	  "{\"frr-test-undo:a\":{\"engine\":[\"y\",\"x\"]},\"frr-test-undo:c\":{\"l\":[{\"name\":\"k\",\"v\":1,\"ll\":[9]}],\"o\":[{\"name\":\"o1\",\"v\":1},{\"name\":\"o2\",\"v\":2}]},\"frr-test-undo:p\":{},\"frr-test-undo:t\":[{\"name\":\"k\"}]}",
	  false, true },
};

struct step {
	struct nb_cfg_change good, bad;
};

struct edit {
	const char *name;
	const struct step *steps;
	size_t n;
	bool parents; /* refused only where the data it names exists */
};

#define C   "/frr-test-undo:c"
#define L   C "/l[name='k']"
#define SUB L "/sub[id='1']"
#define O1  C "/o[name='o1']"
#define T   "/frr-test-undo:t[name='k']"
#define A   "/frr-test-undo:a"
#define B   "/frr-test-undo:b"
#define P   "/frr-test-undo:p"
#define K3  C "/l[name='k3']"

#define STEPS(...)		((const struct step[]){ __VA_ARGS__ })
#define NSTEPS(...)		(sizeof(STEPS(__VA_ARGS__)) / sizeof(struct step))
#define EDIT(name, ...)		{ name, STEPS(__VA_ARGS__), NSTEPS(__VA_ARGS__), false }
#define EDIT_PARENTS(name, ...) { name, STEPS(__VA_ARGS__), NSTEPS(__VA_ARGS__), true }

static const struct edit edits[] = {
	EDIT("a list entry below a list entry",
	     { CH(CREATE, SUB, NULL), CH(CREATE, L "/sub[id='x']", NULL) },
	     { CH(MODIFY, SUB "/w", "5"), CH(MODIFY, SUB "/w", "typo") }),
	EDIT("a list entry, its leaf and its leaf-list",
	     { CH(CREATE, L, NULL), CH(MODIFY, L "/v", "typo") },
	     { CH(MODIFY, L "/v", "2"), CH(MODIFY, L "/v", "typo") },
	     { CH(CREATE, L "/ll", "3"), CH(CREATE, L "/ll", "typo") },
	     { CH(CREATE, L "/ll", "4"), CH(CREATE, L "/ll", "typo") }),
	EDIT("leaf-list values by the unqualified path",
	     { CH(CREATE, L "/ll", "1"), CH(CREATE, L "/ll", "typo") },
	     { CH(CREATE, L "/ll", "2"), CH(CREATE, L "/ll", "typo") }),
	EDIT("a leaf-list value by its own path",
	     { CH(DESTROY, L "/ll[.='9']", NULL), CH(CREATE, L "/ll", "typo") },
	     { CH(CREATE, L "/ll", "9"), CH(CREATE, L "/ll", "typo") }),
	EDIT("leaves of a top-level container",
	     { CH(MODIFY, A "/n", "1"), CH(MODIFY, A "/n", "typo") },
	     { CH(MODIFY, A "/s", "x"), CH(MODIFY, A "/n", "typo") }),
	EDIT("a top-level presence container", { CH(CREATE, P, NULL), CH(MODIFY, P "/v", "typo") },
	     { CH(MODIFY, P "/v", "1"), CH(MODIFY, P "/v", "typo") }),
	EDIT("an entry of a top-level list", { CH(CREATE, T, NULL), CH(MODIFY, T "/v", "typo") },
	     { CH(MODIFY, T "/v", "1"), CH(MODIFY, T "/v", "typo") }),
	EDIT("an entry of a user-ordered list",
	     { CH(MODIFY, O1 "/v", "7"), CH(MODIFY, O1 "/v", "typo") },
	     { CH(MODIFY, O1 "/s", "x"), CH(MODIFY, O1 "/v", "typo") }),
	EDIT_PARENTS("a value of a user-ordered leaf-list by its own path",
		     { CH(DESTROY, ENGINE "[.='y']", NULL),
		       CH(CREATE_EXCL, ENGINE "[.='y']", NULL) },
		     { CH(CREATE, ENGINE "[.='y']", NULL), CH(DELETE, ENGINE "[.='y']", NULL) }),
	EDIT("two top-level containers", { CH(MODIFY, A "/n", "1"), CH(MODIFY, A "/n", "typo") },
	     { CH(MODIFY, B "/n", "2"), CH(MODIFY, B "/n", "typo") }),
	EDIT("an entry destroyed, another created",
	     { CH(DESTROY, L, NULL), CH(MODIFY, L "/v", "typo") },
	     { CH(CREATE, K3, NULL), CH(MODIFY, K3 "/v", "typo") },
	     { CH(MODIFY, K3 "/v", "1"), CH(MODIFY, K3 "/v", "typo") }),
};

static struct nb_config *start_make(const struct start *start)
{
	struct nb_config *config;

	if (start->json)
		return config_parse(start->json);
	config = nb_config_new(NULL);
	if (start->none) {
		lyd_free_all(config->dnode);
		config->dnode = NULL;
	}
	return config;
}

static bool same_config(const struct lyd_node *a, const struct lyd_node *b)
{
	struct lyd_node *diff = NULL;
	bool same;

	same = lyd_diff_siblings(a, b, 0, &diff) == LY_SUCCESS && !diff;
	lyd_free_all(diff);
	return same;
}

/* Edit e on start with its change k refused: NULL when the tree is restored. */
static char *refused_at(const struct edit *e, const struct start *start, size_t k)
{
	struct nb_config *candidate = start_make(start);
	struct nb_cfg_change changes[8];
	struct lyd_node *before = NULL;
	char errmsg[BUFSIZ];
	char *left = NULL;
	bool error;

	assert(e->n <= array_size(changes));
	for (size_t i = 0; i < e->n; i++)
		changes[i] = i == k ? e->steps[i].bad : e->steps[i].good;
	if (candidate->dnode)
		before = yang_dnode_dup(candidate->dnode);

	nb_candidate_edit_config_changes(candidate, changes, e->n, NULL, false, errmsg,
					 sizeof(errmsg), &error);
	if (!error)
		left = strdup("the refused change was applied");
	else if (!same_config(before, candidate->dnode))
		left = config_print(candidate);
	lyd_free_all(before);
	nb_config_free(candidate);
	return left;
}

static void enumerate(void)
{
	unsigned int cases = 0, failed = 0;

	for (size_t e = 0; e < array_size(edits); e++) {
		printf("== enumerated: %s\n", edits[e].name);
		for (size_t t = 0; t < array_size(starts); t++) {
			bool all = true;

			if (edits[e].parents && !starts[t].parents)
				continue;

			for (size_t k = 0; k < edits[e].n; k++) {
				char *left = refused_at(&edits[e], &starts[t], k);

				cases++;
				if (!left)
					continue;
				all = false;
				failed++;
				printf("   %s: refused at change %zu, left %s\n", starts[t].name,
				       k, left);
				free(left);
			}
			if (all)
				printf("   %s: restored at every change\n", starts[t].name);
		}
	}
	printf("== enumerated cases: %u, not restored: %u\n", cases, failed);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	/*
	 * A leaf-list by its unqualified path (the MD-CLI's [x y typo]): the
	 * path matches every value, the undo must cover the container.
	 */
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("unqualified leaf-list creates, the last refused, empty list",
		    "{\"frr-test-undo:b\":{\"s\":\"pending\"}}", c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("unqualified leaf-list creates, the last refused, one value",
		    "{\"frr-test-undo:a\":{\"engine\":[\"y\"]},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(DESTROY, ENGINE "[.='y']", NULL),
			CH(DESTROY, ENGINE "[.='x']", NULL),
			CH(CREATE, ENGINE, "x"),
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "typo"),
		};

		run("a populated ordered leaf-list replaced, the last value refused",
		    "{\"frr-test-undo:a\":{\"engine\":[\"y\",\"x\"]},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), NULL);
	}
	{
		struct nb_cfg_change c[] = {
			CH(CREATE, ENGINE, "y"),
			CH(CREATE, ENGINE, "x"),
		};

		run("unqualified leaf-list creates that succeed", "{\"frr-test-undo:a\":{}}", c,
		    array_size(c), NULL);
	}

	/*
	 * The snapshot cannot be copied: the changes fail before their first
	 * edit, the pending edit of b stays.
	 */
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:a/n", "typo"),
		};

		run("the copy of the targeted node fails",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "a");
	}
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:b/n", "typo"),
		};

		run("the copy of a later root of the whole tree fails",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "b");
	}
	{
		struct nb_cfg_change c[] = {
			CH(MODIFY, "/frr-test-undo:a/s", "new"),
			CH(MODIFY, "/frr-test-undo:b/n", "7"),
		};

		run("the copy of a later root fails, the changes would succeed",
		    "{\"frr-test-undo:a\":{\"s\":\"old\"},\"frr-test-undo:b\":{\"s\":\"pending\"}}",
		    c, array_size(c), "b");
	}

	/*
	 * One command's changes, enqueued on a vty (nb_cli_enqueue_change()):
	 * more than any fixed number, all of them applied.
	 */
	{
		struct vty *vty = vty_new();
		char values[40][4];

		for (int i = 0; i < 40; i++) {
			snprintfrr(values[i], sizeof(values[i]), "%d", i);
			nb_cli_enqueue_change(vty, "/frr-test-undo:b/m", NB_OP_CREATE, values[i]);
		}
		run("forty changes of one command", "{\"frr-test-undo:b\":{}}", vty->cfg_changes,
		    darr_len(vty->cfg_changes), NULL);
		vty_close(vty);
	}

	enumerate();

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
