// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A candidate holds one case of a choice (RFC 7950 7.9): what writes a node
 * of a case takes the nodes of the other cases out, at once and not at the
 * next validation, whether they were there when the session began, were
 * written by an edit before this one, or are defaults.
 *
 * Every node of the table is written on every candidate of one and of two
 * nodes of the table, once with those as the validated configuration and
 * once with them written by an edit, by every writer of a candidate: the
 * edit with data (create, modify, replace, at the node and at its top-level
 * container), a line of changes and a merge of a tree. The candidate must
 * hold what a model that knows the cases of the table by name says, before
 * its validation and after it. Each of these edits made to fail at its end
 * leaves the candidate as it was: values, order and flags. Data that holds
 * two cases itself is refused, and nothing changes.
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
	"module frr-test-cases {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-cases\";\n"
	"  prefix c;\n"
	"  container a {\n"
	"    leaf n { type uint8; }\n"
	"    choice plain {\n"
	"      leaf one { type uint8; }\n"
	"      container two { leaf t { type uint8; } }\n"
	"      case many {\n"
	"        leaf m1 { type uint8; }\n"
	"        leaf m2 { type uint8; }\n"
	"        leaf-list ml { type uint8; ordered-by user; }\n"
	"        leaf-list ms { type uint8; }\n"
	"        list mk { key k; ordered-by user; leaf k { type string; } leaf v { type uint8; } }\n"
	"      }\n"
	"      leaf none { type empty; }\n"
	"    }\n"
	"    choice given {\n"
	"      default gd;\n"
	"      case gd {\n"
	"        leaf d1 { type uint8; default 5; }\n"
	"        leaf d2 { type uint8; default 6; }\n"
	"        container dc { leaf z { type uint8; default 9; } }\n"
	"      }\n"
	"      case ge {\n"
	"        leaf e1 { type uint8; }\n"
	"        leaf e2 { type uint8; default 7; }\n"
	"      }\n"
	"    }\n"
	"    choice outer {\n"
	"      case oa {\n"
	"        leaf on { type uint8; }\n"
	"        choice inner {\n"
	"          leaf ia { type uint8; }\n"
	"          case ib { leaf ib { type uint8; } leaf ic { type uint8; default 3; } }\n"
	"        }\n"
	"      }\n"
	"      leaf ob { type uint8; }\n"
	"    }\n"
	"    list l {\n"
	"      key name;\n"
	"      leaf name { type string; }\n"
	"      choice of { leaf la { type uint8; } leaf lb { type uint8; } }\n"
	"    }\n"
	"  }\n"
	"  choice top {\n"
	"    leaf ta { type uint8; }\n"
	"    container tb { leaf x { type uint8; } }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-cases",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_cases_info = {
	.name = "frr-test-cases",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_cases_info,
};

#define TOP "/frr-test-cases:"
#define A   TOP "a"

/* What a configuration can hold, each with the choices above it and its case of them. */
static const struct item {
	const char *xpath, *value, *cases;
} items[] = {
	{ A "/n", "1", "" },
	{ A "/one", "1", "plain:one" },
	{ A "/two/t", "1", "plain:two" },
	{ A "/m1", "1", "plain:many" },
	{ A "/m2", "1", "plain:many" },
	{ A "/ml[.='3']", NULL, "plain:many" },
	{ A "/ms[.='1']", NULL, "plain:many" },
	{ A "/mk[k='x']/v", "1", "plain:many" },
	{ A "/none", NULL, "plain:none" },
	{ A "/d1", "8", "given:gd" },
	{ A "/d2", "6", "given:gd" },
	{ A "/dc/z", "1", "given:gd" },
	{ A "/e1", "1", "given:ge" },
	{ A "/e2", "7", "given:ge" },
	{ A "/on", "1", "outer:oa" },
	{ A "/ia", "1", "outer:oa inner:ia" },
	{ A "/ib", "1", "outer:oa inner:ib" },
	{ A "/ic", "1", "outer:oa inner:ib" },
	{ A "/ob", "1", "outer:ob" },
	{ A "/l[name='x']/la", "1", "of-x:la" },
	{ A "/l[name='x']/lb", "1", "of-x:lb" },
	{ A "/l[name='y']/lb", "1", "of-y:lb" },
	{ TOP "ta", "1", "top:ta" },
	{ TOP "tb/x", "1", "top:tb" },
};

#define ITEMS array_size(items)

/* The case that cases names for the choice of token, NULL for none. */
static const char *case_of(const char *cases, const char *token, size_t choice_len)
{
	const char *at = cases;

	while (at && *at) {
		if (!strncmp(at, token, choice_len))
			return at + choice_len;
		at = strchr(at, ' ');
		if (at)
			at++;
	}
	return NULL;
}

static bool word_same(const char *a, const char *b)
{
	size_t len = strcspn(a, " ");

	return len == strcspn(b, " ") && !strncmp(a, b, len);
}

/* Whether both can not be there at once: in one choice at least, two cases. */
static bool exclude(size_t i, size_t j)
{
	const char *at = items[i].cases, *other;
	size_t len;

	while (at && *at) {
		len = strcspn(at, ":") + 1;
		other = case_of(items[j].cases, at, len);
		if (other && !word_same(at + len, other))
			return true;
		at = strchr(at, ' ');
		if (at)
			at++;
	}
	return false;
}

/* Whether one says something about the other: they share a choice. */
static bool related(size_t i, size_t j)
{
	size_t len = strcspn(items[i].cases, ":");

	return items[i].cases[0] && !strncmp(items[i].cases, items[j].cases, len + 1);
}

/* A set of items, as bits. */
#define BIT(i)	  (UINT32_C(1) << (i))
#define HAS(s, i) (((s) >> (i)) & 1)

/* The merge that says it failed when all of it is done. */
static bool fail_merge;

LY_ERR lyd_merge_module(struct lyd_node **target, const struct lyd_node *source,
			const struct lys_module *mod, lyd_merge_cb merge_cb, void *cb_data,
			uint16_t options)
{
	static LY_ERR (*real)(struct lyd_node **, const struct lyd_node *,
			      const struct lys_module *, lyd_merge_cb, void *, uint16_t);
	LY_ERR err;

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_merge_module");
	err = real(target, source, mod, merge_cb, cb_data, options);
	return err || !fail_merge ? err : LY_EMEM;
}

static void die(const char *what)
{
	fprintf(stderr, "%s: %s\n", what, ly_last_errmsg());
	exit(1);
}

/* The items of set as data nobody validated. */
static struct lyd_node *tree_of(uint32_t set)
{
	struct lyd_node *tree = NULL;

	for (size_t i = 0; i < ITEMS; i++) {
		if (!HAS(set, i))
			continue;
		if (lyd_new_path(tree, tree ? NULL : ly_native_ctx, /* dflt-ok */
				 items[i].xpath, items[i].value, 0, tree ? NULL : &tree))
			die(items[i].xpath);
		tree = lyd_first_sibling(tree);
	}
	return tree;
}

static bool validate(struct lyd_node **tree)
{
	return !lyd_validate_all(tree, ly_native_ctx, LYD_VALIDATE_NO_STATE, NULL);
}

static char *text_of(const struct lyd_node *tree, uint32_t defaults)
{
	char *text = NULL;

	if (tree &&
	    lyd_print_mem(&text, tree, LYD_JSON, LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | defaults))
		die("print");
	return text ?: strdup("");
}

static bool text_same(const struct lyd_node *a, const struct lyd_node *b, uint32_t defaults)
{
	char *ta = text_of(a, defaults), *tb = text_of(b, defaults);
	bool same = !strcmp(ta, tb);

	free(ta);
	free(tb);
	return same;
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
		} else if (!same(lyd_child(a), lyd_child(b))) {
			return false;
		}
	}
	return !a && !b;
}

enum writer {
	CREATE_EXCL,
	CREATE,
	MODIFY,
	REPLACE,
	/* the edits above at the top-level node that holds the item */
	MODIFY_TOP,
	REPLACE_TOP,
	LINE,
	MERGE,
	/* a merge of a validated tree, which holds its defaults */
	MERGE_DEFAULTS,
	WRITERS,
};

static const char *const writer_names[WRITERS] = {
	[CREATE_EXCL] = "create exclusive",
	[CREATE] = "create",
	[MODIFY] = "modify",
	[REPLACE] = "replace",
	[MODIFY_TOP] = "modify of its top-level node",
	[REPLACE_TOP] = "replace of its top-level node",
	[LINE] = "a line",
	[MERGE] = "a merge",
	[MERGE_DEFAULTS] = "a merge with defaults",
};

/* The edit's operation, target and data for a set of items; false when it has none. */
static bool edit_of(enum writer writer, uint32_t set, enum nb_operation *op, char *xpath,
		    size_t size, char **data)
{
	bool top = writer == MODIFY_TOP || writer == REPLACE_TOP;
	struct lyd_node *tree = tree_of(set), *node = tree;
	size_t first = __builtin_ctz(set);

	*op = writer == CREATE_EXCL			 ? NB_OP_CREATE_EXCL
	      : writer == CREATE			 ? NB_OP_CREATE
	      : writer == MODIFY || writer == MODIFY_TOP ? NB_OP_MODIFY
							 : NB_OP_REPLACE;
	/* two items: at the node that holds both */
	if (!top && set == BIT(first)) {
		if (lyd_find_path(tree, items[first].xpath, 0, &node))
			die("find");
	} else if (tree->next) {
		lyd_free_all(tree);
		return false;
	}
	if (lyd_print_mem(data, node, LYD_JSON, LYD_PRINT_SHRINK | LYD_PRINT_EMPTY_CONT))
		die("print");
	lyd_path(node, LYD_PATH_STD, xpath, size);
	/* create exclusive takes the parent of its data */
	if (writer == CREATE_EXCL && (yang_xpath_pop_node(xpath) || !xpath[0]))
		strlcpy(xpath, "/", size);
	lyd_free_all(tree);
	return true;
}

/* set written into candidate. fail: the writer fails at its end. */
static int put(struct nb_config *candidate, enum writer writer, uint32_t set, bool fail)
{
	char errmsg[BUFSIZ] = "", at[XPATH_MAXLEN] = "", xpath[XPATH_MAXLEN], *data;
	struct nb_cfg_change changes[4] = {};
	struct lyd_node *tree;
	enum nb_operation op;
	bool created, error;
	size_t n = 0;
	int ret;

	if (writer == LINE) {
		for (size_t i = 0; i < ITEMS; i++) {
			if (!HAS(set, i))
				continue;
			strlcpy(changes[n].xpath, items[i].xpath, sizeof(changes[n].xpath));
			changes[n].operation = items[i].value ? NB_OP_MODIFY : NB_OP_CREATE;
			changes[n++].value = items[i].value;
		}
		if (fail) {
			/* the item again where it has a value: the changes have just its path in common */
			changes[n] = changes[0];
			if (!changes[0].value)
				strlcpy(changes[n].xpath, items[0].xpath, sizeof(changes[n].xpath));
			changes[n].operation = NB_OP_MODIFY;
			changes[n++].value = "no number";
		}
		nb_candidate_edit_config_changes(candidate, changes, n, NULL, false, errmsg,
						 sizeof(errmsg), &error);
		return error ? NB_ERR : NB_OK;
	}
	if (writer == MERGE || writer == MERGE_DEFAULTS) {
		tree = tree_of(set);
		if (writer == MERGE_DEFAULTS && !validate(&tree))
			die("validate");
		ret = yang_config_merge(&candidate->dnode, tree, LYD_MERGE_DESTRUCT);
		return ret ? NB_ERR : NB_OK;
	}
	if (!edit_of(writer, set, &op, xpath, sizeof(xpath), &data))
		return NB_ERR_NO_CHANGES;
	fail_merge = fail;
	ret = nb_candidate_edit_tree(candidate, op, LYD_JSON, xpath, data, &created, at, errmsg,
				     sizeof(errmsg));
	fail_merge = false;
	free(data);
	return ret;
}

/* The items of start, validated, or written by an edit into an empty candidate. */
static struct nb_config *start_make(uint32_t start, bool fresh)
{
	struct nb_config *config;
	struct lyd_node *tree;

	if (!fresh) {
		tree = tree_of(start);
		if (!validate(&tree))
			die("validate");
		return nb_config_new(tree);
	}
	config = nb_config_new(NULL);
	for (size_t i = 0; i < ITEMS; i++)
		if (HAS(start, i) && put(config, MODIFY, BIT(i), false) != NB_OK)
			die(items[i].xpath);
	return config;
}

/* What the model says: start without what set excludes or a replace takes, and set. */
static uint32_t want_of(enum writer writer, uint32_t start, uint32_t set)
{
	uint32_t want = set;

	for (size_t i = 0; i < ITEMS; i++) {
		bool stays = HAS(start, i);

		for (size_t j = 0; j < ITEMS && stays; j++) {
			if (!HAS(set, j))
				continue;
			if (exclude(i, j))
				stays = false;
			if (writer == REPLACE_TOP && !strncmp(items[i].xpath, items[j].xpath,
							      strcspn(items[j].xpath + 1, "/") + 1))
				stays = false;
		}
		if (stays)
			want |= BIT(i);
	}
	return want;
}

static unsigned long runs;
static int status;

static void differs(const char *what, uint32_t start, bool fresh, const struct lyd_node *got)
{
	static unsigned int told;
	char *text = text_of(got, LYD_PRINT_WD_EXPLICIT);

	if (told++ < 40) {
		printf("   %s, on", what);
		for (size_t i = 0; i < ITEMS; i++)
			if (HAS(start, i))
				printf(" %s", items[i].xpath + strlen(TOP));
		printf(" (%s): %s\n", fresh ? "of an edit" : "validated", text);
	}
	free(text);
}

/* set written on start gives the model's tree. */
static bool written(enum writer writer, uint32_t start, bool fresh, uint32_t set)
{
	struct nb_config *candidate = start_make(start, fresh);
	struct lyd_node *want = tree_of(want_of(writer, start, set));
	const char *wrong = NULL;
	int ret = put(candidate, writer, set, false);

	runs++;
	if (ret == NB_ERR_NO_CHANGES)
		/* the writer has no form for these items */
		wrong = NULL;
	else if (writer == CREATE_EXCL && start & set)
		wrong = ret == NB_ERR_EXISTS ? NULL : "created though it is there";
	else if (ret != NB_OK)
		wrong = "refused";
	else if (!text_same(want, candidate->dnode, LYD_PRINT_WD_EXPLICIT))
		wrong = "not what the model says";
	else if (!validate(&want))
		die("validate");
	else if (!validate(&candidate->dnode))
		wrong = "does not validate";
	else if (!text_same(want, candidate->dnode, LYD_PRINT_WD_ALL_TAG))
		wrong = "not what the model says when validated";
	if (wrong)
		differs(wrong, start, fresh, candidate->dnode);
	lyd_free_all(want);
	nb_config_free(candidate);
	return !wrong;
}

/* A writer that fails at its end, or whose data has two cases, leaves start as it was. */
static bool undone(enum writer writer, uint32_t start, bool fresh, uint32_t set, bool fail)
{
	struct nb_config *candidate = start_make(start, fresh), *before;
	bool ok = true;
	int ret;

	before = nb_config_dup(candidate);
	runs++;
	ret = put(candidate, writer, set, fail);
	if (ret == NB_OK) {
		differs("taken", start, fresh, candidate->dnode);
		ok = false;
	} else if (writer == LINE && fresh) {
		/* the undo of a line completes the defaults, which edits do not write */
		ok = text_same(before->dnode, candidate->dnode, LYD_PRINT_WD_EXPLICIT);
		if (!ok)
			differs("not undone", start, fresh, candidate->dnode);
	} else if (!same(before->dnode, candidate->dnode) ||
		   !text_same(before->dnode, candidate->dnode, LYD_PRINT_WD_ALL_TAG)) {
		differs("not undone", start, fresh, candidate->dnode);
		ok = false;
	}
	nb_config_free(before);
	nb_config_free(candidate);
	return ok;
}

static bool merges(enum writer writer)
{
	return writer == MERGE || writer == MERGE_DEFAULTS;
}

static void verdict(const char *what, const char *of, enum writer writer, bool ok)
{
	printf("%s, %s by %s: %s\n", what, of, writer_names[writer], ok ? "OK" : "failed");
	status |= !ok;
}

/* The item on every start of one or two items that has to do with it. */
static void one_item(enum writer writer, size_t item)
{
	bool now = true, undo = true;

	for (size_t i = 0; i < ITEMS; i++)
		for (size_t j = i; j < ITEMS; j++) {
			uint32_t start = BIT(i) | BIT(j);

			if (exclude(i, j) || (i != j && !related(i, item) && !related(j, item)))
				continue;
			for (int fresh = 0; fresh < 2; fresh++) {
				now &= written(writer, start, fresh, BIT(item));
				if (!merges(writer))
					undo &= undone(writer, start, fresh, BIT(item), true);
			}
		}
	verdict("one case", items[item].xpath + strlen(TOP), writer, now);
	if (!merges(writer))
		verdict("undone", items[item].xpath + strlen(TOP), writer, undo);
}

/* Data of two items on every start of one: written, or refused when they exclude each other. */
static void two_items(enum writer writer)
{
	bool now = true, both = true;

	for (size_t a = 0; a < ITEMS; a++)
		for (size_t b = a + 1; b < ITEMS; b++)
			for (size_t i = 0; i < ITEMS; i++)
				for (int fresh = 0; fresh < 2; fresh++) {
					uint32_t set = BIT(a) | BIT(b);

					if (exclude(a, b))
						both &= undone(writer, BIT(i), fresh, set, false);
					else
						now &= written(writer, BIT(i), fresh, set);
				}
	verdict("one case", "two items", writer, now);
	verdict("refused", "data of two cases", writer, both);
}

/*
 * An empty container without presence is a default, whoever writes it: it
 * takes nothing out, and the configuration is the same after its validation.
 */
static void empty_container(size_t item)
{
	static const char *const how[] = { "modify", "replace", "a line", "a merge" };
	struct nb_cfg_change change = { .xpath = A "/two", .operation = NB_OP_CREATE };
	char errmsg[BUFSIZ], at[XPATH_MAXLEN], *before, *after;
	struct nb_config *candidate;
	struct lyd_node *tree;
	bool created, error;

	for (size_t h = 0; h < array_size(how); h++) {
		bool ok = true;

		for (int fresh = 0; fresh < 2; fresh++) {
			candidate = start_make(BIT(item), fresh);
			before = text_of(candidate->dnode, LYD_PRINT_WD_EXPLICIT);
			runs++;
			if (h < 2) {
				ok &= !nb_candidate_edit_tree(candidate,
							      h ? NB_OP_REPLACE : NB_OP_MODIFY,
							      LYD_JSON, A "/two",
							      "{\"frr-test-cases:two\":{}}",
							      &created, at, errmsg, sizeof(errmsg));
			} else if (h == 2) {
				nb_candidate_edit_config_changes(candidate, &change, 1, NULL, false,
								 errmsg, sizeof(errmsg), &error);
				ok &= !error;
			} else {
				if (lyd_new_path(NULL, ly_native_ctx, /* dflt-ok */
						 A "/two", NULL, 0, &tree))
					die("empty");
				ok &= !yang_config_merge(&candidate->dnode, tree,
							 LYD_MERGE_DESTRUCT);
			}
			ok &= validate(&candidate->dnode);
			after = text_of(candidate->dnode, LYD_PRINT_WD_EXPLICIT);
			ok &= !strcmp(before, after);
			if (!ok)
				differs("an empty container", BIT(item), fresh, candidate->dnode);
			free(before);
			free(after);
			nb_config_free(candidate);
		}
		printf("an empty container beside %s, by %s: %s\n",
		       items[item].xpath + strlen(TOP), how[h], ok ? "OK" : "failed");
		status |= !ok;
	}
}

int main(int argc, char **argv)
{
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

	for (int writer = 0; writer < WRITERS; writer++)
		for (size_t item = 0; item < ITEMS; item++)
			one_item(writer, item);
	two_items(MODIFY_TOP);
	two_items(REPLACE_TOP);
	empty_container(0);
	empty_container(1);
	empty_container(3);

	printf("runs %lu\n", runs);
	printf("enough runs: %s\n", runs > 40000 ? "OK" : "failed");
	status |= runs <= 40000;

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return status;
}
