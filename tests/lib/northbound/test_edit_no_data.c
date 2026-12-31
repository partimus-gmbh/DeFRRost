// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Edits whose data holds no node, or whose data has no place below the node
 * the XPath names.
 *
 * nb_candidate_edit_tree() with each operation that takes data, in JSON and
 * in XML, on every sort of target: a container, one with presence, a list
 * entry, a leaf, a leaf-list value, anydata, top-level and nested, present
 * in the candidate and absent. RFC 8040 wants exactly one instance of the
 * resource in the body of a POST (4.4.1) and of a PUT (4.5): without a node
 * the edit is refused with a message that names its XPath, and the candidate
 * stays as it was. At the root a replace by nothing empties the candidate,
 * a create and a modify by nothing change nothing. An edit without a text,
 * and one whose format names no parser, say nothing and are refused there too.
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

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-no-data {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-no-data\";\n"
	"  prefix n;\n"
	"  container a {\n"
	"    leaf s { type string; }\n"
	"    leaf i { type uint8; }\n"
	"    leaf-list ll { type string; }\n"
	"    leaf-list lu { type string; ordered-by user; }\n"
	"    anydata any;\n"
	"    container in { leaf x { type uint8; } }\n"
	"    container p { presence \"set\"; leaf x { type uint8; } }\n"
	"    list l { key name; leaf name { type string; } leaf v { type uint8; } }\n"
	"  }\n"
	"  container b { leaf s { type string; } }\n"
	"  list t { key name; leaf name { type string; } leaf v { type uint8; } }\n"
	"  leaf top { type string; }\n"
	"  leaf-list many { type string; }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-no-data",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_no_data_info = {
	.name = "frr-test-no-data",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_no_data_info,
};

#define M		 "frr-test-no-data:"
#define A		 "/" M "a"
#define X(name, content) "<" name " xmlns=\"urn:frr-test-no-data\">" content "</" name ">"

/* Data without a node, or none of the data model. */
static const struct payload {
	LYD_FORMAT format;
	const char *data;
} nothing[] = {
	{ LYD_JSON, "{}" },   { LYD_JSON, " { } " }, { LYD_JSON, "" },
	{ LYD_JSON, "null" }, { LYD_JSON, "[]" },    { LYD_JSON, "{\"@\":{}}" },
	{ LYD_XML, "" },      { LYD_XML, " \n " },   { LYD_XML, "<!-- nothing -->" },
};

/* The targets, those that can hold a node first. */
static const struct target {
	const char *name, *xpath;
	/* nodes that have no place below it */
	const char *json, *xml;
} targets[] = {
	{ "a container", A, "{\"" M "b\":{}}", X("b", "") },
	{ "a nested container", A "/in", "{\"" M "s\":\"n\"}", X("s", "n") },
	{ "a presence container", A "/p", "{\"" M "s\":\"n\"}", X("s", "n") },
	{ "a list entry", A "/l[name='k']", "{\"" M "s\":\"n\"}", X("s", "n") },
	{ "a root list entry", "/" M "t[name='k']", "{\"" M "s\":\"n\"}", X("s", "n") },
	{ "a leaf", A "/s", "{\"" M "x\":1}", X("x", "1") },
	{ "a leaf that is no string", A "/i", "{\"" M "x\":1}", X("x", "1") },
	{ "a leaf-list value", A "/ll[.='k']", "{\"" M "x\":1}", X("x", "1") },
	{ "a value of a leaf-list the user orders", A "/lu[.='k']", "{\"" M "x\":1}", X("x", "1") },
	{ "anydata", A "/any", "{\"" M "x\":1}", X("x", "1") },
	{ "a root leaf", "/" M "top", "{\"" M "x\":1}", X("x", "1") },
	{ "a root leaf-list value", "/" M "many[.='k']", "{\"" M "x\":1}", X("x", "1") },
};

static const char *const starts[] = {
	NULL,
	"{\"" M "a\":{\"s\":\"old\",\"i\":1,\"ll\":[\"j\",\"k\"],\"lu\":[\"k\",\"j\"],"
	"\"any\":{\"y\":1},\"in\":{\"x\":3},\"p\":{},\"l\":[{\"name\":\"k\",\"v\":1}]},"
	"\"" M "b\":{\"s\":\"old\"},\"" M "t\":[{\"name\":\"k\",\"v\":1}],"
	"\"" M "top\":\"old\",\"" M "many\":[\"k\"]}",
};

static const enum nb_operation ops[] = { NB_OP_CREATE_EXCL, NB_OP_CREATE, NB_OP_MODIFY,
					 NB_OP_REPLACE };

static int status;

static struct nb_config *start_make(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (json && lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	return nb_config_new(dnode);
}

static char *text_of(const struct lyd_node *tree)
{
	char *text = NULL;

	if (tree && lyd_print_mem(&text, tree, LYD_JSON,
				  LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_ALL_TAG))
		exit(1);
	return text ?: strdup("");
}

/*
 * One edit on one start: its result, the candidate after it as text for the
 * caller to free, and whether it stayed as it was.
 */
static int edit(enum nb_operation op, const char *xpath, LYD_FORMAT format, const char *data,
		const char *start, char *errmsg, size_t errmsg_len, bool *created, char **after,
		bool *same)
{
	struct nb_config *candidate = start_make(start);
	char *before = text_of(candidate->dnode), created_at[XPATH_MAXLEN] = "";
	int ret;

	errmsg[0] = '\0';
	*created = false;
	ret = nb_candidate_edit_tree(candidate, op, format, xpath, data, created, created_at,
				     errmsg, errmsg_len);
	*after = text_of(candidate->dnode);
	*same = !strcmp(before, *after);
	free(before);
	nb_config_free(candidate);
	return ret;
}

/* Refused, with the XPath in the message where named, and nothing changed. */
static bool refused(enum nb_operation op, const char *xpath, LYD_FORMAT format, const char *data,
		    bool named)
{
	char errmsg[BUFSIZ], *after;
	bool created, same, ok = true, one;
	int ret;

	for (size_t s = 0; s < array_size(starts); s++) {
		ret = edit(op, xpath, format, data, starts[s], errmsg, sizeof(errmsg), &created,
			   &after, &same);
		one = ret != NB_OK && ret != NB_ERR_NO_CHANGES && same && !created && errmsg[0] &&
		      (!named || strstr(errmsg, xpath));
		if (!one)
			printf("   %s of '%s' at %s on start %zu: %s%s%s\n", nb_operation_name(op),
			       data ?: "(none)", xpath, s, ret ? "refused, " : "taken",
			       same ? "" : ", the candidate changed, ", errmsg);
		ok &= one;
		free(after);
	}
	return ok;
}

static void check(const char *what, const char *name, enum nb_operation op, bool ok)
{
	printf("%s, %s of %s: %s\n", what, nb_operation_name(op), name, ok ? "OK" : "failed");
	status |= !ok;
}

/* The root takes nothing as the whole of the data. */
static void root_of_nothing(enum nb_operation op, const struct payload *p)
{
	char errmsg[BUFSIZ], *after;
	bool created, same, ok = true;
	int ret;

	for (size_t s = 0; s < array_size(starts); s++) {
		ret = edit(op, "/", p->format, p->data, starts[s], errmsg, sizeof(errmsg),
			   &created, &after, &same);
		ok &= ret == NB_OK && !created;
		ok &= op == NB_OP_REPLACE ? !after[0] : same;
		free(after);
	}
	check(p->format == LYD_XML ? "nothing in XML" : "nothing in JSON", "the root", op, ok);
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

	for (size_t t = 0; t < array_size(targets); t++) {
		const struct target *at = &targets[t];

		for (size_t o = 0; o < array_size(ops); o++) {
			bool ok = true;

			for (size_t n = 0; n < array_size(nothing); n++)
				/* what the parser refuses has the parser's message */
				ok &= refused(ops[o], at->xpath, nothing[n].format, nothing[n].data,
					      !strcmp(nothing[n].data, "{}") ||
						      nothing[n].format == LYD_XML);
			check("no data", at->name, ops[o], ok);
		}
		check("data with no place there", at->name, NB_OP_CREATE_EXCL,
		      refused(NB_OP_CREATE_EXCL, at->xpath, LYD_JSON, at->json, false) &&
			      refused(NB_OP_CREATE_EXCL, at->xpath, LYD_XML, at->xml, false));
	}

	for (size_t o = 1; o < array_size(ops); o++) {
		root_of_nothing(ops[o], &nothing[0]);
		root_of_nothing(ops[o], &nothing[6]);
	}
	check("nothing in JSON", "the root", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, "/", LYD_JSON, "{}", true));

	/* no text at all, and a text in a format that no parser of libyang has */
	for (size_t o = 0; o < array_size(ops); o++) {
		check("no text", "a container", ops[o], refused(ops[o], A, LYD_JSON, NULL, true));
		check("no text", "the root", ops[o], refused(ops[o], "/", LYD_JSON, NULL, true));
		check("an unknown format", "the root", ops[o],
		      refused(ops[o], "/", (LYD_FORMAT)9, "{\"" M "top\":\"new\"}", false));
	}

	/* the key that the XPath gives is no node of the data */
	check("the key of the entry alone", "a list entry", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, A "/l[name='n']", LYD_JSON, "{\"" M "name\":\"n\"}",
		      true));
	check("the key of the entry and a leaf", "a list entry", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, A "/l[name='n']", LYD_JSON,
		      "{\"" M "name\":\"n\",\"" M "v\":2}", true));
	check("another key and a leaf", "a list entry", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, A "/l[name='n']", LYD_JSON,
		      "{\"" M "name\":\"z\",\"" M "v\":2}", true));

	/* no path names what these create */
	check("a value with both quotes", "a container", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, A, LYD_JSON, "{\"" M "ll\":[\"it's \\\"x\\\"\"]}", false));
	check("a value with both quotes", "the root", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, "/", LYD_JSON, "{\"" M "many\":[\"it's \\\"x\\\"\"]}",
		      false));
	check("a key with both quotes", "the root", NB_OP_CREATE_EXCL,
	      refused(NB_OP_CREATE_EXCL, "/", LYD_JSON,
		      "{\"" M "t\":[{\"name\":\"it's \\\"x\\\"\"}]}", false));

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return status;
}
