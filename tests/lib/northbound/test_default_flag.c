// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A commit that changes only the default flag of a leaf or of a leaf-list
 * instance: the value is the same before and after, the node goes from an
 * implicit default to explicitly configured or back.
 *
 * - The diff keeps an entry for it: the commit is not refused as having
 *   no changes, and running holds the node as explicit or implicit after.
 * - No callback of the node runs for it, in no phase (validate, prepare,
 *   abort, apply), and no apply_finish runs because of it alone.
 * - A value that changes gets its callbacks as before, whatever its
 *   default flag, and so does an explicit default inside a new entry.
 * - A leaf explicitly at its default that goes with its entry
 *   (F_NB_CB_DESTROY_RECURSE) keeps its value: no modify for it either.
 *
 * Each case commits a whole configuration. The program checks the diff's
 * entry and counts the callbacks per node and phase against what the
 * rule says, and exits non-zero on the first case that differs.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

#define TOP   "/frr-test-dflt:c"
#define D     TOP "/d"
#define E     TOP "/e"
#define FAIL  TOP "/fail"
#define FAM_A TOP "/fam[.='a']"
#define FAM_B TOP "/fam[.='b']"
#define ENTRY TOP "/entry[name='u']"
#define R     ENTRY "/r"

/* clang-format off */
static const char test_module[] =
	"module frr-test-dflt {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-dflt\";\n"
	"  prefix t;\n"
	"  container c {\n"
	"    leaf d {\n"
	"      type uint8;\n"
	"      default \"10\";\n"
	"    }\n"
	"    leaf-list fam {\n"
	"      type string;\n"
	"      default \"a\";\n"
	"      default \"b\";\n"
	"    }\n"
	"    leaf e {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf fail {\n"
	"      type uint8;\n"
	"    }\n"
	"    list entry {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf r {\n"
	"        type uint8;\n"
	"        default \"5\";\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-dflt",
	.data = test_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

enum phase { PH_VALIDATE, PH_PREPARE, PH_ABORT, PH_APPLY, PH_FINISH, PH_MAX };

static const char *const phase_name[PH_MAX] = {
	"validate", "prepare", "abort", "apply", "finish",
};

/* The callbacks of the commit under test, counted per node and phase. */
struct seen {
	char xpath[XPATH_MAXLEN];
	int n[PH_MAX];
};

static struct seen seen[16];
static int nseen;

static void record(enum phase phase, const char *op, const struct lyd_node *dnode)
{
	char xpath[XPATH_MAXLEN];
	const char *value = lyd_get_value(dnode);
	int i;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	printf("   %s %s %s%s%s\n", phase_name[phase], op, xpath, value ? " " : "",
	       value ? value : "");
	for (i = 0; i < nseen; i++)
		if (!strcmp(seen[i].xpath, xpath))
			break;
	if (i == nseen) {
		assert(nseen < (int)array_size(seen));
		strlcpy(seen[nseen++].xpath, xpath, sizeof(seen[0].xpath));
	}
	seen[i].n[phase]++;
}

static enum phase event_phase(enum nb_event event)
{
	switch (event) {
	case NB_EV_VALIDATE:
		return PH_VALIDATE;
	case NB_EV_PREPARE:
		return PH_PREPARE;
	case NB_EV_ABORT:
		return PH_ABORT;
	case NB_EV_APPLY:
		break;
	}
	return PH_APPLY;
}

static int test_modify(struct nb_cb_modify_args *args)
{
	record(event_phase(args->event), "modify", args->dnode);
	return NB_OK;
}

static int test_create(struct nb_cb_create_args *args)
{
	record(event_phase(args->event), "create", args->dnode);
	return NB_OK;
}

static int test_destroy(struct nb_cb_destroy_args *args)
{
	record(event_phase(args->event), "destroy", args->dnode);
	return NB_OK;
}

/* A prepare that cannot get its resource, so the transaction aborts. */
static int fail_modify(struct nb_cb_modify_args *args)
{
	record(event_phase(args->event), "modify", args->dnode);
	if (args->event == NB_EV_PREPARE) {
		snprintfrr(args->errmsg, args->errmsg_len, "no resource");
		return NB_ERR_RESOURCE;
	}
	return NB_OK;
}

static void top_finish(struct nb_cb_apply_finish_args *args)
{
	record(PH_FINISH, "finish", args->dnode);
}

/* clang-format off */
static const struct frr_yang_module_info frr_test_dflt_info = {
	.name = "frr-test-dflt",
	.nodes = {
		{
			.xpath = TOP,
			.cbs.apply_finish = top_finish,
		},
		{
			.xpath = TOP "/d",
			.cbs.modify = test_modify,
		},
		{
			.xpath = TOP "/fam",
			.cbs.create = test_create,
			.cbs.destroy = test_destroy,
		},
		{
			.xpath = TOP "/e",
			.cbs.modify = test_modify,
			.cbs.destroy = test_destroy,
		},
		{
			.xpath = TOP "/fail",
			.cbs.modify = fail_modify,
			.cbs.destroy = test_destroy,
		},
		{
			.xpath = TOP "/entry",
			.cbs.create = test_create,
			.cbs.destroy = test_destroy,
			.cbs.flags = F_NB_CB_DESTROY_RECURSE,
		},
		{
			.xpath = TOP "/entry/r",
			.cbs.modify = test_modify,
		},
		{ .xpath = NULL },
	},
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_dflt_info,
};

/* No entry of the diff is expected or checked for the node. */
#define NO_ENTRY -1

/* What the rule says for one node of a commit. */
struct want {
	const char *xpath;
	/* the operation of the diff's entry for the node, or NO_ENTRY */
	int entry;
	/* callbacks of the node: validate, prepare, abort, apply, finish */
	int n[PH_MAX];
	/* in running after the commit: 1 explicit, 0 implicit, -1 not checked */
	int explicit;
};

static int failures;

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

static void fail(const char *fmt, ...) PRINTFRR(1, 2);
static void fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	printf("   FAIL: ");
	vprintf(fmt, ap);
	printf("\n");
	va_end(ap);
	failures++;
}

static bool diff_has_entry(const struct nb_config *candidate, const char *xpath, int operation)
{
	struct nb_config_cbs changes = {};
	struct nb_config_cb *cb;
	char path[XPATH_MAXLEN];
	bool found = false;

	nb_config_diff(running_config, candidate, &changes);
	RB_FOREACH (cb, nb_config_cbs, &changes) {
		yang_dnode_get_path(cb->dnode, path, sizeof(path));
		if (!strcmp(path, xpath) && (int)cb->operation == operation)
			found = true;
	}
	nb_config_diff_del_changes(&changes);
	return found;
}

static void check(const struct want *w)
{
	const struct lyd_node *node;
	const int *n = NULL;
	int i, phase;

	for (i = 0; i < nseen; i++)
		if (!strcmp(seen[i].xpath, w->xpath))
			n = seen[i].n;
	for (phase = 0; phase < PH_MAX; phase++) {
		int got = n ? n[phase] : 0;

		if (got != w->n[phase])
			fail("%s %s: %d callbacks, the rule says %d", w->xpath, phase_name[phase],
			     got, w->n[phase]);
	}
	if (w->explicit < 0)
		return;
	node = yang_dnode_get(running_config->dnode, w->xpath);
	if (!node)
		fail("%s: not in running", w->xpath);
	else if (CHECK_FLAG(node->flags, LYD_DEFAULT) == !!w->explicit)
		fail("%s: %s in running, the rule says %s", w->xpath,
		     CHECK_FLAG(node->flags, LYD_DEFAULT) ? "implicit" : "explicit",
		     w->explicit ? "explicit" : "implicit");
}

/*
 * A commit made of copies of the diff's entries, as mgmtd makes the
 * transaction of its own modules: only prepare and apply, no validate,
 * and running replaced by the caller once the apply is done.
 */
static int commit_copied(struct nb_config *candidate, char *errmsg, size_t errmsg_len)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_transaction *transaction = NULL;
	struct nb_config_cbs changes = {}, copies = {};
	struct nb_config_cb *cb;
	int ret;

	nb_config_diff(running_config, candidate, &changes);
	RB_FOREACH (cb, nb_config_cbs, &changes)
		nb_config_diff_copy_change(&copies, cb);
	nb_config_diff_del_changes(&changes);
	if (RB_EMPTY(nb_config_cbs, &copies))
		return NB_ERR_NO_CHANGES;

	ret = nb_changes_commit_prepare(context, copies, candidate, &transaction, errmsg,
					errmsg_len);
	if (ret == NB_OK) {
		nb_candidate_commit_apply(transaction, errmsg, errmsg_len);
		nb_config_replace(running_config, candidate, true);
	} else if (transaction)
		nb_candidate_commit_abort(transaction, errmsg, errmsg_len);
	return ret;
}

/*
 * Commit the configuration json, as a vty or a backend does, or as
 * mgmtd does (copied). ok tells whether the commit must succeed; a commit
 * refused as having no changes never may.
 */
static void run(const char *name, const char *json, bool copied, bool ok, const struct want *wants,
		size_t nwants)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate = config_parse(json);
	char errmsg[BUFSIZ] = {};
	size_t i;
	int ret;

	printf("== %s%s\n   to %s\n", name, copied ? ", copied as mgmtd does" : "", json);
	for (i = 0; i < nwants; i++)
		if (wants[i].entry != NO_ENTRY &&
		    !diff_has_entry(candidate, wants[i].xpath, wants[i].entry))
			fail("no %s entry for %s in the diff",
			     nb_cb_operation_name(wants[i].entry), wants[i].xpath);

	memset(seen, 0, sizeof(seen));
	nseen = 0;
	if (copied)
		ret = commit_copied(candidate, errmsg, sizeof(errmsg));
	else
		ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	printf("   commit: %s%s%s\n", nb_err_name(ret), errmsg[0] ? ": " : "", errmsg);
	if (ret == NB_ERR_NO_CHANGES)
		fail("the commit is refused as having no changes");
	else if ((ret == NB_OK) != ok)
		fail("the commit %s, the case says it %s", ret == NB_OK ? "succeeds" : "fails",
		     ok ? "succeeds" : "fails");
	for (i = 0; i < nwants; i++)
		check(&wants[i]);
	nb_config_free(candidate);
}

#define CASE_HOW(name, json, copied, ok, ...)                                                     \
	do {                                                                                      \
		const struct want _w[] = { __VA_ARGS__ };                                         \
		run(name, json, copied, ok, _w, array_size(_w));                                  \
	} while (0)
#define CASE(name, json, ok, ...)	 CASE_HOW(name, json, false, ok, __VA_ARGS__)
#define CASE_COPIED(name, json, ok, ...) CASE_HOW(name, json, true, ok, __VA_ARGS__)

#define C(body)	   "{\"frr-test-dflt:c\":{" body "}}"
#define NONE	   { 0, 0, 0, 0, 0 }
#define CHANGED	   { 1, 1, 0, 1, 0 }
#define FINISH_ONE { 0, 0, 0, 0, 1 }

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

	CASE("a leaf set explicitly to its default", C("\"d\":10,\"e\":1"), true,
	     { D, NB_CB_MODIFY, NONE, 1 });
	CASE("the leaf made implicit again", C("\"e\":1"), true, { D, NB_CB_MODIFY, NONE, 0 },
	     { TOP, NO_ENTRY, NONE, -1 });
	CASE("the leaf changed to another value", C("\"d\":20,\"e\":1"), true,
	     { D, NB_CB_MODIFY, CHANGED, 1 }, { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("the leaf set back to its default value, explicitly", C("\"d\":10,\"e\":1"), true,
	     { D, NB_CB_MODIFY, CHANGED, 1 }, { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("the leaf made implicit beside a change of another leaf", C("\"e\":2"), true,
	     { D, NB_CB_MODIFY, NONE, 0 }, { E, NB_CB_MODIFY, CHANGED, 1 },
	     { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("the leaf changed to another value again", C("\"d\":20,\"e\":2"), true,
	     { D, NB_CB_MODIFY, CHANGED, 1 });
	CASE("the leaf at another value removed: back to its default", C("\"e\":2"), true,
	     { D, NB_CB_MODIFY, CHANGED, 0 }, { TOP, NO_ENTRY, FINISH_ONE, -1 });

	CASE("one leaf-list instance of the defaults set explicitly", C("\"fam\":[\"a\"],\"e\":2"),
	     true, { FAM_A, NB_CB_CREATE, NONE, 1 }, { FAM_B, NO_ENTRY, CHANGED, -1 },
	     { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("the schema defaults back", C("\"e\":2"), true, { FAM_A, NB_CB_CREATE, NONE, 0 },
	     { FAM_B, NB_CB_CREATE, CHANGED, 0 }, { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("every default instance set explicitly", C("\"fam\":[\"a\",\"b\"],\"e\":2"), true,
	     { FAM_A, NB_CB_CREATE, NONE, 1 }, { FAM_B, NB_CB_CREATE, NONE, 1 },
	     { TOP, NO_ENTRY, NONE, -1 });
	CASE("every instance implicit again", C("\"e\":2"), true, { FAM_A, NB_CB_CREATE, NONE, 0 },
	     { FAM_B, NB_CB_CREATE, NONE, 0 }, { TOP, NO_ENTRY, NONE, -1 });

	CASE("a leaf set to its default in a commit that aborts", C("\"d\":10,\"e\":3,\"fail\":1"),
	     false, { D, NB_CB_MODIFY, NONE, 0 }, { E, NB_CB_MODIFY, { 1, 1, 1, 0, 0 }, 1 },
	     { FAIL, NB_CB_MODIFY, { 1, 1, 0, 0, 0 }, -1 }, { TOP, NO_ENTRY, NONE, -1 });

	CASE("an entry made with a leaf explicitly at its default",
	     C("\"e\":2,\"entry\":[{\"name\":\"u\",\"r\":5}]"), true,
	     { ENTRY, NB_CB_CREATE, CHANGED, -1 }, { R, NB_CB_MODIFY, CHANGED, 1 },
	     { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("the entry goes with the leaf at its default", C("\"e\":2"), true,
	     { ENTRY, NB_CB_DESTROY, CHANGED, -1 }, { R, NB_CB_MODIFY, NONE, -1 },
	     { TOP, NO_ENTRY, FINISH_ONE, -1 });
	CASE("an entry made with the leaf at another value",
	     C("\"e\":2,\"entry\":[{\"name\":\"u\",\"r\":7}]"), true,
	     { R, NB_CB_MODIFY, CHANGED, 1 });
	CASE("the entry goes with the leaf at another value", C("\"e\":2"), true,
	     { ENTRY, NB_CB_DESTROY, CHANGED, -1 }, { R, NB_CB_MODIFY, CHANGED, -1 });

	CASE_COPIED("a leaf set explicitly to its default", C("\"d\":10,\"e\":2"), true,
		    { D, NB_CB_MODIFY, NONE, 1 }, { TOP, NO_ENTRY, NONE, -1 });
	CASE_COPIED("the leaf made implicit beside a change of another leaf", C("\"e\":4"), true,
		    { D, NB_CB_MODIFY, NONE, 0 }, { E, NB_CB_MODIFY, { 0, 1, 0, 1, 0 }, 1 },
		    { TOP, NO_ENTRY, FINISH_ONE, -1 });

	printf("end: %d failures.\n", failures);

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failures ? 1 : 0;
}
