// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * NB_OP_MOVE: an entry of a list or leaf-list the user orders gets another
 * place in the candidate.
 *
 * Every entry of every list of up to five goes to every place: first, last,
 * before and behind every other entry. The kinds of lists are a leaf-list
 * and a list below a container, both at the top level of the tree, and a
 * list inside an entry of another one with two keys. The entries keep what
 * is in them, the lists beside them keep their order, and a daemon that is
 * told the difference has the new order too.
 *
 * Then moves with an added and a deleted entry in one set of changes, two
 * moves of one entry, sets that fail at a later change and must leave the
 * order alone, and the moves that are refused. Last, data of an edit that
 * says where an entry goes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "mgmt_be_client.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-move {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-move\";\n"
	"  prefix m;\n"
	"  leaf-list top {\n"
	"    type string;\n"
	"    ordered-by user;\n"
	"  }\n"
	"  list unit {\n"
	"    key \"name\";\n"
	"    ordered-by user;\n"
	"    leaf name {\n"
	"      type string;\n"
	"    }\n"
	"    leaf value {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"  container c {\n"
	"    leaf-list plain {\n"
	"      type string;\n"
	"      ordered-by user;\n"
	"    }\n"
	"    leaf-list defaulted {\n"
	"      type string;\n"
	"      ordered-by user;\n"
	"      default \"e0\";\n"
	"      default \"e1\";\n"
	"    }\n"
	"    leaf-list sorted {\n"
	"      type string;\n"
	"    }\n"
	"    list entry {\n"
	"      key \"name\";\n"
	"      ordered-by user;\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf value {\n"
	"        type string;\n"
	"      }\n"
	"      list pair {\n"
	"        key \"name id\";\n"
	"        ordered-by user;\n"
	"        leaf name {\n"
	"          type string;\n"
	"        }\n"
	"        leaf id {\n"
	"          type uint8;\n"
	"        }\n"
	"        leaf value {\n"
	"          type string;\n"
	"        }\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-move",
	.data = test_module,
	.format = LYS_IN_YANG,
};

/* No callbacks: the trees are what the test looks at. */
static const struct frr_yang_module_info frr_test_move_info = {
	.name = "frr-test-move",
	.ignore_cfg_cbs = true,
	.nodes = {
		{ .xpath = NULL },
	},
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_move_info,
};

#define MAX_ENTRIES 5

/* A list of the module: its path, and an instance of it with number n. */
struct kind {
	const char *name;
	const char *list;
	const char *keys; /* of an instance, up to its number */
	bool leaf_list;
};

static const struct kind kinds[] = {
	{ "a leaf-list", "/frr-test-move:c/plain", "[.='e", true },
	{ "a list", "/frr-test-move:c/entry", "[name='e", false },
	{ "a leaf-list at the top level", "/frr-test-move:top", "[.='e", true },
	{ "a list at the top level", "/frr-test-move:unit", "[name='e", false },
	{ "a list with two keys in an entry", "/frr-test-move:c/entry[name='e1']/pair",
	  "[name='p'][id='", false },
};

static unsigned int cases, failed;

static void instance(const struct kind *k, int n, char *xpath, size_t len)
{
	snprintfrr(xpath, len, "%s%s%d']", k->list, k->keys, n);
}

static char *config_print(const struct nb_config *config)
{
	char *out = NULL;

	lyd_print_mem(&out, config->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	return out ? out : strdup("");
}

static void set(struct nb_config *config, const char *xpath, const char *value)
{
	if (nb_candidate_edit_config_change(config, value ? NB_OP_MODIFY : NB_OP_CREATE, xpath,
					    value, false) != NB_CHANGE_OK) {
		fprintf(stderr, "cannot create %s\n", xpath);
		exit(1);
	}
}

/*
 * A tree with every kind of list, all with the entries of order in that
 * order, and with values that belong to their entries.
 */
static struct nb_config *config_make(const int *order, int num, const struct kind *only)
{
	static const int all[] = { 0, 1, 2, 3, 4 };
	struct nb_config *config = nb_config_new(NULL);
	char xpath[256], leaf[300], value[32];

	set(config, "/frr-test-move:c/sorted[.='z']", NULL);
	set(config, "/frr-test-move:c/sorted[.='y']", NULL);
	for (size_t i = 0; i < array_size(kinds); i++) {
		const struct kind *k = &kinds[i];
		bool other = only && k != only;
		int n = other ? MAX_ENTRIES : num;

		for (int e = 0; e < n; e++) {
			int entry = other ? all[e] : order[e];

			instance(k, entry, xpath, sizeof(xpath));
			set(config, xpath, NULL);
			if (k->leaf_list)
				continue;
			snprintfrr(leaf, sizeof(leaf), "%s/value", xpath);
			snprintfrr(value, sizeof(value), "v%d", entry);
			set(config, leaf, value);
		}
	}
	return config;
}

/* What a daemon has that had before and is told the difference to after. */
static struct nb_config *daemon_make(const struct nb_config *before, const struct nb_config *after)
{
	struct nb_config *daemon = nb_config_dup(before);
	struct nb_config_cbs changes = {};
	struct nb_config_cb *cb;

	nb_config_diff(before, after, &changes);
	RB_FOREACH (cb, nb_config_cbs, &changes) {
		bool destroy = cb->operation == NB_CB_DESTROY ||
			       CHECK_FLAG(cb->dnode->flags, LYD_DEFAULT);
		char *xpath = lyd_path(cb->dnode, LYD_PATH_STD, NULL, 0);
		const char *value = lyd_get_value(cb->dnode);

		nb_candidate_edit_config_change(daemon, destroy ? NB_OP_DESTROY : NB_OP_MODIFY,
						xpath,
						destroy ? NULL
						: value ? value
							: MGMTD_BE_CONTAINER_NODE_VAL,
						true);
		free(xpath);
	}
	nb_config_diff_del_changes(&changes);
	return daemon;
}

static void report(const char *name, const char *what, const char *want, const char *got)
{
	failed++;
	if (failed <= 10)
		printf("FAILED: %s: %s\n   want %s\n   got  %s\n", name, what, want, got);
}

static void compare(const char *name, const char *what, const struct nb_config *want,
		    const struct nb_config *got)
{
	char *a = config_print(want), *b = config_print(got);

	if (strcmp(a, b))
		report(name, what, a, b);
	free(a);
	free(b);
}

static bool apply_at(struct nb_config *config, struct nb_cfg_change *changes, size_t num,
		     const char *base)
{
	char errmsg[BUFSIZ];
	bool error;

	nb_candidate_edit_config_changes(config, changes, num, base, false, errmsg, sizeof(errmsg),
					 &error);
	ly_err_clean(ly_native_ctx, NULL);
	return !error;
}

static bool apply(struct nb_config *config, struct nb_cfg_change *changes, size_t num)
{
	return apply_at(config, changes, num, NULL);
}

/* order with its entry at from taken out and put in at to */
static void array_move(int *order, int num, int from, int to)
{
	int entry = order[from];

	for (int i = from; i < num - 1; i++)
		order[i] = order[i + 1];
	for (int i = num - 1; i > to; i--)
		order[i] = order[i - 1];
	order[to] = entry;
}

static void change_move(struct nb_cfg_change *change, const struct kind *k, int entry,
			enum nb_move_place place, int anchor, char *anchor_xpath, size_t len)
{
	memset(change, 0, sizeof(*change));
	change->operation = NB_OP_MOVE;
	instance(k, entry, change->xpath, sizeof(change->xpath));
	change->place = place;
	if (place == NB_MOVE_BEFORE || place == NB_MOVE_AFTER) {
		instance(k, anchor, anchor_xpath, len);
		change->anchor = anchor_xpath;
	}
}

static void check_move(const struct kind *k, int num, int entry, enum nb_move_place place,
		       int anchor)
{
	struct nb_config *before, *want, *got, *daemon;
	int order[MAX_ENTRIES], to = 0;
	struct nb_cfg_change change;
	char anchor_xpath[256];

	cases++;
	for (int i = 0; i < num; i++)
		order[i] = i;
	before = config_make(order, num, k);
	switch (place) {
	case NB_MOVE_FIRST:
		to = 0;
		break;
	case NB_MOVE_LAST:
		to = num - 1;
		break;
	case NB_MOVE_BEFORE:
		to = entry < anchor ? anchor - 1 : anchor;
		break;
	case NB_MOVE_AFTER:
		to = entry < anchor ? anchor : anchor + 1;
		break;
	}
	array_move(order, num, entry, to);
	want = config_make(order, num, k);

	got = nb_config_dup(before);
	change_move(&change, k, entry, place, anchor, anchor_xpath, sizeof(anchor_xpath));
	if (!apply(got, &change, 1))
		report(k->name, "a move is refused", "applied", "failed");
	compare(k->name, "the candidate", want, got);
	if (got->dnode != lyd_first_sibling(got->dnode))
		report(k->name, "the candidate's first node", "the first", "another");

	daemon = daemon_make(before, got);
	compare(k->name, "the daemon", got, daemon);

	nb_config_free(before);
	nb_config_free(want);
	nb_config_free(got);
	nb_config_free(daemon);
}

static void every_move(void)
{
	for (size_t i = 0; i < array_size(kinds); i++)
		/* the entry that holds the list of the last kind is number 1 */
		for (int num = 2; num <= MAX_ENTRIES; num++)
			for (int entry = 0; entry < num; entry++) {
				check_move(&kinds[i], num, entry, NB_MOVE_FIRST, 0);
				check_move(&kinds[i], num, entry, NB_MOVE_LAST, 0);
				for (int anchor = 0; anchor < num; anchor++) {
					if (anchor == entry)
						continue;
					check_move(&kinds[i], num, entry, NB_MOVE_BEFORE, anchor);
					check_move(&kinds[i], num, entry, NB_MOVE_AFTER, anchor);
				}
			}
}

/* One set of changes: 3 goes, 5 comes and goes first, 0 goes behind 4 and then before 2. */
static void together(void)
{
	static const int before_order[] = { 0, 1, 2, 3, 4 }, after_order[] = { 5, 1, 0, 2, 4 };

	for (size_t i = 0; i < array_size(kinds); i++) {
		const struct kind *k = &kinds[i];
		struct nb_config *before = config_make(before_order, 5, k);
		struct nb_config *want = config_make(after_order, 5, k);
		struct nb_config *got = nb_config_dup(before), *daemon;
		struct nb_cfg_change changes[7] = {};
		char anchors[2][256];
		size_t n = 0;

		cases++;
		instance(k, 3, changes[n].xpath, sizeof(changes[n].xpath));
		changes[n++].operation = NB_OP_DESTROY;
		instance(k, 5, changes[n].xpath, sizeof(changes[n].xpath));
		changes[n++].operation = NB_OP_CREATE;
		if (!k->leaf_list) {
			instance(k, 5, changes[n].xpath, sizeof(changes[n].xpath));
			strlcat(changes[n].xpath, "/value", sizeof(changes[n].xpath));
			changes[n].operation = NB_OP_MODIFY;
			changes[n++].value = "v5";
		}
		change_move(&changes[n++], k, 5, NB_MOVE_FIRST, 0, NULL, 0);
		change_move(&changes[n++], k, 0, NB_MOVE_AFTER, 4, anchors[0], sizeof(anchors[0]));
		change_move(&changes[n++], k, 0, NB_MOVE_BEFORE, 2, anchors[1], sizeof(anchors[1]));
		if (!apply(got, changes, n))
			report(k->name, "a set with moves is refused", "applied", "failed");
		compare(k->name, "a set with moves", want, got);
		daemon = daemon_make(before, got);
		compare(k->name, "the daemon after a set with moves", got, daemon);

		/* and the same set with a last change that fails */
		cases++;
		nb_config_free(got);
		got = nb_config_dup(before);
		snprintfrr(changes[n].xpath, sizeof(changes[n].xpath),
			   "/frr-test-move:c/no-such-node");
		changes[n++].operation = NB_OP_CREATE;
		if (apply(got, changes, n))
			report(k->name, "a set with a bad change", "failed", "applied");
		compare(k->name, "the order after a set that failed", before, got);

		nb_config_free(before);
		nb_config_free(want);
		nb_config_free(got);
		nb_config_free(daemon);
	}
}

#define C(name) "/frr-test-move:c/" name

struct refusal {
	const char *what, *xpath;
	enum nb_move_place place;
	const char *anchor;
};

static const struct refusal refusals[] = {
	{ "an entry that is not there", C("plain[.='x']"), NB_MOVE_FIRST, NULL },
	{ "an anchor that is not there", C("plain[.='e0']"), NB_MOVE_AFTER, C("plain[.='x']") },
	{ "no anchor", C("plain[.='e0']"), NB_MOVE_AFTER, NULL },
	{ "an entry before itself", C("plain[.='e1']"), NB_MOVE_BEFORE, C("plain[.='e1']") },
	{ "an anchor in another list", C("plain[.='e1']"), NB_MOVE_BEFORE, C("entry[name='e0']") },
	{ "an anchor below another entry", C("entry[name='e1']/pair[name='p'][id='0']"),
	  NB_MOVE_AFTER, C("entry[name='e2']/pair[name='p'][id='0']") },
	{ "a list the system orders", C("sorted[.='z']"), NB_MOVE_FIRST, NULL },
	{ "a leaf", C("entry[name='e1']/value"), NB_MOVE_FIRST, NULL },
	{ "a path to every entry", C("plain"), NB_MOVE_FIRST, NULL },
	{ "a value that only the schema gives", C("defaulted[.='e1']"), NB_MOVE_FIRST, NULL },
};

static void refused(void)
{
	static const int order[] = { 0, 1, 2 };

	for (size_t i = 0; i < array_size(refusals); i++) {
		const struct refusal *r = &refusals[i];
		struct nb_config *before = config_make(order, 3, NULL), *got;
		struct nb_cfg_change change = {
			.operation = NB_OP_MOVE,
			.place = r->place,
			.anchor = r->anchor,
		};

		cases++;
		set(before, C("entry[name='e2']/pair[name='p'][id='0']"), NULL);
		lyd_new_implicit_all(&before->dnode, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL);
		got = nb_config_dup(before);
		strlcpy(change.xpath, r->xpath, sizeof(change.xpath));
		if (apply(got, &change, 1))
			report(r->what, "the move", "refused", "applied");
		compare(r->what, "the tree after a refusal", before, got);
		nb_config_free(before);
		nb_config_free(got);
	}
}

/* Paths below a base: of the entry, of the anchor, of both, and an anchor of its own. */
static void relative(void)
{
	static const int before_order[] = { 0, 1, 2 }, after_order[] = { 1, 2, 0 };
	static const struct {
		const char *xpath, *anchor;
	} paths[] = {
		{ "./plain[.='e0']", "./plain[.='e2']" },
		{ "./plain[.='e0']", C("plain[.='e2']") },
		{ C("plain[.='e0']"), "./plain[.='e2']" },
	};

	for (size_t i = 0; i < array_size(paths); i++) {
		struct nb_config *got = config_make(before_order, 3, &kinds[0]);
		struct nb_config *want = config_make(after_order, 3, &kinds[0]);
		struct nb_cfg_change change = {
			.operation = NB_OP_MOVE,
			.place = NB_MOVE_AFTER,
			.anchor = paths[i].anchor,
		};

		cases++;
		strlcpy(change.xpath, paths[i].xpath, sizeof(change.xpath));
		if (!apply_at(got, &change, 1, "/frr-test-move:c"))
			report(paths[i].xpath, paths[i].anchor, "applied", "failed");
		compare(paths[i].xpath, "a move with a base", want, got);
		nb_config_free(want);
		nb_config_free(got);
	}
}

/*
 * Data of an edit that says with RFC 7950's attributes (sections 7.7.9 and
 * 7.8.6) where an entry goes, as JSON (RFC 7952) and as XML. An edit takes
 * no place from its data, so it must say so and change nothing. The same
 * data without the attributes is taken.
 */
#define YANG_NS		    "xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\""
#define XML_C(attrs, inner) "<c xmlns=\"urn:frr-test-move\" " attrs ">" inner "</c>"
#define JSON_C(inner)	    "{\"frr-test-move:c\":{" inner "}}"

struct placed {
	const char *what;
	LYD_FORMAT format;
	const char *data;
	bool taken;
};

static const struct placed placed_data[] = {
	{ "a new value, JSON", LYD_JSON,
	  JSON_C("\"plain\":[\"e4\"],\"@plain\":[{\"yang:insert\":\"first\"}]"), false },
	{ "a value that is there, JSON", LYD_JSON,
	  JSON_C("\"plain\":[\"e2\"],\"@plain\":[{\"yang:insert\":\"first\"}]"), false },
	{ "an entry, JSON", LYD_JSON,
	  JSON_C("\"entry\":[{\"@\":{\"yang:insert\":\"first\"},\"name\":\"e2\"}]"), false },
	{ "a value that is there, XML", LYD_XML,
	  XML_C(YANG_NS, "<plain yang:insert=\"first\">e2</plain>"), false },
	{ "an entry, XML", LYD_XML,
	  XML_C(YANG_NS, "<entry yang:insert=\"last\"><name>e2</name></entry>"), false },
	{ "a value without a place, JSON", LYD_JSON, JSON_C("\"plain\":[\"e2\"]"), true },
	{ "values the system orders, JSON", LYD_JSON, JSON_C("\"sorted\":[\"z\",\"y\"]"), true },
	{ "an entry without a place, XML", LYD_XML, XML_C("", "<entry><name>e2</name></entry>"),
	  true },
};

static void placed(void)
{
	static const int order[] = { 0, 1, 2 };

	for (size_t i = 0; i < array_size(placed_data); i++) {
		const struct placed *p = &placed_data[i];
		struct nb_config *before = config_make(order, 3, &kinds[0]), *got;
		char errmsg[BUFSIZ] = "", created_at[XPATH_MAXLEN];
		bool created;
		int ret;

		cases++;
		got = nb_config_dup(before);
		ret = nb_candidate_edit_tree(got, NB_OP_MODIFY, p->format, "/frr-test-move:c",
					     p->data, &created, created_at, errmsg, sizeof(errmsg));
		ly_err_clean(ly_native_ctx, NULL);
		if (p->taken != (ret == NB_OK))
			report(p->what, "the edit", p->taken ? "taken" : "refused",
			       ret == NB_OK ? "taken" : errmsg);
		if (!p->taken && !strstr(errmsg, "yang:insert"))
			report(p->what, "the message", "names yang:insert", errmsg);
		compare(p->what, "the tree after the edit", before, got);
		nb_config_free(before);
		nb_config_free(got);
	}
}

static unsigned int verdict(const char *what)
{
	unsigned int n = failed;

	printf("%u cases\n", cases);
	printf("%s: %s\n", what, failed ? "failed" : "OK");
	cases = failed = 0;
	return n;
}

int main(int argc, char **argv)
{
	unsigned int all = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	every_move();
	all += verdict("every entry to every place");
	together();
	all += verdict("moves with an added and a deleted entry");
	refused();
	all += verdict("moves that are refused");
	relative();
	all += verdict("paths relative to a base");
	placed();
	all += verdict("data that says where an entry goes");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return !!all;
}
