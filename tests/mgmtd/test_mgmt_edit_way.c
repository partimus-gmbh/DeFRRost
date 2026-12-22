// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate by an XPath goes
 * (mgmtd/mgmt_edit_way.c), asked for every input there is: each operation,
 * the root or below it, each engine of the XPath, of the node found and of
 * the data, each set of admitted engines, with and without a caller that
 * needs the copy afterwards. Every input has exactly one rule, written
 * down here apart from the code, and the answer must follow it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>

#include "mgmtd/mgmt_edit_way.h"

#define BIT(e) MGMT_OWNER_ENGINE_BIT(e)

static const char *const kind_names[MGMT_EDIT_KIND_COUNT] = {
	[MGMT_EDIT_DELETE] = "delete",	 [MGMT_EDIT_REMOVE] = "remove", [MGMT_EDIT_DATA] = "data",
	[MGMT_EDIT_REPLACE] = "replace", [MGMT_EDIT_OTHER] = "other",
};

static const char *const engine_names[MGMT_OWNER_ENGINE_COUNT] = {
	[MGMT_OWNER_LEGACY] = "legacy",
	[MGMT_OWNER_MD] = "md",
};

static bool deletes(const struct mgmt_edit_way_ask *a)
{
	return a->kind == MGMT_EDIT_DELETE || a->kind == MGMT_EDIT_REMOVE;
}

static bool has_data(const struct mgmt_edit_way_ask *a)
{
	return a->kind == MGMT_EDIT_DATA || a->kind == MGMT_EDIT_REPLACE;
}

/* the engines the edit names, before anything is looked up */
static unsigned int named(const struct mgmt_edit_way_ask *a)
{
	return has_data(a) ? a->data_engines : BIT(a->xpath_engine);
}

static bool admitted(const struct mgmt_edit_way_ask *a)
{
	return !(named(a) & ~a->admitted);
}

static bool found_elsewhere(const struct mgmt_edit_way_ask *a)
{
	return a->found && a->found_engine != a->xpath_engine;
}

/* a delete of one node below the root, of a module that is loaded */
static bool deletes_node(const struct mgmt_edit_way_ask *a)
{
	return deletes(a) && !a->root && a->xpath_known;
}

/*
 * A rule: the inputs it speaks about, and the way it wants for them. The
 * engines are those named on the known way, else none.
 */
struct rule {
	const char *name;
	bool (*about)(const struct mgmt_edit_way_ask *a);
	enum mgmt_edit_way way;
	unsigned int inputs, broken;
};

static bool about_other_kind(const struct mgmt_edit_way_ask *a)
{
	return !deletes(a) && !has_data(a);
}

static bool about_data_outside(const struct mgmt_edit_way_ask *a)
{
	return has_data(a) && !admitted(a);
}

static bool about_root_replace(const struct mgmt_edit_way_ask *a)
{
	return a->kind == MGMT_EDIT_REPLACE && admitted(a) && a->root;
}

static bool about_data(const struct mgmt_edit_way_ask *a)
{
	return has_data(a) && admitted(a) && !(a->kind == MGMT_EDIT_REPLACE && a->root);
}

static bool about_root_delete(const struct mgmt_edit_way_ask *a)
{
	return deletes(a) && a->root;
}

static bool about_unknown(const struct mgmt_edit_way_ask *a)
{
	return deletes(a) && !a->root && !a->xpath_known;
}

static bool about_outside(const struct mgmt_edit_way_ask *a)
{
	return deletes_node(a) && !admitted(a);
}

static bool about_elsewhere(const struct mgmt_edit_way_ask *a)
{
	return deletes_node(a) && admitted(a) && found_elsewhere(a);
}

static bool about_delete(const struct mgmt_edit_way_ask *a)
{
	return deletes_node(a) && admitted(a) && !found_elsewhere(a);
}

static struct rule rules[] = {
	{ "another operation is compared", about_other_kind, MGMT_EDIT_WAY_COMPARE },
	{ "data outside the admitted engines is refused", about_data_outside,
	  MGMT_EDIT_WAY_REFUSE },
	{ "a replace of the root is compared", about_root_replace, MGMT_EDIT_WAY_COMPARE },
	{ "an edit with data inside the admitted engines is known by its data", about_data,
	  MGMT_EDIT_WAY_KNOWN },
	{ "a delete of the root is compared", about_root_delete, MGMT_EDIT_WAY_COMPARE },
	{ "a delete of an unknown module is compared", about_unknown, MGMT_EDIT_WAY_COMPARE },
	{ "a delete outside the admitted engines is refused", about_outside, MGMT_EDIT_WAY_REFUSE },
	{ "a delete that finds its node in another engine is compared", about_elsewhere,
	  MGMT_EDIT_WAY_COMPARE },
	{ "a delete below the root inside the admitted engines is known by its xpath",
	  about_delete, MGMT_EDIT_WAY_KNOWN },
};

#define NRULES (sizeof(rules) / sizeof(rules[0]))

static void print_ask(const struct mgmt_edit_way_ask *a, struct mgmt_edit_way_answer got)
{
	printf("  %s%s xpath %s, found %s, data 0x%x, admitted 0x%x%s: %s engines 0x%x%s\n",
	       kind_names[a->kind], a->root ? " of the root" : "",
	       a->xpath_known ? engine_names[a->xpath_engine] : "unknown",
	       a->found ? engine_names[a->found_engine] : "nothing", a->data_engines, a->admitted,
	       a->backup_outlives ? ", copy needed after" : "", mgmt_edit_way_name(got.way),
	       got.engines, got.copy ? ", copy" : "");
}

/* Every input: the rules that speak about it, and the answer's shape */
static bool walk(void)
{
	struct mgmt_edit_way_ask a;
	unsigned int partition_broken = 0, copy_broken = 0, inputs = 0;
	bool ok = true;

	for (unsigned int n = 0; n < MGMT_EDIT_KIND_COUNT << 10; n++) {
		unsigned int bits = n % (1u << 10);
		struct mgmt_edit_way_answer got;
		unsigned int applies = 0;

		a.kind = n >> 10;
		a.root = bits & 1;
		a.xpath_known = bits & 2;
		a.xpath_engine = (bits & 4) ? MGMT_OWNER_MD : MGMT_OWNER_LEGACY;
		a.found = bits & 8;
		a.found_engine = (bits & 16) ? MGMT_OWNER_MD : MGMT_OWNER_LEGACY;
		a.admitted = (bits >> 5) & 3;
		a.data_engines = (bits >> 7) & 3;
		a.backup_outlives = bits & 512;
		inputs++;

		got = mgmt_edit_way(&a);

		for (unsigned int r = 0; r < NRULES; r++) {
			unsigned int want = rules[r].way == MGMT_EDIT_WAY_KNOWN ? named(&a) : 0;

			if (!rules[r].about(&a))
				continue;
			applies++;
			rules[r].inputs++;
			if (got.way == rules[r].way && got.engines == want)
				continue;
			if (rules[r].broken++ < 3)
				print_ask(&a, got);
		}
		if (applies != 1 && partition_broken++ < 3) {
			printf("  %u rules speak about:", applies);
			print_ask(&a, got);
		}

		/* what is compared, or needed afterwards, is copied, nothing else */
		if (got.copy != (got.way == MGMT_EDIT_WAY_COMPARE ||
				 (got.way == MGMT_EDIT_WAY_KNOWN && a.backup_outlives)) &&
		    copy_broken++ < 3) {
			printf("  copy:");
			print_ask(&a, got);
		}
	}

	for (unsigned int r = 0; r < NRULES; r++) {
		bool rule_ok = !rules[r].broken && rules[r].inputs;

		printf("rule, %s (%u inputs, %u broken): %s\n", rules[r].name, rules[r].inputs,
		       rules[r].broken, rule_ok ? "OK" : "failed");
		ok &= rule_ok;
	}
	printf("rule, every one of %u inputs has exactly one rule: %s\n", inputs,
	       partition_broken ? "failed" : "OK");
	printf("rule, a copy is made for a comparison or a caller that needs it: %s\n",
	       copy_broken ? "failed" : "OK");
	return ok && !partition_broken && !copy_broken;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	return walk() ? 0 : 1;
}
