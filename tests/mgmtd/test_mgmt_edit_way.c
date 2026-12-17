// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate by an XPath goes
 * (mgmtd/mgmt_edit_way.c), asked for every input there is: each operation,
 * the root or not, the XPath's module known in either engine or unknown,
 * the node a delete would free there or not and in either engine, every
 * set of admitted engines, the copy needed after the edit or not.
 *
 * The rules below say what the answer must be. They are written apart
 * from the function, each for the inputs it speaks about, and together
 * they speak about every input exactly once. An input that breaks a rule
 * is printed with the answer it got.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdbool.h>
#include <stdio.h>

#include "mgmtd/mgmt_edit_way.h"

#define BIT(e) MGMT_OWNER_ENGINE_BIT(e)

static const char *const kind_names[MGMT_EDIT_KIND_COUNT] = {
	[MGMT_EDIT_DELETE] = "delete",
	[MGMT_EDIT_REMOVE] = "remove",
	[MGMT_EDIT_DATA] = "data",
	[MGMT_EDIT_OTHER] = "other",
};

static const char *const engine_names[MGMT_OWNER_ENGINE_COUNT] = {
	[MGMT_OWNER_LEGACY] = "legacy",
	[MGMT_OWNER_MD] = "md",
};

static bool deletes(const struct mgmt_edit_way_ask *a)
{
	return a->kind == MGMT_EDIT_DELETE || a->kind == MGMT_EDIT_REMOVE;
}

static bool admitted(const struct mgmt_edit_way_ask *a)
{
	return a->admitted & BIT(a->xpath_engine);
}

static bool found_elsewhere(const struct mgmt_edit_way_ask *a)
{
	return a->found && a->found_engine != a->xpath_engine;
}

/*
 * A rule: the inputs it speaks about, and the way and engines it wants
 * for them.
 */
struct rule {
	const char *name;
	bool (*about)(const struct mgmt_edit_way_ask *a);
	enum mgmt_edit_way way;
	bool fast_engine; /* engines is the XPath's engine, else 0 */
	unsigned int inputs, broken;
};

static bool about_root(const struct mgmt_edit_way_ask *a)
{
	return a->root;
}

static bool about_other_kind(const struct mgmt_edit_way_ask *a)
{
	return !a->root && !deletes(a);
}

static bool about_unknown(const struct mgmt_edit_way_ask *a)
{
	return !a->root && deletes(a) && !a->xpath_known;
}

static bool about_outside(const struct mgmt_edit_way_ask *a)
{
	return !a->root && deletes(a) && a->xpath_known && !admitted(a);
}

static bool about_elsewhere(const struct mgmt_edit_way_ask *a)
{
	return !a->root && deletes(a) && a->xpath_known && admitted(a) && found_elsewhere(a);
}

static bool about_outlives(const struct mgmt_edit_way_ask *a)
{
	return !a->root && deletes(a) && a->xpath_known && admitted(a) && !found_elsewhere(a) &&
	       a->backup_outlives;
}

static bool about_fast(const struct mgmt_edit_way_ask *a)
{
	return !a->root && deletes(a) && a->xpath_known && admitted(a) && !found_elsewhere(a) &&
	       !a->backup_outlives;
}

static struct rule rules[] = {
	{ "the root goes the normal way", about_root, MGMT_EDIT_WAY_NORMAL, false },
	{ "an edit with data or another operation goes the normal way", about_other_kind,
	  MGMT_EDIT_WAY_NORMAL, false },
	{ "a delete of an unknown module goes the normal way", about_unknown, MGMT_EDIT_WAY_NORMAL,
	  false },
	{ "a delete outside the admitted engines is refused", about_outside, MGMT_EDIT_WAY_REFUSE,
	  false },
	{ "a delete that finds its node in another engine goes the normal way", about_elsewhere,
	  MGMT_EDIT_WAY_NORMAL, false },
	{ "a delete whose copy is needed after it goes the normal way", about_outlives,
	  MGMT_EDIT_WAY_NORMAL, false },
	{ "a delete below the root inside the admitted engines goes the fast way", about_fast,
	  MGMT_EDIT_WAY_FAST, true },
};

#define NRULES (sizeof(rules) / sizeof(rules[0]))

static void print_ask(const struct mgmt_edit_way_ask *a, struct mgmt_edit_way_answer got)
{
	printf("  %s%s xpath %s, found %s, admitted 0x%x%s: %s engines 0x%x\n",
	       kind_names[a->kind], a->root ? " of the root" : "",
	       a->xpath_known ? engine_names[a->xpath_engine] : "unknown",
	       a->found ? engine_names[a->found_engine] : "nothing", a->admitted,
	       a->backup_outlives ? ", copy needed after" : "", mgmt_edit_way_name(got.way),
	       got.engines);
}

/* Every input: the rules that speak about it, and the answer's shape */
static bool walk(void)
{
	struct mgmt_edit_way_ask a;
	unsigned int partition_broken = 0, shape_broken = 0, inputs = 0;
	bool ok = true;

	for (unsigned int bits = 0; bits < 1u << 10; bits++) {
		struct mgmt_edit_way_answer got;
		unsigned int applies = 0;

		a.kind = bits & 3;
		a.root = bits & 4;
		a.xpath_known = bits & 8;
		a.xpath_engine = (bits & 16) ? MGMT_OWNER_MD : MGMT_OWNER_LEGACY;
		a.found = bits & 32;
		a.found_engine = (bits & 64) ? MGMT_OWNER_MD : MGMT_OWNER_LEGACY;
		a.admitted = (bits >> 7) & 3;
		a.backup_outlives = bits & 512;
		inputs++;

		got = mgmt_edit_way(&a);

		for (unsigned int r = 0; r < NRULES; r++) {
			unsigned int want = rules[r].fast_engine ? BIT(a.xpath_engine) : 0;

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

		/* the fast way changes one engine, the one of the XPath, admitted */
		if ((got.way != MGMT_EDIT_WAY_NORMAL && got.way != MGMT_EDIT_WAY_FAST &&
		     got.way != MGMT_EDIT_WAY_REFUSE) ||
		    (got.way != MGMT_EDIT_WAY_FAST && got.engines) ||
		    (got.way == MGMT_EDIT_WAY_FAST &&
		     (got.engines != BIT(a.xpath_engine) || (got.engines & ~a.admitted) ||
		      !deletes(&a) || a.root))) {
			if (shape_broken++ < 3) {
				printf("  shape:");
				print_ask(&a, got);
			}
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
	printf("rule, the fast way changes only the admitted engine of its xpath: %s\n",
	       shape_broken ? "failed" : "OK");
	return ok && !partition_broken && !shape_broken;
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	return walk() ? 0 : 1;
}
