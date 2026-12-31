// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a place that names a policy refuses (lib/policy_check.c):
 *
 * - every cell of the table: each leaf below an entry of the schema, at each
 *   place and for each address family it has routes of, against
 *   test_policy_places.tbl, which is made from another description.
 * - the chains of test_policy_cases.tbl: the second statement of a chain, a
 *   policy that another one asks, an entry of another family, a circle. The
 *   refusal names the place, the statement and the entry.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_cases.h"
#include "policy_check.h"

#define CHAIN_MAX 16

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool place_by_name(const char *name, enum policy_place *place)
{
	for (*place = 0; *place < POLICY_PLACE_END; (*place)++)
		if (strmatch(policy_place_name(*place), name))
			return true;
	return false;
}

static bool family_by_name(const char *name, enum policy_family *family)
{
	for (*family = 0; *family < POLICY_FAMILY_END; (*family)++)
		if (strmatch(policy_family_name(*family), name))
			return true;
	return false;
}

/* The cells of a row, a word for each place and a letter for each family. */
static unsigned int row_wrong(const char *path, char *cells)
{
	struct policy_binding binding = {};
	unsigned int wrong = 0;
	char *save = NULL, *word = strtok_r(cells, " ", &save);
	bool refused;

	for (binding.place = 0; binding.place < POLICY_PLACE_END; binding.place++) {
		for (binding.family = 0; binding.family < POLICY_FAMILY_END; binding.family++) {
			if (!policy_place_has_family(binding.place, binding.family))
				continue;
			refused = policy_check_leaf(&binding, path) != NULL;
			if (word && *word && *word++ == (refused ? 'x' : '.'))
				continue;
			printf("  %s at %s, %s: %s\n", path, policy_place_name(binding.place),
			       policy_family_name(binding.family), refused ? "refused" : "taken");
			wrong++;
		}
		if (word && *word)
			wrong++;
		word = strtok_r(NULL, " ", &save);
	}
	return word ? wrong + 1 : wrong;
}

struct leaves {
	char **paths;
};

/* The path below the entry of each leaf and list in from and action. */
static LY_ERR leaf_add(struct lysc_node *node, void *arg, ly_bool *dfs_continue)
{
	static const char entry[] = "/frr-policy:policy/policy-statement/entry/";
	struct leaves *leaves = arg;
	char path[XPATH_MAXLEN];

	if (!CHECK_FLAG(node->nodetype, LYS_LEAF | LYS_LEAFLIST | LYS_LIST))
		return LY_SUCCESS;
	lysc_path(node, LYSC_PATH_DATA, path, sizeof(path));
	/* not the entry itself, its name and its description */
	if (strncmp(path, entry, strlen(entry)) || !strchr(path + strlen(entry), '/'))
		return LY_SUCCESS;
	*darr_append(leaves->paths) = strdup(path + strlen(entry));
	/* a list counts as one, whatever its keys are */
	*dfs_continue = node->nodetype == LYS_LIST;
	return LY_SUCCESS;
}

/* Whether the places of the table are those of the check. */
static bool place_line(char *line, unsigned int *places)
{
	char *save = NULL, *word = strtok_r(line, " ", &save);
	enum policy_place place;
	enum policy_family family;
	unsigned int families = 0;

	if (!word || !place_by_name(word, &place) || place != *places)
		return false;
	(*places)++;
	while ((word = strtok_r(NULL, " ", &save))) {
		if (!family_by_name(word, &family) || !policy_place_has_family(place, family))
			return false;
		families++;
	}
	for (family = 0; family < POLICY_FAMILY_END; family++)
		if (policy_place_has_family(place, family))
			families--;
	return families == 0;
}

static void check_cells(const char *path)
{
	unsigned int places = 0, rows = 0, wrong = 0, bad_places = 0;
	struct leaves leaves = {};
	char *line = NULL, *cells, **leaf;
	size_t size = 0;
	FILE *file = fopen(path, "r");

	lysc_tree_dfs_full(lys_find_path(ly_native_ctx, NULL,
					 "/frr-policy:policy/policy-statement/entry", 0),
			   leaf_add, &leaves);
	while (file && getline(&line, &size, file) >= 0) {
		if (line[0] == '#' || line[0] == '\n')
			continue;
		line[strcspn(line, "\n")] = '\0';
		if (!strncmp(line, "place ", strlen("place "))) {
			bad_places += !place_line(line + strlen("place "), &places);
			continue;
		}
		cells = line + strcspn(line, " ");
		*cells++ = '\0';
		cells += strspn(cells, " ");
		if (rows < darr_len(leaves.paths) && !strmatch(leaves.paths[rows], line)) {
			printf("  row %u is %s, the schema has %s\n", rows, line,
			       leaves.paths[rows]);
			wrong++;
		}
		wrong += row_wrong(line, cells);
		rows++;
	}
	printf("%u places, %u leaves, %u wrong\n", places, rows, wrong);
	check("the places and their families", places == POLICY_PLACE_END && !bad_places);
	check("a row for each leaf of the schema", rows && rows == darr_len(leaves.paths));
	check("every cell", rows && !wrong);
	darr_foreach_p (leaves.paths, leaf)
		free(*leaf);
	darr_free(leaves.paths);
	free(line);
	if (file)
		fclose(file);
}

/* The chain of a line of a case, PLACE FAMILY CHAIN... */
static bool bind_taken(const struct policy_case *one, const struct lyd_node *tree,
		       const char *line, char *errmsg, size_t len)
{
	struct policy_binding binding = { .external = one->external };
	const char *chain[CHAIN_MAX];
	size_t count = 0;
	char *copy = strdup(line), *save = NULL, *word = strtok_r(copy, " ", &save);
	bool taken = false;

	binding.name = word;
	snprintfrr(errmsg, len, "no such place: %s", line);
	if (place_by_name(word, &binding.place)) {
		word = strtok_r(NULL, " ", &save);
		if (word && family_by_name(word, &binding.family)) {
			while (count < CHAIN_MAX && (word = strtok_r(NULL, " ", &save)))
				chain[count++] = word;
			taken = policy_check_chain(tree, &binding, chain, count, errmsg, len);
		}
	}
	free(copy);
	return taken;
}

static void check_chains(const char *path)
{
	struct policy_case *cases = policy_cases_read(path), *one;
	unsigned int taken = 0, refused = 0, wrong = 0;
	char errmsg[8192], **bind;
	struct lyd_node *tree;
	bool ok, passed;

	darr_foreach_p (cases, one) {
		if (one->schema || !darr_len(one->binds))
			continue;
		tree = policy_tree(one->data, errmsg, sizeof(errmsg));
		passed = tree != NULL;
		darr_foreach_p (one->binds, bind)
			passed = passed && bind_taken(one, tree, *bind, errmsg, sizeof(errmsg));
		ok = one->refused ? !passed && strstr(errmsg, one->refused) : passed;
		if (!ok) {
			printf("  %s: %s\n", one->name, passed ? "taken" : errmsg);
			wrong++;
		} else if (one->refused)
			refused++;
		else
			taken++;
		lyd_free_all(tree);
	}
	printf("%u chains taken, %u refused, %u wrong\n", taken, refused, wrong);
	check("every chain is taken, or refused for its reason", taken && refused && !wrong);
	policy_cases_free(cases);
}

/* A policy that asks each of the names that follow, NULL ends them, in an entry of its own. */
static char *asks(char *json, const char *name, const char *asked, ...)
{
	unsigned int entry = 0;
	va_list more;

	darr_in_strcatf(json, "%s{\"name\":\"%s\",\"entry\":[", json ? "," : "", name);
	va_start(more, asked);
	for (; asked; asked = va_arg(more, const char *), entry++)
		darr_in_strcatf(json,
				"%s{\"name\":\"%u\",\"from\":{\"policy\":\"%s\"},\"action\":{\"type\":\"accept\"}}",
				entry ? "," : "", entry, asked);
	va_end(more);
	darr_in_strcat(json, "]}");
	return json;
}

/* Whether A of statements is taken at an import (want NULL) or refused with want in the text. */
static bool asks_give(char *statements, const char *want)
{
	struct policy_binding binding = { .place = POLICY_PLACE_IMPORT, .name = "import-policy" };
	const char *chain[] = { "A" };
	struct lyd_node *tree = NULL;
	char errmsg[4096] = "";
	char *json = NULL;
	bool taken, ok;

	darr_in_sprintf(json, "{\"frr-policy:policy\":{\"policy-statement\":[%s]}}", statements);
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT | LYD_PARSE_ONLY, 0,
			       &tree))
		printf("  no tree: %s\n", ly_last_errmsg());
	taken = policy_check_chain(tree, &binding, chain, 1, errmsg, sizeof(errmsg));
	ok = tree && (want ? !taken && strstr(errmsg, want) : taken);
	if (!ok)
		printf("  %s\n", taken ? "taken" : errmsg);
	lyd_free_all(tree);
	darr_free(json);
	darr_free(statements);
	return ok;
}

/* A, B and so on up to last, each asks the next one in width entries. */
static char *levels(char *json, char first, char last, unsigned int width)
{
	for (char at = first; at < last; at++) {
		char name[] = { at, '\0' }, next[] = { at + 1, '\0' };

		json = asks(json, name, next, width > 1 ? next : NULL, width > 2 ? next : NULL,
			    width > 3 ? next : NULL, NULL);
	}
	return json;
}

static void check_ways(void)
{
	clock_t start = clock();
	bool taken = asks_give(asks(levels(NULL, 'A', 'K', 4), "K", NULL), NULL);
	double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
	char *json;

	printf("  4 entries on each of 10 levels: %.3f s\n", seconds);
	check("ways: a policy that many entries ask is walked once", taken && seconds < 1);

	/* K is right on the short way, which is the first one */
	json = asks(NULL, "A", "J", "B", NULL);
	check("ways: a second way of 10 calls is taken",
	      asks_give(asks(levels(json, 'B', 'K', 1), "K", NULL), NULL));
	json = asks(NULL, "A", "K", "B", NULL);
	check("ways: a second way of 11 calls is refused behind a short one",
	      asks_give(asks(levels(json, 'B', 'L', 1), "L", NULL), "More than 10 policies"));
}

int main(int argc, char **argv)
{
	const char *chains = getenv("POLICY_CASES_TBL") ?: "test_policy_cases.tbl";
	const char *places = getenv("POLICY_PLACES_TBL") ?: "test_policy_places.tbl";

	setvbuf(stdout, NULL, _IOLBF, 0);
	check("the module loads", policy_schema_load());
	ly_log_options(LY_LOSTORE);
	check_cells(places);
	check_chains(chains);
	check_ways();
	yang_terminate();
	return failed;
}
