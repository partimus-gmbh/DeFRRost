// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The dependencies of a route-map on named lists and on the maps it calls
 * belong to the rules (and the call) that registered them: whatever removes
 * the rule takes the registration back: the delete of the rule, the delete
 * of its sequence, the replacement of a match whose key is not its text and
 * the delete of a match without its argument. Else the map stays registered
 * and a change of the list makes the daemon evaluate a map that no longer
 * uses it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "printfrr.h"
#include "qobj.h"
#include "routemap.h"

static int failed;

static void check(const char *what, bool got, bool want)
{
	printf("%s: %s\n", what, got == want ? "OK" : "failed!");
	if (got != want)
		failed++;
}

static enum route_map_cmd_result_t never(void *rule, const struct prefix *prefix, void *object)
{
	return RMAP_NOMATCH;
}

static void *compile_str(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void free_str(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* the key of "NAME exact-match" is NAME, as for `match community` */
static void *first_word(void *val)
{
	char *str = val;

	str[strcspn(str, " ")] = '\0';
	return str;
}

/* "NAME [AS]" names the list NAME, as `set as-path replace` does after its keyword */
static const char *set_dependency(const char *arg, size_t *len, route_map_event_t *event)
{
	*len = strcspn(arg, " ");
	*event = RMAP_EVENT_ASLIST_ADDED;
	return arg;
}

/* a list name of 1100 characters: longer than every buffer the path had (256, 1024) */
#define LONG_NAME_LEN 1100

static const struct route_map_rule_cmd match_list_cmd = {
	"test-list",
	never,
	compile_str,
	free_str,
};

static const struct route_map_rule_cmd match_keyed_cmd = {
	"test-keyed", never, compile_str, free_str, first_word,
};

static const struct route_map_rule_cmd set_list_cmd = {
	"test-set-list", never, compile_str, free_str, NULL, set_dependency,
};

static bool on(route_map_event_t event, const char *list, const char *map)
{
	return route_map_depends_on(event, list, map);
}

int main(int argc, char **argv)
{
	struct route_map *map;
	struct route_map_index *seq10, *seq20;
	char long_name[LONG_NAME_LEN + 1];
	char long_arg[LONG_NAME_LEN + 8];

	qobj_init();
	cmd_init(0);
	route_map_init();
	route_map_install_match(&match_list_cmd);
	route_map_install_match(&match_keyed_cmd);
	route_map_install_set(&set_list_cmd);

	/* sequence 10 uses A by a match and B by a set and calls X, 20 uses A */
	map = route_map_get("R");
	seq10 = route_map_index_get(map, RMAP_PERMIT, 10);
	seq20 = route_map_index_get(map, RMAP_PERMIT, 20);
	route_map_add_match(seq10, "test-list", "A", RMAP_EVENT_ASLIST_ADDED);
	route_map_add_match(seq20, "test-list", "A", RMAP_EVENT_ASLIST_ADDED);
	route_map_add_set(seq10, "test-set-list", "B");
	seq10->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, "X");
	route_map_upd8_dependency(RMAP_EVENT_CALL_ADDED, "X", "R");
	check("a set rule that names a list registers it", on(RMAP_EVENT_ASLIST_ADDED, "B", "R"),
	      true);

	route_map_index_delete(seq10, 1);
	check("the other sequence keeps its own use of the list",
	      on(RMAP_EVENT_ASLIST_ADDED, "A", "R"), true);
	check("a deleted sequence takes back the list of its set rule",
	      on(RMAP_EVENT_ASLIST_ADDED, "B", "R"), false);
	check("a deleted sequence takes back the map it calls",
	      on(RMAP_EVENT_CALL_ADDED, "X", "R"), false);
	route_map_index_delete(seq20, 1);
	check("a deleted sequence takes back the list of its match",
	      on(RMAP_EVENT_ASLIST_ADDED, "A", "R"), false);

	/* a match whose key is not its text, replaced */
	seq10 = route_map_index_get(map, RMAP_PERMIT, 10);
	route_map_add_match(seq10, "test-keyed", "C exact-match", RMAP_EVENT_CLIST_ADDED);
	route_map_add_match(seq10, "test-keyed", "D", RMAP_EVENT_CLIST_ADDED);
	check("a replaced match takes back the list of its key",
	      on(RMAP_EVENT_CLIST_ADDED, "C", "R"), false);
	check("the replacing match registers its list", on(RMAP_EVENT_CLIST_ADDED, "D", "R"), true);

	/* a match deleted without its argument */
	route_map_delete_match(seq10, "test-keyed", NULL, RMAP_EVENT_CLIST_DELETED);
	check("a match deleted without its argument takes back its list",
	      on(RMAP_EVENT_CLIST_ADDED, "D", "R"), false);

	/* a set rule replaced and the whole map deleted */
	route_map_add_set(seq10, "test-set-list", "E");
	route_map_add_set(seq10, "test-set-list", "F");
	check("a replaced set rule takes back its list", on(RMAP_EVENT_ASLIST_ADDED, "E", "R"),
	      false);
	route_map_delete(map);
	check("a deleted map takes back the lists of its rules",
	      on(RMAP_EVENT_ASLIST_ADDED, "F", "R"), false);

	/* a set rule that names a list longer than any buffer, then an AS */
	memset(long_name, 'L', LONG_NAME_LEN);
	long_name[LONG_NAME_LEN] = '\0';
	snprintfrr(long_arg, sizeof(long_arg), "%s 65001", long_name);
	map = route_map_get("R");
	seq10 = route_map_index_get(map, RMAP_PERMIT, 10);
	route_map_add_set(seq10, "test-set-list", long_arg);
	check("a set rule that names a long list registers the whole name",
	      on(RMAP_EVENT_ASLIST_ADDED, long_name, "R"), true);
	route_map_delete_set(seq10, "test-set-list", long_arg);
	check("a deleted set rule takes back the long name",
	      on(RMAP_EVENT_ASLIST_ADDED, long_name, "R"), false);

	/* a match on a list of the same long name */
	route_map_add_match(seq10, "test-list", long_name, RMAP_EVENT_ASLIST_ADDED);
	check("a match that names a long list registers the whole name",
	      on(RMAP_EVENT_ASLIST_ADDED, long_name, "R"), true);
	route_map_delete(map);

	route_map_finish();
	return failed ? 1 : 0;
}
