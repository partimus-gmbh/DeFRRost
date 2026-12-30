// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A route-map with its lists, and the policy that the converter makes of them,
 * in one daemon: the same routes go through both, and both have to say the same.
 *
 * The cases stand in test_policy_old_new.tbl, which tests/tools/policy_old_new.py
 * writes. A case has the containers of the route-map and its lists, those of
 * /policy, and a line for each place that asks the map:
 *
 *   case NAME
 *   old JSON
 *   new JSON
 *   ask PLACE FAMILY,... MAP external|internal|-/4|6|-,...
 *
 * The last words are the sorts of the neighbor of the place, with the version
 * of the addresses of its session where the file says it. A program takes the
 * asks of its own daemon. The values of the routes come from the old
 * containers: each list and number gives those at its edges.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_POLICY_OLD_NEW_H
#define _TEST_POLICY_OLD_NEW_H

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "if.h"
#include "ipaddr.h"
#include "lib_vty.h"
#include "plist.h"
#include "printfrr.h"
#include "routemap.h"
#include "vrf.h"
#include "vty.h"

#include "tests/lib/policy_render_test.h"
#include "tests/lib/policy_rows.h"

/* The clauses of the other daemons: their maps can stand in a case, and never match here. */
#define OLD_NEW_SCHEMA(symbol, module)                                                            \
	static const struct frr_yang_module_info symbol = {                                       \
		.name = module,                                                                   \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}

struct old_new_ask {
	enum policy_place place;
	enum policy_family family;
	char map[256];
	/* the sort of the neighbor of the place, neither of the two where it can be both */
	bool external;
	bool internal;
	/* AF_INET or AF_INET6, 0 for not known */
	int session;
	/* what is asked */
	struct route_map *old;
	struct policy_statement *new;
};

/* The values of a case, each a dynamic array without an equal pair. */
struct old_new_values {
	struct prefix *prefixes;
	struct ipaddr *addresses;
	uint32_t *numbers;
	/* words that are none of the above: an interface, a group */
	char **words;
	/* every text, for what the daemon reads out of it */
	char **texts;
	/* the containers of /policy, as they stand in the case */
	const char *policy;
};

struct old_new_answer {
	bool accept;
	/* the sequence number of the entry that accepted, 0 for none or the end of the map */
	uint32_t entry;
};

/*
 * A difference that is meant, by its name. The program of the daemon finds it,
 * takes it alone out of the comparison and counts it, the end tells how often.
 */
struct old_new_meant {
	const char *name;
	unsigned int routes;
};

struct old_new_daemon {
	const struct policy_daemon *policy;
	const struct frr_yang_module_info *const *modules;
	size_t module_count;
	/* it knows every container that a case has */
	bool all_containers;
	struct old_new_meant *const *meant;
	size_t meant_count;
	unsigned int fields;
	/* whether the daemon has the place */
	bool (*has)(enum policy_place place);
	/* whether it has routes of the family there, NULL for every one */
	bool (*has_family)(enum policy_family family);
	/* the values of a new case */
	void (*begin)(const struct old_new_values *values);
	/* how many values a field of a route has for the ask, at least 1. The first is the plain one. */
	unsigned int (*count)(const struct old_new_ask *ask, unsigned int field);
	/*
	 * Make the route of choice, one value for each field, and ask both. True
	 * when all that came out is the same. tell: print the route and what
	 * differs.
	 */
	bool (*route)(const struct old_new_ask *ask, const unsigned int *choice, bool tell,
		      struct old_new_answer *old, struct old_new_answer *new);
	/* the same for the questions without a route, NULL for none */
	bool (*questions)(const struct old_new_ask *ask);
};

static const struct old_new_daemon *old_new;
static struct old_new_values old_new_values;
static uint32_t old_new_random;
static unsigned int old_new_routes, old_new_asks, old_new_unasked, old_new_one_answer;

#define OLD_NEW_FIELDS_MAX 64

/* ---- the values ---- */

static inline bool number_of(const char *text, uint32_t *number)
{
	unsigned long value;
	char *end;

	if (!isdigit((unsigned char)*text))
		return false;
	value = strtoul(text, &end, 10);
	*number = value;
	return !*end && value <= UINT32_MAX;
}

static inline void value_number(uint32_t number)
{
	uint32_t *one;

	darr_foreach_p (old_new_values.numbers, one)
		if (*one == number)
			return;
	*darr_append(old_new_values.numbers) = number;
}

static inline void value_text(char ***texts, const char *text)
{
	char **one;

	darr_foreach_p (*texts, one)
		if (strmatch(*one, text))
			return;
	*darr_append(*texts) = XSTRDUP(MTYPE_TMP, text);
}

static inline void value_address(const struct ipaddr *address)
{
	struct ipaddr *one;

	darr_foreach_p (old_new_values.addresses, one)
		if (!ipaddr_cmp(one, address))
			return;
	*darr_append(old_new_values.addresses) = *address;
}

static inline void value_prefix(const struct prefix *prefix, int length)
{
	struct prefix new = *prefix, *one;

	if (length < 0 || length > prefix_blen(prefix) * 8)
		return;
	new.prefixlen = length;
	apply_mask(&new);
	darr_foreach_p (old_new_values.prefixes, one)
		if (prefix_same(one, &new))
			return;
	*darr_append(old_new_values.prefixes) = new;
}

static inline void prefix_address(const struct prefix *prefix)
{
	struct ipaddr address = { .ipa_type = prefix->family == AF_INET ? IPADDR_V4 : IPADDR_V6 };

	memcpy(&address.ip, &prefix->u, prefix_blen(prefix));
	value_address(&address);
}

/* The bit behind the first at ones is turned. */
static inline struct prefix prefix_turned(const struct prefix *prefix, unsigned int at)
{
	struct prefix new = *prefix;

	new.u.val[at / 8] ^= 0x80 >> (at % 8);
	return new;
}

/*
 * The prefixes at the edges of one of a list: itself, shorter and longer ones,
 * those of the lengths that stand in the case, its neighbor, and an address at
 * each end of it.
 */
static inline void values_prefix(const struct prefix *prefix)
{
	const int bits = prefix_blen(prefix) * 8, length = prefix->prefixlen;
	struct prefix last = *prefix, near;
	uint32_t *number;

	for (int bit = length; bit < bits; bit++)
		last = prefix_turned(&last, bit);
	for (int at = length - 1; at <= length + 1; at++) {
		value_prefix(prefix, at);
		value_prefix(&last, at);
	}
	value_prefix(prefix, bits);
	value_prefix(&last, bits);
	darr_foreach_p (old_new_values.numbers, number)
		if (*number >= (uint32_t)length && *number <= (uint32_t)bits)
			for (int at = *number - 1; at <= (int)*number + 1; at++)
				value_prefix(prefix, at);
	prefix_address(prefix);
	prefix_address(&last);
	if (length) {
		near = prefix_turned(prefix, length - 1);
		value_prefix(&near, length);
		value_prefix(&near, bits);
		prefix_address(&near);
	}
}

static inline void values_word(const char *word)
{
	struct ipaddr address;
	struct prefix prefix;
	uint32_t number;

	if (!*word)
		return;
	value_text(&old_new_values.texts, word);
	if (number_of(word, &number))
		value_number(number);
	else if (!str2ipaddr(word, &address))
		value_address(&address);
	else if (!strchr(word, '/') || !str2prefix(word, &prefix))
		value_text(&old_new_values.words, word);
}

/* A text as a whole, and each of its words. */
/* A value that a pattern like _65003:1.* or RT:65003:.* sees, one with a digit more, and the next. */
static inline void values_pattern(const char *text)
{
	char value[128], more[130];
	size_t length;

	text += strspn(text, "_^(");
	if (!strncmp(text, "RT:", 3))
		text += 3;
	length = strspn(text, "0123456789:");
	if (!text[length] || !memchr(text, ':', length) || length + 2 > sizeof(value))
		return;
	memcpy(value, text, length);
	value[length] = '\0';
	if (value[length - 1] == ':')
		strlcat(value, "1", sizeof(value));
	value_text(&old_new_values.texts, value);
	snprintfrr(more, sizeof(more), "%s7", value);
	value_text(&old_new_values.texts, more);
	value[strlen(value) - 1]++;
	value_text(&old_new_values.texts, value);
}

static inline void values_text(const char *text)
{
	char *copy = XSTRDUP(MTYPE_TMP, text), *rest = copy;
	const char *word;

	values_word(text);
	values_pattern(text);
	while ((word = strsep(&rest, " ,|()[]{}_^$+*?\\")))
		values_word(word);
	XFREE(MTYPE_TMP, copy);
}

/*
 * The values of the JSON text. Parts of one value that stand in leaves of their
 * own, one behind the other, are put together: 65001:1, 65001:1:2.
 */
static inline void values_read(const char *json)
{
	char key[128] = "", first[64] = "", text[1024];
	struct prefix prefix, plain[2];
	uint32_t *number;
	char **one;

	for (const char *at = json; *at;) {
		size_t length = 0;
		bool quoted = *at == '"';

		if (!quoted && !isalnum((unsigned char)*at)) {
			at++;
			continue;
		}
		at += quoted;
		while (*at && (quoted ? *at != '"' : isalnum((unsigned char)*at))) {
			if (quoted && *at == '\\')
				at++;
			if (length < sizeof(text) - 1)
				text[length++] = *at;
			at++;
		}
		text[length] = '\0';
		at += quoted;
		if (quoted && *at == ':') {
			strlcpy(key, text, sizeof(key));
			continue;
		}
		if (strmatch(text, "null"))
			continue;
		values_text(text);
		if (strstr(key, "global-admin")) {
			strlcpy(first, text, sizeof(first));
		} else if (strstr(key, "local-admin") || strstr(key, "local-data")) {
			strlcat(first, ":", sizeof(first));
			strlcat(first, text, sizeof(first));
			values_word(first);
		}
	}
	/* all numbers are there. One can be the length of a prefix */
	assert(str2prefix("203.0.113.0/24", &plain[0]) && str2prefix("2001:db8:c::/48", &plain[1]));
	darr_foreach_p (old_new_values.numbers, number)
		for (size_t i = 0; i < array_size(plain); i++)
			if (*number && *number < (uint32_t)prefix_blen(&plain[i]) * 8)
				for (int at = *number - 1; at <= (int)*number + 1; at++)
					value_prefix(&plain[i], at);
	darr_foreach_p (old_new_values.texts, one)
		if (strchr(*one, '/') && str2prefix(*one, &prefix)) {
			apply_mask(&prefix);
			values_prefix(&prefix);
		}
}

static inline void values_end(void)
{
	char **one;

	darr_foreach_p (old_new_values.words, one)
		XFREE(MTYPE_TMP, *one);
	darr_foreach_p (old_new_values.texts, one)
		XFREE(MTYPE_TMP, *one);
	darr_free(old_new_values.prefixes);
	darr_free(old_new_values.addresses);
	darr_free(old_new_values.numbers);
	darr_free(old_new_values.words);
	darr_free(old_new_values.texts);
}

/* For a daemon: the numbers, each with its two neighbors, and those that are always asked. */
static inline uint32_t *values_edges(const struct old_new_values *values, unsigned int most)
{
	static const uint32_t plains[] = { 0, 1, 100, UINT32_MAX - 1, UINT32_MAX };
	uint32_t *edges = NULL, *all = NULL, *one, *have;
	bool there;

	for (size_t i = 0; i < array_size(plains); i++)
		*darr_append(all) = plains[i];
	darr_foreach_p (values->numbers, one) {
		*darr_append(all) = *one - 1;
		*darr_append(all) = *one;
		*darr_append(all) = *one + 1;
	}
	darr_foreach_p (all, one) {
		there = false;
		darr_foreach_p (edges, have)
			there |= *have == *one;
		if (!there && darr_len(edges) < most)
			*darr_append(edges) = *one;
	}
	darr_free(all);
	return edges;
}

/* The interface of a name of the case in the default VRF, NULL for a word that can be none. */
static inline struct interface *value_interface(const char *word)
{
	static ifindex_t index = 1;
	struct interface *ifp;

	if (strlen(word) >= IFNAMSIZ)
		return NULL;
	ifp = if_lookup_by_name(word, VRF_DEFAULT);
	if (!ifp) {
		ifp = if_get_by_name(word, VRF_DEFAULT, VRF_DEFAULT_NAME);
		if_set_index(ifp, index++);
	}
	return ifp;
}

/* Whether a sum of the metric in a map of an IGP leaves what its field takes. */
static inline bool metric_sum_leaves(const struct route_map *map, int64_t metric, int64_t lowest,
				     int64_t highest)
{
	const struct route_map_index *entry;
	const struct route_map_rule *set;
	int64_t change;

	for (entry = map->head; entry; entry = entry->next)
		for (set = entry->set_list.head; set; set = set->next) {
			if (!strmatch(set->cmd->str, "metric") || !strchr("+-", set->rule_str[0]))
				continue;
			change = strtoll(set->rule_str, NULL, 10);
			if (metric > highest || metric + change > highest ||
			    metric + change < lowest)
				return true;
		}
	return false;
}

/* ---- the routes ---- */

/* xorshift32 */
static inline uint32_t random_below(uint32_t limit)
{
	old_new_random ^= old_new_random << 13;
	old_new_random ^= old_new_random >> 17;
	old_new_random ^= old_new_random << 5;
	return old_new_random % limit;
}

struct old_new_told {
	const char *name;
	unsigned int differ;
	/* of the route-map */
	unsigned int accepts, rejects;
};

static inline bool has_condition(const struct route_map *map)
{
	for (const struct route_map_index *index = map->head; index; index = index->next)
		if (index->match_list.head || index->nextrm)
			return true;
	return false;
}

static inline void old_new_one(const struct old_new_ask *ask, const unsigned int *choice,
			       struct old_new_told *told)
{
	struct old_new_answer old = {}, new = {};
	bool same = old_new->route(ask, choice, false, &old, &new);

	old_new_routes++;
	told->accepts += old.accept;
	told->rejects += !old.accept;
	if (same && old.accept == new.accept && (old.entry == new.entry))
		return;
	if (told->differ++ < 2) {
		printf("   %s, %s of %s at %s %s%s:", told->name, "a route", ask->map,
		       policy_place_name(ask->place), policy_family_name(ask->family),
		       ask->internal ? ", internal" : "");
		printf(" old %s %u, new %s %u\n", old.accept ? "accept" : "reject", old.entry,
		       new.accept ? "accept" : "reject", new.entry);
		old_new->route(ask, choice, true, &old, &new);
	}
}

/*
 * One value away from the plain route in each field, then at random: half of
 * the fields are plain.
 */
static inline unsigned int old_new_ask(const struct old_new_ask *ask, const char *name,
				       unsigned int routes)
{
	unsigned int count[OLD_NEW_FIELDS_MAX], choice[OLD_NEW_FIELDS_MAX] = {};
	struct old_new_told told = { .name = name };

	assert(old_new->fields <= OLD_NEW_FIELDS_MAX);
	for (unsigned int i = 0; i < old_new->fields; i++)
		count[i] = old_new->count(ask, i);
	old_new_one(ask, choice, &told);
	for (unsigned int i = 0; i < old_new->fields; i++) {
		for (choice[i] = 1; choice[i] < count[i]; choice[i]++)
			old_new_one(ask, choice, &told);
		choice[i] = 0;
	}
	/* more of them while the map has one answer alone, for what takes several fields */
	for (unsigned int n = 0;
	     n < routes ||
	     (n < 10 * routes && (!told.accepts || !told.rejects) && has_condition(ask->old));
	     n++) {
		for (unsigned int i = 0; i < old_new->fields; i++)
			choice[i] = random_below(2) ? random_below(count[i]) : 0;
		old_new_one(ask, choice, &told);
	}
	if (old_new->questions && !old_new->questions(ask)) {
		printf("   %s, a question of %s at %s %s\n", name, ask->map,
		       policy_place_name(ask->place), policy_family_name(ask->family));
		told.differ++;
	}
	old_new_asks++;
	if ((!told.accepts || !told.rejects) && has_condition(ask->old)) {
		old_new_one_answer++;
		printf("   one answer alone: %s, %s at %s %s\n", name, ask->map,
		       policy_place_name(ask->place), policy_family_name(ask->family));
	}
	return told.differ;
}

/* ---- the cases ---- */

static inline void containers_merge(struct lyd_node **tree, const char *json, const char *name)
{
	struct lyd_node *part = NULL;

	/* a daemon that does not know every container passes over the others */
	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
			       LYD_PARSE_ONLY | (old_new->all_containers ? LYD_PARSE_STRICT : 0),
			       0, &part)) {
		printf("   %s: %s\n", name, ly_last_errmsg());
		return;
	}
	if (part)
		lyd_merge_siblings(tree, part, LYD_MERGE_DESTRUCT);
}

/* The asks of a line, one for each family and each neighbor, that the daemon has. */
static inline void asks_read(struct old_new_ask **asks, const char *line)
{
	char place[64], map[256], families[512], neighbors[256], text[256];
	char *more_families = families, *more, *family, *neighbor;
	struct old_new_ask ask = {};

	assert(sscanf(line, "ask %63s %511s %255s %255s", place, families, map, neighbors) == 4);
	for (ask.place = 0; ask.place < POLICY_PLACE_END; ask.place++)
		if (strmatch(policy_place_name(ask.place), place))
			break;
	assert(ask.place < POLICY_PLACE_END);
	if (!old_new->has(ask.place))
		return;
	strlcpy(ask.map, map, sizeof(ask.map));
	while ((family = strsep(&more_families, ","))) {
		for (ask.family = 0; ask.family < POLICY_FAMILY_END; ask.family++)
			if (strmatch(policy_family_name(ask.family), family))
				break;
		assert(ask.family < POLICY_FAMILY_END);
		if (old_new->has_family && !old_new->has_family(ask.family))
			continue;
		strlcpy(text, neighbors, sizeof(text));
		more = text;
		while ((neighbor = strsep(&more, ","))) {
			ask.external = !strncmp(neighbor, "external", 8);
			ask.internal = !strncmp(neighbor, "internal", 8);
			ask.session = strstr(neighbor, "/4")   ? AF_INET
				      : strstr(neighbor, "/6") ? AF_INET6
							       : 0;
			*darr_append(*asks) = ask;
		}
	}
}

struct old_new_case {
	char name[256];
	char *old;
	char *new;
	struct old_new_ask *asks;
};

/* Both sides are there: a container that is not taken leaves its map out. */
static inline bool containers_there(const struct lyd_node *tree)
{
	return yang_dnode_exists(tree, "/frr-route-map:lib") &&
	       yang_dnode_exists(tree, "/frr-policy:policy");
}

/* A case begins without a route: an entry can be there since the case before. */
static inline void entries_start(struct route_map *map, unsigned int calls)
{
	assert(calls <= RMAP_RECURSION_LIMIT);
	for (struct route_map_index *index = map ? map->head : NULL; index; index = index->next) {
		index->applied = 0;
		if (index->nextrm)
			entries_start(route_map_lookup_by_name(index->nextrm), calls + 1);
	}
}

/* The entries of the map and of those it calls that no route of the case came to, told once. */
static inline void entries_unasked(const char *name, struct route_map *map)
{
	for (struct route_map_index *index = map ? map->head : NULL; index; index = index->next) {
		if (index->nextrm)
			entries_unasked(name, route_map_lookup_by_name(index->nextrm));
		if (index->applied)
			continue;
		old_new_unasked++;
		printf("   unasked: %s, %s %d\n", name, map->name, index->pref);
		index->applied = 1;
	}
}

/* The number of asks that differ, UINT_MAX when the case is not there to be asked. */
static inline unsigned int old_new_case(struct old_new_case *one, unsigned int routes)
{
	struct lyd_node *tree = NULL;
	struct policy_config *config;
	struct old_new_ask *ask;
	unsigned int differ = 0;

	if (!one->asks)
		return 0;
	containers_merge(&tree, one->old, one->name);
	containers_merge(&tree, one->new, one->name);
	if (!containers_there(tree) || !render_commit(tree)) {
		printf("   %s: not committed\n", one->name);
		lyd_free_all(tree);
		return UINT_MAX;
	}
	values_read(one->old);
	old_new_values.policy = one->new;
	old_new->begin(&old_new_values);
	darr_foreach_p (one->asks, ask)
		entries_start(route_map_lookup_by_name(ask->map), 0);
	darr_foreach_p (one->asks, ask) {
		ask->old = route_map_lookup_by_name(ask->map);
		config = policy_config_find(POLICY_STATEMENT, ask->map);
		if (!ask->old || !config) {
			printf("   %s: no %s\n", one->name, ask->map);
			differ++;
			continue;
		}
		ask->new = config->statement;
		differ += !!old_new_ask(ask, one->name, routes);
	}
	darr_foreach_p (one->asks, ask)
		entries_unasked(one->name, ask->old);
	values_end();
	lyd_free_all(tree);
	return differ;
}

static inline void old_new_case_end(struct old_new_case *one)
{
	free(one->old);
	free(one->new);
	darr_free(one->asks);
	*one = (struct old_new_case){};
}

/* The whole table: true when nothing differs. */
static inline bool old_new_table(const char *path, unsigned int routes)
{
	unsigned int cases = 0, wrong = 0, line_number = 0, differ;
	struct old_new_case one = {};
	char *line = NULL;
	size_t size = 0;
	ssize_t length;
	FILE *f = fopen(path, "r");

	if (!f)
		return fault("%s: %s", path, safe_strerror(errno));
	do {
		length = getline(&line, &size, f);
		line_number++;
		if (length > 0 && line[length - 1] == '\n')
			line[length - 1] = '\0';
		if (length <= 0 || !*line) {
			/* the end of a case */
			differ = old_new_case(&one, routes);
			cases += !!one.asks;
			wrong += !!differ;
			old_new_case_end(&one);
		} else if (!strncmp(line, "case ", 5)) {
			strlcpy(one.name, line + 5, sizeof(one.name));
		} else if (!strncmp(line, "old ", 4)) {
			one.old = strdup(line + 4);
		} else if (!strncmp(line, "new ", 4)) {
			one.new = strdup(line + 4);
		} else if (!strncmp(line, "ask ", 4)) {
			asks_read(&one.asks, line);
		} else if (*line != '#') {
			printf("   line %u is not known\n", line_number);
			wrong++;
		}
	} while (length > 0);
	free(line);
	fclose(f);
	printf("%u cases with %u asks and %u routes, %u differ, %u entries unasked, %u asks with one answer alone\n",
	       cases, old_new_asks, old_new_routes, wrong, old_new_unasked, old_new_one_answer);
	return cases && !wrong;
}

/* lib as a daemon has it, with the modules of the old containers and that of /policy. */
static inline void old_new_begin(struct event_loop *loop, const struct old_new_daemon *daemon)
{
	/* what was printed stays when a sanitizer ends the program */
	setvbuf(stdout, NULL, _IOLBF, 0);
	cmd_init(1);
	cmd_hostname_set("test");
	/* the order of frr_init: nb_init installs its debugs into debug_init's list */
	vty_init(loop, false);
	lib_cmd_init();
	debug_init();
	vrf_init(NULL, NULL, NULL, NULL);
	nb_init(loop, daemon->modules, daemon->module_count, false);
	ly_log_options(LY_LOSTORE);
}

static inline void old_new_end(void)
{
	vrf_terminate();
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
}

/* POLICY_OLD_NEW_TBL: another table. _ROUTES: at random for each ask. _SEED: of them. */
static inline bool old_new_run(const struct old_new_daemon *daemon)
{
	const char *path = getenv("POLICY_OLD_NEW_TBL") ?: "../lib/test_policy_old_new.tbl";
	const char *routes = getenv("POLICY_OLD_NEW_ROUTES") ?: "300";
	const char *seed = getenv("POLICY_OLD_NEW_SEED") ?: "1";
	bool same;

	old_new = daemon;
	policy_module_start(daemon->policy, NULL);
	/* nobody acts on a map that changed */
	route_map_add_hook(NULL);
	route_map_delete_hook(NULL);
	route_map_event_hook(NULL);
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
	prefix_list_add_hook(NULL);
	prefix_list_delete_hook(NULL);
	policy_hold_step_set(render_step_none);
	old_new_random = strtoul(seed, NULL, 10) ?: 1;
	printf("seed %u\n", old_new_random);
	same = old_new_table(path, strtoul(routes, NULL, 10));
	for (size_t i = 0; i < daemon->meant_count; i++)
		printf("meant: %s: %u routes\n", daemon->meant[i]->name, daemon->meant[i]->routes);
	return same;
}

#endif /* _TEST_POLICY_OLD_NEW_H */
