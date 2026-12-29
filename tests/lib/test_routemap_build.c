// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-maps of a commit: whoever is called by the commit finds them as
 * it leaves them, an entry it does not change stays, and one it changes keeps
 * what was counted.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Two rules: a match of the tag of the route, and a set that counts its runs. */
static uint32_t route_tag;
static unsigned int metric_sets;

static enum route_map_cmd_result_t tag_match(void *rule, const struct prefix *prefix, void *object)
{
	return *(route_tag_t *)rule == route_tag ? RMAP_MATCH : RMAP_NOMATCH;
}

static const struct route_map_rule_cmd tag_cmd = {
	"tag",
	tag_match,
	route_map_rule_tag_compile,
	route_map_rule_tag_free,
};

static enum route_map_cmd_result_t metric_set(void *rule, const struct prefix *prefix, void *object)
{
	metric_sets++;
	return RMAP_OKAY;
}

/* takes no metric above 1000 */
static void *metric_compile(const char *arg)
{
	return strtoul(arg, NULL, 10) > 1000 ? NULL : XSTRDUP(MTYPE_TMP, arg);
}

static void metric_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

static const struct route_map_rule_cmd metric_cmd = {
	"metric",
	metric_set,
	metric_compile,
	metric_free,
};

static route_map_result_t map_result(const char *name, uint32_t tag)
{
	struct prefix p;

	str2prefix("192.0.2.0/24", &p);
	route_tag = tag;
	return route_map_apply(route_map_lookup_by_name(name), &p, &p);
}

/* A module beside the maps: what its callbacks see of the map M. */
static bool probe_there;
static route_map_result_t probe_result;

static void probe(void)
{
	probe_there = route_map_lookup_by_name("M") != NULL;
	probe_result = map_result("M", 1);
}

static int probe_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_APPLY)
		probe();
	return NB_OK;
}

static int probe_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event == NB_EV_APPLY)
		probe();
	return NB_OK;
}

static int probe_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

static const struct frr_yang_module_info test_probe_info = {
	.name = "frr-affinity-map",
	.nodes = {
		{
			.xpath = "/frr-affinity-map:lib/affinity-maps/affinity-map",
			.cbs = {
				.create = probe_create,
				.destroy = probe_destroy,
			}
		},
		{
			.xpath = "/frr-affinity-map:lib/affinity-maps/affinity-map/value",
			.cbs = {
				.modify = probe_modify,
			}
		},
		{
			.xpath = NULL,
		},
	}
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
	&test_probe_info,
};

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   failed: %s\n", xpath);
		failed = 1;
	}
}

static int commit_as(struct nb_config *candidate, bool snapshot)
{
	struct nb_context context = { .client = NB_CLIENT_NONE, .snapshot = snapshot };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

static int commit(struct nb_config *candidate)
{
	return commit_as(candidate, false);
}

#define MAP(name)	 "/frr-route-map:lib/route-map[name='" name "']"
#define ENTRY(name, seq) MAP(name) "/entry[sequence='" seq "']"
#define MATCH_TAG	 "/match-condition[condition='frr-route-map:match-tag']"
#define TAG		 MATCH_TAG "/rmap-match-condition/tag"
#define SET_METRIC	 "/set-action[action='frr-route-map:set-metric']"
#define METRIC		 SET_METRIC "/rmap-set-action/value"
#define AFFINITY(name)	 "/frr-affinity-map:lib/affinity-maps/affinity-map[name='" name "']"

static struct route_map_index *entry_of(const char *name, int seq)
{
	struct route_map *map = route_map_lookup_by_name(name);
	struct route_map_index *entry;

	for (entry = map ? map->head : NULL; entry; entry = entry->next)
		if (entry->pref == seq)
			return entry;
	return NULL;
}

/* A callback of the commit that runs before the map's own changes. */
static void ahead_cases(void)
{
	struct nb_config *candidate;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "1");
	commit(candidate);
	check("ahead: a map that is not there denies", !probe_there);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "2");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "10") TAG, "1");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "10") "/call", "N");
	edit(candidate, NB_OP_MODIFY, ENTRY("N", "10") "/action", "permit");
	commit(candidate);
	check("ahead: a callback finds a map the same commit makes, and one it calls",
	      probe_there && probe_result == RMAP_PERMITMATCH);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "3");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "10") TAG, "2");
	commit(candidate);
	check("ahead: a callback finds a clause as the commit changes it",
	      probe_there && probe_result == RMAP_DENYMATCH);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "4");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "5") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("M", "5") TAG, "1");
	commit(candidate);
	check("ahead: a callback finds an entry that the commit adds",
	      probe_result == RMAP_PERMITMATCH);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "5");
	edit(candidate, NB_OP_DESTROY, MAP("M"), NULL);
	commit(candidate);
	check("ahead: a callback does not find a map that the commit deletes", !probe_there);
}

static void entry_cases(void)
{
	struct route_map_index *ten, *twenty, *entry;
	struct nb_config *candidate;
	struct route_map *map;
	bool order = true;
	int seq;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/action", "deny");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") TAG, "10");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") TAG, "20");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") METRIC, "5");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") "/description", "one");
	commit(candidate);
	map = route_map_lookup_by_name("E");
	metric_sets = 0;
	check("entry: the clauses of an entry decide",
	      map_result("E", 10) == RMAP_DENYMATCH && map_result("E", 20) == RMAP_PERMITMATCH &&
		      metric_sets == 1 && map_result("E", 30) == RMAP_DENYMATCH);
	ten = entry_of("E", 10);
	twenty = entry_of("E", 20);
	check("entry: it has its description",
	      twenty->description && !strcmp(twenty->description, "one"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") TAG, "21");
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "20") "/description", NULL);
	commit(candidate);
	check("entry: the map and the entries beside a changed one stay",
	      route_map_lookup_by_name("E") == map && entry_of("E", 10) == ten);
	entry = entry_of("E", 20);
	check("entry: a changed one keeps what was counted",
	      entry && entry->applied == 2 && !entry->description &&
		      map_result("E", 20) == RMAP_DENYMATCH &&
		      map_result("E", 21) == RMAP_PERMITMATCH);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "20") MATCH_TAG, NULL);
	commit(candidate);
	check("entry: without its match it takes every route",
	      map_result("E", 99) == RMAP_PERMITMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "20") "/action", "deny");
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "20") SET_METRIC, NULL);
	commit(candidate);
	check("entry: a changed action decides",
	      map_result("E", 99) == RMAP_DENYMATCH && !entry_of("E", 20)->set_list.head);

	/* on match goto, next, and neither */
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/exit-policy", "goto");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/goto-value", "30");
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "30") "/action", "permit");
	commit(candidate);
	entry = entry_of("E", 10);
	check("entry: a goto goes to the entry it names",
	      entry->exitpolicy == RMAP_GOTO && entry->nextpref == 30 &&
		      map_result("E", 10) == RMAP_PERMITMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("E", "10") "/exit-policy", "next");
	commit(candidate);
	entry = entry_of("E", 10);
	check("entry: next goes to the one behind it",
	      entry->exitpolicy == RMAP_NEXT && map_result("E", 10) == RMAP_DENYMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "10") "/exit-policy", NULL);
	commit(candidate);
	entry = entry_of("E", 10);
	check("entry: without a policy the map ends at it",
	      entry->exitpolicy == RMAP_EXIT && entry->nextpref == 0 &&
		      map_result("E", 10) == RMAP_PERMITMATCH);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, MAP("E") "/optimization-disabled", "true");
	for (seq = 60; seq >= 35; seq -= 5) {
		char xpath[XPATH_MAXLEN];

		snprintfrr(xpath, sizeof(xpath), MAP("E") "/entry[sequence='%d']/action", seq);
		edit(candidate, NB_OP_MODIFY, xpath, "permit");
	}
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "10"), NULL);
	edit(candidate, NB_OP_DESTROY, ENTRY("E", "20"), NULL);
	commit(candidate);
	seq = 30;
	for (entry = map->head; entry; entry = entry->next, seq += 5)
		order &= entry->pref == seq &&
			 (entry->next ? entry->next->prev == entry : map->tail == entry);
	check("entry: the entries stand in the order of their sequences", order && seq == 65);
	check("entry: the map walks its entries when that is asked for",
	      map->optimization_disabled);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, MAP("E") "/optimization-disabled", NULL);
	commit(candidate);
	check("entry: and reads its index again", !map->optimization_disabled);

	candidate = nb_config_dup(running_config);
	for (seq = 30; seq <= 60; seq += 5) {
		char xpath[XPATH_MAXLEN];

		snprintfrr(xpath, sizeof(xpath), MAP("E") "/entry[sequence='%d']", seq);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
	}
	commit(candidate);
	check("entry: a map without entries is there and denies",
	      route_map_lookup_by_name("E") == map && !map->head &&
		      map_result("E", 1) == RMAP_DENYMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, MAP("E"), NULL);
	commit(candidate);
	check("entry: a deleted map is gone", !route_map_lookup_by_name("E"));
}

/* A value that the leaf takes and the rule of this process does not. */
static void value_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	edit(candidate, NB_OP_MODIFY, ENTRY("V", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "10") METRIC, "2000");
	check("value: one that the rule does not take is refused",
	      commit(candidate) == NB_ERR_VALIDATION && !route_map_lookup_by_name("V"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "10") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "10") METRIC, "2000");
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "20") "/action", "permit");
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "20") TAG, "7");
	check("value: what mgmtd committed meanwhile is taken with it",
	      commit_as(candidate, true) == NB_OK);
	check("value: its entry never matches, the others do",
	      map_result("V", 1) == RMAP_DENYMATCH && map_result("V", 7) == RMAP_PERMITMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ENTRY("V", "10") METRIC, "200");
	commit(candidate);
	check("value: with another one the entry matches", map_result("V", 1) == RMAP_PERMITMATCH);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, MAP("V"), NULL);
	commit(candidate);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	access_list_init();
	route_map_init();
	route_map_install_match(&tag_cmd);
	route_map_install_set(&metric_cmd);
	route_map_match_tag_hook(generic_match_add);
	route_map_no_match_tag_hook(generic_match_delete);
	route_map_set_metric_hook(generic_set_add);
	route_map_no_set_metric_hook(generic_set_delete);

	ahead_cases();
	entry_cases();
	value_cases();
	printf("end.\n");

	route_map_finish();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
