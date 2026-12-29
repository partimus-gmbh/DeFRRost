// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The checks of the route-map clauses that need the process, in the
 * validation of lib/routemap_northbound.c, in a process that plays bgpd:
 * - a clause of bgpd whose rule is not installed is refused, and taken once
 *   the rule is installed;
 * - a clause of another daemon is accepted and ignored;
 * - a value the rule does not compile is refused;
 * - `set sr-te color` has the rule of its own name.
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
#include "printfrr.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
};

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define M10_ENTRY "/frr-route-map:lib/route-map[name='M']/entry[sequence='10']"

/* candidate with entry 10 of M permitting and the leaf at clause/leaf set to value. */
static struct nb_config *candidate_with(const char *clause, const char *leaf, const char *value)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	char xpath[XPATH_MAXLEN];

	nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, M10_ENTRY "/action", "permit",
					false);
	snprintfrr(xpath, sizeof(xpath), M10_ENTRY "/%s/%s", clause, leaf);
	if (nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, xpath, value, false) !=
	    NB_CHANGE_OK)
		printf("   the edit of %s fails\n", xpath);
	return candidate;
}

/* What nb_candidate_validate() says of the clause, its message in errmsg. */
static int validate_clause(const char *clause, const char *leaf, const char *value, char *errmsg,
			   size_t errmsg_len)
{
	struct nb_config *candidate = candidate_with(clause, leaf, value);
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret;

	errmsg[0] = '\0';
	ret = nb_candidate_validate(&context, candidate, errmsg, errmsg_len);
	printf("   %s %s: %d %s\n", clause, value, ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

static enum route_map_cmd_result_t stub_match(void *rule, const struct prefix *prefix, void *object)
{
	return RMAP_NOMATCH;
}

static enum route_map_cmd_result_t stub_set(void *rule, const struct prefix *prefix, void *object)
{
	return RMAP_OKAY;
}

static void *stub_compile(const char *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

/* compiles every value but "13" */
static void *picky_compile(const char *arg)
{
	return strcmp(arg, "13") ? XSTRDUP(MTYPE_TMP, arg) : NULL;
}

static void stub_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

static const struct route_map_rule_cmd interface_cmd = {
	"interface",
	stub_match,
	stub_compile,
	stub_free,
};

static const struct route_map_rule_cmd picky_tag_cmd = {
	"tag",
	stub_match,
	picky_compile,
	stub_free,
};

static const struct route_map_rule_cmd srte_cmd = {
	"sr-te color",
	stub_set,
	stub_compile,
	stub_free,
};

/* A clause without its rule, then with it; a clause of another daemon. */
static void rule_cases(void)
{
	char errmsg[BUFSIZ];
	bool refused, ignored, taken;

	refused = validate_clause("match-condition[condition='frr-route-map:interface']",
				  "rmap-match-condition/interface", "eth0", errmsg,
				  sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, "\"interface\"");
	ignored = validate_clause("set-action[action='frr-route-map:set-min-metric']",
				  "rmap-set-action/min-metric", "12", errmsg,
				  sizeof(errmsg)) == NB_OK;
	route_map_install_match(&interface_cmd);
	taken = validate_clause("match-condition[condition='frr-route-map:interface']",
				"rmap-match-condition/interface", "eth0", errmsg,
				sizeof(errmsg)) == NB_OK;
	check("runtime: an own clause without its rule is refused in VALIDATE", refused);
	check("runtime: a clause of another daemon is accepted and ignored", ignored);
	check("runtime: the clause is taken once the rule is installed", taken);
}

/* The dry compile of a value. */
static void compile_cases(void)
{
	char errmsg[BUFSIZ];
	bool refused, taken;

	route_map_install_match(&picky_tag_cmd);

	refused = validate_clause("match-condition[condition='frr-route-map:match-tag']",
				  "rmap-match-condition/tag", "13", errmsg,
				  sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, "\"13\"");
	taken = validate_clause("match-condition[condition='frr-route-map:match-tag']",
				"rmap-match-condition/tag", "12", errmsg, sizeof(errmsg)) == NB_OK;
	check("runtime: a value the rule does not compile is refused in VALIDATE, another taken",
	      refused && taken);
}

/* Set sr-te color has the rule of its name, and leaves none behind. */
static void srte_cases(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	const struct route_map_rule *rule = NULL;
	struct nb_config *candidate;
	struct route_map *map;
	char errmsg[BUFSIZ] = "";
	int ret;

	route_map_install_set(&srte_cmd);

	candidate = candidate_with("set-action[action='frr-route-map:set-sr-te-color']",
				   "rmap-set-action/policy", "P");
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	map = route_map_lookup_by_name("M");
	if (map && map->head)
		rule = map->head->set_list.head;
	printf("   set sr-te color: %d %s, rule \"%s\"\n", ret, errmsg, rule ? rule->cmd->str : "");
	check("runtime: set sr-te color has its rule and value",
	      ret == NB_OK && rule && !rule->next && !strcmp(rule->cmd->str, "sr-te color") &&
		      !strcmp(rule->rule_str, "P"));

	candidate = nb_config_dup(running_config);
	nb_candidate_edit_config_change(candidate, NB_OP_DESTROY,
					M10_ENTRY
					"/set-action[action='frr-route-map:set-sr-te-color']",
					NULL, false);
	errmsg[0] = '\0';
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	printf("   no set sr-te color: %d %s\n", ret, errmsg);
	map = route_map_lookup_by_name("M");
	check("runtime: its removal leaves no rule",
	      ret == NB_OK && map && map->head && !map->head->set_list.head);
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
	route_map_init();
	routemap_clauses_daemon_set(ROUTEMAP_DAEMON_BGPD);

	rule_cases();
	compile_cases();
	srte_cases();
	printf("end.\n");

	route_map_finish();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
