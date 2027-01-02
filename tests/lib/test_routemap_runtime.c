// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The checks of the route-map clauses that need the process, in the
 * VALIDATE event of lib/routemap_northbound.c, in a process that plays a
 * daemon by its hooks and rules:
 * - a clause of frr-route-map whose hook the process registered without
 *   its rule is refused in VALIDATE (pimd's `match interface` was
 *   one), and taken once the rule is installed;
 * - a clause whose hook the process did not register is accepted and
 *   ignored;
 * - a value the rule does not compile is refused in VALIDATE where the
 *   library hands it to generic_match_add(), not first in APPLY;
 * - `set sr-te color` goes to the sr-te hooks, not to set_tag's,
 *   when it is set and when it is removed.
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

/* A hook without its rule, then with it; a clause without hook. */
static void hook_rule_cases(void)
{
	char errmsg[BUFSIZ];
	bool refused, ignored, taken;

	route_map_match_interface_hook(generic_match_add);
	route_map_no_match_interface_hook(generic_match_delete);

	refused = validate_clause("match-condition[condition='frr-route-map:interface']",
				  "rmap-match-condition/interface", "eth0", errmsg,
				  sizeof(errmsg)) == NB_ERR_VALIDATION &&
		  strstr(errmsg, "\"interface\"");
	ignored = validate_clause("match-condition[condition='frr-route-map:match-tag']",
				  "rmap-match-condition/tag", "12", errmsg,
				  sizeof(errmsg)) == NB_OK;
	route_map_install_match(&interface_cmd);
	taken = validate_clause("match-condition[condition='frr-route-map:interface']",
				"rmap-match-condition/interface", "eth0", errmsg,
				sizeof(errmsg)) == NB_OK;
	check("runtime: a clause whose hook is registered without its rule is refused in VALIDATE",
	      refused);
	check("runtime: a clause whose hook is not registered is accepted and ignored", ignored);
	check("runtime: the clause is taken once the rule is installed", taken);
}

/* The dry compile of a value handed to generic_match_add(). */
static void compile_cases(void)
{
	char errmsg[BUFSIZ];
	bool refused, taken;

	route_map_match_tag_hook(generic_match_add);
	route_map_no_match_tag_hook(generic_match_delete);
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

/* The rules the recording hooks were handed, last first. */
static char srte_called[64], tag_called[64], no_srte_called[64], no_tag_called[64];

static int record_srte(struct route_map_index *index, const char *command, const char *arg,
		       char *errmsg, size_t errmsg_len)
{
	strlcpy(srte_called, command, sizeof(srte_called));
	return generic_set_add(index, command, arg, errmsg, errmsg_len);
}

static int record_no_srte(struct route_map_index *index, const char *command, const char *arg,
			  char *errmsg, size_t errmsg_len)
{
	strlcpy(no_srte_called, command, sizeof(no_srte_called));
	return generic_set_delete(index, command, arg, errmsg, errmsg_len);
}

static int record_tag(struct route_map_index *index, const char *command, const char *arg,
		      char *errmsg, size_t errmsg_len)
{
	strlcpy(tag_called, command, sizeof(tag_called));
	return CMD_SUCCESS;
}

static int record_no_tag(struct route_map_index *index, const char *command, const char *arg,
			 char *errmsg, size_t errmsg_len)
{
	strlcpy(no_tag_called, command, sizeof(no_tag_called));
	return CMD_SUCCESS;
}

/* Set sr-te color through the sr-te hooks. */
static void srte_cases(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_config *candidate;
	char errmsg[BUFSIZ] = "";
	bool set_ok, delete_ok;
	int ret;

	route_map_set_srte_color_hook(record_srte);
	route_map_no_set_srte_color_hook(record_no_srte);
	route_map_set_tag_hook(record_tag);
	route_map_no_set_tag_hook(record_no_tag);
	route_map_install_set(&srte_cmd);

	candidate = candidate_with("set-action[action='frr-route-map:set-sr-te-color']",
				   "rmap-set-action/policy", "P");
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	printf("   set sr-te color: %d %s, srte hook \"%s\", tag hook \"%s\"\n", ret, errmsg,
	       srte_called, tag_called);
	set_ok = ret == NB_OK && !strcmp(srte_called, "sr-te color") && !tag_called[0];

	candidate = nb_config_dup(running_config);
	nb_candidate_edit_config_change(candidate, NB_OP_DESTROY,
					M10_ENTRY
					"/set-action[action='frr-route-map:set-sr-te-color']",
					NULL, false);
	errmsg[0] = '\0';
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	printf("   no set sr-te color: %d %s, srte hook \"%s\", tag hook \"%s\"\n", ret, errmsg,
	       no_srte_called, no_tag_called);
	delete_ok = ret == NB_OK && !strcmp(no_srte_called, "sr-te color") && !no_tag_called[0];

	check("runtime: set sr-te color is handed to the sr-te hook, not to set_tag's", set_ok);
	check("runtime: its removal is handed to the sr-te hook, not to set_tag's", delete_ok);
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

	hook_rule_cases();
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
