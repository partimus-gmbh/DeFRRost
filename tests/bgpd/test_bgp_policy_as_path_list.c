// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The AS path lists of /policy beside those of the older configuration: two
 * sets of names that do not see each other.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_release.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_filter.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static bool failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	failed = failed || !ok;
}

static bool permits(struct as_list *list, const char *path)
{
	struct aspath *aspath = aspath_str2aspath(path, ASNOTATION_PLAIN);
	bool ok = as_list_apply(list, aspath) == AS_FILTER_PERMIT;

	aspath_free(aspath);
	return ok;
}

/* The list of the step, and what the step said of it. */
static struct as_list *asked;
static unsigned int steps, told;

static void step(void)
{
	steps++;
	told += policy_release_touched(&asked->obj);
}

static bool step_tells(struct as_list *list)
{
	asked = list;
	steps = told = 0;
	policy_release_run(step);
	policy_release_over();
	return steps == 1 && told == 1;
}

static void commit_set(const char *name, const struct bgp_as_path_entry *entries, size_t count)
{
	policy_commit_begin();
	bgp_policy_as_path_list_set(name, entries, count);
	policy_commit_end();
}

static void commit_unset(const char *name)
{
	policy_commit_begin();
	bgp_policy_as_path_list_unset(name);
	policy_commit_end();
}

int main(int argc, char **argv)
{
	static const struct bgp_as_path_entry other = { 1, AS_FILTER_PERMIT, "^65009$" };
	/* the second hides a part of the third, whatever the numbers say */
	static const struct bgp_as_path_entry entries[] = {
		{ 30, AS_FILTER_PERMIT, "^65001$" },
		{ 20, AS_FILTER_DENY, "^6500[1-3]$" },
		{ 10, AS_FILTER_PERMIT, "^6500[1-5]$" },
	};
	static const struct bgp_as_path_entry bad[] = {
		{ 0, AS_FILTER_PERMIT, "^6500(" },
		{ 0, AS_FILTER_PERMIT, "^65004$" },
	};
	struct bgp_cfg_out out = {};
	struct as_list *list;
	bool ok;

	qobj_init();
	aspath_init();
	bgp_as_path_list_replace("L", &other, 1, &out);
	policy_release_run(step);
	policy_release_over();

	list = bgp_policy_as_path_list_hold("L");
	check("a name is not that of the other list", list != as_list_lookup("L"));
	check("a list that nothing defines denies", !list->obj.present && !permits(list, "65001"));

	commit_set("L", entries, array_size(entries));
	check("the list has its entries in their order",
	      list->obj.present && permits(list, "65001") && !permits(list, "65002") &&
		      permits(list, "65004") && !permits(list, "65009"));
	check("the other list has its own",
	      permits(as_list_lookup("L"), "65009") && !permits(as_list_lookup("L"), "65001"));
	check("the step has the list that changed", step_tells(list));

	commit_set("L", bad, array_size(bad));
	check("an expression that does not compile is left out",
	      permits(list, "65004") && !permits(list, "65001"));
	(void)step_tells(list);

	commit_set("L", NULL, 0);
	check("a list without entries is there and denies",
	      list->obj.present && !permits(list, "65004"));
	(void)step_tells(list);

	commit_set("ALONE", entries, 1);
	(void)step_tells(list);
	check("the older configuration does not find a list of /policy", !as_list_lookup("ALONE"));

	commit_unset("L");
	ok = !list->obj.present && !permits(list, "65001") && as_list_lookup("L") != NULL;
	check("a list goes, and the other one stays", ok);
	check("the step has the list that went", step_tells(list));
	commit_unset("L");
	asked = list;
	steps = 0;
	policy_release_run(step);
	policy_release_over();
	check("a list that is not there does not go", !steps);

	as_list_release(list);
	check("the object goes with its last user",
	      !policy_object_find(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, "L"));
	bgp_filter_reset();
	check("the end of the daemon ends the lists of both",
	      !as_list_lookup("L") &&
		      !policy_object_next(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, NULL));
	return failed;
}
