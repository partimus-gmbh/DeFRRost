// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The AS path lists, the community lists and the aliases of a commit:
 * whoever is called by the commit finds them as it leaves them, and who is
 * told about a list is told once, when every list of the commit is there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "filter.h"
#include "northbound.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "printfrr.h"
#include "routemap.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_policy_release.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_routemap_nb.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The kinds, each with the map that matches the route by the list L of it. */
enum kind { AS_PATH, COMMUNITY, LARGE, EXTENDED, ALIAS, KINDS };

#define POLICY "/frr-bgp-policy:bgp-policy"
#define BG     "frr-bgp-route-map:"

static const struct {
	const char *name;
	/* the list below POLICY, NULL for the aliases */
	const char *list;
	/* what the route has */
	const char *regex;
	const char *clause;
	const char *leaf;
} kinds[KINDS] = {
	[AS_PATH] = { "an AS path list", "as-path-list", "_65001_", BG "as-path-list",
		      BG "list-name" },
	[COMMUNITY] = { "a community list", "community-list", "65001:1", BG "match-community",
			BG "comm-list/comm-list-name" },
	[LARGE] = { "a large community list", "large-community-list", "1:2:3",
		    BG "match-large-community", BG "comm-list/comm-list-name" },
	[EXTENDED] = { "an extended community list", "extended-community-list", "RT:65001:9",
		       BG "match-extcommunity", BG "comm-list/comm-list-name" },
	[ALIAS] = { "an alias", NULL, NULL, BG "match-alias", BG "alias" },
};

static struct peer route_peer = { .sort = BGP_PEER_EBGP };

/* The route through the map: permitted, and what is left of its AS path. */
static bool map_permits(const char *map, char *left, size_t len)
{
	struct bgp_path_info path = { .peer = &route_peer };
	struct aspath *aspath = aspath_intern(aspath_str2aspath("65001 65002", ASNOTATION_PLAIN));
	struct community *com = community_intern(community_str2com("65001:1 65001:7"));
	struct lcommunity *lcom = lcommunity_intern(lcommunity_str2com("1:2:3"));
	struct ecommunity *ecom =
		ecommunity_intern(ecommunity_str2com("rt 65001:9", ECOMMUNITY_ROUTE_TARGET, 1));
	struct attr attr = {};
	struct prefix prefix;
	bool ok;

	str2prefix("10.1.0.0/24", &prefix);
	attr.aspath = aspath;
	bgp_attr_set_community(&attr, com);
	bgp_attr_set_lcommunity(&attr, lcom);
	bgp_attr_set_ecommunity(&attr, ecom);
	bgp_path_info_attr_init(&path, &attr);
	ok = route_map_apply(route_map_lookup_by_name(map), &prefix, &path) == RMAP_PERMITMATCH;
	if (left)
		strlcpy(left, attr.aspath->str, len);
	if (attr.aspath != aspath)
		aspath_free(attr.aspath);
	aspath_unintern(&aspath);
	community_unintern(&com);
	lcommunity_unintern(&lcom);
	ecommunity_unintern(&ecom);
	return ok;
}

/* A module beside the lists: what its callbacks see of the lists L. */
static bool probe_sees[KINDS];

static void probe(void)
{
	for (unsigned int k = 0; k < KINDS; k++)
		probe_sees[k] = map_permits(kinds[k].name, NULL, 0);
}

static int probe_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_APPLY)
		probe();
	return NB_OK;
}

static int probe_destroy(struct nb_cb_destroy_args *args)
{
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
	&frr_bgp_route_map_info,
	/* frr-bgp: bgpd reads its profile defaults from it */
	&frr_bgp_cli_info,
	&frr_bgp_policy_info,
	&test_probe_info,
};

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) == NB_CHANGE_OK)
		return;
	printf("   failed: %s\n", xpath);
	failed = 1;
}

/* The candidate becomes the running configuration, the probe looks at it first. */
static void commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	static unsigned int commits;
	char errmsg[BUFSIZ] = "", value[16];

	snprintfrr(value, sizeof(value), "%u", ++commits);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-affinity-map:lib/affinity-maps/affinity-map[name='a']/value", value);
	if (nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   refused: %s\n", errmsg);
		failed = 1;
	}
	nb_config_free(candidate);
}

/* The one entry of the list name, or of the lists of all kinds. */
static void list_set(struct nb_config *candidate, enum kind kind, const char *name,
		     const char *action, const char *regex)
{
	char xpath[XPATH_MAXLEN];

	if (kind != AS_PATH) {
		snprintfrr(xpath, sizeof(xpath), POLICY "/%s[name=%pSX]/type", kinds[kind].list,
			   name);
		edit(candidate, NB_OP_MODIFY, xpath, "expanded");
	}
	snprintfrr(xpath, sizeof(xpath), POLICY "/%s[name=%pSX]/entry[sequence='5']/action",
		   kinds[kind].list, name);
	edit(candidate, NB_OP_MODIFY, xpath, action);
	snprintfrr(xpath, sizeof(xpath), POLICY "/%s[name=%pSX]/entry[sequence='5']/regex",
		   kinds[kind].list, name);
	edit(candidate, NB_OP_MODIFY, xpath, regex);
}

static void list_undo(struct nb_config *candidate, enum kind kind, const char *name)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), POLICY "/%s[name=%pSX]", kinds[kind].list, name);
	edit(candidate, NB_OP_DESTROY, xpath, NULL);
}

#define ALIAS_OF(value) POLICY "/community-alias[global-admin='65001'][local-admin='" value "']"
#define LARGE_ALIAS_OF(value)                                                                     \
	POLICY "/large-community-alias[global-admin='1'][local-data-1='2'][local-data-2='" value  \
	       "']"

/* A map with the one entry, whose clause is a match or a set. */
static void map_edit(struct nb_config *candidate, const char *map, bool set, const char *clause,
		     const char *leaf, const char *value)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-route-map:lib/route-map[name=%pSX]/entry[sequence='10']/action", map);
	edit(candidate, NB_OP_MODIFY, xpath, "permit");
	snprintfrr(xpath, sizeof(xpath),
		   "/frr-route-map:lib/route-map[name=%pSX]/entry[sequence='10']/%s[%s=%pSX]/%s/%s",
		   map, set ? "set-action" : "match-condition", set ? "action" : "condition",
		   clause, set ? "rmap-set-action" : "rmap-match-condition", leaf);
	edit(candidate, NB_OP_MODIFY, xpath, value);
}

static void check_kinds(const char *what, bool wanted)
{
	char name[128];

	for (unsigned int k = 0; k < KINDS; k++) {
		snprintfrr(name, sizeof(name), "ahead: a callback finds %s as the commit %s it",
			   kinds[k].name, what);
		check(name,
		      probe_sees[k] == wanted && map_permits(kinds[k].name, NULL, 0) == wanted);
	}
}

/* A callback of the commit that runs before the changes of the lists. */
static void ahead_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	unsigned int k;

	for (k = 0; k < KINDS; k++)
		map_edit(candidate, kinds[k].name, false, kinds[k].clause, kinds[k].leaf, "L");
	commit(candidate);

	candidate = nb_config_dup(running_config);
	for (k = 0; k < ALIAS; k++)
		list_set(candidate, k, "L", "permit", kinds[k].regex);
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("7") "/alias", "L");
	commit(candidate);
	check_kinds("makes", true);

	candidate = nb_config_dup(running_config);
	for (k = 0; k < ALIAS; k++)
		list_set(candidate, k, "L", "deny", kinds[k].regex);
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("7") "/alias", "M");
	commit(candidate);
	check_kinds("changes", false);

	candidate = nb_config_dup(running_config);
	for (k = 0; k < ALIAS; k++)
		list_set(candidate, k, "L", "permit", kinds[k].regex);
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("7") "/alias", "L");
	commit(candidate);
	candidate = nb_config_dup(running_config);
	for (k = 0; k < ALIAS; k++)
		list_undo(candidate, k, "L");
	edit(candidate, NB_OP_DESTROY, ALIAS_OF("7"), NULL);
	commit(candidate);
	check_kinds("deletes", false);
}

static bool as_list_permits(const char *name)
{
	struct aspath *aspath = aspath_str2aspath("65001 65002", ASNOTATION_PLAIN);
	bool ok = as_list_apply(as_list_lookup(name), aspath) == AS_FILTER_PERMIT;

	aspath_free(aspath);
	return ok;
}

/* The release step: whether it had both AS path lists and the map, and found the lists whole. */
static struct policy_object *watched[3];
static unsigned int steps, step_set;
static bool step_wanted, step_whole;

static void step(void)
{
	unsigned int i;

	steps++;
	for (i = 0; i < array_size(watched); i++)
		if (policy_release_touched(watched[i]))
			step_set |= 1U << i;
	step_whole = as_list_permits("A") == step_wanted && as_list_permits("B") == step_wanted;
}

static void step_expect(bool wanted)
{
	steps = step_set = 0;
	step_whole = false;
	step_wanted = wanted;
}

static bool step_held(void)
{
	if (steps == 1 && step_set == 7 && step_whole)
		return true;
	printf("   %u steps, set 0x%x, whole %u\n", steps, step_set, step_whole);
	return false;
}

static void step_begin(void)
{
	watched[0] = policy_object_hold_name(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_CONFIG, "A");
	watched[1] = policy_object_hold_name(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_CONFIG, "B");
	watched[2] = policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, "BOTH");
	policy_hold_step_set(step);
}

static void step_end(void)
{
	unsigned int i;

	policy_hold_step_set(bgp_policy_step);
	for (i = 0; i < array_size(watched); i++)
		policy_object_release(watched[i]);
}

static void step_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	map_edit(candidate, "BOTH", false, kinds[AS_PATH].clause, kinds[AS_PATH].leaf, "A");
	map_edit(candidate, "BOTH", true, BG "as-path-exclude", BG "exclude-as-path",
		 "as-path-access-list B");
	commit(candidate);
	step_begin();

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "A", "permit", "_65001_");
	list_set(candidate, AS_PATH, "B", "permit", "_65001_");
	step_expect(true);
	commit(candidate);
	check("step: two lists that a commit makes", step_held());

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "A", "deny", "_65001_");
	list_set(candidate, AS_PATH, "B", "deny", "_65001_");
	step_expect(false);
	commit(candidate);
	check("step: two lists that a commit changes", step_held());

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "A", "permit", "_65001_");
	list_set(candidate, AS_PATH, "B", "permit", "_65001_");
	commit(candidate);
	candidate = nb_config_dup(running_config);
	list_undo(candidate, AS_PATH, "A");
	list_undo(candidate, AS_PATH, "B");
	step_expect(false);
	commit(candidate);
	check("step: two lists that a commit deletes", step_held());

	step_end();
}

/* A map that matches a list exactly, or any of it, is told of the list as well. */
static void step_kind_cases(void)
{
	static const char *const modifiers[] = { "comm-list-name-exact-match",
						 "comm-list-name-any" };
	struct nb_config *candidate;
	char leaf[64], name[128];

	step_begin();
	for (unsigned int k = COMMUNITY; k < ALIAS; k++) {
		bool told = true;

		for (unsigned int i = 0; i < array_size(modifiers); i++) {
			candidate = nb_config_dup(running_config);
			map_edit(candidate, "BOTH", false, kinds[k].clause, kinds[k].leaf, "K");
			snprintfrr(leaf, sizeof(leaf), BG "comm-list/%s", modifiers[i]);
			map_edit(candidate, "BOTH", false, kinds[k].clause, leaf, "true");
			commit(candidate);
			candidate = nb_config_dup(running_config);
			list_set(candidate, k, "K", i ? "deny" : "permit", kinds[k].regex);
			step_expect(false);
			commit(candidate);
			told &= steps == 1 && step_set == 4;
			candidate = nb_config_dup(running_config);
			edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='BOTH']",
			     NULL);
			commit(candidate);
		}
		candidate = nb_config_dup(running_config);
		list_undo(candidate, k, "K");
		commit(candidate);
		snprintfrr(name, sizeof(name), "step: a map with a modifier is told of %s",
			   kinds[k].name);
		check(name, told);
	}
	step_end();
}

static bool alias_is(const char *community, const char *alias)
{
	const char *found = bgp_community2alias(community);

	if (!strcmp(found, alias) &&
	    (!strcmp(community, alias) || !strcmp(bgp_alias2community((char *)alias), community)))
		return true;
	printf("   %s is %s, not %s\n", community, found, alias);
	return false;
}

/* The aliases are one table by the community and one by the name. */
static void alias_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	uint32_t generation;

	edit(candidate, NB_OP_MODIFY, ALIAS_OF("1") "/alias", "one");
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("2") "/alias", "two");
	edit(candidate, NB_OP_MODIFY, LARGE_ALIAS_OF("3") "/alias", "large");
	commit(candidate);
	check("alias: a community and a large community", alias_is("65001:1", "one") &&
								  alias_is("65001:2", "two") &&
								  alias_is("1:2:3", "large"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("1") "/alias", "two");
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("2") "/alias", "large");
	edit(candidate, NB_OP_MODIFY, LARGE_ALIAS_OF("3") "/alias", "one");
	generation = bgp_community_alias_generation();
	commit(candidate);
	check("alias: three names that change places in one commit",
	      alias_is("65001:1", "two") && alias_is("65001:2", "large") &&
		      alias_is("1:2:3", "one"));
	check("alias: a text made before the commit is made anew",
	      generation != bgp_community_alias_generation());

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, ALIAS_OF("1"), NULL);
	edit(candidate, NB_OP_MODIFY, ALIAS_OF("9") "/alias", "two");
	edit(candidate, NB_OP_DESTROY, LARGE_ALIAS_OF("3"), NULL);
	commit(candidate);
	check("alias: a name goes to another community, one goes",
	      alias_is("65001:1", "65001:1") && alias_is("65001:9", "two") &&
		      alias_is("65001:2", "large") && alias_is("1:2:3", "1:2:3") &&
		      !strcmp(bgp_alias2community((char *)"one"), "one"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, ALIAS_OF("9"), NULL);
	edit(candidate, NB_OP_DESTROY, ALIAS_OF("2"), NULL);
	commit(candidate);
	check("alias: the last ones go",
	      alias_is("65001:9", "65001:9") && alias_is("65001:2", "65001:2"));
}

static bool exclude_leaves(const char *wanted)
{
	char left[64];

	if (map_permits("EXCLUDE", left, sizeof(left)) && !strcmp(left, wanted))
		return true;
	printf("   the AS path is \"%s\"\n", left);
	return false;
}

/* A map that takes the ASes of a list out of the path. */
static void exclude_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	map_edit(candidate, "EXCLUDE", true, BG "as-path-exclude", BG "exclude-as-path",
		 "as-path-access-list X");
	commit(candidate);
	check("exclude: a list that is not there takes nothing out", exclude_leaves("65001 65002"));

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "X", "permit", "65001");
	commit(candidate);
	check("exclude: the list comes behind the map", exclude_leaves("65002"));

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "X", "permit", "65002");
	commit(candidate);
	check("exclude: the list changes", exclude_leaves("65001"));

	candidate = nb_config_dup(running_config);
	list_undo(candidate, AS_PATH, "X");
	commit(candidate);
	check("exclude: the list goes", exclude_leaves("65001 65002"));

	candidate = nb_config_dup(running_config);
	list_set(candidate, AS_PATH, "X", "permit", "65001");
	commit(candidate);
	check("exclude: the list comes again", exclude_leaves("65002"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='EXCLUDE']", NULL);
	list_undo(candidate, AS_PATH, "X");
	commit(candidate);
	check("exclude: the map and the list go in one commit",
	      !route_map_lookup_by_name("EXCLUDE") && !as_list_lookup("X"));
}

static const enum policy_kind object_kinds[KINDS] = {
	[AS_PATH] = POLICY_AS_PATH_LIST,       [COMMUNITY] = POLICY_COMMUNITY_LIST,
	[LARGE] = POLICY_LARGE_COMMUNITY_LIST, [EXTENDED] = POLICY_EXT_COMMUNITY_LIST,
	[ALIAS] = POLICY_COMMUNITY_ALIAS,
};

static struct policy_object *object_of(enum kind kind, const char *name)
{
	return policy_object_find(object_kinds[kind], 0, POLICY_SPACE_CONFIG, name);
}

/* A name has one object, also while nothing defines it and somebody holds it. */
static void hold_cases(void)
{
	static const int masters[ALIAS] = {
		[COMMUNITY] = COMMUNITY_LIST_MASTER,
		[LARGE] = LARGE_COMMUNITY_LIST_MASTER,
		[EXTENDED] = EXTCOMMUNITY_LIST_MASTER,
	};
	struct as_list *aslist = as_list_hold("H");
	struct community_list *lists[ALIAS] = {};
	struct policy_object *objects[ALIAS];
	struct nb_config *candidate;
	bool same = true, there = true, gone = true;
	unsigned int k;

	objects[AS_PATH] = &aslist->obj;
	for (k = COMMUNITY; k < ALIAS; k++) {
		lists[k] = community_list_hold(masters[k], "H");
		objects[k] = &lists[k]->obj;
	}
	for (k = 0; k < ALIAS; k++)
		gone &= objects[k] == object_of(k, "H") && !objects[k]->present;
	check("hold: a name that nothing defines has an object",
	      gone && !as_list_lookup("H") && !as_list_live(aslist) &&
		      as_list_live(NULL) == NULL && !community_list_live(lists[LARGE]) &&
		      !community_list_lookup(COMMUNITY_LIST_MASTER, "H"));

	for (unsigned int round = 0; round < 2; round++) {
		candidate = nb_config_dup(running_config);
		for (k = 0; k < ALIAS; k++)
			list_set(candidate, k, "H", "permit", kinds[k].regex);
		commit(candidate);
		for (k = 0; k < ALIAS; k++) {
			same &= objects[k] == object_of(k, "H");
			there &= objects[k]->present;
		}
		there &= as_list_live(aslist) == aslist && as_list_permits("H");
		candidate = nb_config_dup(running_config);
		for (k = 0; k < ALIAS; k++)
			list_undo(candidate, k, "H");
		commit(candidate);
		for (k = 0; k < ALIAS; k++) {
			same &= objects[k] == object_of(k, "H");
			gone &= !objects[k]->present;
		}
	}
	check("hold: a list that comes, goes, comes again and goes is one object", same);
	check("hold: the object says whether the list is there", there && gone);

	as_list_bind(&aslist, "H");
	same = &aslist->obj == objects[AS_PATH];
	as_list_bind(&aslist, "OTHER");
	check("hold: a user takes another list",
	      same && !object_of(AS_PATH, "H") && object_of(AS_PATH, "OTHER") == &aslist->obj);
	as_list_bind(&aslist, NULL);
	for (k = COMMUNITY; k < ALIAS; k++)
		community_list_release(lists[k]);
	gone = !aslist && !object_of(AS_PATH, "OTHER");
	for (k = 0; k < ALIAS; k++)
		gone &= !object_of(k, "H");
	check("hold: the object goes with its last user", gone);
}

/* The rules of the maps hold the lists they name. */
static void rule_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	char xpath[XPATH_MAXLEN];
	bool held = true, gone = true;
	unsigned int k;

	map_edit(candidate, "DELETES", true, BG "comm-list-delete", BG "comm-list-name-delete",
		 "D1");
	map_edit(candidate, "DELETES", true, BG "large-comm-list-delete", BG "comm-list-name",
		 "D2");
	map_edit(candidate, "DELETES", true, BG "extended-comm-list-delete", BG "comm-list-name",
		 "D3");
	map_edit(candidate, "EXCLUDES", true, BG "as-path-exclude", BG "exclude-as-path",
		 "as-path-access-list D4");
	map_edit(candidate, "REPLACES", true, BG "as-path-replace", BG "replace-as-path",
		 "as-path-access-list D5 65009");
	commit(candidate);
	for (k = 0; k < ALIAS; k++)
		held &= object_of(k, "L") && object_of(k, "L")->holds == 1;
	check("rule: a match holds its list", held);
	check("rule: a set holds its list",
	      object_of(COMMUNITY, "D1") && object_of(LARGE, "D2") && object_of(EXTENDED, "D3") &&
		      object_of(AS_PATH, "D4") && object_of(AS_PATH, "D5"));

	candidate = nb_config_dup(running_config);
	for (k = 0; k < KINDS; k++) {
		snprintfrr(xpath, sizeof(xpath), "/frr-route-map:lib/route-map[name=%pSX]",
			   kinds[k].name);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
	}
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='DELETES']", NULL);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='EXCLUDES']", NULL);
	edit(candidate, NB_OP_DESTROY, "/frr-route-map:lib/route-map[name='REPLACES']", NULL);
	commit(candidate);
	for (k = 0; k < KINDS; k++)
		gone &= !policy_object_next(object_kinds[k], 0, POLICY_SPACE_CONFIG, NULL);
	check("rule: no object is left behind the last map and list", gone);
}

int main(void)
{
	model_process_modules_set(modules, array_size(modules));
	model_process_startup();

	ahead_cases();
	step_cases();
	step_kind_cases();
	alias_cases();
	exclude_cases();
	hold_cases();
	rule_cases();
	model_process_shutdown();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
