// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The order of the set rules of one route-map entry.
 *
 * The engine keeps the set rules of an entry in one order, whatever the
 * order in which they arrive and whatever was replaced or removed in
 * between: clear, bound, replace, add, and within a rank by the name of the
 * identity (lib/routemap_clauses.h). For every group of clauses that write
 * one attribute, or read what another of the group writes, this program
 * runs every permutation of the arrivals, and after each replaces every
 * rule, removes every rule and adds it again. A rule command that is no
 * clause of the inventory keeps its place in the order of the arrivals.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "printfrr.h"
#include "qobj.h"
#include "routemap.h"
#include "routemap_clauses.h"

#define GROUP_MAX 8

/* The rules of a group in the order in which the engine has to run them. */
struct group {
	/* the attribute in the inventory, NULL for a group across attributes */
	const char *attribute;
	const char *what;
	const char *rules[GROUP_MAX + 1];
};

static const struct group groups[] = {
	{ "community",
	  "communities",
	  { "comm-list-delete", "comm-list-replace", "community", "comm-list-add" } },
	{ "large-community", "large communities", { "large-comm-list", "large-community" } },
	{ "extcommunity",
	  "extended communities",
	  { "extended-comm-list", "extcommunity", "extcommunity color", "extcommunity evpn rmac",
	    "extcommunity bandwidth", "extcommunity nt", "extcommunity rt", "extcommunity soo" } },
	{ "as-path", "AS path", { "as-path exclude", "as-path replace", "as-path prepend" } },
	/* the metric clause reads the bounds */
	{ "metric", "metric", { "max-metric", "min-metric", "metric" } },
	{ "vpn-next-hop", "VPN next hop", { "ipv4 vpn next-hop", "ipv6 vpn next-hop" } },
	{ "ipv6-next-hop-global",
	  "global IPv6 next hop",
	  { "ipv6 next-hop global", "ipv6 next-hop peer-address" } },
	{ "evpn-gateway-ip", "EVPN gateway IP", { "evpn gateway-ip ipv4", "evpn gateway-ip ipv6" } },
	{ "evpn-label1", "EVPN MPLS Label1", { "evpn l2vni", "evpn rt2-mpls-label1" } },
	/* the L3VNI is the Label2 of type 2 and the label of type 5 */
	{ "evpn-l3-label",
	  "EVPN MPLS Label2 and label of type 5",
	  { "evpn l3vni", "evpn rt2-mpls-label2", "evpn rt5-mpls-label" } },
	{ NULL,
	  "next hops of all families",
	  { "ip next-hop", "ipv4 vpn next-hop", "ipv6 next-hop local", "ipv6 next-hop global",
	    "ipv6 next-hop peer-address", "ipv6 next-hop prefer-global", "ipv6 vpn next-hop" } },
	/* each can read what the other writes: "metric aigp", "aigp-metric igp-metric" */
	{ NULL, "AIGP and metric", { "aigp-metric", "metric" } },
	{ NULL,
	  "clauses of several attributes",
	  { "as-path exclude", "comm-list-delete", "community", "metric", "tag", "as-path prepend",
	    "comm-list-add" } },
};

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static enum route_map_cmd_result_t apply_nothing(void *rule, const struct prefix *prefix,
						 void *object)
{
	return RMAP_OKAY;
}

/* the commands of the inventory's set rules, one per rule */
static struct installed {
	struct route_map_rule_cmd cmd;
	struct route_map_rule_cmd_proxy proxy;
} *installed;

static void install_rules(void)
{
	size_t i, n = 0;

	installed = XCALLOC(MTYPE_TMP, routemap_clauses_count * sizeof(*installed));
	for (i = 0; i < routemap_clauses_count; i++) {
		if (routemap_clauses[i].kind != ROUTEMAP_CLAUSE_SET ||
		    route_map_rule_cmd_find(true, routemap_clauses[i].rule))
			continue;
		installed[n].cmd.str = routemap_clauses[i].rule;
		installed[n].cmd.func_apply = apply_nothing;
		installed[n].proxy.cmd = &installed[n].cmd;
		_route_map_install_set(&installed[n++].proxy);
	}
}

/*
 * Whether the set list of index is rules, linked alike in both
 * directions, without the rule skip (NULL: none).
 */
static bool list_is(const struct route_map_index *index, const char *const *rules, const char *skip)
{
	const struct route_map_rule *rule = index->set_list.head, *prev = NULL;

	for (; *rules; rules++) {
		if (skip && !strcmp(*rules, skip))
			continue;
		if (!rule || rule->prev != prev || strcmp(rule->cmd->str, *rules))
			return false;
		prev = rule;
		rule = rule->next;
	}
	return !rule && index->set_list.tail == prev;
}

static void print_list(const char *when, const struct route_map_index *index)
{
	const struct route_map_rule *rule;

	printf("   %s:", when);
	for (rule = index->set_list.head; rule; rule = rule->next)
		printf(" [%s]", rule->cmd->str);
	printf("\n");
}

static bool has_arg(const struct route_map_index *index, const char *name, const char *arg)
{
	const struct route_map_rule *rule;

	for (rule = index->set_list.head; rule; rule = rule->next)
		if (!strcmp(rule->cmd->str, name))
			return !strcmp(rule->rule_str, arg);
	return false;
}

/* One order of arrival, then every rule replaced, removed and added again. */
static bool one_history(struct route_map *map, const struct group *group, const char *const *order,
			size_t n)
{
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	const char *when = "after the arrivals";
	bool ok;
	size_t i;

	for (i = 0; i < n; i++)
		route_map_add_set(index, order[i], "1");
	ok = list_is(index, group->rules, NULL);
	for (i = 0; ok && i < n; i++) {
		when = "after a replacement";
		route_map_add_set(index, order[i], "2");
		ok = list_is(index, group->rules, NULL) && has_arg(index, order[i], "2");
	}
	for (i = 0; ok && i < n; i++) {
		when = "after a removal";
		route_map_delete_set(index, order[i], NULL);
		ok = list_is(index, group->rules, order[i]);
		if (!ok)
			break;
		when = "after a removal and a new arrival";
		route_map_add_set(index, order[i], "3");
		ok = list_is(index, group->rules, NULL);
	}
	if (!ok)
		print_list(when, index);
	route_map_index_delete(index, 0);
	return ok;
}

/* Every permutation of order[at..n), the first that fails ends it. */
static bool permute(struct route_map *map, const struct group *group, const char **order,
		    size_t at, size_t n)
{
	const char *swap;
	size_t i;

	if (at == n)
		return one_history(map, group, order, n);
	for (i = at; i < n; i++) {
		swap = order[at];
		order[at] = order[i];
		order[i] = swap;
		if (!permute(map, group, order, at + 1, n))
			return false;
		swap = order[at];
		order[at] = order[i];
		order[i] = swap;
	}
	return true;
}

static void group_cases(struct route_map *map)
{
	const char *order[GROUP_MAX];
	const struct group *group;
	char what[128];
	size_t i, n;

	for (i = 0; i < array_size(groups); i++) {
		group = &groups[i];
		for (n = 0; group->rules[n]; n++)
			order[n] = group->rules[n];
		snprintfrr(what, sizeof(what), "one order whatever the history: %s", group->what);
		check(what, permute(map, group, order, 0, n));
	}
}

static bool group_has(const struct group *group, const char *rule)
{
	size_t i;

	for (i = 0; group->rules[i]; i++)
		if (!strcmp(group->rules[i], rule))
			return true;
	return false;
}

/*
 * Every two rules that write one attribute stand in the group of that
 * attribute: a new clause gets its place written down here.
 */
static void coverage_case(void)
{
	const struct routemap_clause *a, *b;
	bool ok = true, found;
	size_t i, j, g;

	for (i = 0; i < routemap_clauses_count; i++) {
		a = &routemap_clauses[i];
		for (j = 0; j < routemap_clauses_count; j++) {
			b = &routemap_clauses[j];
			if (a->kind != ROUTEMAP_CLAUSE_SET || b->kind != ROUTEMAP_CLAUSE_SET ||
			    !strcmp(a->rule, b->rule) || strcmp(a->attribute, b->attribute))
				continue;
			found = false;
			for (g = 0; g < array_size(groups); g++)
				if (groups[g].attribute &&
				    !strcmp(groups[g].attribute, a->attribute))
					found = group_has(&groups[g], a->rule);
			if (!found) {
				printf("   %s:%s: writes %s beside %s, no group has it\n",
				       a->module, a->identity, a->attribute, b->identity);
				ok = false;
				break;
			}
		}
	}
	check("the clauses that write one attribute are all in its group", ok);
}

/* Rule commands without a clause: the order of the arrivals, after the clauses. */
static void unlisted_case(struct route_map *map)
{
	static const struct route_map_rule_cmd b_cmd = { "test-b", apply_nothing };
	static const struct route_map_rule_cmd a_cmd = { "test-a", apply_nothing };
	static const char *const arrived[] = { "tag", "test-b", "test-a", NULL };
	static const char *const replaced[] = { "community", "tag", "test-a", "test-b", NULL };
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	bool ok;

	route_map_install_set(&b_cmd);
	route_map_install_set(&a_cmd);
	route_map_add_set(index, "test-b", "1");
	route_map_add_set(index, "test-a", "1");
	route_map_add_set(index, "tag", "1");
	ok = list_is(index, arrived, NULL);
	route_map_add_set(index, "test-b", "2");
	route_map_add_set(index, "community", "1");
	ok = ok && list_is(index, replaced, NULL);
	if (!ok)
		print_list("rules without a clause", index);
	check("rules without a clause keep the order of their arrival, after the clauses", ok);
	route_map_index_delete(index, 0);
}

int main(int argc, char **argv)
{
	struct route_map *map;

	qobj_init();
	cmd_init(0);
	route_map_init();
	install_rules();
	map = route_map_get("R");

	coverage_case();
	group_cases(map);
	unlisted_case(map);

	route_map_delete(map);
	route_map_finish();
	XFREE(MTYPE_TMP, installed);
	return failed ? 1 : 0;
}
