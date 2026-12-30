// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * action as-path { exclude, replace }, for each sort of neighbor, on the way in
 * and out, over an interned path and one of the route's own.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_regex.h"

#include "tests/bgpd/test_bgp_policy_clauses.h"

/* The list "^6501[0-9]$", then "^65002$". */
static struct as_filter filters[2];
static struct as_list list = { .obj.present = true, .name = (char *)"LIST", .head = &filters[0] };
static struct as_list undefined = { .name = (char *)"NONE" };

static const enum bgp_peer_sort sorts[] = { BGP_PEER_EBGP, BGP_PEER_IBGP, BGP_PEER_CONFED };

/* Where the question is asked, and whose the path is. */
#define WAYS (array_size(sorts) * 2 * 2)

static void start(size_t way, const char *path)
{
	bool out = way & 1, interned = way & 2;

	sender.sort = receiver.sort = sorts[way >> 2];
	route_new(way % 3 ? KIND_IPV4 : KIND_PREFIX_IPV6, SAFI_UNICAST);
	aspath_unintern(&route.stored.aspath);
	route.stored.aspath = as_path(path, interned);
	if (out)
		ask_export();
	else
		ask_receipt();
}

static bool finish_way(size_t way, const char *what, const char *path, const char *due)
{
	const struct aspath *got = route.working.aspath;
	struct aspath *want = as_path(due, false);
	bool ok = true;

	ok &= (strmatch(aspath_print((struct aspath *)got), due) &&
	       aspath_count_hops(got) == aspath_count_hops(want)) ||
	      fault("%s of '%s', way %zu: '%s', not '%s'", what, path, way,
		    aspath_print((struct aspath *)got), due);
	/* the route in the table has the path it had */
	ok &= strmatch(aspath_print(route.stored.aspath), path) || fault("the table changed");
	aspath_free(want);
	ask_end();
	route_end();
	return ok;
}

static bool every_exclude(void)
{
	static const struct {
		const char *path;
		const char *numbers;
		const char *without_numbers;
		const char *without_list;
	} rows[] = {
		{ "", "65001", "", "" },
		{ "65001 65002 65003", "65002", "65001 65003", "65001 65003" },
		{ "65002 65001 65002", "65002 65001", "", "65001" },
		{ "65010 65001 65019 65020", "65020 65010", "65001 65019", "65001 65020" },
		{ "65001 65001", "65009", "65001 65001", "65001 65001" },
		{ "4200000001 65002", "4200000001", "65002", "4200000001" },
		{ "165002 650020 65002", "65002", "165002 650020", "165002 650020" },
	};
	struct bgp_policy_as_path_exclude *value;
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++)
		for (size_t way = 0; way < WAYS; way++) {
			value = bgp_policy_value_new(sizeof(*value));
			value->as_numbers = aspath_str2aspath(rows[i].numbers, ASNOTATION_PLAIN);
			start(way, rows[i].path);
			change(&bgp_policy_exclude_as_path, value);
			ok &= finish_way(way, "exclude as-number", rows[i].path,
					 rows[i].without_numbers);
			/* the same value again: an action leaves it as it is */
			start(way, rows[i].path);
			change(&bgp_policy_exclude_as_path, value);
			ok &= finish_way(way, "exclude again", rows[i].path,
					 rows[i].without_numbers);
			bgp_policy_exclude_as_path.value_free(value);

			value = bgp_policy_value_new(sizeof(*value));
			value->list = &list;
			start(way, rows[i].path);
			change(&bgp_policy_exclude_as_path, value);
			ok &= finish_way(way, "exclude list", rows[i].path, rows[i].without_list);
			value->list = &undefined;
			start(way, rows[i].path);
			change(&bgp_policy_exclude_as_path, value);
			ok &= finish_way(way, "exclude a list not there", rows[i].path,
					 rows[i].path);
			value->list = NULL;
			value->all = true;
			start(way, rows[i].path);
			change(&bgp_policy_exclude_as_path, value);
			ok &= finish_way(way, "exclude all", rows[i].path, "");
			bgp_policy_exclude_as_path.value_free(value);
		}
	return ok;
}

static bool every_replace(void)
{
	static const struct {
		const char *path;
		as_t with;
		const char *any;
		/* of 65001 */
		const char *number;
		const char *in_list;
	} rows[] = {
		{ "", 64999, "", "", "" },
		{ "65001 65002 65012", 64999, "64999 64999 64999", "64999 65002 65012",
		  "65001 64999 64999" },
		{ "65001 65001 65003", 4200000001, "4200000001 4200000001 4200000001",
		  "4200000001 4200000001 65003", "65001 65001 65003" },
		/* 0: the AS towards the neighbor */
		{ "65001 65002", 0, "65000 65000", "65000 65002", "65001 65000" },
	};
	bool ok = true;

	for (size_t i = 0; i < array_size(rows); i++)
		for (size_t way = 0; way < WAYS; way++) {
			struct bgp_policy_as_path_replace value = { .with = rows[i].with };

			value.any = true;
			start(way, rows[i].path);
			change(&bgp_policy_replace_as_path, &value);
			ok &= finish_way(way, "replace any", rows[i].path, rows[i].any);
			value.any = false;
			value.as_number = 65001;
			start(way, rows[i].path);
			change(&bgp_policy_replace_as_path, &value);
			ok &= finish_way(way, "replace as-number", rows[i].path, rows[i].number);
			value.as_number = 0;
			value.list = &list;
			start(way, rows[i].path);
			change(&bgp_policy_replace_as_path, &value);
			ok &= finish_way(way, "replace list", rows[i].path, rows[i].in_list);
			value.list = &undefined;
			start(way, rows[i].path);
			change(&bgp_policy_replace_as_path, &value);
			ok &= finish_way(way, "replace a list not there", rows[i].path,
					 rows[i].path);
		}
	return ok;
}

/* The AS that a neighbor is told in the place of the own one. */
static bool local_as(void)
{
	struct bgp_policy_as_path_replace value = { .any = true };
	bool ok = true;

	for (size_t way = 0; way < WAYS; way++) {
		(way & 1 ? &receiver : &sender)->change_local_as = 64777;
		start(way, "65001 65002");
		change(&bgp_policy_replace_as_path, &value);
		ok &= finish_way(way, "replace with local-as", "65001 65002", "64777 64777");
		sender.change_local_as = receiver.change_local_as = 0;
	}
	return ok;
}

/* A route without the attribute has none behind the two either. */
static bool no_path(void)
{
	struct bgp_policy_as_path_exclude out = { .all = true };
	struct bgp_policy_as_path_replace in = { .any = true, .with = 64999 };
	bool ok;

	route_new(KIND_IPV6, SAFI_UNICAST);
	route.working = route.stored;
	route.working.aspath = NULL;
	bgp_policy_object_over(&route.obj, route.dest, NULL, &sender, NULL, &route.working);
	change(&bgp_policy_exclude_as_path, &out);
	change(&bgp_policy_replace_as_path, &in);
	ok = !route.working.aspath;
	route_end();
	return ok;
}

/* exclude runs before replace: what became another AS is not taken out. */
static bool order(void)
{
	struct policy_route question = { .ops = &bgp_policy_route_ops };
	bool ok = true;

	for (unsigned int i = 0; i < 2; i++) {
		struct policy_statement *statement = policy_statement_new("TEST");
		struct policy_builder *builder = policy_builder_new();
		struct bgp_policy_as_path_exclude *out = bgp_policy_value_new(sizeof(*out));
		struct bgp_policy_as_path_replace *in = bgp_policy_value_new(sizeof(*in));

		out->as_numbers = aspath_str2aspath("65002", ASNOTATION_PLAIN);
		in->as_number = 65001;
		in->with = 65002;
		policy_builder_entry(builder, "1", POLICY_ACCEPT);
		if (i)
			policy_builder_action(builder, &bgp_policy_exclude_as_path, out);
		policy_builder_action(builder, &bgp_policy_replace_as_path, in);
		if (!i)
			policy_builder_action(builder, &bgp_policy_exclude_as_path, out);
		policy_statement_exchange(statement, policy_builder_finish(builder));
		policy_statements_answer(&statement, 1);
		start(1, "65001 65002 65003");
		question.prefix = &route.prefix;
		question.match = &route.obj;
		question.set = &route.obj;
		ok &= policy_apply(&statement, 1, &question, NULL);
		ok &= finish_way(1, "both", "65001 65002 65003", "65002 65003");
		policy_statement_free(statement);
	}
	return ok;
}

int main(void)
{
	setup("test bgp clause as path");
	filters[0] = (struct as_filter){ .next = &filters[1],
					 .type = AS_FILTER_PERMIT,
					 .reg = bgp_regcomp("^6501[0-9]$") };
	filters[1] = (struct as_filter){ .type = AS_FILTER_PERMIT, .reg = bgp_regcomp("^65002$") };
	check("exclude", every_exclude());
	check("replace", every_replace());
	check("replace with the AS towards the neighbor", local_as());
	check("a route without a path", no_path());
	check("exclude before replace", order());
	bgp_regex_free(filters[0].reg);
	bgp_regex_free(filters[1].reg);
	return finish();
}
