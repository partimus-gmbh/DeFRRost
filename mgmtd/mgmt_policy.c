// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The module frr-policy in mgmtd, see mgmt_policy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "jhash.h"
#include "policy_community_set.h"
#include "policy_reach.h"
#include "policy_render.h"
#include "policy_statement.h"
#include "printfrr.h"
#include "typesafe.h"
#include "yang.h"

#include "bgpd/bgp_community_wellknown.h"
#include "bgpd/bgp_regex.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_policy.h"
#include "mgmtd/mgmt_policy_bindings.h"

DEFINE_MTYPE_STATIC(MGMTD, POLICY_NAMED, "Policy by its name");
DEFINE_MTYPE_STATIC(MGMTD, POLICY_ALIAS, "Alias of a community");

/* A policy statement and its number, for the calls between them. */
PREDECL_HASH(named_policies);
struct named_policy {
	struct named_policies_item item;
	const char *name;
	uint32_t number;
};

static int named_cmp(const struct named_policy *a, const struct named_policy *b)
{
	return strcmp(a->name, b->name);
}

static uint32_t named_hash(const struct named_policy *policy)
{
	return jhash(policy->name, strlen(policy->name), 0x706f6c79);
}

DECLARE_HASH(named_policies, struct named_policy, item, named_cmp, named_hash);

/* The names of the policies on a way from one to the next. */
static char *way_add(char *way, const char *name)
{
	darr_in_strcatf(way, "%s\"%s\"", darr_strlen(way) ? ", " : "", name);
	return way;
}

static bool reach_check(const struct policy_reach *reach, const char *const *names, char *errmsg,
			size_t errmsg_len)
{
	char *way = NULL;
	uint32_t at;

	if (reach->circle_count) {
		for (at = 0; at < reach->circle_count; at++)
			way = way_add(way, names[reach->circle[at]]);
		way = way_add(way, names[reach->circle[0]]);
		snprintfrr(errmsg, errmsg_len,
			   "policy-statement %s: each asks the next one, a circle.", way);
		darr_free(way);
		return false;
	}
	at = policy_reach_deepest(reach);
	if (at == reach->count || reach->depth[at] <= POLICY_DEPTH_MAX)
		return true;
	for (; reach->deepest[at] != at; at = reach->deepest[at])
		way = way_add(way, names[at]);
	way = way_add(way, names[at]);
	snprintfrr(errmsg, errmsg_len,
		   "policy-statement %s: each asks the next one, and more than %d calls stand in one another.",
		   way, POLICY_DEPTH_MAX);
	darr_free(way);
	return false;
}

/* The calls of the statement caller into calls. */
static struct policy_call *calls_add(struct policy_call *calls, struct named_policies_head *named,
				     const struct lyd_node *statement, uint32_t caller)
{
	const struct lyd_node *entry, *asked;
	const struct named_policy *called;
	struct named_policy lookup;

	LY_LIST_FOR (lyd_child_no_keys(statement), entry) {
		if (!strmatch(LYD_NAME(entry), "entry"))
			continue;
		asked = yang_dnode_get(entry, "from/policy");
		if (!asked)
			continue;
		lookup.name = lyd_get_value(asked);
		called = named_policies_find(named, &lookup);
		/* the reference is strict: a tree without the policy was refused */
		if (called)
			*darr_append(calls) = (struct policy_call){ caller, called->number };
	}
	return calls;
}

/* Whether no policy asks itself in the end, and none more than the engine follows. */
static bool calls_check(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	struct named_policies_head named;
	struct policy_call *calls = NULL;
	const struct lyd_node *statement;
	struct policy_reach *reach;
	const char **names = NULL;
	struct named_policy *own;
	uint32_t caller = 0;
	bool ok;

	named_policies_init(&named);
	LY_LIST_FOR (lyd_child(policy), statement) {
		if (!strmatch(LYD_NAME(statement), "policy-statement"))
			continue;
		own = XCALLOC(MTYPE_POLICY_NAMED, sizeof(*own));
		own->name = yang_dnode_get_string(statement, "name");
		own->number = darr_len(names);
		*darr_append(names) = own->name;
		named_policies_add(&named, own);
	}
	LY_LIST_FOR (lyd_child(policy), statement)
		if (strmatch(LYD_NAME(statement), "policy-statement"))
			calls = calls_add(calls, &named, statement, caller++);

	reach = policy_reach_new(darr_len(names), calls, darr_len(calls));
	ok = reach_check(reach, names, errmsg, errmsg_len);
	policy_reach_free(reach);
	while ((own = named_policies_pop(&named)))
		XFREE(MTYPE_POLICY_NAMED, own);
	named_policies_fini(&named);
	darr_free(calls);
	darr_free(names);
	return ok;
}

/* Whether the pattern compiles as the daemon compiles it that has the list. */
static bool pattern_compiles(const char *pattern)
{
	struct policy_pattern_set *set;
	size_t bad;

	set = policy_pattern_set_new(&pattern, 1, &bad);
	policy_pattern_set_free(set);
	return set != NULL;
}

/* The expressions of list, one of the lists of /policy. */
static bool patterns_check(const struct lyd_node *list, char *errmsg, size_t errmsg_len)
{
	bool as_path = strmatch(LYD_NAME(list), "as-path-list");
	const struct lyd_node *child;
	const char *pattern, *reason;

	LY_LIST_FOR (lyd_child_no_keys(list), child) {
		if (as_path && strmatch(LYD_NAME(child), "entry")) {
			pattern = yang_dnode_get_string(child, "regular-expression");
			reason = bgp_as_path_regex_refusal(pattern);
		} else if (strmatch(LYD_NAME(child), "regular-expression")) {
			pattern = lyd_get_value(child);
			reason = pattern_compiles(pattern) ? NULL : "can't compile regexp";
		} else {
			continue;
		}
		if (!reason)
			continue;
		snprintfrr(errmsg, errmsg_len, "%s \"%s\": %s %s", LYD_NAME(list),
			   yang_dnode_get_string(list, "name"), reason, pattern);
		return false;
	}
	return true;
}

/* An alias of a community or of a large community, and the one value it stands for. */
PREDECL_HASH(alias_names);
PREDECL_HASH(alias_values);
struct alias {
	struct alias_names_item by_name;
	struct alias_values_item by_value;
	const char *name;
	bool large;
	/* three numbers, or one */
	uint8_t value[3 * sizeof(uint32_t)];
};

static int alias_name_cmp(const struct alias *a, const struct alias *b)
{
	return strcmp(a->name, b->name);
}

static uint32_t alias_name_hash(const struct alias *alias)
{
	return jhash(alias->name, strlen(alias->name), 0x616c6e61);
}

DECLARE_HASH(alias_names, struct alias, by_name, alias_name_cmp, alias_name_hash);

static int alias_value_cmp(const struct alias *a, const struct alias *b)
{
	return numcmp(a->large, b->large) ?: memcmp(a->value, b->value, sizeof(a->value));
}

static uint32_t alias_value_hash(const struct alias *alias)
{
	return jhash(alias->value, sizeof(alias->value), alias->large);
}

DECLARE_HASH(alias_values, struct alias, by_value, alias_value_cmp, alias_value_hash);

static struct alias *alias_new(const struct lyd_node *entry)
{
	struct alias *alias = XCALLOC(MTYPE_POLICY_ALIAS, sizeof(*alias));
	struct policy_value_set *set;
	bool open;

	alias->name = yang_dnode_get_string(entry, "name");
	alias->large = strmatch(LYD_NAME(entry), "large-community-alias");
	set = policy_render_communities(policy_render_child(entry, "value"),
					alias->large ? POLICY_LARGE_COMMUNITIES
						     : POLICY_COMMUNITIES);
	/*
	 * The must of the container has exactly one value in it, also for an alias
	 * without a word of it (test_mgmt_policy, "one without a value is refused").
	 */
	memcpy(alias->value, policy_value_set_member(set, 0, &open),
	       alias->large ? sizeof(alias->value) : sizeof(uint32_t));
	policy_value_set_free(set);
	return alias;
}

/*
 * A show prints the alias in the place of the community. So an alias does not
 * read as a community, stands for one of either kind, and a community has one.
 */
static bool alias_check(struct alias *alias, struct alias_names_head *names,
			struct alias_values_head *values, char *errmsg, size_t errmsg_len)
{
	const struct alias *first;

	if (community_alias_name_reads_as_community(alias->name)) {
		snprintfrr(errmsg, errmsg_len, COMMUNITY_ALIAS_READS_AS_COMMUNITY, alias->name);
		return false;
	}
	/* two of one kind have two names: the name is the key of the list */
	if (alias_names_find(names, alias)) {
		snprintfrr(errmsg, errmsg_len,
			   "The alias %s names a community and a large community", alias->name);
		return false;
	}
	first = alias_values_find(values, alias);
	if (first) {
		snprintfrr(errmsg, errmsg_len, "The aliases %s and %s name one community",
			   first->name, alias->name);
		return false;
	}
	return true;
}

static bool aliases_check(const struct lyd_node *policy, char *errmsg, size_t errmsg_len)
{
	struct alias_values_head values;
	struct alias_names_head names;
	const struct lyd_node *entry;
	struct alias *alias;
	bool ok = true;

	alias_names_init(&names);
	alias_values_init(&values);
	LY_LIST_FOR (lyd_child(policy), entry) {
		if (!strmatch(LYD_NAME(entry), "community-alias") &&
		    !strmatch(LYD_NAME(entry), "large-community-alias"))
			continue;
		alias = alias_new(entry);
		ok = alias_check(alias, &names, &values, errmsg, errmsg_len);
		if (!ok) {
			XFREE(MTYPE_POLICY_ALIAS, alias);
			break;
		}
		alias_names_add(&names, alias);
		alias_values_add(&values, alias);
	}
	while (alias_values_pop(&values))
		;
	while ((alias = alias_names_pop(&names)))
		XFREE(MTYPE_POLICY_ALIAS, alias);
	alias_values_fini(&values);
	alias_names_fini(&names);
	return ok;
}

static int policy_validate(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *policy, *list;

	policy = candidate->dnode ? yang_dnode_get(candidate->dnode, "/frr-policy:policy") : NULL;
	if (policy) {
		LY_LIST_FOR (lyd_child(policy), list)
			if (!patterns_check(list, errmsg, errmsg_len))
				return NB_ERR_VALIDATION;
		if (!aliases_check(policy, errmsg, errmsg_len) ||
		    !calls_check(policy, errmsg, errmsg_len))
			return NB_ERR_VALIDATION;
	}
	if (!mgmt_policy_bindings_check(candidate->dnode, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;
	return NB_OK;
}

static const char *const policy_validate_on[] = {
	"/frr-vrf:vrf", "/frr-bgp:bgp", "/frr-router:router", "/frr-isisd:isis", NULL,
};

const struct frr_yang_module_info frr_policy_cli_info = {
	.name = "frr-policy",
	.ignore_cfg_cbs = true,
	.validate_candidate = policy_validate,
	.validate_on = policy_validate_on,
	.nodes = { { .xpath = NULL } },
};
