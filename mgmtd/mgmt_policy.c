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
#include "policy_statement.h"
#include "printfrr.h"
#include "typesafe.h"
#include "yang.h"

#include "bgpd/bgp_regex.h"
#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_policy.h"
#include "mgmtd/mgmt_policy_bindings.h"

DEFINE_MTYPE_STATIC(MGMTD, POLICY_NAMED, "Policy by its name");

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

static int policy_validate(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			   char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *policy, *list;

	policy = candidate->dnode ? yang_dnode_get(candidate->dnode, "/frr-policy:policy") : NULL;
	if (policy) {
		LY_LIST_FOR (lyd_child(policy), list)
			if (!patterns_check(list, errmsg, errmsg_len))
				return NB_ERR_VALIDATION;
		if (!calls_check(policy, errmsg, errmsg_len))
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
