// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the filters of pimd and pim6d name, see pim_policy_bind.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "policy_check.h"
#include "yang.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_nb.h"
#include "pimd/pim_policy_ask.h"
#include "pimd/pim_policy_bind.h"

/* Of the family of the daemon alone: the other one is that of the other daemon. */
static const char *const bindings[] = {
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-pim:pim/address-family[address-family='" FRR_PIM_AF_XPATH_VAL
	"']/pim-join-policy",
	"/frr-interface:lib/interface/frr-gmp:gmp/address-family[address-family='" FRR_PIM_AF_XPATH_VAL
	"']/policy",
	"/frr-interface:lib/interface/frr-gmp:gmp/address-family[address-family='" FRR_PIM_AF_XPATH_VAL
	"']/proxy-policy",
};

struct vote {
	char *errmsg;
	size_t errmsg_len;
	bool refused;
};

bool pim_policy_binding_check(const struct lyd_node *leaf, char *errmsg, size_t errmsg_len)
{
	const char *name = yang_dnode_get_string(leaf, NULL);
	char path[XPATH_MAXLEN];
	const struct policy_binding binding = {
		.place = POLICY_PLACE_MULTICAST_FILTER,
		.family = PIM_IPV == 4 ? POLICY_FAMILY_IPV4_MULTICAST
				       : POLICY_FAMILY_IPV6_MULTICAST,
		.name = path,
	};

	if (!yang_dnode_existsf(leaf, "/frr-policy:policy/policy-statement[name=%pSX]", name))
		return true;
	yang_dnode_get_path(leaf, path, sizeof(path));
	return policy_check_chain(leaf, &binding, &name, 1, errmsg, errmsg_len);
}

static int binding_vote(const struct lyd_node *leaf, void *arg)
{
	struct vote *vote = arg;

	if (pim_policy_binding_check(leaf, vote->errmsg, vote->errmsg_len))
		return YANG_ITER_CONTINUE;
	vote->refused = true;
	return YANG_ITER_STOP;
}

#if PIM_IPV == 4
/* The groups of a list that a candidate is announced with, as pim_policy_candidate_groups(). */
struct list_groups {
	struct prefix_ipv4 *groups;
	uint32_t count;
};

static int list_group_cmp(const void *a, const void *b)
{
	return prefix_cmp(a, b);
}

static int list_group_add(const struct lyd_node *entry, void *arg)
{
	struct list_groups *list = arg;
	struct prefix prefix;

	yang_dnode_get_prefix(&prefix, entry, "ip-prefix");
	if (prefix.family == AF_INET && prefix.prefixlen >= 4 &&
	    IN_MULTICAST(ntohl(prefix.u.prefix4.s_addr)))
		prefix_copy(&list->groups[list->count++], &prefix);
	return YANG_ITER_CONTINUE;
}

static uint32_t list_groups_count(const struct lyd_node *tree, const char *name)
{
	struct list_groups list = {};
	uint32_t entries, count = 0;

	entries = yang_dnode_count(tree, "/frr-policy:policy/prefix-list[name=%pSX]/prefix", name);
	if (!entries)
		return 0;
	list.groups = XCALLOC(MTYPE_TMP, entries * sizeof(*list.groups));
	yang_dnode_iterate(list_group_add, &list, tree,
			   "/frr-policy:policy/prefix-list[name=%pSX]/prefix", name);
	/* a prefix is there once for each type */
	qsort(list.groups, list.count, sizeof(*list.groups), list_group_cmp);
	for (uint32_t i = 0; i < list.count; i++)
		if (!i || list_group_cmp(&list.groups[i - 1], &list.groups[i]))
			count++;
	XFREE(MTYPE_TMP, list.groups);
	return count;
}

struct candidates {
	uint32_t rps;
	size_t length;
	char *errmsg;
	size_t errmsg_len;
	bool refused;
};

static int candidate_count(const struct lyd_node *candidate, void *arg)
{
	struct candidates *candidates = arg;
	const char *list;
	uint32_t groups = 0;

	if (yang_dnode_exists(candidate, "group")) {
		groups = 1;
	} else if (yang_dnode_exists(candidate, "prefix-list")) {
		list = yang_dnode_get_string(candidate, "prefix-list");
		groups = list_groups_count(candidate, list);
		if (groups > PIM_POLICY_CANDIDATE_GROUPS) {
			snprintfrr(candidates->errmsg, candidates->errmsg_len,
				   "candidate RP %s: prefix-list %s has %u groups, an Auto-RP message has room for %u of an RP",
				   yang_dnode_get_string(candidate, "rp-address"), list, groups,
				   PIM_POLICY_CANDIDATE_GROUPS);
			candidates->refused = true;
			return YANG_ITER_STOP;
		}
	}
	/* one without a group is not announced */
	if (groups) {
		candidates->rps++;
		candidates->length += AUTORP_RPLEN + groups * AUTORP_GRPLEN;
	}
	return YANG_ITER_CONTINUE;
}

bool pim_autorp_candidates_check(const struct lyd_node *autorp, char *errmsg, size_t errmsg_len)
{
	struct candidates candidates = {
		.length = AUTORP_HDRLEN,
		.errmsg = errmsg,
		.errmsg_len = errmsg_len,
	};

	yang_dnode_iterate(candidate_count, &candidates, autorp, "./candidate-rp-list");
	if (candidates.refused)
		return false;
	if (candidates.rps > PIM_AUTORP_MAX_RPS) {
		snprintfrr(errmsg, errmsg_len,
			   "%u candidate RPs, an Auto-RP message has room for %u", candidates.rps,
			   PIM_AUTORP_MAX_RPS);
		return false;
	}
	if (candidates.length > PIM_AUTORP_MAX_MESSAGE) {
		snprintfrr(errmsg, errmsg_len,
			   "the candidate RPs and their groups take %zu bytes, an Auto-RP message has room for %u",
			   candidates.length, PIM_AUTORP_MAX_MESSAGE);
		return false;
	}
	return true;
}
#endif

bool pim_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct vote vote = { .errmsg = errmsg, .errmsg_len = errmsg_len };

	for (size_t i = 0; i < array_size(bindings) && !vote.refused; i++)
		yang_dnode_iterate(binding_vote, &vote, tree, "%s", bindings[i]);
	return !vote.refused;
}
