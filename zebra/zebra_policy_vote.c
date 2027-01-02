// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra refuses of a configuration with policies (zebra_policy_vote.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "ipaddr.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "system_model.h"
#include "yang.h"

#include "zebra/zebra_policy_vote.h"

static const struct lyd_node *child_named(const struct lyd_node *parent, const char *name)
{
	const struct lyd_node *child;

	LY_LIST_FOR (parent ? lyd_child(parent) : NULL, child)
		if (strmatch(child->schema->name, name))
			return child;
	return NULL;
}

/* The source address that action gives a route, NULL without one or for one that it may have. */
static const char *reserved_source(const struct lyd_node *action)
{
	const struct lyd_node *leaf = child_named(action, "source-address");
	struct ipaddr address;
	in_addr_t ip;

	if (!leaf || str2ipaddr(lyd_get_value(leaf), &address) || !IS_IPADDR_V4(&address))
		return NULL;
	ip = ntohl(address.ipaddr_v4.s_addr);
	return IPV4_NET127(ip) || IPV4_CLASS_D(ip) ? lyd_get_value(leaf) : NULL;
}

/* The first one of the statement, and in entry the entry of it, NULL for the default action. */
static const char *statement_reserved_source(const struct lyd_node *statement, const char **entry)
{
	const struct lyd_node *child;
	const char *address;

	LY_LIST_FOR (lyd_child(statement), child) {
		if (!strmatch(child->schema->name, "entry"))
			continue;
		address = reserved_source(child_named(child, "action"));
		if (!address)
			continue;
		*entry = lyd_get_value(child_named(child, "name"));
		return address;
	}
	*entry = NULL;
	return reserved_source(child_named(statement, "default-action"));
}

bool zebra_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *policy = tree ? yang_dnode_get(tree, "/frr-policy:policy") : NULL;
	const struct lyd_node *statement;
	const char *address = NULL, *entry = NULL;

	if (!policy || system_allow_reserved_ranges(tree))
		return true;
	LY_LIST_FOR (lyd_child(policy), statement) {
		if (strmatch(statement->schema->name, "policy-statement"))
			address = statement_reserved_source(statement, &entry);
		if (address)
			break;
	}
	if (!address)
		return true;
	snprintfrr(errmsg, errmsg_len,
		   "policy \"%s\", %s%s%s: no packet can have the source address %s. Give another one, or set system allow-reserved-ranges true.",
		   lyd_get_value(child_named(statement, "name")),
		   entry ? "entry \"" : "default-action", entry ? entry : "", entry ? "\"" : "",
		   address);
	/* what was committed while zebra was away is taken, a refusal would keep all of it away */
	if (nb_runtime_check(nb_validate_candidate_context(), false) == NB_RUNTIME_REFUSE)
		return false;
	zlog_warn("%s", errmsg);
	return true;
}
