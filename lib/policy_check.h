// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether the place that names a chain of policy statements can apply all that
 * the chain asks and changes (frr-policy). A condition that is never true at a
 * place, and an action without an effect there, is refused with its name.
 *
 * The check reads the tree it is given and nothing else. One table says what a
 * place refuses, by leaf and by address family (policy_check_leaf()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_CHECK_H
#define _FRR_POLICY_CHECK_H

#include "yang.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A place that names a chain. */
enum policy_place {
	POLICY_PLACE_IMPORT,
	POLICY_PLACE_EXPORT,
	POLICY_PLACE_UNSUPPRESS,
	POLICY_PLACE_ALLOW_OWN_AS,
	POLICY_PLACE_ADVERTISE,
	POLICY_PLACE_CONDITION,
	POLICY_PLACE_DEFAULT_ORIGINATE,
	POLICY_PLACE_RIB,
	POLICY_PLACE_NETWORK,
	POLICY_PLACE_VPN_STATIC,
	POLICY_PLACE_AGGREGATE,
	POLICY_PLACE_SUPPRESS,
	POLICY_PLACE_REDISTRIBUTE,
	POLICY_PLACE_LEAK_IMPORT,
	POLICY_PLACE_LEAK_EXPORT,
	POLICY_PLACE_SRV6_SID,
	POLICY_PLACE_TENANT_EXPORT,
	POLICY_PLACE_INSTALL_FILTER,
	POLICY_PLACE_NEXT_HOP_FILTER,
	POLICY_PLACE_KERNEL_IMPORT,
	/* the redistribution of ospfd, and its default route, which only asks for a route */
	POLICY_PLACE_OSPF_REDISTRIBUTE,
	POLICY_PLACE_OSPF_DEFAULT,
	/* those of ospf6d and isisd, the default route among them */
	POLICY_PLACE_OSPF6_REDISTRIBUTE,
	POLICY_PLACE_ISIS_REDISTRIBUTE,
	/* the joins, reports and announcements that pimd and pim6d take */
	POLICY_PLACE_MULTICAST_FILTER,
	POLICY_PLACE_END,
};

/* The address families, in the order of from/family. */
enum policy_family {
	POLICY_FAMILY_IPV4_UNICAST,
	POLICY_FAMILY_IPV6_UNICAST,
	POLICY_FAMILY_IPV4_MULTICAST,
	POLICY_FAMILY_IPV6_MULTICAST,
	POLICY_FAMILY_IPV4_LABELED,
	POLICY_FAMILY_IPV6_LABELED,
	POLICY_FAMILY_IPV4_VPN,
	POLICY_FAMILY_IPV6_VPN,
	POLICY_FAMILY_EVPN,
	POLICY_FAMILY_IPV4_FLOWSPEC,
	POLICY_FAMILY_IPV6_FLOWSPEC,
	POLICY_FAMILY_IPV4_UNREACHABILITY,
	POLICY_FAMILY_IPV6_UNREACHABILITY,
	POLICY_FAMILY_END,
};

struct policy_binding {
	enum policy_place place;
	enum policy_family family;
	/* what a refusal calls it, as the path of its leaf */
	const char *name;
	/* the neighbor is known to be of another AS */
	bool external;
};

/* The names of the schema, NULL past the end. */
extern const char *policy_place_name(enum policy_place place);
extern const char *policy_family_name(enum policy_family family);

/* Whether place exists for routes of family. */
extern bool policy_place_has_family(enum policy_place place, enum policy_family family);

/*
 * Why binding refuses the leaf at path ("from/evpn/l2vni", "action/metric/set"),
 * whatever its value is, NULL when it does not. The path has the names of the
 * data nodes below an entry.
 */
extern const char *policy_check_leaf(const struct policy_binding *binding, const char *path);

/*
 * Check the chain of count names for binding: its statements in the tree policy
 * (/frr-policy:policy) and each that one of their entries asks. False with the
 * place, the statement, the entry and the reason in errmsg. It names each policy
 * on the way: with names of the longest length up to 4 KB.
 *
 * A chain with an open end lets a route through to its end without a decision,
 * which rejects the route. It is refused at the routing table, the install
 * filter and the next hop filter, where a reject empties the kernel.
 */
extern bool policy_check_chain(const struct lyd_node *policy, const struct policy_binding *binding,
			       const char *const *chain, size_t count, char *errmsg,
			       size_t errmsg_len);

/* An action allow-own-as that is for the ASes of a list. */
struct policy_own_as_list {
	/* the statement with the action, and the name of the list */
	const char *statement;
	const char *list;
};

/*
 * Every one in a chain that policy_check_chain() has taken: of its statements and
 * of each that one of their entries asks, by an entry for the family of binding or
 * by a default action. The caller's to free (lib/darr.h), NULL for none. The names
 * are the tree's.
 */
extern struct policy_own_as_list *policy_check_own_as_lists(const struct lyd_node *policy,
							    const struct policy_binding *binding,
							    const char *const *chain, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_CHECK_H */
