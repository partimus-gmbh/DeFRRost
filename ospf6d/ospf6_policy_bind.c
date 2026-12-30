// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the lines of ospf6d name in /policy, see ospf6_policy_bind.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "linklist.h"
#include "policy_check.h"
#include "printfrr.h"
#include "yang.h"
#include "zclient.h"

#include "ospf6_proto.h"
#include "ospf6_lsa.h"
#include "ospf6_route.h"
#include "ospf6_zebra.h"
#include "ospf6_top.h"
#include "ospf6d.h"
#include "ospf6_asbr.h"
#include "ospf6_policy_bind.h"

bool ospf6_policy_binding_check(const struct lyd_node *tree, const struct ospf6 *ospf6, int type,
				const char *name, char *errmsg, size_t errmsg_len)
{
	const bool in_vrf = ospf6->name && !strmatch(ospf6->name, VRF_DEFAULT_NAME);
	/* the words of the line and the name of a VRF */
	char line[128 + VRF_NAMSIZ];
	const struct policy_binding binding = {
		.place = POLICY_PLACE_OSPF6_REDISTRIBUTE,
		.family = POLICY_FAMILY_IPV6_UNICAST,
		.name = line,
	};

	if (!tree ||
	    !yang_dnode_existsf(tree, "/frr-policy:policy/policy-statement[name=%pSX]", name))
		return true;
	snprintfrr(line, sizeof(line), "router ospf6%s%s, %s%s route-map", in_vrf ? " vrf " : "",
		   in_vrf ? ospf6->name : "",
		   type == DEFAULT_ROUTE ? "default-information originate" : "redistribute ",
		   type == DEFAULT_ROUTE ? "" : zebra_route_string(type));
	return policy_check_chain(tree, &binding, &name, 1, errmsg, errmsg_len);
}

bool ospf6_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct ospf6_redist *red;
	const struct listnode *node;
	struct ospf6 *ospf6;

	for (ALL_LIST_ELEMENTS_RO(om6->ospf6, node, ospf6))
		for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
			red = ospf6_redist_lookup(ospf6, type, 0);
			if (red && ROUTEMAP_NAME(red) &&
			    !ospf6_policy_binding_check(tree, ospf6, type, ROUTEMAP_NAME(red),
							errmsg, errmsg_len))
				return false;
		}
	return true;
}
