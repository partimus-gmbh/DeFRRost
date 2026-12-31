// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the lines of ospfd name in /policy, see ospf_policy_bind.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "linklist.h"
#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "printfrr.h"
#include "yang.h"
#include "zclient.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_policy_bind.h"
#include "ospfd/ospf_zebra.h"

void ospf_policy_bind(struct policy_chain **policy, const char *name)
{
	struct policy_chain *held = *policy;

	/* the new hold first: the names can be the same */
	*policy = name ? policy_chain_hold_names(POLICY_STATEMENT, &name, 1) : NULL;
	policy_chain_release(held);
}

void ospf_prefixes_bind(struct policy_config **prefixes, const char *name)
{
	struct policy_config *held = *prefixes;

	*prefixes = name ? policy_config_of(policy_object_hold_name(POLICY_PREFIXES, 0,
								    POLICY_SPACE_CONFIG, name))
			 : NULL;
	if (held)
		policy_object_release(&held->obj);
}

/* The line of a redistribution, as a refusal names it. */
static void binding_name(char *buf, size_t size, const struct ospf *ospf, int type,
			 unsigned short instance)
{
	ssize_t len = snprintfrr(buf, size, "router ospf");

	if (ospf->instance)
		len += snprintfrr(buf + len, size - len, " %u", ospf->instance);
	if (ospf->name && !strmatch(ospf->name, VRF_DEFAULT_NAME))
		len += snprintfrr(buf + len, size - len, " vrf %s", ospf->name);
	if (type == DEFAULT_ROUTE)
		len += snprintfrr(buf + len, size - len, ", default-information originate");
	else
		len += snprintfrr(buf + len, size - len, ", redistribute %s",
				  zebra_route_string(type));
	if (instance)
		len += snprintfrr(buf + len, size - len, " %u", instance);
	snprintfrr(buf + len, size - len, " route-map");
}

bool ospf_policy_binding_check(const struct lyd_node *tree, const struct ospf *ospf, int type,
			       unsigned short instance, const char *name, char *errmsg,
			       size_t errmsg_len)
{
	/* the words of the line, two numbers and the name of a VRF */
	char line[128 + VRF_NAMSIZ];
	const struct policy_binding binding = {
		.place = type == DEFAULT_ROUTE ? POLICY_PLACE_OSPF_DEFAULT
					       : POLICY_PLACE_OSPF_REDISTRIBUTE,
		.family = POLICY_FAMILY_IPV4_UNICAST,
		.name = line,
	};

	if (!tree ||
	    !yang_dnode_existsf(tree, "/frr-policy:policy/policy-statement[name=%pSX]", name))
		return true;
	binding_name(line, sizeof(line), ospf, type, instance);
	return policy_check_chain(tree, &binding, &name, 1, errmsg, errmsg_len);
}

bool ospf_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	const struct ospf_redist *red;
	const struct listnode *node;
	const struct listnode *inst;
	const struct ospf *ospf;

	for (ALL_LIST_ELEMENTS_RO(om->ospf, inst, ospf))
		for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
			if (!ospf->redist[type])
				continue;
			for (ALL_LIST_ELEMENTS_RO(ospf->redist[type], node, red))
				if (red->policy &&
				    !ospf_policy_binding_check(tree, ospf, type, red->instance,
							       red->policy->text, errmsg,
							       errmsg_len))
					return false;
		}
	return true;
}
