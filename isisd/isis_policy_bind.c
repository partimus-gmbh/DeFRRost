// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What isisd and fabricd name in /policy, see isis_policy_bind.h.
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

#include "isisd/isisd.h"
#include "isisd/isis_policy_bind.h"
#include "isisd/isis_redist.h"

void isis_policy_bind(struct policy_chain **policy, const char *name)
{
	struct policy_chain *held = *policy;

	/* the new hold first: the names can be the same */
	*policy = name ? policy_chain_hold_names(POLICY_STATEMENT, &name, 1) : NULL;
	policy_chain_release(held);
}

void isis_prefixes_bind(struct policy_config **prefixes, const char *name)
{
	struct policy_config *held = *prefixes;

	*prefixes = name ? policy_config_of(policy_object_hold_name(POLICY_PREFIXES, 0,
								    POLICY_SPACE_CONFIG, name))
			 : NULL;
	if (held)
		policy_object_release(&held->obj);
}

#ifdef FABRICD
bool isis_policy_binding_check(const struct lyd_node *tree, const struct isis_area *area,
			       int family, int type, const char *name, char *errmsg,
			       size_t errmsg_len)
{
	/* the words of the line and the name of an area, which a long one ends */
	char line[256];
	const struct policy_binding binding = {
		.place = POLICY_PLACE_ISIS_REDISTRIBUTE,
		.family = family == AF_INET ? POLICY_FAMILY_IPV4_UNICAST
					    : POLICY_FAMILY_IPV6_UNICAST,
		.name = line,
	};

	if (!tree ||
	    !yang_dnode_existsf(tree, "/frr-policy:policy/policy-statement[name=%pSX]", name))
		return true;
	snprintfrr(line, sizeof(line), "router openfabric %s, %s %s%s%s route-map", area->area_tag,
		   type == DEFAULT_ROUTE ? "default-information originate" : "redistribute",
		   family == AF_INET ? "ipv4" : "ipv6", type == DEFAULT_ROUTE ? "" : " ",
		   type == DEFAULT_ROUTE ? "" : zebra_route_string(type));
	return policy_check_chain(tree, &binding, &name, 1, errmsg, errmsg_len);
}

static bool area_vote(const struct lyd_node *tree, const struct isis_area *area, int protocol,
		      int type, char *errmsg, size_t errmsg_len)
{
	const struct isis_redist *redist;
	const struct listnode *node;
	const struct list *settings;

	for (int level = 0; level < ISIS_LEVELS; level++) {
		settings = area->redist_settings[protocol][type][level];
		if (!settings)
			continue;
		for (ALL_LIST_ELEMENTS_RO(settings, node, redist))
			if (redist->redist && redist->policy &&
			    !isis_policy_binding_check(tree, area,
						       afi_skt_for_redist_protocol(protocol), type,
						       redist->policy->text, errmsg, errmsg_len))
				return false;
	}
	return true;
}

bool isis_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct isis_area *area;
	struct isis *isis;

	frr_each (isis_instance_list, &im->isis, isis)
		frr_each (isis_area_list, &isis->area_list, area)
			for (int protocol = 0; protocol < REDIST_PROTOCOL_COUNT; protocol++)
				for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++)
					if (!area_vote(tree, area, protocol, type, errmsg,
						       errmsg_len))
						return false;
	return true;
}
#endif /* FABRICD */
