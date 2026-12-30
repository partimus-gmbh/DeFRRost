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
#include "pimd/pim_nb.h"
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

bool pim_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	struct vote vote = { .errmsg = errmsg, .errmsg_len = errmsg_len };

	for (size_t i = 0; i < array_size(bindings) && !vote.refused; i++)
		yang_dnode_iterate(binding_vote, &vote, tree, "%s", bindings[i]);
	return !vote.refused;
}
