// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The filters of pimd and pim6d, see pim_filter.h.
 * Copyright (C) 2021  David Lamparter for NetDEF, Inc.
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "filter.h"
#include "policy_chain.h"
#include "prefix.h"

#include "pimd.h"
#include "pim_addr.h"
#include "pim_filter.h"
#include "pim_policy_ask.h"
#include "pim_util.h"

void pim_filter_ref_fini(struct pim_filter_ref *ref)
{
	access_list_bind(&ref->alist, PIM_AFI, NULL);
	pim_filter_policy_bind(ref, NULL);
}

void pim_filter_policy_bind(struct pim_filter_ref *ref, const char *name)
{
	struct policy_chain *policy = policy_chain_hold_names(POLICY_STATEMENT, &name, !!name);

	policy_chain_release(ref->policy);
	ref->policy = policy;
}

/* The object of a policy: both addresses have their type. */
static void pim_sg_to_prefix(const pim_sgaddr *sg, struct prefix_sg *prefix)
{
	prefix->family = PIM_AF;

#if PIM_IPV == 4
	prefix->prefixlen = IPV4_MAX_BITLEN;
	prefix->src.ipa_type = IPADDR_V4;
	prefix->src.ipaddr_v4 = sg->src;
	prefix->grp.ipa_type = IPADDR_V4;
	prefix->grp.ipaddr_v4 = sg->grp;
#else
	prefix->prefixlen = IPV6_MAX_BITLEN;
	prefix->src.ipa_type = IPADDR_V6;
	prefix->src.ipaddr_v6 = sg->src;
	prefix->grp.ipa_type = IPADDR_V6;
	prefix->grp.ipaddr_v6 = sg->grp;
#endif
}

bool pim_filter_match(const struct pim_filter_ref *ref, const pim_sgaddr *sg,
		      struct interface *interface, struct interface *source_interface)
{
	struct prefix_sg object;

#if PIM_IPV == 4
	if (sg->grp.s_addr && !pim_is_group_224_4(sg->grp))
		return false;
	if (sg->src.s_addr && IPV4_CLASS_DE(ntohl(sg->src.s_addr)))
		return false;
#else
	if (sg->grp.s6_addr[0] && !pim_addr_is_multicast(sg->grp))
		return false;
	if (sg->src.s6_addr[0] && pim_addr_is_multicast(sg->src))
		return false;
#endif

	if (ref->alist) {
		enum filter_type result;
		struct prefix src, dst;

		pim_addr_to_prefix(&src, sg->src);
		pim_addr_to_prefix(&dst, sg->grp);
		result = access_list_apply_sadr(ref->alist, &src, &dst, NULL);
		if (result != FILTER_PERMIT)
			return false;
	}

	if (!ref->policy)
		return true;
	pim_sg_to_prefix(sg, &object);
	return pim_policy_ask_filter(ref->policy, &object, interface, source_interface);
}
