// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d ask the policies and the prefix lists of /policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_check.h"
#include "policy_config.h"
#include "policy_prefix_set.h"
#include "prefix.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_policy_ask.h"
#include "pimd/pim_policy_clauses.h"
#include "pimd/pim_util.h"

bool pim_policy_ask_filter(const struct policy_chain *chain, const struct prefix_sg *sg,
			   const struct interface *interface,
			   const struct interface *source_interface)
{
	/* a join has no prefix, its addresses are those of the object */
	const struct prefix prefix = { .family = PIM_AF };
	const struct pim_policy_object object = {
		.sg = sg,
		.interface = interface,
		.source_interface = source_interface,
	};
	const struct policy_route asked = {
		.family = PIM_IPV == 4 ? POLICY_FAMILY_IPV4_MULTICAST
				       : POLICY_FAMILY_IPV6_MULTICAST,
		.prefix = &prefix,
		.match = &object,
	};

	/* no condition would ever hold for an address without a type */
	assert(sg->src.ipa_type != IPADDR_NONE && sg->grp.ipa_type != IPADDR_NONE);
	return policy_chain_apply(chain, &asked, NULL);
}

void pim_policy_list_bind(struct policy_config **list, const char *name)
{
	struct policy_config *old = *list;

	/* the new one first: it can be the old one */
	*list = name ? policy_config_of(policy_object_hold_name(POLICY_PREFIXES, 0,
								POLICY_SPACE_CONFIG, name))
		     : NULL;
	if (old)
		policy_object_release(&old->obj);
}

static bool list_match(const struct policy_config *list, pim_addr addr, bool address)
{
	struct prefix host;

	pim_addr_to_prefix(&host, addr);
	return policy_prefix_set_match(list->prefixes.set, &host, address);
}

bool pim_policy_list_covers(const struct policy_config *list, pim_addr addr)
{
	return list_match(list, addr, true);
}

bool pim_policy_list_takes(const struct policy_config *list, pim_addr addr)
{
	return list_match(list, addr, false);
}

bool pim_policy_ask_dense(const struct policy_config *list, pim_addr group)
{
	return !list->obj.present || pim_policy_list_covers(list, group);
}

bool pim_policy_ask_ranges(struct policy_prefix_set *ranges, const struct prefix *group,
			   uint8_t *length)
{
	struct policy_prefix_entry entry;
	uint32_t decider;

	/* it counts the hit */
	if (!policy_prefix_set_match(ranges, group, true))
		return false;
	decider = policy_prefix_set_decider(ranges, group, true);
	/* ordered ranges take every group while there is none */
	if (decider == POLICY_PREFIX_NONE)
		return false;
	policy_prefix_set_entry(ranges, decider, &entry);
	*length = entry.prefix.prefixlen;
	return true;
}

bool pim_policy_ask_rp(const struct policy_config *list, const struct prefix *group,
		       uint8_t *length)
{
	return pim_policy_ask_ranges(list->prefixes.set, group, length);
}

#if PIM_IPV == 4
uint8_t pim_policy_candidate_groups(const struct policy_config *list, struct autorp_pkt_grp *groups)
{
	const struct policy_prefix_set *set = list->prefixes.set;
	uint32_t count = policy_prefix_set_count_afi(set, AFI_IP);
	struct policy_prefix_entry entry;
	unsigned int written = 0;

	/* all groups are 224.0.0.0/4. A prefix has an entry for each type, one behind the other */
	for (unsigned int length = IPV4_MAX_BITLEN; length >= 4; length--) {
		const struct autorp_pkt_grp *last = NULL;

		for (uint32_t i = 0; i < count; i++) {
			policy_prefix_set_entry(set, i, &entry);
			if (entry.prefix.prefixlen != length ||
			    !pim_addr_is_multicast(entry.prefix.u.prefix4))
				continue;
			if (last && last->addr == entry.prefix.u.prefix4.s_addr)
				continue;
			if (written == PIM_POLICY_CANDIDATE_GROUPS)
				return written;
			/* every entry of a configured list is a permit, so no group is a negative prefix */
			groups[written] = (struct autorp_pkt_grp){
				.masklen = length,
				.addr = entry.prefix.u.prefix4.s_addr,
			};
			last = &groups[written++];
		}
	}
	return written;
}
#else
bool pim_policy_refuses_embedded_rp(const struct policy_config *list, pim_addr group)
{
	return list->obj.present && !pim_policy_list_covers(list, group);
}
#endif
