// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the prefix lists and policies that a commit
 * changed.
 *
 * These bindings have a state that was made from their list and follows it: the
 * groups of an RP, the SSM range, the range of dense mode, the groups that stay
 * on the shared tree, the addresses of an RPF lookup mode, the groups that a
 * candidate RP announces, and those that have an embedded RP. The groups that a
 * proxy interface joined follow its policy. The other lists and policies are
 * asked for each packet, and what they refuse from then on ages out.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_chain.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_dm.h"
#include "pimd/pim_iface.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_nht.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"

/* The commit changed the list of a binding. NULL is no binding. */
static bool touched(const struct policy_config *list)
{
	return list && policy_release_touched(&list->obj);
}

static bool rp_touched(const struct pim_instance *pim)
{
	const struct rp_info *rp_info;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info))
		if (touched(rp_info->plist))
			return true;
	return false;
}

#if PIM_IPV == 4
static bool candidate_touched(struct pim_instance *pim)
{
	struct pim_autorp_rp *rp;

	if (!pim->autorp)
		return false;
	frr_each (pim_autorp_rp, &pim->autorp->candidate_rp_list, rp)
		if (touched(rp->plist))
			return true;
	return false;
}
#endif

/* The commit changed what the filter of the proxy says, also by a list that its policy names. */
static bool proxy_touched(const struct pim_interface *pim_ifp)
{
	const struct policy_chain *policy = pim_ifp->gm_proxy_filter.policy;

	return pim_ifp->gm_proxy && policy && policy_release_touched(policy->policies[0]);
}

static void pim_policy_step(void)
{
	struct pim_instance *pim;
	struct interface *ifp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		pim = vrf->info;
		if (!pim)
			continue;

		if (rp_touched(pim))
			pim_rp_refresh_group_to_rp_mapping(pim);
		if (touched(pim->ssm_info->plist))
			pim_ssm_range_reevaluate(pim);
		if (touched(pim->dm_info->plist))
			pim_dm_range_reevaluate(pim);
		if (touched(pim->spt.plist))
			pim_upstream_spt_reevaluate(pim);
		if (pim_lookup_mode_any(pim, touched))
			pim_lookup_mode_reevaluate(pim);
#if PIM_IPV == 4
		if (candidate_touched(pim))
			pim_autorp_new_announcement(pim);
#else
		if (touched(pim->embedded_rp.group_list))
			pim_embedded_rp_reevaluate(pim);
#endif
		FOR_ALL_INTERFACES (vrf, ifp)
			if (ifp->info && proxy_touched(ifp->info))
				pim_if_gm_proxy_reevaluate(ifp);
	}
}

void pim_policy_step_init(void)
{
	policy_hold_step_set(pim_policy_step);
}

void pim_policy_step_finish(void)
{
	policy_hold_step_set(NULL);
}
