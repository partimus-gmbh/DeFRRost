// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the prefix lists that a commit changed.
 *
 * Four kinds of bindings have a state that was made from their list: the
 * groups of an RP, the SSM range, the groups that stay on the shared tree, and
 * the groups that a candidate RP announces. The range of dense mode has such a
 * state too, which a change of its list leaves as it is. Every other binding,
 * and every filter with a route-map, is asked anew for each packet.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "plist.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"

/* The commit changed the list of a binding. NULL is no binding. */
static bool touched(const struct prefix_list *plist)
{
	return plist && policy_release_touched(prefix_list_object(plist));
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

static void pim_policy_step(void)
{
	struct pim_instance *pim;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		pim = vrf->info;
		if (!pim)
			continue;

		if (rp_touched(pim))
			pim_rp_refresh_group_to_rp_mapping(pim);
		if (touched(pim->ssm_info->plist))
			pim_ssm_range_reevaluate(pim);
		if (touched(pim->spt.plist))
			pim_upstream_remove_lhr_star_pimreg(pim, pim->spt.plist);
#if PIM_IPV == 4
		if (candidate_touched(pim))
			pim_autorp_new_announcement(pim);
#endif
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
