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
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"

static bool is_name_of(const char *name, struct prefix_list *plist)
{
	return name && strmatch(name, prefix_list_name(plist));
}

static bool rp_has_list(const struct pim_instance *pim, const struct prefix_list *plist)
{
	const struct rp_info *rp_info;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info))
		if (rp_info->plist == plist)
			return true;
	return false;
}

#if PIM_IPV == 4
static bool candidate_has_list(struct pim_instance *pim, const struct prefix_list *plist)
{
	struct pim_autorp_rp *rp;

	if (!pim->autorp)
		return false;
	frr_each (pim_autorp_rp, &pim->autorp->candidate_rp_list, rp)
		if (rp->plist == plist)
			return true;
	return false;
}
#endif

static void list_changed(struct prefix_list *plist)
{
	struct pim_instance *pim;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		pim = vrf->info;
		if (!pim)
			continue;

		if (rp_has_list(pim, plist))
			pim_rp_refresh_group_to_rp_mapping(pim);
		if (is_name_of(pim->ssm_info->plist_name, plist))
			pim_ssm_range_reevaluate(pim);
		if (is_name_of(pim->spt.plist, plist))
			pim_upstream_remove_lhr_star_pimreg(pim, pim->spt.plist);
#if PIM_IPV == 4
		if (candidate_has_list(pim, plist))
			pim_autorp_new_announcement(pim);
#endif
	}
}

void pim_policy_step_init(void)
{
	prefix_list_add_hook(list_changed);
	prefix_list_delete_hook(list_changed);
}

void pim_policy_step_finish(void)
{
	prefix_list_add_hook(NULL);
	prefix_list_delete_hook(NULL);
}
