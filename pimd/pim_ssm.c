// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IP SSM ranges for FRR
 * Copyright (C) 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include <lib/linklist.h>
#include <lib/prefix.h>
#include <lib/vty.h>
#include <lib/vrf.h>
#include <lib/policy_config.h>
#include <lib/lib_errors.h>

#include "pimd.h"
#include "pim_instance.h"
#include "pim_ssm.h"
#include "pim_dm.h"
#include "pim_igmp.h"
#include "pim_ifchannel.h"
#include "pim_iface.h"
#include "pim6_mld.h"
#include "pim_policy_ask.h"

void pim_ssm_range_reevaluate(struct pim_instance *pim)
{
	struct interface *ifp;

	/* 1. Setup register state for (S,G) entries if G has changed from SSM
	 * to
	 *    ASM.
	 * 2. check existing (*,G) IGMP and MLD registrations to see if they are
	 * still ASM. if they are now SSM delete them.
	 * 3. Allow channel setup for the (*,G) members if G is now ASM, those
	 *    of static groups too
	 * 4. I could tear down all (*,G), (S,G,rpt) states. But that is an
	 * unnecessary sladge hammer and may not be particularly useful as it is
	 * likely the SPT switchover has already happened for flows along such
	 * RPTs.
	 * As for the RPT states it seems that the best thing to do is let them
	 * age
	 * out gracefully. As long as the FHR and LHR do the right thing RPTs
	 * will
	 * disappear in time for SSM groups.
	 */
	pim_dm_flows_reevaluate(pim);
	pim_upstream_register_reevaluate(pim);
#if PIM_IPV == 4
	igmp_source_forward_reevaluate_all(pim);
#else
	gm_ssm_range_reevaluate(pim);
#endif
	pim_ifchannel_ssm_reevaluate(pim);
	/* a static group of an interface without PIM, or with another DR, has a proxy alone */
	FOR_ALL_INTERFACES (pim->vrf, ifp)
		pim_if_gm_proxy_reevaluate(ifp);
}

int pim_is_grp_ssm(struct pim_instance *pim, pim_addr group_addr)
{
	const struct policy_config *plist = pim->ssm_info->plist;

	return plist ? pim_policy_list_covers(plist, group_addr) : pim_addr_ssm(group_addr);
}

bool pim_is_star_g_ssm(struct pim_instance *pim, const pim_sgaddr *sg)
{
	return pim_addr_is_any(sg->src) && pim_is_grp_ssm(pim, sg->grp);
}

int pim_ssm_range_set(struct pim_instance *pim, vrf_id_t vrf_id,
		      const char *plist_name)
{
	struct pim_ssm *ssm;
	int change = 0;

	if (vrf_id != pim->vrf->vrf_id)
		return PIM_SSM_ERR_NO_VRF;

	ssm = pim->ssm_info;
	if (plist_name) {
		if (ssm->plist && strmatch(ssm->plist->obj.name, plist_name))
			return PIM_SSM_ERR_DUP;
		change = 1;
	} else if (ssm->plist) {
		change = 1;
	}
	pim_policy_list_bind(&ssm->plist, plist_name);

	if (change)
		pim_ssm_range_reevaluate(pim);

	return PIM_SSM_ERR_NONE;
}

void pim_ssm_init(struct pim_instance *pim)
{
	struct pim_ssm *ssm;

	ssm = XCALLOC(MTYPE_PIM_SSM_INFO, sizeof(*ssm));
	pim->ssm_info = ssm;
}

void pim_ssm_terminate(struct pim_instance *pim)
{
	if (pim->ssm_info) {
		pim_policy_list_bind(&pim->ssm_info->plist, NULL);
		XFREE(MTYPE_PIM_SSM_INFO, pim->ssm_info);
	}
}
