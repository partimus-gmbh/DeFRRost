// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IP SSM ranges for FRR
 * Copyright (C) 2017 Cumulus Networks, Inc.
 */
#ifndef PIM_SSM_H
#define PIM_SSM_H

#define PIM_SSM_STANDARD_RANGE "232.0.0.0/8"
#define PIM6_SSM_STANDARD_RANGE "FF30::/32"

struct pim_instance;

/* SSM error codes */
enum pim_ssm_err {
	PIM_SSM_ERR_NONE = 0,
	PIM_SSM_ERR_NO_VRF = -1,
	PIM_SSM_ERR_DUP = -2,
};

struct pim_ssm {
	/* The list of the group ranges, held also while nothing defines it. NULL: the standard range */
	struct policy_config *plist;
};

/* What counts as SSM can be another range now. */
void pim_ssm_range_reevaluate(struct pim_instance *pim);
extern int pim_is_grp_ssm(struct pim_instance *pim, pim_addr group_addr);
/*
 * A (*,G) of a group in the range of SSM: members and static groups have no channel,
 * no output and no join of a proxy for it. All who make one of them ask here.
 */
extern bool pim_is_star_g_ssm(struct pim_instance *pim, const pim_sgaddr *sg);
int pim_ssm_range_set(struct pim_instance *pim, vrf_id_t vrf_id,
		      const char *plist_name);
void pim_ssm_init(struct pim_instance *pim);
void pim_ssm_terminate(struct pim_instance *pim);
#endif
