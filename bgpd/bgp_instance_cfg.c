// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the instance area, see bgp_instance_cfg.h. The
 * bodies of the setters are the ones of the classic CLI handlers: the
 * same order of side effects, the same result when the value is already
 * set.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"

/* A flag of the instance, nothing else. */

enum bgp_cfg_result bgp_instance_ebgp_requires_policy_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_ebgp_requires_policy_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_disable_eor_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_GR_DISABLE_EOR);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_gr_disable_eor_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_GR_DISABLE_EOR);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_external_failover_set(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_fast_external_failover_unset(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_log_neighbor_changes_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_log_neighbor_changes_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_hostname_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_SHOW_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_hostname_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_SHOW_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_nexthop_hostname_set(struct bgp *bgp)
{
	SET_FLAG(bgp->flags, BGP_FLAG_SHOW_NEXTHOP_HOSTNAME);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_instance_show_nexthop_hostname_unset(struct bgp *bgp)
{
	UNSET_FLAG(bgp->flags, BGP_FLAG_SHOW_NEXTHOP_HOSTNAME);
	return BGP_CFG_OK;
}
