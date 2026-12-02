// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area, see bgp_vpn_cfg.h. The bodies are the
 * ones of the classic CLI handlers: same texts, same order of side
 * effects, the same result when the value is already set.
 */

#include <zebra.h>

#include "memory.h"
#include "routemap.h"

#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

enum bgp_cfg_result bgp_vpn_leak_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
					   size_t msg_len)
{
	if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_IMPORT) ||
	    CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_VRF_EXPORT)) {
		bgp_cfg_msg(msg, msg_len,
			    "%% error: Please unconfigure import vrf commands before using vpn commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vrf_import_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
					     size_t msg_len)
{
	if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
	    CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT)) {
		bgp_cfg_msg(msg, msg_len,
			    "%% error: Please unconfigure vpn to vrf commands before using import vrf commands\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rd_export_set_check(const struct bgp *bgp, afi_t afi, char *msg,
						size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
}

enum bgp_cfg_result bgp_vpn_rd_export_set(struct bgp *bgp, afi_t afi, const char *rd_str,
					  const struct prefix_rd *prd)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	/* The same RD again: the routes stay un-exported, as before. */
	if (bgp->vpn_policy[afi].tovpn_rd_pretty &&
	    strmatch(rd_str, bgp->vpn_policy[afi].tovpn_rd_pretty))
		return BGP_CFG_OK;

	bgp_route_distinguisher_update_call(bgp, afi, true);
	if (bgp->vpn_policy[afi].tovpn_rd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp->vpn_policy[afi].tovpn_rd_pretty);
	bgp->vpn_policy[afi].tovpn_rd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_str);
	bgp->vpn_policy[afi].tovpn_rd = *prd;
	SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	SET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
	bgp_route_distinguisher_update_call(bgp, afi, false);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi, char *msg,
						  size_t msg_len)
{
	return bgp_vpn_leak_cfg_check(bgp, afi, msg, msg_len);
}

enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi, bool rd_given)
{
	/*
	 * pre-change: un-export vpn routes (vpn->vrf routes unaffected)
	 */
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	if (!bgp->vpn_policy[afi].tovpn_rd_pretty && !rd_given)
		return BGP_CFG_OK;

	bgp_route_distinguisher_update_call(bgp, afi, true);
	XFREE(MTYPE_BGP_NAME, bgp->vpn_policy[afi].tovpn_rd_pretty);
	bgp->vpn_policy[afi].tovpn_rd_pretty = NULL;
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET);
	UNSET_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_CLI_SET);
	bgp_route_distinguisher_update_call(bgp, afi, false);

	/* post-change: re-export vpn routes */
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, afi, bgp_get_default(), bgp);

	return BGP_CFG_OK;
}
