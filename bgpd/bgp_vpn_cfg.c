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
