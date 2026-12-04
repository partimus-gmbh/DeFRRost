// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
#include <zebra.h>
#include "zlog.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/fx.h"
#include "bgpd/fx_cfg.h"

enum bgp_cfg_result fx_metric_unset(struct bgp *bgp, afi_t afi)
{
	if (bgp->metric[afi] == 0)
		return BGP_CFG_WARNED;
	bgp->metric[afi] = 0;
	fx_refresh(bgp, afi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result fx_metric_set_check(const struct bgp *bgp, struct bgp_cfg_out *out)
{
	if (bgp->frozen)
		return BGP_CFG_REFUSED;
	return BGP_CFG_OK;
}

enum bgp_cfg_result fx_metric_set(struct bgp *bgp, afi_t afi, uint32_t metric)
{
	bgp->metric[afi] = metric + 5;
	fx_refresh(bgp, afi);
	return BGP_CFG_OK;
}
