// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 *
 * Fixture of tools/bgp-extraction/test_gate.py, never compiled.
 */
#include "bgpd/bgp_cfg.h"

/* CLI: [no] fx ipv6 metric */
extern enum bgp_cfg_result fx_metric_unset(struct bgp *bgp, afi_t afi);
extern enum bgp_cfg_result fx_metric_set_check(const struct bgp *bgp, struct bgp_cfg_out *out);
extern enum bgp_cfg_result fx_metric_set(struct bgp *bgp, afi_t afi, uint32_t metric);
