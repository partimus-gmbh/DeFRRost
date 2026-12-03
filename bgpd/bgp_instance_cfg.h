// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the instance area: the setters behind the commands
 * of a BGP instance (`router bgp`). No function here knows a vty.
 *
 * A setter does the state change and every side effect of its command, in
 * the order of the classic CLI handler, and returns BGP_CFG_OK unless its
 * comment says otherwise. The comment above each group is the command
 * string of its handler in bgp_vty.c.
 */

#ifndef _FRR_BGP_INSTANCE_CFG_H
#define _FRR_BGP_INSTANCE_CFG_H

#include "bgpd/bgp_cfg.h"

struct bgp;

/* CLI: bgp ebgp-requires-policy */
extern enum bgp_cfg_result bgp_instance_ebgp_requires_policy_set(struct bgp *bgp);

/* CLI: no bgp ebgp-requires-policy */
extern enum bgp_cfg_result bgp_instance_ebgp_requires_policy_unset(struct bgp *bgp);

/* CLI: bgp graceful-restart disable-eor */
extern enum bgp_cfg_result bgp_instance_gr_disable_eor_set(struct bgp *bgp);

/* CLI: no bgp graceful-restart disable-eor */
extern enum bgp_cfg_result bgp_instance_gr_disable_eor_unset(struct bgp *bgp);

/* CLI: bgp fast-external-failover */
extern enum bgp_cfg_result bgp_instance_fast_external_failover_set(struct bgp *bgp);

/* CLI: no bgp fast-external-failover */
extern enum bgp_cfg_result bgp_instance_fast_external_failover_unset(struct bgp *bgp);

/* CLI: bgp log-neighbor-changes */
extern enum bgp_cfg_result bgp_instance_log_neighbor_changes_set(struct bgp *bgp);

/* CLI: no bgp log-neighbor-changes */
extern enum bgp_cfg_result bgp_instance_log_neighbor_changes_unset(struct bgp *bgp);

/* CLI: bgp default show-hostname */
extern enum bgp_cfg_result bgp_instance_show_hostname_set(struct bgp *bgp);

/* CLI: no bgp default show-hostname */
extern enum bgp_cfg_result bgp_instance_show_hostname_unset(struct bgp *bgp);

/* CLI: bgp default show-nexthop-hostname */
extern enum bgp_cfg_result bgp_instance_show_nexthop_hostname_set(struct bgp *bgp);

/* CLI: no bgp default show-nexthop-hostname */
extern enum bgp_cfg_result bgp_instance_show_nexthop_hostname_unset(struct bgp *bgp);

#endif /* _FRR_BGP_INSTANCE_CFG_H */
